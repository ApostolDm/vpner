package firewall

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/matcher"
)

const (
	ipsetCommentPrefix     = "vpner|rule="
	ipsetCommentDomainPart = "|domain="
)

type DomainRuleMatcher interface {
	MatchDomain(domain string) (vpnType string, chainName string, rule string, ok bool)
}

type RuleRuntimeOptions struct {
	KillSwitch        bool
	Exclude           []string
	IPv6Enabled       bool
	IPSetDebug        bool
	IPSetStaleQueries int
	IPSetEntryTimeout int
	DNSTTLClamp       int
}

type IpRuleManager struct {
	killSwitch        bool
	exclude           []string
	matcher           DomainRuleMatcher
	registry          *IPSetRegistry
	ipv6Enabled       bool
	ipsetDebug        bool
	ipsetStaleQueries int
	entryTimeout      int
	dnsTTLClamp       int
	defaultRoute      atomic.Bool
}

const (
	refreshIntervalFloor    = 30 * time.Second
	refreshIntervalCap      = 300 * time.Second
	legacyModeRefreshWindow = 300 * time.Second
)

func NewIpRuleManager(matcher DomainRuleMatcher, opts RuleRuntimeOptions, registry *IPSetRegistry) *IpRuleManager {
	if registry == nil {
		registry = NewIPSetRegistry()
	}
	entryTimeout := opts.IPSetEntryTimeout
	if entryTimeout < 0 {
		entryTimeout = 0
	}
	if entryTimeout > 0 {
		warnIfTimeoutRefreshUnsupported()
	}
	dnsTTLClamp := opts.DNSTTLClamp
	if dnsTTLClamp < 0 {
		dnsTTLClamp = 0
	}
	return &IpRuleManager{
		killSwitch:        opts.KillSwitch,
		exclude:           opts.Exclude,
		matcher:           matcher,
		registry:          registry,
		ipv6Enabled:       opts.IPv6Enabled,
		ipsetDebug:        opts.IPSetDebug,
		ipsetStaleQueries: opts.IPSetStaleQueries,
		entryTimeout:      entryTimeout,
		dnsTTLClamp:       dnsTTLClamp,
	}
}

func (m *IpRuleManager) ClampTTL(domain string) int {
	if m == nil || m.matcher == nil {
		return 0
	}
	if m.excluded(domain) {
		return directTimeout - directRefresh
	}
	if m.dnsTTLClamp <= 0 {
		return 0
	}
	if _, _, _, ok := m.matcher.MatchDomain(domain); !ok {
		return 0
	}
	return m.dnsTTLClamp
}

func (m *IpRuleManager) SetDefaultRoute(active bool) {
	if m != nil {
		m.defaultRoute.Store(active)
	}
}

func (m *IpRuleManager) DropAAAA(domain string) bool {
	if m == nil || m.ipv6Enabled || m.matcher == nil {
		return false
	}
	if m.defaultRoute.Load() {
		return true
	}
	if m.excluded(domain) {
		return false
	}
	_, _, _, ok := m.matcher.MatchDomain(domain)
	return ok
}

func (m *IpRuleManager) FailClosed() bool { return m != nil && m.killSwitch }

// PrepareAnswers installs addresses before the DNS reply. Only schedule
// post-reply work for legacy sets that may still have obsolete entries.
func (m *IpRuleManager) PrepareAnswers(domain string, ips []net.IP) (needsSync bool, err error) {
	return m.prepare(domain, ips, false)
}

func (m *IpRuleManager) ResyncAnswers(domain string, ips []net.IP) error {
	_, err := m.prepare(domain, ips, true)
	return err
}

func (m *IpRuleManager) prepare(domain string, ips []net.IP, force bool) (bool, error) {
	if m == nil || m.matcher == nil || len(ips) == 0 {
		return false, nil
	}
	domain = matcher.Normalize(domain)
	if m.excluded(domain) {
		return false, m.prepareDirect(domain, ips, force)
	}
	vpnType, chainName, rule, ok := m.matcher.MatchDomain(domain)
	if !ok {
		return false, nil
	}
	m.kickLegacySweeps(vpnType, chainName)
	var needsSync bool
	var errs []error
	for _, v6 := range []bool{false, true} {
		if v6 && !m.ipv6Enabled {
			continue
		}
		resolved := filterIPs(ips, v6)
		if len(resolved) == 0 {
			continue
		}
		pending, err := m.fastAdd(vpnType, chainName, rule, domain, resolved, v6, force)
		needsSync = needsSync || pending
		if err != nil {
			errs = append(errs, err)
		}
	}
	return needsSync, errors.Join(errs...)
}

func (m *IpRuleManager) fastAdd(vpnType, chainName, rule, domain string, resolved []string, ipv6, force bool) (bool, error) {
	ipsetName, family, err := ipsetNameForFamily(vpnType, chainName, ipv6)
	if err != nil {
		return false, fmt.Errorf("failed to get ipset name for %q: %w", domain, err)
	}

	comment := buildRuleComment(rule, domain)
	key := refreshKey(ipsetName, comment)
	fingerprint := ipsFingerprint(resolved)
	window := m.refreshWindow()
	legacy := m.entryTimeout <= 0
	if !force {
		if recent, clean := m.registry.refreshStatus(key, fingerprint, window); recent {
			return legacy && !clean, nil
		}
	}
	unlock := m.registry.LockSet(ipsetName)
	defer unlock()
	if !force {
		if recent, clean := m.registry.refreshStatus(key, fingerprint, window); recent {
			return legacy && !clean, nil
		}
	}
	set, err := m.obtainSet(ipsetName, family, force)
	if err != nil {
		return false, fmt.Errorf("failed to prepare ipset %q: %w", ipsetName, err)
	}
	resolved = m.filterStaticEntries(ipsetName, resolved)
	if m.ipsetDebug {
		for _, ip := range resolved {
			logx.Infof("ipset add: set=%s entry=%s reason=answer domain=%s rule=%s timeout=%d", ipsetName, ip, domain, rule, m.entryTimeout)
		}
	}
	if err := set.BulkAddComment(resolved, comment, m.entryTimeout); err != nil {
		return false, err
	}
	m.registry.MarkRefreshed(key, fingerprint, window)
	return legacy, nil
}

func (m *IpRuleManager) kickLegacySweeps(vpnType, chainName string) {
	if m.entryTimeout <= 0 {
		return
	}
	families := []bool{false}
	if m.ipv6Enabled {
		families = append(families, true)
	}
	for _, ipv6 := range families {
		ipsetName, _, err := ipsetNameForFamily(vpnType, chainName, ipv6)
		if err != nil {
			continue
		}
		if m.registry.TryBeginLegacySweep(ipsetName) {
			go m.sweepLegacyEntriesAsync(ipsetName)
		}
	}
}

func (m *IpRuleManager) sweepLegacyEntriesAsync(ipsetName string) {
	defer logx.Recover("legacy ipset sweep " + ipsetName)
	if err := m.sweepLegacyEntries(ipsetName); err != nil {
		m.registry.ResetLegacySweep(ipsetName)
		logx.Warnf("legacy sweep %s (will retry on next answer): %v", ipsetName, err)
	}
}

func (m *IpRuleManager) obtainSet(ipsetName, family string, ensureKernel bool) (*IPSet, error) {
	if ensureKernel {
		return m.registry.EnsureKernelFamily(ipsetName, family)
	}
	return m.registry.ObtainOrCreateFamily(ipsetName, family)
}

func (m *IpRuleManager) filterStaticEntries(ipsetName string, resolved []string) []string {
	out := resolved[:0]
	for _, ip := range resolved {
		if m.registry.IsStaticEntry(ipsetName, ip) {
			continue
		}
		out = append(out, ip)
	}
	return out
}

func refreshKey(ipsetName, comment string) string {
	return ipsetName + "\x00" + comment
}

func ipsFingerprint(resolved []string) string {
	if len(resolved) == 1 {
		return resolved[0]
	}
	sorted := append([]string(nil), resolved...)
	sort.Strings(sorted)
	return strings.Join(sorted, ",")
}

func (m *IpRuleManager) refreshWindow() time.Duration {
	if m.entryTimeout <= 0 {
		return legacyModeRefreshWindow
	}
	timeout := time.Duration(m.entryTimeout) * time.Second
	window := timeout / 4
	if window < refreshIntervalFloor {
		window = refreshIntervalFloor
	}
	if window > refreshIntervalCap {
		window = refreshIntervalCap
	}
	if window > timeout/2 {
		window = timeout / 2
	}
	return window
}

func (m *IpRuleManager) SyncFromAnswers(domain string, ips []net.IP) error {
	if m == nil || m.matcher == nil || len(ips) == 0 || m.entryTimeout > 0 || m.excluded(domain) {
		return nil
	}
	domain = matcher.Normalize(domain)
	vpnType, chainName, rule, ok := m.matcher.MatchDomain(domain)
	if !ok {
		return nil
	}

	v4 := filterIPs(ips, false)
	if len(v4) > 0 {
		if err := m.syncResolvedIPs(vpnType, chainName, rule, domain, v4, false); err != nil {
			return err
		}
	}
	if m.ipv6Enabled {
		v6 := filterIPs(ips, true)
		if len(v6) > 0 {
			if err := m.syncResolvedIPs(vpnType, chainName, rule, domain, v6, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *IpRuleManager) sweepLegacyEntries(ipsetName string) error {
	unlock := m.registry.LockSet(ipsetName)
	defer unlock()

	entries, err := listEntriesWithComments(ipsetName, "")
	if err != nil {
		return fmt.Errorf("legacy sweep list %s: %w", ipsetName, err)
	}
	var legacy []string
	for _, entry := range entries {
		if entry.Comment == "" || strings.HasPrefix(entry.Comment, ipsetCommentPrefix) {
			continue
		}
		legacy = append(legacy, entry.Entry)
	}
	if m.ipsetDebug {
		for _, entry := range legacy {
			logx.Infof("ipset del: set=%s entry=%s reason=legacy-comment-sweep", ipsetName, entry)
		}
	}
	return removeEntries(ipsetName, legacy)
}

func cleanupDomainEntries(registry *IPSetRegistry, vpnType, chainName string, patterns []string, ipv6Enabled bool, debug bool) error {
	rules := make(map[string]bool, len(patterns))
	for _, pattern := range patterns {
		rules[pattern] = true
	}
	match := func(comment string) bool {
		if tagged, ok := strings.CutPrefix(comment, ipsetCommentPrefix); ok {
			rule, _, ok := strings.Cut(tagged, ipsetCommentDomainPart)
			return ok && rules[rule]
		}
		for _, pattern := range patterns {
			if matcher.Match(pattern, comment) {
				return true
			}
		}
		return false
	}
	// Multiple patterns are removed only when retiring the entire chain.
	prefix := ""
	if len(patterns) == 1 {
		prefix = ruleCommentPrefix(patterns[0])
	}
	var errs []error
	for _, v6 := range []bool{false, true} {
		name, _, err := ipsetNameForFamily(vpnType, chainName, v6)
		if err == nil {
			unlock := registry.LockSet(name)
			registry.clearStaleByPrefix(buildStaleKey(name, prefix))
			registry.ClearRefreshByPrefix(refreshKey(name, prefix))
			err = removeMatchingEntries(registry, name, debug, match)
			unlock()
		}
		if err != nil && (!v6 || ipv6Enabled) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func buildRuleComment(rule, domain string) string {
	return ipsetCommentPrefix + rule + ipsetCommentDomainPart + domain
}

func ruleCommentPrefix(rule string) string {
	return ipsetCommentPrefix + rule + ipsetCommentDomainPart
}

type staleEntry struct {
	entry  string
	misses int
}

func buildStaleKey(ipsetName, comment string) string {
	return ipsetName + "|" + comment
}

func ipsetNameForFamily(vpnType, chainName string, ipv6 bool) (name, family string, err error) {
	if ipv6 {
		name, err = IpsetName6(vpnType, chainName)
		return name, "inet6", err
	}
	name, err = IpsetName(vpnType, chainName)
	return name, "inet", err
}

func (m *IpRuleManager) syncResolvedIPs(vpnType, chainName, rule, domain string, resolved []string, ipv6 bool) error {
	ipsetName, family, err := ipsetNameForFamily(vpnType, chainName, ipv6)
	if err != nil {
		return fmt.Errorf("failed to get ipset name for %q: %w", domain, err)
	}

	unlock := m.registry.LockSet(ipsetName)
	defer unlock()

	comment := buildRuleComment(rule, domain)
	key := refreshKey(ipsetName, comment)
	fp := ipsFingerprint(resolved)
	// A later reply may have installed a different set while this job was
	// waiting for the lock. Never let an old job delete newer addresses.
	if recent, clean := m.registry.refreshStatus(key, fp, m.refreshWindow()); !recent || clean {
		return nil
	}
	set, err := m.registry.ObtainOrCreateFamily(ipsetName, family)
	if err != nil {
		return fmt.Errorf("failed to prepare ipset %q: %w", ipsetName, err)
	}
	entries, err := listEntriesWithComments(ipsetName, domain)
	if err != nil {
		return fmt.Errorf("failed to list ipset entries for %q: %w", domain, err)
	}
	var existing, legacy []string
	for _, entry := range entries {
		if (entry.Comment != comment && entry.Comment != domain) || m.registry.IsStaticEntry(ipsetName, entry.Entry) {
			continue
		}
		if entry.Comment == comment {
			existing = append(existing, entry.Entry)
		} else {
			legacy = append(legacy, entry.Entry)
		}
	}

	var errs []error

	if m.ipsetDebug {
		for _, entry := range legacy {
			logx.Infof("ipset del: set=%s entry=%s reason=legacy-comment domain=%s rule=%s", ipsetName, entry, domain, rule)
		}
	}
	if err := removeEntries(ipsetName, legacy); err != nil {
		errs = append(errs, fmt.Errorf("cleanup legacy entries: %w", err))
	}

	resolvedSet := make(map[string]struct{}, len(resolved))
	for _, ip := range resolved {
		resolvedSet[ip] = struct{}{}
	}
	existingSet := make(map[string]struct{}, len(existing))
	for _, entry := range existing {
		existingSet[entry] = struct{}{}
	}

	var missing []string
	for ip := range resolvedSet {
		if _, ok := existingSet[ip]; ok {
			continue
		}
		if m.registry.IsStaticEntry(ipsetName, ip) {
			continue
		}
		if m.ipsetDebug {
			logx.Infof("ipset add: set=%s entry=%s reason=resolved domain=%s rule=%s", ipsetName, ip, domain, rule)
		}
		missing = append(missing, ip)
	}
	if err := set.BulkAddComment(missing, comment, 0); err != nil {
		errs = append(errs, err)
	}

	var expired []string
	staleKey := buildStaleKey(ipsetName, comment)
	pending := false
	if m.ipsetStaleQueries > 0 {
		stale := m.registry.CollectStaleEntries(staleKey, existing, resolvedSet, m.ipsetStaleQueries)
		for _, entry := range stale {
			expired = append(expired, entry.entry)
		}
	}
	for _, entry := range existing {
		if _, current := resolvedSet[entry]; current {
			continue
		}
		if m.ipsetStaleQueries == 0 {
			expired = append(expired, entry)
		} else if m.ipsetStaleQueries > 0 {
			// Count every consecutive miss until the threshold is reached.
			pending = true
		}
	}
	if len(expired) != 0 {
		if m.ipsetDebug {
			logx.Infof("ipset del: set=%s reason=stale domain=%s count=%d", ipsetName, domain, len(expired))
		}
		if err := removeEntries(ipsetName, expired); err != nil {
			errs = append(errs, err)
		} else {
			m.registry.ConfirmStaleDeleted(staleKey, expired)
		}
	}
	if len(expired) != 0 || len(legacy) != 0 {
		// Different names can share an IP. Do not retain a stale fast path.
		m.registry.ClearRefreshByPrefix(refreshKey(ipsetName, ""))
	} else if !pending && len(errs) == 0 {
		m.registry.markReconciled(key, fp)
	}

	return errors.Join(errs...)
}

func removeMatchingEntries(registry *IPSetRegistry, name string, debug bool, match func(string) bool) error {
	entries, err := listEntriesWithComments(name, "")
	if err != nil {
		return err
	}
	var stale []string
	for _, entry := range entries {
		if entry.Comment == "" || !match(entry.Comment) || registry.IsStaticEntry(name, entry.Entry) {
			continue
		}
		if debug {
			logx.Infof("ipset del: set=%s entry=%s reason=rule-change", name, entry.Entry)
		}
		stale = append(stale, entry.Entry)
	}
	if len(stale) > 0 {
		registry.ClearRefreshByPrefix(refreshKey(name, ""))
	}
	return removeEntries(name, stale)
}

func filterIPs(ips []net.IP, ipv6 bool) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ipv6 {
			if ip.To4() != nil {
				continue
			}
		} else if ip.To4() == nil {
			continue
		}
		out = append(out, ip.String())
	}
	return out
}

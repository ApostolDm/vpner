package firewall

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/matcher"
)

const (
	ipsetCommentPrefix     = "vpner|rule="
	ipsetCommentDomainPart = "|domain="
	ipsetCompactPrefix     = "v|"
	maxIPSetComment        = 255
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
		registry.SetEntryTimeout(opts.IPSetEntryTimeout)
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
		exclude:           slices.Clone(opts.Exclude),
		matcher:           matcher,
		registry:          registry,
		ipv6Enabled:       opts.IPv6Enabled,
		ipsetDebug:        opts.IPSetDebug,
		ipsetStaleQueries: opts.IPSetStaleQueries,
		entryTimeout:      entryTimeout,
		dnsTTLClamp:       dnsTTLClamp,
	}
}

// DNSPolicy is evaluated against the current rules for each response, including
// cache hits. Keep the route and its TTL/IPv6 decisions in the same snapshot.
type DNSPolicy struct {
	Domain                         string
	DropAAAA, FailClosed, TrackIPs bool
	TTL                            int
	direct                         bool
	vpnType, chain, rule           string
}

func (m *IpRuleManager) Policy(domain string) DNSPolicy {
	if m == nil || m.matcher == nil || domain == "" {
		return DNSPolicy{}
	}
	p := DNSPolicy{Domain: matcher.Normalize(domain), FailClosed: m.killSwitch}
	p.DropAAAA = !m.ipv6Enabled && m.defaultRoute.Load()
	if m.excluded(p.Domain) {
		p.direct, p.TrackIPs = true, true
		p.TTL = directTimeout - directRefresh
		return p
	}
	p.vpnType, p.chain, p.rule, p.TrackIPs = m.matcher.MatchDomain(p.Domain)
	if p.TrackIPs {
		p.DropAAAA = !m.ipv6Enabled
		p.TTL = m.dnsTTLClamp
	}
	return p
}

func (m *IpRuleManager) SetDefaultRoute(active bool) {
	if m != nil {
		m.defaultRoute.Store(active)
	}
}

func (m *IpRuleManager) PrepareAnswers(p DNSPolicy, ips []net.IP) (bool, error) {
	return m.prepare(p, ips, false)
}

func (m *IpRuleManager) ResyncAnswers(domain string, ips []net.IP) error {
	_, err := m.prepare(m.Policy(domain), ips, true)
	return err
}

func (m *IpRuleManager) prepare(p DNSPolicy, ips []net.IP, force bool) (bool, error) {
	if !p.TrackIPs || len(ips) == 0 {
		return false, nil
	}
	if p.direct {
		return false, m.prepareDirect(p.Domain, ips, force)
	}
	// A policy can outlive its rule. Recheck the owner under the same
	// read lock used for static resync and hold it through the kernel
	// update. Both edits and DNS take the rules lock before the set lock.
	if rules, ok := m.matcher.(*UnblockManager); ok {
		rules.mu.RLock()
		defer rules.mu.RUnlock()
		p.vpnType, p.chain, p.rule, p.TrackIPs = rules.index.matchDomain(p.Domain)
		if !p.TrackIPs {
			return false, nil
		}
	}
	vpnType, chainName, rule, domain := p.vpnType, p.chain, p.rule, p.Domain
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

	identity := buildRuleComment(rule, domain)
	key := refreshKey(ipsetName, identity)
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
	if m.ipsetDebug {
		for _, ip := range resolved {
			logx.Infof("ipset add: set=%s entry=%s reason=answer domain=%s rule=%s timeout=%d", ipsetName, ip, domain, rule, m.entryTimeout)
		}
	}
	if err := set.BulkAddComment(resolved, kernelRuleComment(identity, domain), m.entryTimeout); err != nil {
		return false, err
	}
	m.registry.MarkRefreshed(key, fingerprint, window)
	return legacy, nil
}

func (m *IpRuleManager) kickLegacySweeps(vpnType, chainName string) {
	if m.entryTimeout <= 0 {
		return
	}
	for _, ipv6 := range []bool{false, true} {
		if ipv6 && !m.ipv6Enabled {
			break
		}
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

func refreshKey(ipsetName, comment string) string {
	return ipsetName + "\x00" + comment
}

func ipsFingerprint(resolved []string) string {
	if len(resolved) == 1 {
		return resolved[0]
	}
	// filterIPs owns this slice. Sorting it leaves the DNS answer untouched.
	slices.Sort(resolved)
	return strings.Join(resolved, ",")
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
	if m == nil || len(ips) == 0 || m.entryTimeout > 0 {
		return nil
	}
	p := m.Policy(domain)
	if !p.TrackIPs || p.direct {
		return nil
	}
	for _, v6 := range []bool{false, true} {
		if v6 && !m.ipv6Enabled {
			break
		}
		if resolved := filterIPs(ips, v6); len(resolved) > 0 {
			if err := m.syncResolvedIPs(p.vpnType, p.chain, p.rule, p.Domain, resolved, v6); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *IpRuleManager) sweepLegacyEntries(ipsetName string) error {
	unlock := m.registry.LockSet(ipsetName)
	defer unlock()

	entries, err := listSetEntries(ipsetName, "")
	if err != nil {
		return fmt.Errorf("legacy sweep list %s: %w", ipsetName, err)
	}
	var legacy []string
	for _, entry := range entries {
		if entry.Comment == "" || managedRuleComment(entry.Comment) {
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

func cleanupDomainEntries(registry *IPSetRegistry, previous *ruleIndex, vpnType, chainName string, patterns []string, ipv6Enabled bool, debug bool) error {
	rules := make(map[string]bool, len(patterns))
	for _, pattern := range patterns {
		rules[pattern] = true
	}
	match := func(comment string) bool {
		if domain, compact := compactRuleDomain(comment); compact {
			// A hand-edited file can contain overlapping rules. Resolve the
			// actual owner as it was immediately before this deletion.
			typ, chain, rule, ok := previous.matchDomain(domain)
			return ok && typ == vpnType && chain == chainName && rules[rule] &&
				kernelRuleComment(buildRuleComment(rule, domain), domain) == comment
		}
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

// ipset accepts at most 255 bytes. A DNS name can occupy 253 bytes by
// itself. Keep full identities for refresh and stale keys so deleting a
// rule still invalidates all its pending jobs, even with a compact tag.
func kernelRuleComment(identity, domain string) string {
	if len(identity) > maxIPSetComment {
		return ipsetCompactPrefix + domain
	}
	return identity
}

func compactRuleDomain(comment string) (string, bool) {
	domain, ok := strings.CutPrefix(comment, ipsetCompactPrefix)
	// A matching rule is at most two bytes longer than its domain
	// ("*.example" also matches "example"). Short tags can't be ours.
	const overhead = len(ipsetCommentPrefix) + len(ipsetCommentDomainPart) + 2
	return domain, ok && len(comment) <= maxIPSetComment && 2*len(domain)+overhead > maxIPSetComment
}

func managedRuleComment(comment string) bool {
	_, compact := compactRuleDomain(comment)
	return strings.HasPrefix(comment, ipsetCommentPrefix) || compact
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

	identity := buildRuleComment(rule, domain)
	key := refreshKey(ipsetName, identity)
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
	entries, err := listSetEntries(ipsetName, domain)
	if err != nil {
		return fmt.Errorf("failed to list ipset entries for %q: %w", domain, err)
	}
	var existing, legacy []string
	comment := kernelRuleComment(identity, domain)
	for _, entry := range entries {
		if entry.Comment != comment && entry.Comment != domain {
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
		if m.ipsetDebug {
			logx.Infof("ipset add: set=%s entry=%s reason=resolved domain=%s rule=%s", ipsetName, ip, domain, rule)
		}
		missing = append(missing, ip)
	}
	if err := set.BulkAddComment(missing, comment, 0); err != nil {
		errs = append(errs, err)
	}

	var expired []string
	staleKey := buildStaleKey(ipsetName, identity)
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
	entries, err := listSetEntries(name, "")
	if err != nil {
		return err
	}
	var stale []string
	for _, entry := range entries {
		if entry.Comment == "" || !match(entry.Comment) {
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
	var out []string
	for _, ip := range ips {
		if ip.To16() == nil || (ip.To4() == nil) != ipv6 {
			continue
		}
		if out == nil {
			out = make([]string, 0, len(ips))
		}
		out = append(out, ip.String())
	}
	return out
}

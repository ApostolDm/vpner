package firewall

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/matcher"
	"github.com/ApostolDmitry/vpner/internal/vpnkind"
	"gopkg.in/yaml.v3"
)

const defaultRulesFile = "/opt/etc/vpner/vpner_unblock.yaml"

type VPNRuleSet map[string][]string

type VPNRulesConfig struct {
	Rules map[string]VPNRuleSet `yaml:",inline"`
}

func newVPNRulesConfig() *VPNRulesConfig {
	return &VPNRulesConfig{Rules: make(map[string]VPNRuleSet)}
}

func (v *VPNRulesConfig) ensure() {
	if v == nil {
		return
	}
	if v.Rules == nil {
		v.Rules = make(map[string]VPNRuleSet)
	}
}

func (v *VPNRulesConfig) ensureSet(vpnType string) (VPNRuleSet, bool) {
	if !vpnkind.IsKnown(vpnType) {
		return nil, false
	}
	v.ensure()
	set, ok := v.Rules[vpnType]
	if !ok || set == nil {
		set = make(VPNRuleSet)
		v.Rules[vpnType] = set
	}
	return set, true
}

func (v *VPNRulesConfig) lookupSet(vpnType string) (VPNRuleSet, bool) {
	if v == nil {
		return nil, false
	}
	v.ensure()
	set, ok := v.Rules[vpnType]
	if !ok || set == nil {
		return nil, false
	}
	return set, true
}

func (v *VPNRulesConfig) Clone() *VPNRulesConfig {
	if v == nil {
		return newVPNRulesConfig()
	}
	v.ensure()
	out := newVPNRulesConfig()
	for vpnType, set := range v.Rules {
		cloneSet := make(VPNRuleSet, len(set))
		for chainName, rules := range set {
			// Shared rule slices are immutable. Mutations replace the slice.
			cloneSet[chainName] = rules
		}
		out.Rules[vpnType] = cloneSet
	}
	return out
}

type UnblockManager struct {
	onGroupsChanged   func([]RuleGroup) error
	FilePath          string
	cachedConf        *VPNRulesConfig
	index             *ruleIndex
	registry          *IPSetRegistry
	mu                sync.RWMutex
	ipv6Enabled       bool
	ipsetDebug        bool
	ipsetStaleQueries int
	ipsetEntryTimeout int
	dnsTTLClamp       int
}

type ruleIndex struct {
	exact      map[string]ruleRef
	wild       []ruleRef
	byFragment map[string][]int
	short      []int
}

func buildRuleIndex(conf *VPNRulesConfig) *ruleIndex {
	idx := &ruleIndex{exact: make(map[string]ruleRef)}
	if conf == nil {
		return idx
	}
	for vpnType, set := range conf.Rules {
		for chain, rules := range set {
			for _, pattern := range rules {
				ref := ruleRef{vpnType: vpnType, chain: chain, value: pattern}
				if strings.Contains(pattern, "*") {
					idx.wild = append(idx.wild, ref)
				} else {
					idx.exact[pattern] = ref
				}
			}
		}
	}
	sort.Slice(idx.wild, func(i, j int) bool {
		a, b := idx.wild[i], idx.wild[j]
		if a.vpnType != b.vpnType {
			return a.vpnType < b.vpnType
		}
		if a.chain != b.chain {
			return a.chain < b.chain
		}
		return a.value < b.value
	})
	// Each allowed wildcard has one required literal. For larger sets,
	// index a three-byte fragment with the fewest candidates, so shared
	// prefixes and TLDs don't collapse into one long list. Match still
	// checks the full pattern and its anchors.
	if len(idx.wild) >= 16 {
		idx.byFragment = make(map[string][]int)
		for i, ref := range idx.wild {
			literal := strings.Trim(ref.value, "*")
			if strings.HasPrefix(ref.value, "*.") {
				// *.example also matches the apex example.
				literal = strings.TrimPrefix(literal, ".")
			}
			if len(literal) < 3 {
				idx.short = append(idx.short, i)
				continue
			}
			key := literal[:3]
			for j := 1; j+3 <= len(literal) && len(idx.byFragment[key]) > 0; j++ {
				candidate := literal[j : j+3]
				if len(idx.byFragment[candidate]) < len(idx.byFragment[key]) {
					key = candidate
				}
			}
			idx.byFragment[key] = append(idx.byFragment[key], i)
		}
	}
	return idx
}

func (idx *ruleIndex) matchWildcard(domain string) (ruleRef, bool) {
	if idx.byFragment == nil {
		for _, ref := range idx.wild {
			if matcher.Match(ref.value, domain) {
				return ref, true
			}
		}
		return ruleRef{}, false
	}
	// Buckets contain ascending indexes. Preserve the existing priority
	// across buckets even when one domain matches several wildcards.
	best := len(idx.wild)
	check := func(candidates []int) {
		for _, i := range candidates {
			if i >= best {
				break
			}
			if matcher.Match(idx.wild[i].value, domain) {
				best = i
				break
			}
		}
	}
	check(idx.short)
	for i := 0; i+3 <= len(domain) && best > 0; i++ {
		check(idx.byFragment[domain[i:i+3]])
	}
	if best == len(idx.wild) {
		return ruleRef{}, false
	}
	return idx.wild[best], true
}

func (m *UnblockManager) rebuildIndexLocked() {
	m.index = buildRuleIndex(m.cachedConf)
}

func NewUnblockManager(path string, ipv6Enabled bool, ipsetDebug bool, ipsetStaleQueries, ipsetEntryTimeout, dnsTTLClamp int, registry *IPSetRegistry) *UnblockManager {
	if path == "" {
		path = defaultRulesFile
	}
	if ipsetEntryTimeout < 0 {
		ipsetEntryTimeout = 0
	}
	if dnsTTLClamp < 0 {
		dnsTTLClamp = 0
	}
	if registry == nil {
		registry = NewIPSetRegistry()
	}
	registry.SetEntryTimeout(ipsetEntryTimeout)
	return &UnblockManager{
		FilePath:          path,
		cachedConf:        newVPNRulesConfig(),
		registry:          registry,
		ipv6Enabled:       ipv6Enabled,
		ipsetDebug:        ipsetDebug,
		ipsetStaleQueries: ipsetStaleQueries,
		ipsetEntryTimeout: ipsetEntryTimeout,
		dnsTTLClamp:       dnsTTLClamp,
		index:             buildRuleIndex(nil),
	}
}

func (m *UnblockManager) Init() error {
	data, err := m.loadFromFile()
	if err != nil {
		return err
	}
	m.mu.Lock()
	if data != nil {
		m.cachedConf = data
	}
	m.rebuildIndexLocked()
	m.mu.Unlock()
	return m.restoreStaticRules()
}

func (m *UnblockManager) loadFromFile() (*VPNRulesConfig, error) {
	file, err := os.Open(m.FilePath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	config := newVPNRulesConfig()
	if err := yaml.NewDecoder(file).Decode(config); err != nil && err != io.EOF {
		return nil, fmt.Errorf("failed to parse YAML: %w", err)
	}
	config.ensure()
	for typ, sets := range config.Rules {
		for chain, entries := range sets {
			for j, raw := range entries {
				entries[j] = matcher.Normalize(raw)
				if err := matcher.Validate(entries[j]); err != nil {
					return nil, fmt.Errorf("invalid rule for %s/%s: %w", typ, chain, err)
				}
			}
		}
	}
	return config, nil
}

// SetGroupObserver installs a startup callback. It runs under mu before
// publishing the first rule of a group or retiring its last rule.
func (m *UnblockManager) SetGroupObserver(fn func([]RuleGroup) error) {
	m.onGroupsChanged = fn
}

// Never expose new rules to DNS before the guard is installed, or truncate
// the previous rules file if a write fails.
func (m *UnblockManager) commitLocked(prev *VPNRulesConfig, groupsChanged bool) error {
	notify := groupsChanged && m.onGroupsChanged != nil
	if notify {
		if err := m.onGroupsChanged(m.groupsLocked()); err != nil {
			m.cachedConf = prev
			return err
		}
	}
	if err := m.writeConfig(); err != nil {
		m.cachedConf = prev
		if notify {
			err = errors.Join(err, m.onGroupsChanged(m.groupsLocked()))
		}
		return err
	}
	m.rebuildIndexLocked()
	return nil
}

func (m *UnblockManager) writeConfig() error {
	data, err := yaml.Marshal(m.cachedConf)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(m.FilePath), ".vpner-rules-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), m.FilePath)
}

type RuleGroup struct {
	TypeName  string
	ChainName string
	Rules     []string
}

func (m *UnblockManager) Groups() []RuleGroup {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.groupsLocked()
}

func (m *UnblockManager) groupsLocked() []RuleGroup {
	var out []RuleGroup
	for vpnType, set := range m.cachedConf.Rules {
		for chain, rules := range set {
			out = append(out, RuleGroup{TypeName: vpnType, ChainName: chain, Rules: append([]string(nil), rules...)})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TypeName != out[j].TypeName {
			return out[i].TypeName < out[j].TypeName
		}
		return out[i].ChainName < out[j].ChainName
	})
	return out
}

func (m *UnblockManager) RuntimeOptions() RuleRuntimeOptions {
	return RuleRuntimeOptions{
		IPv6Enabled:       m.ipv6Enabled,
		IPSetDebug:        m.ipsetDebug,
		IPSetStaleQueries: m.ipsetStaleQueries,
		IPSetEntryTimeout: m.ipsetEntryTimeout,
		DNSTTLClamp:       m.dnsTTLClamp,
	}
}

func (m *UnblockManager) findOverlapLocked(pattern string) (typ, chain, existing string, found bool) {
	for typ, set := range m.cachedConf.Rules {
		for chain, rules := range set {
			for _, existing := range rules {
				if matcher.Overlap(existing, pattern) {
					return typ, chain, existing, true
				}
			}
		}
	}
	return "", "", "", false
}

func (m *UnblockManager) AddRule(vpnType, chainName, pattern string) error {
	if chainName == "" {
		return fmt.Errorf("chain name is required")
	}
	pattern = matcher.Normalize(pattern)
	if err := matcher.Validate(pattern); err != nil {
		return fmt.Errorf("invalid pattern: %w", err)
	}
	if isStaticPattern(pattern) && isIPv6Pattern(pattern) && !m.ipv6Enabled {
		return fmt.Errorf("ipv6 support is disabled")
	}

	m.mu.Lock()
	if typ, chain, existing, found := m.findOverlapLocked(pattern); found {
		m.mu.Unlock()
		return fmt.Errorf("new rule %q overlaps with existing rule %q in [%s/%s]", pattern, existing, typ, chain)
	}
	prev := m.cachedConf.Clone()
	set, ok := m.cachedConf.ensureSet(vpnType)
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("unknown VPN type: %s", vpnType)
	}
	set[chainName] = append(set[chainName], pattern)
	defer m.mu.Unlock()
	static := isStaticPattern(pattern)
	if static {
		if err := m.applyStaticEntry(vpnType, chainName, pattern, true); err != nil {
			m.cachedConf = prev
			return err
		}
	}
	err := m.commitLocked(prev, len(set[chainName]) == 1)
	if err != nil && static {
		return errors.Join(err, m.applyStaticEntry(vpnType, chainName, pattern, false))
	}
	return err
}

func (m *UnblockManager) DeleteRuleByPattern(pattern string) (string, string, error) {
	pattern = matcher.Normalize(pattern)
	if err := matcher.Validate(pattern); err != nil {
		return "", "", fmt.Errorf("invalid pattern: %w", err)
	}
	vpnType, chainName, _, exists := m.MatchDomain(pattern)
	if !exists {
		return "", "", fmt.Errorf("rule does not exist")
	}
	if err := m.DelRule(vpnType, chainName, pattern); err != nil {
		return "", "", fmt.Errorf("failed to delete rule: %w", err)
	}
	return vpnType, chainName, nil
}

func (m *UnblockManager) RuleCount(vpnType, chainName string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	set, ok := m.cachedConf.lookupSet(vpnType)
	if !ok {
		return 0
	}
	return len(set[chainName])
}

func (m *UnblockManager) DelRule(vpnType, chainName, pattern string) error {
	pattern = matcher.Normalize(pattern)
	m.mu.Lock()
	set, ok := m.cachedConf.lookupSet(vpnType)
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("unknown or empty VPN type: %s", vpnType)
	}

	ruleList, exists := set[chainName]
	if !exists || len(ruleList) == 0 {
		m.mu.Unlock()
		return fmt.Errorf("no rules found for chain: %s", chainName)
	}

	prev := m.cachedConf.Clone()
	isStatic := isStaticPattern(pattern)
	newList := make([]string, 0, len(ruleList)-1)
	removed := false
	for _, r := range ruleList {
		if r == pattern {
			removed = true
			continue
		}
		newList = append(newList, r)
	}

	if !removed {
		m.mu.Unlock()
		return fmt.Errorf("pattern not found in chain: %s", chainName)
	}

	if len(newList) == 0 {
		delete(set, chainName)
	} else {
		set[chainName] = newList
	}
	if len(set) == 0 {
		delete(m.cachedConf.Rules, vpnType)
	}
	err := m.commitLocked(prev, len(newList) == 0)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if isStatic {
		return m.applyStaticEntry(vpnType, chainName, pattern, false)
	}
	if err := cleanupDomainEntries(m.registry, vpnType, chainName, []string{pattern}, m.ipv6Enabled, m.ipsetDebug); err != nil {
		logx.Warnf("cleanup ipset entries for %s/%s failed: %v", vpnType, chainName, err)
	}
	return nil
}

func (m *UnblockManager) DelChain(vpnType, chainName string) error {
	m.mu.Lock()
	set, ok := m.cachedConf.lookupSet(vpnType)
	if !ok {
		m.mu.Unlock()
		return nil
	}
	entries, exists := set[chainName]
	if !exists {
		m.mu.Unlock()
		return nil
	}
	prev := m.cachedConf.Clone()
	delete(set, chainName)
	if len(set) == 0 {
		delete(m.cachedConf.Rules, vpnType)
	}
	defer m.mu.Unlock()
	if err := m.commitLocked(prev, true); err != nil {
		return err
	}
	// The set belongs to this chain. Remove only addresses belonging to
	// the deleted rules, in one pass per family, preserving foreign entries.
	static, domains := partitionRules(entries)
	var errs []error
	for i, addresses := range static {
		v6 := i == 1
		if len(addresses) != 0 && (!v6 || m.ipv6Enabled) {
			if err := m.removeStaticSet(vpnType, chainName, addresses, v6); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(domains) > 0 {
		if err := cleanupDomainEntries(m.registry, vpnType, chainName, domains, m.ipv6Enabled, m.ipsetDebug); err != nil {
			logx.Warnf("cleanup ipset entries for %s/%s failed: %v", vpnType, chainName, err)
		}
	}
	return errors.Join(errs...)
}

func partitionRules(entries []string) (static [2][]string, domains []string) {
	for _, rule := range entries {
		switch {
		case !isStaticPattern(rule):
			domains = append(domains, rule)
		case isIPv6Pattern(rule):
			static[1] = append(static[1], rule)
		default:
			static[0] = append(static[0], rule)
		}
	}
	return static, domains
}

func (m *UnblockManager) MatchDomain(domain string) (string, string, string, bool) {
	m.mu.RLock()
	idx := m.index
	m.mu.RUnlock()

	if idx == nil {
		return "", "", "", false
	}
	domain = matcher.Normalize(domain)
	if ref, ok := idx.exact[domain]; ok {
		return ref.vpnType, ref.chain, ref.value, true
	}
	if ref, ok := idx.matchWildcard(domain); ok {
		return ref.vpnType, ref.chain, ref.value, true
	}
	return "", "", "", false
}

func (m *UnblockManager) restoreStaticRules() error {
	_, err := m.ResyncStaticEntries()
	return err
}

func (m *UnblockManager) ResyncStaticEntries() (int, error) {
	// Serialize with rule edits so a concurrent delete cannot be undone by
	// replaying an obsolete snapshot. DNS lookups can still read the index.
	m.mu.RLock()
	defer m.mu.RUnlock()
	// A full restore can follow an external ipset flush. Even unchanged
	// wildcard answers must program the kernel again on the next query.
	m.registry.resetRefresh()
	var errs []error
	count := 0
	for typ, chains := range m.cachedConf.Rules {
		for chain, rules := range chains {
			static, _ := partitionRules(rules)
			for idx, entries := range static {
				if idx == 1 && !m.ipv6Enabled && len(entries) > 0 {
					logx.Warnf("skip %d IPv6 rules %s/%s: ipv6 disabled", len(entries), typ, chain)
					continue
				}
				if len(entries) == 0 {
					continue
				}
				n, err := m.restoreStaticSet(typ, chain, entries, idx == 1)
				count += n
				if err != nil {
					errs = append(errs, fmt.Errorf("%s/%s: %w", typ, chain, err))
				}
			}
		}
	}
	return count, errors.Join(errs...)
}

func (m *UnblockManager) restoreStaticSet(typ, chain string, entries []string, ipv6 bool) (int, error) {
	name, family, err := ipsetNameForFamily(typ, chain, ipv6)
	if err != nil {
		return 0, err
	}
	unlock := m.registry.LockSet(name)
	defer unlock()
	set, err := m.registry.EnsureKernelFamily(name, family)
	if err != nil {
		return 0, err
	}

	// A restore may apply only a prefix on error. Retry idempotently so
	// valid addresses remain protected and the sync count stays accurate.
	batchErr := set.BulkAddComment(entries, "", 0)
	if batchErr != nil {
		logx.Warnf("retrying static rules individually: %v", batchErr)
	}
	var errs []error
	for _, entry := range entries {
		if batchErr != nil {
			if err := set.Add(entry, 0); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		m.registry.RegisterStaticEntry(name, normalizeStaticEntry(entry, ipv6))
	}
	if m.ipsetDebug {
		logx.Infof("ipset %s: restored %d static rules", name, len(entries)-len(errs))
	}
	return len(entries) - len(errs), errors.Join(errs...)
}

func (m *UnblockManager) applyStaticEntry(vpnType, chainName, pattern string, add bool) error {
	v6 := isIPv6Pattern(pattern)
	if v6 && !m.ipv6Enabled {
		return nil
	}
	if add {
		_, err := m.restoreStaticSet(vpnType, chainName, []string{pattern}, v6)
		return err
	}
	return m.removeStaticSet(vpnType, chainName, []string{pattern}, v6)
}

func (m *UnblockManager) removeStaticSet(typ, chain string, entries []string, v6 bool) error {
	name, _, err := ipsetNameForFamily(typ, chain, v6)
	if err != nil {
		return err
	}
	unlock := m.registry.LockSet(name)
	defer unlock()
	if err := removeEntries(name, entries); err != nil {
		return err
	}
	m.registry.ClearRefreshByPrefix(refreshKey(name, ""))
	for _, pattern := range entries {
		m.registry.UnregisterStaticEntry(name, normalizeStaticEntry(pattern, v6))
	}
	return nil
}

func normalizeStaticEntry(pattern string, isV6 bool) string {
	if isV6 {
		return strings.TrimSuffix(pattern, "/128")
	}
	return strings.TrimSuffix(pattern, "/32")
}

type ruleRef struct {
	vpnType string
	chain   string
	value   string
}

func isStaticPattern(value string) bool {
	if strings.Contains(value, "/") {
		return matcher.IsCIDR(value)
	}
	return net.ParseIP(value) != nil
}

func isIPv6Pattern(value string) bool {
	if ip := net.ParseIP(value); ip != nil {
		return ip.To4() == nil
	}
	if _, netw, err := net.ParseCIDR(value); err == nil {
		return netw.IP.To4() == nil
	}
	return false
}

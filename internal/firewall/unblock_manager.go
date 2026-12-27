package firewall

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"sync"

	"github.com/ApostolDmitry/vpner/internal/atomicfile"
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
	set := v.Rules[vpnType]
	return set, set != nil
}

func (v *VPNRulesConfig) Clone() *VPNRulesConfig {
	if v == nil {
		return newVPNRulesConfig()
	}
	out := newVPNRulesConfig()
	for vpnType, set := range v.Rules {
		// Shared slices are immutable. Edits replace the slice.
		out.Rules[vpnType] = maps.Clone(set)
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
	decoder := yaml.NewDecoder(file)
	if err := decoder.Decode(config); err != nil && err != io.EOF {
		return nil, fmt.Errorf("failed to parse YAML: %w", err)
	}
	// A subsequent edit writes a single document. Do not silently drop
	// unparsed rules supplied in a second YAML document.
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return nil, fmt.Errorf("expected a single rules YAML document")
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

// The observer installs kernel sets before a group becomes visible to DNS.
// Run it again on a full sync in case the router flushed set membership.
func (m *UnblockManager) SetGroupObserver(fn func([]RuleGroup) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onGroupsChanged = fn
}

// Never expose new rules to DNS before the guard is installed, or truncate
// the previous rules file if a write fails.
func (m *UnblockManager) commitLocked(prev *VPNRulesConfig, groupsChanged bool) error {
	next := buildRuleIndex(m.cachedConf)
	notify := groupsChanged && m.onGroupsChanged != nil
	if notify {
		if err := m.onGroupsChanged(m.groupsLocked(next)); err != nil {
			m.cachedConf = prev
			return err
		}
	}
	if err := m.writeConfig(); err != nil {
		m.cachedConf = prev
		if notify {
			err = errors.Join(err, m.onGroupsChanged(m.groupsLocked(m.index)))
		}
		return err
	}
	m.index = next
	return nil
}

func (m *UnblockManager) writeConfig() error {
	data, err := yaml.Marshal(m.cachedConf)
	if err != nil {
		return err
	}
	return atomicfile.Write(m.FilePath, data, 0600)
}

type RuleGroup struct {
	TypeName  string
	ChainName string
	Rules     []string
}

type RuleGroupCount struct {
	TypeName  string
	ChainName string
	Count     int
}

// GroupCounts avoids copying the full ruleset on every watchdog tick.
func (m *UnblockManager) GroupCounts() []RuleGroupCount {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.index.groups)
}

func (m *UnblockManager) Groups() []RuleGroup {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.groupsLocked(m.index)
}

func (m *UnblockManager) groupsLocked(idx *ruleIndex) []RuleGroup {
	out := make([]RuleGroup, len(idx.groups))
	for j, g := range idx.groups {
		rules := m.cachedConf.Rules[g.TypeName][g.ChainName]
		out[j] = RuleGroup{TypeName: g.TypeName, ChainName: g.ChainName, Rules: slices.Clone(rules)}
	}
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

func (m *UnblockManager) AddRule(vpnType, chainName, pattern string) error {
	if chainName == "" {
		return fmt.Errorf("chain name is required")
	}
	pattern = matcher.Normalize(pattern)
	if err := matcher.Validate(pattern); err != nil {
		return fmt.Errorf("invalid pattern: %w", err)
	}
	network := matcher.Network(pattern)
	v6 := network.Addr().Is6()
	if v6 && !m.ipv6Enabled {
		return fmt.Errorf("ipv6 support is disabled")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, found := m.findOverlapLocked(pattern); found {
		return fmt.Errorf("new rule %q overlaps with existing rule %q in [%s/%s]", pattern, existing.value, existing.vpnType, existing.chain)
	}
	prev := m.cachedConf.Clone()
	set, ok := m.cachedConf.ensureSet(vpnType)
	if !ok {
		return fmt.Errorf("unknown VPN type: %s", vpnType)
	}
	set[chainName] = append(set[chainName], pattern)
	var static []string
	if network.IsValid() {
		static = []string{kernelNetwork(network)}
		if _, err := m.restoreStaticSet(vpnType, chainName, static, v6); err != nil {
			m.cachedConf = prev
			return err
		}
	}
	err := m.commitLocked(prev, len(set[chainName]) == 1)
	if err != nil && static != nil {
		return errors.Join(err, m.removeStaticSet(vpnType, chainName, static, v6))
	}
	return err
}

func (m *UnblockManager) DeleteRuleByPattern(pattern string) (string, string, error) {
	pattern = matcher.Normalize(pattern)
	if err := matcher.Validate(pattern); err != nil {
		return "", "", fmt.Errorf("invalid pattern: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ref, exists := m.index.lookupPattern(pattern)
	if !exists {
		return "", "", fmt.Errorf("rule does not exist")
	}
	if err := m.delRuleLocked(ref.vpnType, ref.chain, pattern); err != nil {
		return "", "", fmt.Errorf("failed to delete rule: %w", err)
	}
	return ref.vpnType, ref.chain, nil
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
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.delRuleLocked(vpnType, chainName, matcher.Normalize(pattern))
}

func (m *UnblockManager) delRuleLocked(vpnType, chainName, pattern string) error {
	set, ok := m.cachedConf.lookupSet(vpnType)
	if !ok {
		return fmt.Errorf("unknown or empty VPN type: %s", vpnType)
	}
	rules := set[chainName]
	if len(rules) == 0 {
		return fmt.Errorf("no rules found for chain: %s", chainName)
	}
	if !slices.Contains(rules, pattern) {
		return fmt.Errorf("pattern not found in chain: %s", chainName)
	}
	remaining := slices.DeleteFunc(slices.Clone(rules), func(r string) bool { return r == pattern })
	return m.removeRulesLocked(vpnType, chainName, []string{pattern}, remaining)
}

func (m *UnblockManager) DelChain(vpnType, chainName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	entries, ok := m.cachedConf.Rules[vpnType][chainName]
	if !ok {
		return nil
	}
	return m.removeRulesLocked(vpnType, chainName, entries, nil)
}

// Hold the write lock until cleanup finishes. Otherwise a simultaneous
// re-add can program the same address only to have it removed here.
func (m *UnblockManager) removeRulesLocked(vpnType, chainName string, entries, remaining []string) error {
	prev := m.cachedConf.Clone()
	previous := m.index
	set := m.cachedConf.Rules[vpnType]
	if len(remaining) == 0 {
		delete(set, chainName)
		if len(set) == 0 {
			delete(m.cachedConf.Rules, vpnType)
		}
	} else {
		set[chainName] = remaining
	}
	if err := m.commitLocked(prev, len(remaining) == 0); err != nil {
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
		if err := cleanupDomainEntries(m.registry, previous, vpnType, chainName, domains, m.ipv6Enabled, m.ipsetDebug); err != nil {
			logx.Warnf("cleanup ipset entries for %s/%s failed: %v", vpnType, chainName, err)
		}
	}
	return errors.Join(errs...)
}

func partitionRules(entries []string) (static [2][]string, domains []string) {
	for _, rule := range entries {
		switch network := matcher.Network(rule); {
		case !network.IsValid():
			domains = append(domains, rule)
		case network.Addr().Is6():
			static[1] = append(static[1], kernelNetwork(network))
		default:
			static[0] = append(static[0], kernelNetwork(network))
		}
	}
	return static, domains
}

func (m *UnblockManager) MatchDomain(domain string) (string, string, string, bool) {
	m.mu.RLock()
	idx := m.index
	m.mu.RUnlock()
	return idx.matchDomain(domain)
}

func (idx *ruleIndex) matchDomain(domain string) (string, string, string, bool) {
	if idx == nil {
		return "", "", "", false
	}
	if ref, ok := idx.exact[domain]; ok {
		return ref.vpnType, ref.chain, ref.value, true
	}
	if normalized := matcher.Normalize(domain); normalized != domain {
		domain = normalized
		if ref, ok := idx.exact[domain]; ok {
			return ref.vpnType, ref.chain, ref.value, true
		}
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
	if m.onGroupsChanged != nil {
		if err := m.onGroupsChanged(m.groupsLocked(m.index)); err != nil {
			errs = append(errs, err)
		}
	}
	return count, errors.Join(errs...)
}

func (m *UnblockManager) restoreStaticSet(typ, chain string, entries []string, ipv6 bool) (int, error) {
	name, family, err := ipsetNameForFamily(typ, chain, ipv6)
	if err != nil {
		return 0, err
	}
	name = staticSet(name)
	unlock := m.registry.LockSet(name)
	defer unlock()
	if err := ensureManagedIPSet(name, ipv6, 0); err != nil {
		return 0, err
	}
	set := IPSet{Name: name, Family: family}

	// A restore may apply only a prefix on error. Retry idempotently so
	// valid addresses remain protected and the sync count stays accurate.
	var errs []error
	if err := set.BulkAddComment(entries, "", 0); err != nil {
		logx.Warnf("retrying static rules individually: %v", err)
		for _, entry := range entries {
			if err := set.Add(entry, 0); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if m.ipsetDebug {
		logx.Infof("ipset %s: restored %d static rules", name, len(entries)-len(errs))
	}
	return len(entries) - len(errs), errors.Join(errs...)
}

func (m *UnblockManager) removeStaticSet(typ, chain string, entries []string, v6 bool) error {
	name, _, err := ipsetNameForFamily(typ, chain, v6)
	if err != nil {
		return err
	}
	name = staticSet(name)
	unlock := m.registry.LockSet(name)
	defer unlock()
	return removeEntries(name, entries)
}

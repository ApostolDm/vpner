package firewall

import (
	"cmp"
	"slices"
	"strings"

	"github.com/ApostolDmitry/vpner/internal/matcher"
)

type ruleRef struct {
	vpnType string
	chain   string
	value   string
}

// Published indexes are immutable, so matching can continue after releasing
// the rules lock. Group order also defines priority for hand-edited files.
type ruleIndex struct {
	groups     []RuleGroupCount
	exact      map[string]ruleRef
	wild       []ruleRef
	byFragment map[uint32][]int
	short      []int
}

// Pack the three literal bytes into a fixed-size key for the wildcard index.
func fragment(s string) uint32 {
	return uint32(s[0])<<16 | uint32(s[1])<<8 | uint32(s[2])
}

func buildRuleIndex(conf *VPNRulesConfig) *ruleIndex {
	idx := &ruleIndex{exact: make(map[string]ruleRef)}
	if conf == nil {
		return idx
	}
	for typ, sets := range conf.Rules {
		for chain, rules := range sets {
			idx.groups = append(idx.groups, RuleGroupCount{TypeName: typ, ChainName: chain, Count: len(rules)})
		}
	}
	slices.SortFunc(idx.groups, func(a, b RuleGroupCount) int {
		return cmp.Or(strings.Compare(a.TypeName, b.TypeName), strings.Compare(a.ChainName, b.ChainName))
	})
	for _, g := range idx.groups {
		start := len(idx.wild)
		for _, pattern := range conf.Rules[g.TypeName][g.ChainName] {
			ref := ruleRef{vpnType: g.TypeName, chain: g.ChainName, value: pattern}
			if strings.Contains(pattern, "*") {
				idx.wild = append(idx.wild, ref)
			} else if _, exists := idx.exact[pattern]; !exists {
				idx.exact[pattern] = ref
			}
		}
		slices.SortFunc(idx.wild[start:], func(a, b ruleRef) int {
			return strings.Compare(a.value, b.value)
		})
	}
	// Each allowed wildcard has one required literal. For larger sets,
	// index a three-byte fragment with the fewest candidates, so shared
	// prefixes and TLDs don't collapse into one long list. Match still
	// checks the full pattern and its anchors.
	if len(idx.wild) >= 16 {
		idx.byFragment = make(map[uint32][]int)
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
			key := fragment(literal)
			for j := 1; j+3 <= len(literal) && len(idx.byFragment[key]) > 0; j++ {
				candidate := fragment(literal[j:])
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
		check(idx.byFragment[fragment(domain[i:])])
	}
	if best == len(idx.wild) {
		return ruleRef{}, false
	}
	return idx.wild[best], true
}

// A removal must name the rule itself. A wildcard matching the supplied
// string is insufficient, especially for overlapping rules loaded from YAML.
func (idx *ruleIndex) lookupPattern(pattern string) (ruleRef, bool) {
	if !strings.Contains(pattern, "*") {
		ref, ok := idx.exact[pattern]
		return ref, ok
	}
	for _, ref := range idx.wild {
		if ref.value == pattern {
			return ref, true
		}
	}
	return ruleRef{}, false
}

func (m *UnblockManager) findOverlapLocked(pattern string) (ruleRef, bool) {
	network := matcher.Network(pattern)
	if !network.IsValid() && !strings.Contains(pattern, "*") {
		// For an exact domain, overlap is just an indexed DNS lookup.
		if ref, ok := m.index.exact[pattern]; ok {
			return ref, true
		}
		return m.index.matchWildcard(pattern)
	}
	for _, g := range m.index.groups {
		for _, existing := range m.cachedConf.Rules[g.TypeName][g.ChainName] {
			other := matcher.Network(existing)
			if network.IsValid() || other.IsValid() {
				if !network.Overlaps(other) {
					continue
				}
			} else if !matcher.OverlapDomains(existing, pattern) {
				continue
			}
			return ruleRef{vpnType: g.TypeName, chain: g.ChainName, value: existing}, true
		}
	}
	return ruleRef{}, false
}

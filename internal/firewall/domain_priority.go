package firewall

import (
	"fmt"
	"os/exec"
	"strings"
)

// Keep the original vpner-* names for DNS answers, including their timeouts
// and comments. An equal-length prefix leaves room for long names and IPv6.
const staticPrefix = "vpnet-"

func staticSet(name string) string {
	return staticPrefix + strings.TrimPrefix(name, defaultTag+"-")
}

func domainList(ipv6 bool) string {
	if ipv6 {
		return "vpn-domains-6"
	}
	return "vpn-domains"
}

// list:set contains references, not copies of DNS addresses. Adding, expiring
// or deleting an answer changes the decision in the same kernel operation.
// Include stopped VPNs so that a broad subnet cannot bypass the kill switch.
func (i *IptablesManager) syncDomainLists(names []string) error {
	if err := initCheck(); err != nil {
		return err
	}
	var script strings.Builder
	for _, fam := range i.defaultFamilies() {
		v6 := fam.f.iptablesCmd == familyV6.iptablesCmd
		list := domainList(v6)
		tmp := list + "-new"
		for _, name := range []string{list, tmp} {
			fmt.Fprintf(&script, "create %s list:set size 256\n", name)
		}
		fmt.Fprintf(&script, "flush %s\n", tmp)
		for _, name := range names {
			fmt.Fprintf(&script, "add %s %s\n", tmp, familySet(name, v6))
		}
		fmt.Fprintf(&script, "swap %s %s\ndestroy %s\n", tmp, list, tmp)
	}
	if err := restoreEntries(script.String()); err != nil {
		return fmt.Errorf("install domain priority (ipset list:set): %w", err)
	}
	return nil
}

// A firmware reset can empty a list without removing the iptables rules
// referring to it. Only inspect the list of names, never dump all addresses.
func (i *IptablesManager) domainListsIntact(names []string) bool {
	for _, fam := range i.defaultFamilies() {
		v6 := fam.f.iptablesCmd == familyV6.iptablesCmd
		list := domainList(v6)
		out, err := exec.Command(ipsetPath, "save", list).Output()
		if err != nil {
			return false
		}
		n := 0
		for line := range strings.Lines(string(out)) {
			if member, ok := strings.CutPrefix(line, "add "+list+" "); ok {
				if n >= len(names) || strings.TrimSpace(member) != familySet(names[n], v6) {
					return false
				}
				n++
			}
		}
		if n != len(names) {
			return false
		}
	}
	return true
}

func familySet(name string, v6 bool) string {
	if v6 {
		return name + ipv6Suffix
	}
	return name
}

// Test the cheap per-tunnel subnet match before consulting other DNS sets.
// Both paths use the same routing action and preserve the existing CONNMARK.
func destinationMatches(name string, v6 bool) [2]string {
	return [2]string{
		"-m set --match-set " + name + " dst",
		"-m set --match-set " + staticSet(name) + " dst -m set ! --match-set " + domainList(v6) + " dst",
	}
}

// ReconcileDNS runs once, after the static sets and guard are installed and
// before DNS starts. Previous releases mixed untagged IPs/subnets and tagged
// answers in vpner-*. Preserve live answers, including a client's cached IP
// when the user moved the matching domain to another VPN while stopped.
func (m *IpRuleManager) ReconcileDNS(groups []RuleGroup) error {
	for _, group := range groups {
		for _, v6 := range []bool{false, true} {
			if v6 && !m.ipv6Enabled {
				continue
			}
			name, _, err := ipsetNameForFamily(group.TypeName, group.ChainName, v6)
			if err != nil {
				return err
			}
			entries, err := listSetEntries(name, "")
			if err != nil {
				return err
			}
			var stale []string
			retag := make(map[DNSPolicy][]string)
			for _, e := range entries {
				if e.Comment == "" {
					stale = append(stale, e.Entry)
					continue
				}
				domain, compact := compactRuleDomain(e.Comment)
				var rule string
				if !compact {
					tagged, ok := strings.CutPrefix(e.Comment, ipsetCommentPrefix)
					if !ok {
						continue
					}
					rule, domain, ok = strings.Cut(tagged, ipsetCommentDomainPart)
					if !ok {
						continue
					}
				}
				p := m.Policy(domain)
				if p.TrackIPs && !p.direct {
					sameSet := p.vpnType == group.TypeName && p.chain == group.ChainName
					// A wildcard may have replaced an exact name in the same
					// chain. Keep the address but update its owner so deleting
					// the new rule will also remove this cached answer.
					retagged := rule != p.rule || domain != p.Domain
					if compact {
						retagged = kernelRuleComment(buildRuleComment(p.rule, p.Domain), p.Domain) != e.Comment
					}
					if !sameSet || retagged {
						retag[p] = append(retag[p], e.Entry)
					}
					if sameSet {
						continue
					}
				}
				stale = append(stale, e.Entry)
			}
			for p, ips := range retag {
				if _, err := m.fastAdd(p.vpnType, p.chain, p.rule, p.Domain, ips, v6, true); err != nil {
					return err
				}
			}
			if err := removeEntries(name, stale); err != nil {
				return err
			}
		}
	}
	return nil
}

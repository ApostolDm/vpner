package firewall

import (
	"net"
	"strings"
	"time"

	"github.com/ApostolDmitry/vpner/internal/matcher"
)

// Direct permissions must expire even when the regular sets use legacy mode.
// Keep them out of the VPN keepalive sweeper and never persist them on disk.
const (
	directTimeout = 300
	directRefresh = 30
)

func directSet(f ipFamily) (string, string) {
	if f.iptablesCmd == familyV6.iptablesCmd {
		return "vpner-direct-6", "inet6"
	}
	return "vpner-direct", "inet"
}

func (m *IpRuleManager) excluded(domain string) bool {
	if len(m.exclude) == 0 {
		return false
	}
	domain = matcher.Normalize(domain)
	for _, pattern := range m.exclude {
		if matcher.Match(pattern, domain) {
			return true
		}
	}
	return false
}

func (m *IpRuleManager) prepareDirect(domain string, ips []net.IP, force bool) error {
	for _, f := range []ipFamily{familyV4, familyV6} {
		ipv6 := f.iptablesCmd == familyV6.iptablesCmd
		if ipv6 && !m.ipv6Enabled {
			continue
		}
		entries := filterIPs(ips, ipv6)
		if len(entries) == 0 {
			continue
		}
		name, family := directSet(f)
		key, fp := refreshKey(name, domain), ipsFingerprint(entries)
		window := directRefresh * time.Second
		unlock := m.registry.LockSet(name)
		if !force && m.registry.RecentlyRefreshed(key, fp, window) {
			unlock()
			continue
		}
		set := IPSet{Name: name, Family: family, Timeout: directTimeout}
		err := set.BulkAddComment(entries, "direct", directTimeout)
		if err == nil {
			m.registry.MarkRefreshed(key, fp, window)
		}
		unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

// PruneExcluded runs before serving DNS. A previous configuration may have
// put the now-excluded hostname into a VPN set (permanently in legacy mode).
func (m *IpRuleManager) PruneExcluded(groups []RuleGroup) error {
	if len(m.exclude) == 0 {
		return nil
	}
	for _, group := range groups {
		for _, v6 := range []bool{false, true} {
			if v6 && !m.ipv6Enabled {
				continue
			}
			name, _, err := ipsetNameForFamily(group.TypeName, group.ChainName, v6)
			if err != nil {
				return err
			}
			err = removeMatchingEntries(m.registry, name, m.ipsetDebug, func(comment string) bool {
				_, domain, ok := strings.Cut(comment, ipsetCommentDomainPart)
				return ok && strings.HasPrefix(comment, ipsetCommentPrefix) && m.excluded(domain)
			})
			if err != nil {
				return err
			}
		}
	}
	return nil
}

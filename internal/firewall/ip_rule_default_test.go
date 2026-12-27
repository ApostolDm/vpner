package firewall

import (
	"net"
	"sync"
	"testing"
)

type stubMatcher struct{ domains map[string]bool }

func (s stubMatcher) MatchDomain(domain string) (string, string, string, bool) {
	if s.domains[domain] {
		return "OpenVPN", "OpenVPN0", domain, true
	}
	return "", "", "", false
}

func TestDropAAAAFollowsDefaultRoute(t *testing.T) {
	t.Parallel()

	m := NewIpRuleManager(stubMatcher{domains: map[string]bool{"matched.example": true}}, RuleRuntimeOptions{IPv6Enabled: false}, NewIPSetRegistry())
	if !m.Policy("matched.example").DropAAAA {
		t.Fatal("matched domain must drop AAAA when ipv6 is disabled")
	}
	if m.Policy("other.example").DropAAAA {
		t.Fatal("unmatched domain must keep AAAA while routing is split")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(on bool) {
			defer wg.Done()
			m.SetDefaultRoute(on)
			_ = m.Policy("other.example").DropAAAA
		}(i%2 == 0)
	}
	wg.Wait()

	m.SetDefaultRoute(true)
	if !m.Policy("other.example").DropAAAA {
		t.Fatal("every domain must drop AAAA while the default route is active")
	}
	m.SetDefaultRoute(false)
	if m.Policy("other.example").DropAAAA {
		t.Fatal("disabling the default route must restore per-rule behaviour")
	}

	v6 := NewIpRuleManager(stubMatcher{}, RuleRuntimeOptions{IPv6Enabled: true}, NewIPSetRegistry())
	v6.SetDefaultRoute(true)
	if v6.Policy("other.example").DropAAAA {
		t.Fatal("AAAA must never be dropped when ipv6 routing is enabled")
	}
}

func TestFilterIPsRejectsInvalidAddresses(t *testing.T) {
	ips := []net.IP{nil, {}, {255}, net.ParseIP("::ffff:192.0.2.1"), net.ParseIP("2001:db8::1")}
	for ipv6, want := range map[bool]string{false: "192.0.2.1", true: "2001:db8::1"} {
		if got := filterIPs(ips, ipv6); len(got) != 1 || got[0] != want {
			t.Errorf("ipv6=%v, got %v", ipv6, got)
		}
	}
}

func TestManagerOwnsExclusions(t *testing.T) {
	exclude := []string{"*.example.org"}
	m := NewIpRuleManager(stubMatcher{}, RuleRuntimeOptions{Exclude: exclude}, nil)
	exclude[0] = "*.example.net"
	if !m.Policy("www.example.org").direct || m.Policy("www.example.net").direct {
		t.Fatal("external mutation changed active policy")
	}
}

package firewall

import (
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

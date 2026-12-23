package firewall

import (
	"fmt"
	"net"
	"os"
	"testing"
)

// Use synthetic values with the same mix as a large router configuration.
func benchmarkRules() *UnblockManager {
	m := NewUnblockManager("", false, false, 30, 0, 0, nil)
	var rules []string
	for i := range 756 {
		rules = append(rules, fmt.Sprintf("198.18.%d.%d", i/256, i%256))
	}
	for i := range 83 {
		rules = append(rules, fmt.Sprintf("*cdn%d.example", i))
	}
	for i := range 64 {
		rules = append(rules, fmt.Sprintf("*service%d-asset*", i))
	}
	for i := range 26 {
		rules = append(rules, fmt.Sprintf("host%d.example", i))
	}
	rules = append(rules, "*.private.example", "static-*")
	m.cachedConf.Rules["Wireguard"] = VPNRuleSet{"bench": rules}
	m.rebuildIndexLocked()
	return m
}

func BenchmarkMatchDomain(b *testing.B) {
	m := benchmarkRules()
	for _, tc := range []struct {
		name  string
		host  string
		match bool
	}{
		{"miss", "images.public.example", false},
		{"suffix", "www.cdn79.example", true},
		{"contains", "www.service57-asset.net", true},
		{"exact", "host12.example", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				if _, _, _, ok := m.MatchDomain(tc.host); ok != tc.match {
					b.Fatal("incorrect match")
				}
			}
		})
	}
}

// Only run in an isolated Linux test container. Never touch host ipsets.
func BenchmarkKernelIPSet(b *testing.B) {
	if os.Getenv("VPNER_TEST_NETNS") != "1" {
		b.Skip("requires disposable Linux network namespace")
	}
	m := benchmarkRules()
	b.Run("restore756", func(b *testing.B) {
		for b.Loop() {
			n, err := m.ResyncStaticEntries()
			if err != nil || n != 756 {
				b.Fatalf("restored %d: %v", n, err)
			}
		}
	})
	b.Run("stable2021", func(b *testing.B) {
		if err := m.restoreStaticRules(); err != nil {
			b.Fatal(err)
		}
		set, err := m.registry.ObtainOrCreateFamily("vpner-Wireguard-bench", "inet")
		if err != nil {
			b.Fatal(err)
		}
		var ips []string
		for i := range 1264 {
			ips = append(ips, fmt.Sprintf("198.19.%d.%d", i/256, i%256))
		}
		if err := set.BulkAddComment(ips, buildRuleComment("*cdn1.example", "static.cdn1.example"), 0); err != nil {
			b.Fatal(err)
		}
		dns := NewIpRuleManager(m, m.RuntimeOptions(), m.registry)
		const host = "www.cdn42.example"
		answer := []net.IP{net.ParseIP("203.0.113.1")}
		if _, err := dns.PrepareAnswers(dns.Policy(host), answer); err != nil {
			b.Fatal(err)
		}
		if err := dns.SyncFromAnswers(host, answer); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if _, err := dns.PrepareAnswers(dns.Policy(host), answer); err != nil {
				b.Fatal(err)
			}
			if err := dns.SyncFromAnswers(host, answer); err != nil {
				b.Fatal(err)
			}
		}
	})
}

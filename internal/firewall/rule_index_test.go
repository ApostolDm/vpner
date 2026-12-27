package firewall

import (
	"os"
	"slices"
	"testing"

	"github.com/ApostolDmitry/vpner/internal/matcher"
)

func TestGroupCountsAndLookup(t *testing.T) {
	m := newTestUnblockManager(t)
	m.cachedConf.Rules["Xray"] = VPNRuleSet{"other": {"*.example.com", "same.example.org"}}
	m.cachedConf.Rules["OpenVPN"] = VPNRuleSet{"z": {"same.example.org"}, "a": {"*example.com"}}
	m.rebuildIndexLocked()
	want := []RuleGroupCount{
		{"OpenVPN", "a", 1}, {"OpenVPN", "z", 1}, {"Xray", "other", 2},
	}
	counts := m.GroupCounts()
	if !slices.Equal(counts, want) {
		t.Fatalf("unexpected groups: %v", counts)
	}
	counts[0].Count = 999
	if !slices.Equal(m.GroupCounts(), want) {
		t.Fatal("exposed mutable counts")
	}
	for range 20 {
		m.rebuildIndexLocked()
		typ, chain, _, ok := m.MatchDomain("same.example.org")
		if !ok || typ != "OpenVPN" || chain != "z" {
			t.Fatal("unstable exact priority")
		}
	}
	if _, ok := m.index.lookupPattern("foo.example.com"); ok {
		t.Fatal("wildcard match is not a rule name")
	}
	if ref, ok := m.index.lookupPattern("*.example.com"); !ok || ref.chain != "other" {
		t.Fatal("failed to find exact wildcard")
	}
}

func TestOverlapIndexMatchesFullScan(t *testing.T) {
	m := benchmarkRules()
	m.cachedConf.Rules["Xray"] = VPNRuleSet{"extra": {"203.0.113.0/24", "2001:db8::/32", "*.lab.test", "*asset*"}}
	m.rebuildIndexLocked()
	rules := m.Groups()
	for _, pattern := range []string{"198.18.0.10", "198.18.0.0/16", "203.0.113.245", "203.0.114.1", "2001:db8::1", "2001:db9::1", "::ffff:198.18.0.10", "*.test", "*.com", "host2.example", "other.example", "lab.test", "x.lab.test", "asset.host", "static-*", "*"} {
		want := false
		for _, g := range rules {
			for _, existing := range g.Rules {
				want = want || matcher.Overlap(pattern, existing)
			}
		}
		got, found := m.findOverlapLocked(pattern)
		if found != want || (found && !matcher.Overlap(pattern, got.value)) {
			t.Errorf("%s overlap=%v (%+v), want %v", pattern, found, got, want)
		}
	}
}

func TestGroupCountsPublishedAfterSuccessfulWrite(t *testing.T) {
	m := newTestUnblockManager(t)
	if err := m.AddRule("Xray", "lab", "a.example"); err != nil {
		t.Fatal(err)
	}
	if err := m.AddRule("Xray", "lab", "b.example"); err != nil {
		t.Fatal(err)
	}
	m.FilePath = t.TempDir()
	if err := m.DelChain("Xray", "lab"); err == nil {
		t.Fatal("expected write error")
	}
	if got := m.GroupCounts(); len(got) != 1 || got[0].Count != 2 {
		t.Fatalf("invalid counts after rollback: %v", got)
	}
}

func TestRulesFileRejectsUnconsumedDocuments(t *testing.T) {
	m := newTestUnblockManager(t)
	const data = "Xray:\n  a: [example.org]\n---\nXray:\n  b: [example.net]\n"
	if err := os.WriteFile(m.FilePath, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.Init(); err == nil || len(m.GroupCounts()) != 0 {
		t.Fatal("partially loaded rules")
	}
}

func TestKernelNetworksMatchRuleSemantics(t *testing.T) {
	static, domains := partitionRules([]string{
		"::ffff:192.0.2.1", "::ffff:198.51.100.10/120", "203.0.113.1/024", "2001:db8::1/064", "*.test",
	})
	if !slices.Equal(static[0], []string{"192.0.2.1", "198.51.100.0/24", "203.0.113.0/24"}) ||
		!slices.Equal(static[1], []string{"2001:db8::/64"}) || !slices.Equal(domains, []string{"*.test"}) {
		t.Fatalf("unexpected kernel entries: %v, %v", static, domains)
	}
	v4, v6 := resolveLocalExceptions([]string{"::ffff:192.0.2.1", "203.0.113.1/024", "2001:db8::1/064"})
	if !slices.Equal(v4, []string{"192.0.2.1", "203.0.113.0/24"}) || !slices.Equal(v6, []string{"2001:db8::/64"}) {
		t.Fatalf("unexpected local exceptions: %v, %v", v4, v6)
	}
}

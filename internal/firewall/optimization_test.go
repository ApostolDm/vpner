package firewall

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ApostolDmitry/vpner/internal/matcher"
)

func TestWildcardIndexMatchesOrderedScan(t *testing.T) {
	m := benchmarkRules()
	m.cachedConf.Rules["OpenVPN"] = VPNRuleSet{
		"first":  {"*demo*", "cdn*", "*abc", "*.org", "*xy*", "*.a", "*пример*"},
		"second": {"*cdn", "*example", "*dev*", "*zzzz*", "sub.*"},
	}
	m.rebuildIndexLocked()
	if m.index.byFragment == nil {
		t.Fatal("index not built")
	}
	domains := []string{"", "a", "org", "sub.a", "ab", "host12.example", "www.пример.рф", "cdn.example", "notmatched.net", "static-file", "sub.abc", "xy", "cdn.demo.org"}
	for _, ref := range m.index.wild {
		core := strings.Trim(ref.value, "*")
		domains = append(domains, core, "sub."+core, core+".org", strings.TrimPrefix(core, "."))
	}
	for _, domain := range domains {
		domain = matcher.Normalize(domain)
		want, found := m.index.exact[domain]
		if !found {
			for _, ref := range m.index.wild {
				if matcher.Match(ref.value, domain) {
					want, found = ref, true
					break
				}
			}
		}
		typ, chain, rule, ok := m.MatchDomain(domain)
		if ok != found || typ != want.vpnType || chain != want.chain || rule != want.value {
			t.Errorf("%q: got %s/%s/%s, want %+v", domain, typ, chain, rule, want)
		}
	}
}

func TestStaticBatchScript(t *testing.T) {
	got := buildBulkAddScript("test", []string{"203.0.113.1", "198.51.100.0/24"}, "", 0, true)
	if got != "add test 203.0.113.1 timeout 0\nadd test 198.51.100.0/24 timeout 0\n" {
		t.Fatalf("static rules should be permanent and untagged: %q", got)
	}
}

func TestScanSetEntries(t *testing.T) {
	raw := `create test hash:net comment
add test 203.0.113.1
add other 203.0.113.2 comment "a.example"
add test 203.0.113.3 timeout 0 comment "vpner|rule=*x*|domain=a.example"
add test 203.0.113.4 comment "a.example"
add test 203.0.113.5 comment "b.example"
`
	all := []ipsetEntry{
		{Entry: "203.0.113.1"},
		{Entry: "203.0.113.3", Comment: "vpner|rule=*x*|domain=a.example"},
		{Entry: "203.0.113.4", Comment: "a.example"},
		{Entry: "203.0.113.5", Comment: "b.example"},
	}
	for domain, want := range map[string][]ipsetEntry{"a.example": all[1:3], "": all, "missing": nil} {
		got, err := scanSetEntries(strings.NewReader(raw), "test", domain)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("%q: %+v %v", domain, got, err)
		}
	}
}

func TestRefreshBoundAndChanges(t *testing.T) {
	r := NewIPSetRegistry()
	for i := range refreshSeenMax + 1 {
		r.MarkRefreshed(fmt.Sprint(i), "a", time.Minute)
	}
	if len(r.refreshSeen) != refreshSeenMax {
		t.Fatal("overflow should evict only one entry")
	}
	key := fmt.Sprint(refreshSeenMax)
	r.markReconciled(key, "a")
	if recent, clean := r.refreshStatus(key, "a", time.Minute); !recent || !clean {
		t.Fatal("clean entry not cached")
	}
	r.MarkRefreshed(key, "b", time.Minute)
	r.markReconciled(key, "a")
	if recent, clean := r.refreshStatus(key, "b", time.Minute); !recent || clean {
		t.Fatal("obsolete background task acknowledged a changed answer")
	}
	r.CollectStaleEntries(key, []string{"a"}, resolvedSet("a"), 30)
	if len(r.staleCounts) != 0 {
		t.Fatal("stable domains must not retain empty miss counters")
	}
}

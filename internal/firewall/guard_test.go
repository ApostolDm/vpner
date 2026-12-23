package firewall

import (
	"errors"
	"strings"
	"testing"

	"github.com/ApostolDmitry/vpner/internal/vpnkind"
)

func TestGuardUsesIntentAndInterface(t *testing.T) {
	m := NewIptablesManager(true, false, 3600, nil, []string{"br0"})
	if got := m.guardRules(familyV4); got != "" {
		t.Fatalf("empty split policy: %s", got)
	}
	m.guard.sets = []string{"vpner-Xray-a", "vpner-OpenVPN-b"}
	m.hasExclude = true
	m.routingV4["vpner-OpenVPN-b"] = vpnRoutingInfo{VPNType: vpnkind.OpenVPN, Mark: 155, Dev: "tun0"}
	split := m.guardRules(familyV4)
	for _, s := range []string{"-m mark --mark 155 -o tun0 -j RETURN", "-m mark --mark 155 -j DROP", "--match-set vpner-Xray-a dst -j DROP", "--match-set vpner-OpenVPN-b dst -j DROP"} {
		if !strings.Contains(split, s) {
			t.Fatalf("missing %s in %s", s, split)
		}
	}
	if strings.Contains(split, "-A VPN_GUARD -j DROP") || strings.Contains(split, "-j ACCEPT") {
		t.Fatalf("split must preserve unrelated traffic and other firewall rules: %s", split)
	}
	m.defaultTarget = &defaultTarget{kind: vpnkind.Xray, ipsetName: "vpner-Xray-a"}
	full := m.guardRules(familyV6)
	block := strings.Index(full, "--match-set vpner-Xray-a-6 dst -j DROP")
	bypass := strings.Index(full, "--match-set vpner-direct-6 dst -j RETURN")
	if block < 0 || bypass <= block || !strings.HasSuffix(full, "-A VPN_GUARD -j DROP\n") {
		t.Fatalf("unsafe IPv6 guard for stopped Xray: %s", full)
	}
	m.ipv6Enabled = false
	if got := m.guardRules(familyV6); strings.Contains(got, "--match-set") || !strings.HasSuffix(got, "-j DROP\n") {
		t.Fatalf("disabled IPv6 must not require IPv6 sets: %s", got)
	}
}

func TestExcludeAndNormalizedRules(t *testing.T) {
	rules := newTestUnblockManager(t)
	if err := rules.AddRule("Xray", "xray1", "*DEMO*"); err != nil {
		t.Fatal(err)
	}
	mgr := NewIpRuleManager(rules, RuleRuntimeOptions{Exclude: []string{"cp.demo.test", "*.local.demo.example"}}, nil)
	for _, name := range []string{"CP.Demo.test.", "x.local.demo.example", "local.demo.example"} {
		if p := mgr.Policy(name); !p.direct || !p.TrackIPs || p.DropAAAA || p.TTL != directTimeout-directRefresh {
			t.Errorf("not excluded: %s", name)
		}
	}
	for _, name := range []string{"x.cp.demo.test", "cp.demo.test.example", "WWW.DEMO.TEST."} {
		if p := mgr.Policy(name); p.direct || !p.TrackIPs || !p.DropAAAA {
			t.Errorf("not protected: %s", name)
		}
	}
	if _, _, err := rules.DeleteRuleByPattern("*Demo*"); err != nil {
		t.Fatal(err)
	}
}

func TestGuardOrWriteFailureDoesNotPublishRules(t *testing.T) {
	rules := newTestUnblockManager(t)
	rules.SetGroupObserver(func([]RuleGroup) error { return errors.New("filter unavailable") })
	if err := rules.AddRule("Xray", "xray1", "example.com"); err == nil || len(rules.Groups()) != 0 {
		t.Fatal("unprotected rule visible")
	}
	rules.SetGroupObserver(nil)
	if err := rules.AddRule("Xray", "xray1", "example.com"); err != nil {
		t.Fatal(err)
	}
	rules.FilePath = t.TempDir() // cannot atomically replace a directory
	if err := rules.DelRule("Xray", "xray1", "example.com"); err == nil {
		t.Fatal("write succeeded")
	}
	if _, _, _, ok := rules.MatchDomain("example.com"); !ok || len(rules.Groups()) != 1 {
		t.Fatal("lost old rule on failure")
	}
}

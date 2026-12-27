package firewall

import (
	"slices"
	"strings"
	"testing"

	"github.com/ApostolDmitry/vpner/internal/vpnkind"
)

func TestXrayListIncludesIPv6AfterIPv4Reset(t *testing.T) {
	m := NewIptablesManager(true, false, 0, nil, nil)
	m.registerXrayEntryLocked("vpner-Xray-a", 12000, []string{"br0"})
	m.registerXrayEntryLocked("vpner-Xray-b", 12001, []string{"br0"})
	delete(m.routingV4, "vpner-Xray-a")
	m.routingV6["vpner-OpenVPN-c-6"] = vpnRoutingInfo{VPNType: vpnkind.OpenVPN}
	if got := m.ListXrayIPSets(); !slices.Equal(got, []string{"vpner-Xray-a", "vpner-Xray-b"}) {
		t.Fatalf("missing IPv6-only route or duplicate route: %v", got)
	}
}

func TestWatchdogNoticesLostXrayRules(t *testing.T) {
	const set = "vpner-Xray-a"
	info := vpnRoutingInfo{ChainName: "VPN_A", Table: tableMangle, Port: 12000, Ifaces: []string{"br0", "br1"}}
	b := newBatch("iptables", info.Table)
	b.Add(":VPN_A - [0:0]")
	for _, iface := range info.Ifaces {
		b.Add(preroutingJumpSpec(info.ChainName, iface))
		addTProxyProtocolRules(b, info.ChainName, iface, set, 12000)
	}
	full := b.buf.String()
	if !xrayChainIntact(full, info, set, false) {
		t.Fatalf("healthy rules rejected:\n%s", full)
	}
	for _, damaged := range []string{
		strings.Replace(full, "-p udp", "-p tcp", 1),
		strings.Replace(full, "--on-port 12000", "--on-port 12001", 1),
		strings.Replace(full, "--match-set vpnet-Xray-a", "--match-set stale", 1),
		strings.Replace(full, preroutingJumpSpec(info.ChainName, "br1"), "", 1),
		full + preroutingJumpSpec(info.ChainName, "br0") + "\n",
	} {
		if xrayChainIntact(damaged, info, set, false) {
			t.Errorf("missed partial reset:\n%s", damaged)
		}
	}
}

func TestWatchdogNoticesLostDefaultUDP(t *testing.T) {
	ifaces := []string{"br0"}
	jump := preroutingJumpSpec(chainDefault, "br0") + "\n"
	full := jump + strings.Join(defaultTProxyRules(ifaces, nil, 12000, true, true), "\n") + "\n"
	if !defaultIntact(full, ifaces, xrayProbe(tableMangle, 12000)) {
		t.Fatal("healthy default TPROXY rejected")
	}
	if defaultIntact(strings.Replace(full, "-p udp", "-p tcp", 1), ifaces, xrayProbe(tableMangle, 12000)) {
		t.Fatal("missing default UDP interception went undetected")
	}
}

func TestWatchdogNoticesEmptyDefaultChain(t *testing.T) {
	ifaces := []string{"br0"}
	jumps := preroutingJumpSpec(chainDefault, ifaces[0]) + "\n"
	onlyReturns := jumps + "-A VPN_DEFAULT -i br0 -d 127.0.0.1/32 -j RETURN\n"
	if defaultIntact(onlyReturns, ifaces, xrayProbe(tableNat, 11111)) {
		t.Fatal("empty chain considered intact")
	}
	full := jumps + strings.Join(defaultRedirectRules(ifaces, nil, 11111), "\n") + "\n"
	target := xrayProbe(tableNat, 11111)
	if !defaultIntact(full, ifaces, target) || defaultIntact(full+jumps, ifaces, target) {
		t.Fatalf("wrong jump count:\n%s", full)
	}
	if defaultIntact(full, ifaces, xrayProbe(tableNat, 1111)) {
		t.Fatal("stale REDIRECT port went undetected")
	}
}

func TestEnsureJumpRepairsMissingAndDuplicateRules(t *testing.T) {
	jump := preroutingJumpSpec("VPN_A", "br0")
	for n := 0; n < 4; n++ {
		b := newBatch("iptables", tableNat)
		counts := map[string]int{jump: n}
		ensureJump(b, counts, "VPN_A", "br0")
		ensureJump(b, counts, "VPN_A", "br0")
		got := b.buf.String()
		if n+strings.Count(got, "-A PREROUTING")-strings.Count(got, "-D PREROUTING") != 1 {
			t.Fatalf("%d existing jumps:\n%s", n, got)
		}
	}
}

func TestParseChainRulesRejectsPartialDump(t *testing.T) {
	data := "-A PREROUTING -i br0 -j VPN_X\n" + strings.Repeat("x", 70000)
	if counts, err := parseChainRules(strings.NewReader(data), chainPrerouting); err == nil || counts != nil {
		t.Fatalf("incomplete counts returned: %v, %v", counts, err)
	}
}

func TestDefaultRouteRemovalRetainsStateOnReadFailure(t *testing.T) {
	m := NewIptablesManager(false, false, 0, nil, nil)
	m.defaultV4 = defaultApplied{table: tableMangle, key: "existing"}
	f := familyV4
	f.iptablesSaveCmd = t.TempDir() + "/missing"
	if err := m.removeDefaultLocked(defaultFamily{f, m.routingV4, &m.defaultV4}); err == nil {
		t.Fatal("failed snapshot silently ignored")
	}
	if !m.DefaultRouteApplied() {
		t.Fatal("lost record of active default route")
	}
}

package firewall

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ApostolDmitry/vpner/internal/vpnkind"
)

// Run only in the disposable, network-isolated container created by
// scripts/test-guard.sh. The veth pair simulates a LAN client and router.
// The final DROP counters stand in for WAN and VPN egress.
func TestGuardNetns(t *testing.T) {
	if os.Getenv("VPNER_TEST_NETNS") != "1" {
		t.Skip("run scripts/test-guard.sh in a disposable container")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	command := func(line string) string {
		t.Helper()
		args := strings.Fields(line)
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v: %s", line, err, out)
		}
		return string(out)
	}
	for _, cmd := range []string{
		"ip link add client type veth peer name br0",
		"ip link set br0 up", "ip link set client up",
		"ip addr add 192.0.2.1/24 dev br0", "ip addr add 192.0.2.2/32 dev client",
		"ip route add 192.0.2.1/32 dev client table 99",
		"ip route add default via 192.0.2.1 dev client table 99",
		"ip rule add pref 10 from 192.0.2.2 iif lo lookup 99",
		"ip link add wan type dummy", "ip link set wan up", "ip route add default dev wan",
		"ip link add tun0 type dummy", "ip link set tun0 up",
		// Track the router side only, as if the client lived on a different host.
		"iptables -t raw -A OUTPUT -o client -j CT --notrack",
		"iptables -A FORWARD -i br0 -o wan -j DROP",
		"iptables -A FORWARD -i br0 -o tun0 -j DROP",
	} {
		command(cmd)
	}

	const public = "203.0.113.1"
	const direct = "203.0.113.2"
	const protected = "203.0.113.3"
	var session *net.UDPConn
	checkTCP := false
	expect := func(ip, want string) {
		t.Helper()
		command("iptables -Z")
		if checkTCP {
			// Only the SYN matters. The fake egress drops all packets.
			d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.2")}, Timeout: 50 * time.Millisecond}
			if c, err := d.Dial("tcp4", ip+":443"); err == nil {
				c.Close()
				t.Fatal("unexpected TCP connection")
			}
		} else {
			c := session
			if c == nil {
				var err error
				c, err = net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP("192.0.2.2")}, &net.UDPAddr{IP: net.ParseIP(ip), Port: 443})
				must(err)
				defer c.Close()
			}
			_, err := c.Write([]byte("test"))
			must(err)
		}
		var counters string
		for attempt := 0; attempt < 30; attempt++ {
			counters = command("iptables -nvxL")
			active := ""
			for _, line := range strings.Split(counters, "\n") {
				f := strings.Fields(line)
				if len(f) < 7 || f[2] != "DROP" {
					continue
				}
				if n, _ := strconv.Atoi(f[0]); n == 0 {
					continue
				}
				active = f[6]
				if active == "*" {
					active = "blocked"
				}
			}
			if active == want {
				return
			}
			if active != "" {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("packet to %s: wanted %s\n%s\n%s", ip, want, counters, command("iptables-save -t mangle"))
	}
	expect(public, "wan")
	rules := newTestUnblockManager(t)
	must(rules.AddRule("Xray", "xray1", "*demo*"))
	m := NewIptablesManager(false, false, 3600, nil, []string{"br0"})
	var suppressIPv6 bool
	m.SetDefaultRouteObserver(func(block bool) { suppressIPv6 = block })
	must(m.ConfigurePolicy(true, true, rules.Groups()))
	if !suppressIPv6 {
		t.Fatal("IPv6 filter and DNS policy disagree")
	}
	rules.SetGroupObserver(m.SetProtectedGroups)
	reg := rules.registry
	reg.SetEntryTimeout(3600)
	dns := NewIpRuleManager(rules, RuleRuntimeOptions{KillSwitch: true, Exclude: []string{"cp.demo.test"}, IPSetEntryTimeout: 3600}, reg)
	previous := NewIpRuleManager(rules, RuleRuntimeOptions{IPSetEntryTimeout: 3600}, reg)
	prepared := func(_ bool, err error) { t.Helper(); must(err) }
	prepared(previous.PrepareAnswers(previous.Policy("cp.demo.test"), []net.IP{net.ParseIP(direct)}))
	expect(direct, "blocked")
	must(dns.ReconcileDNS(rules.Groups()))
	prepared(dns.PrepareAnswers(dns.Policy("CP.Demo.TEST."), []net.IP{net.ParseIP(direct)}))
	prepared(dns.PrepareAnswers(dns.Policy("www.demo.test"), []net.IP{net.ParseIP(protected)}))
	expect(protected, "blocked")
	expect(direct, "wan")
	expect(public, "wan")
	if !strings.Contains(command("ip6tables -S VPN_GUARD"), "-A VPN_GUARD -j DROP") {
		t.Fatal("missing guard for IPv6 with tunneling disabled")
	}
	_, err := m.SetDefaultTarget(vpnkind.Xray, "vpner-Xray-xray1")
	must(err)
	expect(public, "blocked")
	expect(direct, "wan")
	// Stand in for Xray's transparent TCP listener.
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{})
	must(err)
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	must(m.ApplyXray("xray1", 1))
	must(m.ApplyXray("xray1", port))
	xrayChain := buildChainName("vpner-Xray-xray1")
	if !strings.Contains(command("iptables -t nat -S "+xrayChain), fmt.Sprintf("--to-ports %d", port)) {
		t.Fatal("port change left stale REDIRECT rules")
	}
	if !m.RoutingIntact() {
		t.Fatalf("healthy Xray chain rejected:\n%s", command("iptables-save -t nat"))
	}
	for _, damage := range []string{
		"iptables -t nat -F " + xrayChain,
		"iptables -t nat -D PREROUTING -i br0 -j " + xrayChain,
		"iptables -t nat -A PREROUTING -i br0 -j " + xrayChain,
		"iptables -t nat -F " + chainDefault,
	} {
		command(damage)
		if m.RoutingIntact() {
			t.Fatalf("missed partial ruleset reset: %s", damage)
		}
		m.ResetAfterFlush(tableNat, true, false)
		m.RestoreRouting(tableNat, true, false)
		if !m.RoutingIntact() {
			t.Fatalf("failed to restore after %s:\n%s", damage, command("iptables-save -t nat"))
		}
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.2")}, Timeout: time.Second}
	tcp, err := dialer.Dial("tcp4", public+":443")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, command("iptables -nvxL -t nat"), command("iptables -nvxL"))
	}
	tcp.Close()
	expect(public, "blocked") // UDP in REDIRECT mode
	// Stop while a partial reset is pending. No stale or duplicate jump
	// should survive even if the cached route is marked as unapplied.
	command("iptables -t nat -A PREROUTING -i br0 -j " + xrayChain)
	m.ResetAfterFlush(tableNat, true, false)
	must(m.RemoveXrayChain("xray1"))
	if strings.Contains(command("iptables-save -t nat"), xrayChain) {
		t.Fatal("stale Xray chain after stop")
	}
	expect(public, "blocked")
	prepared(dns.PrepareAnswers(dns.Policy("other.demo.test"), []net.IP{net.ParseIP(direct)}))
	expect(direct, "blocked") // a shared IP is no longer safe to bypass
	command("iptables -F VPN_GUARD")
	must(m.RefreshGuard())
	expect(public, "blocked")
	command("iptables -I FORWARD 1 -i br0 -o wan -j DROP")
	must(m.RefreshGuard())
	expect(public, "blocked")

	const name = "vpner-OpenVPN-test"
	must(m.EnsureMarkIPSets(name))
	must(m.AddMarkRoute(vpnkind.OpenVPN, name, []string{"br0", "br1"}, "tun0"))
	chain := m.routingV4[name].ChainName
	for _, damage := range []string{
		"iptables -t mangle -F " + chain,
		"iptables -t mangle -D PREROUTING -i br1 -j " + chain,
		"iptables -t mangle -A PREROUTING -i br1 -j " + chain,
	} {
		command(damage)
		if m.RoutingIntact() {
			t.Fatalf("missed partial ruleset reset: %s", damage)
		}
		m.RestoreRouting(tableMangle, true, false)
		m.RestoreRouting(tableMangle, true, false)
		if !m.RoutingIntact() {
			t.Fatalf("failed to restore both LANs after %s", damage)
		}
	}
	_, err = m.SetDefaultTarget(vpnkind.OpenVPN, name)
	must(err)
	session, err = net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP("192.0.2.2")}, &net.UDPAddr{IP: net.ParseIP(public), Port: 443})
	must(err)
	expect(public, "tun0")
	command(fmt.Sprintf("ip route flush table %d", m.routingV4[name].TableID))
	expect(public, "blocked") // established flow
	session.Close()
	session = nil
	expect(public, "blocked") // new flow
	must(m.SyncMarkRoute(name, "tun0"))
	expect(public, "tun0")
	must(m.ClearDefaultTarget())
	expect(public, "wan")
	expect(protected, "blocked")
	must(rules.DelChain("Xray", "xray1"))
	expect(protected, "wan")
	if strings.Contains(command("iptables -S"), guardChain) || suppressIPv6 {
		t.Fatal("last group left a guard behind")
	}
	must(rules.AddRule("Xray", "xray1", protected))
	expect(protected, "blocked")
	must(rules.DelRule("Xray", "xray1", protected))
	expect(protected, "wan")

	// A second tunnel owns domains on the first tunnel's CDN. Neither the
	// order of PREROUTING jumps nor a missing route may send them to tun0.
	command("ip link add tun1 type dummy")
	command("ip link set tun1 up")
	command("iptables -A FORWARD -i br0 -o tun1 -j DROP")
	const ee, kz = "vpner-Wireguard-ee", "vpner-Wireguard-kz"
	const cdn, host, neighbor = "203.0.113.11", "198.51.100.2", "203.0.113.12"
	must(rules.AddRule("Wireguard", "ee", "203.0.113.0/24"))
	must(rules.AddRule("Wireguard", "ee", host))
	must(m.AddMarkRoute(vpnkind.WireGuard, ee, []string{"br0"}, "tun0"))
	must(rules.AddRule("Wireguard", "kz", "*.chatgpt.com"))
	must(rules.AddRule("Wireguard", "kz", "claude.ai"))
	must(m.AddMarkRoute(vpnkind.WireGuard, kz, []string{"br0"}, "tun1"))
	expect(cdn, "tun0")
	expect(host, "tun0")

	// Simulate an in-place upgrade from mixed sets. A cached answer for
	// a moved rule must follow the new owner even before the next query.
	command("ipset add " + ee + " 203.0.113.0/24 timeout 0")
	command("ipset add " + ee + " " + host + " timeout 0")
	command("ipset add " + ee + " " + cdn + " comment vpner|rule=*.chatgpt.com|domain=www.chatgpt.com")
	must(dns.ReconcileDNS(rules.Groups()))
	expect(cdn, "tun1")
	expect(neighbor, "tun0")
	expect(host, "tun0")
	command("ipset flush " + kz)
	expect(cdn, "tun0")
	must(rules.restoreStaticRules())
	prepared(dns.PrepareAnswers(dns.Policy("www.chatgpt.com"), []net.IP{net.ParseIP(cdn)}))
	prepared(dns.PrepareAnswers(dns.Policy("claude.ai"), []net.IP{net.ParseIP(host)}))
	expect(cdn, "tun1")
	expect(host, "tun1")
	expect(neighbor, "tun0")
	checkTCP = true
	expect(cdn, "tun1")
	expect(host, "tun1")
	expect(neighbor, "tun0")
	checkTCP = false
	command("ipset flush vpn-domains")
	if m.RoutingIntact() {
		t.Fatal("empty domain list went undetected")
	}
	must(rules.restoreStaticRules())
	if !m.RoutingIntact() {
		t.Fatal("domain list was not repaired")
	}
	expect(cdn, "tun1")
	must(m.RemoveMarkRoute(ee))
	must(m.AddMarkRoute(vpnkind.WireGuard, ee, []string{"br0"}, "tun0"))
	m.RestoreRouting(tableMangle, true, false)
	expect(cdn, "tun1")
	expect(host, "tun1")
	must(m.RemoveMarkRoute(kz))
	expect(cdn, "blocked")
	expect(host, "blocked")
	_, err = m.SetDefaultTarget(vpnkind.WireGuard, ee)
	must(err)
	expect(cdn, "blocked")
	must(m.ClearDefaultTarget())
	must(rules.DelRule("Wireguard", "kz", "*.chatgpt.com"))
	expect(cdn, "tun0")
	expect(host, "blocked")
	must(rules.DelChain("Wireguard", "kz"))
	expect(host, "tun0")

	// Priority is independent of both kill switch and CONNMARK support.
	must(m.ConfigurePolicy(false, false, rules.Groups()))
	off := false
	m.connmarkV4 = &off
	must(rules.AddRule("Wireguard", "kz", "claude.ai"))
	must(m.AddMarkRoute(vpnkind.WireGuard, kz, []string{"br0"}, "tun1"))
	m.RestoreRouting(tableMangle, true, false)
	prepared(dns.PrepareAnswers(dns.Policy("claude.ai"), []net.IP{net.ParseIP(host)}))
	expect(host, "tun1")
	expect(neighbor, "tun0")
	command("ipset del " + kz + " " + host)
	expect(host, "tun0")

	// REDIRECT runs in nat after the WireGuard marks in mangle. It must
	// also respect a domain routed through an interface VPN.
	const shared = "198.51.100.45"
	must(rules.AddRule("Xray", "xray1", "198.51.100.32/27"))
	must(m.ApplyXray("xray1", listener.Addr().(*net.TCPAddr).Port))
	tcp, err = dialer.Dial("tcp4", shared+":443")
	must(err)
	tcp.Close()
	prepared(dns.PrepareAnswers(dns.Policy("claude.ai"), []net.IP{net.ParseIP(shared)}))
	checkTCP = true
	expect(shared, "tun1")

	t.Run("TPROXY", func(t *testing.T) {
		if err := probeTProxyUserspace(familyV4); err != nil {
			t.Skipf("kernel lacks TPROXY: %v", err)
		}
		manager := NewIptablesManager(false, true, 3600, nil, []string{"br0"})
		const name = "vpner-Xray-probe"
		if err := manager.ApplyXray("probe", 12000); err != nil {
			t.Fatal(err)
		}
		if _, err := manager.SetDefaultTarget(vpnkind.Xray, name); err != nil {
			t.Fatal(err)
		}
		if !manager.RoutingIntact() {
			snapshot, _ := tableSnapshot(familyV4, tableMangle)
			t.Fatalf("healthy TPROXY chain rejected:\n%s", snapshot)
		}
		// A partial restore with a new port must not leave the old
		// listener marked healthy while waiting for the watchdog.
		if _, _, err := manager.PrepareXrayChain("probe", 12001, []string{"br0"}); err != nil {
			t.Fatal(err)
		}
		if manager.RoutingIntact() {
			t.Fatal("stale TPROXY port went undetected")
		}
		manager.RestoreRouting(tableMangle, true, false)
		if !manager.RoutingIntact() {
			snapshot, _ := tableSnapshot(familyV4, tableMangle)
			t.Fatalf("TPROXY port not repaired:\n%s", snapshot)
		}
		manager.ShutdownXray()
		if snapshot, err := tableSnapshot(familyV4, tableMangle); err != nil || strings.Contains(snapshot, chainDivert) {
			t.Fatalf("left TPROXY socket rules after shutdown: %v\n%s", err, snapshot)
		}
	})
}

func TestIPSetNetns(t *testing.T) {
	if os.Getenv("VPNER_TEST_NETNS") != "1" {
		t.Skip("run scripts/test-guard.sh in a disposable container")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const name = "vpner-Wireguard-lab"
	has := func(set, ip string, want bool) {
		t.Helper()
		out, err := exec.Command("ipset", "save", set).Output()
		must(err)
		found := false
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[0] == "add" && fields[2] == ip {
				found = true
			}
		}
		if found != want {
			t.Fatalf("want %s in %s = %v, got %s", ip, set, want, out)
		}
	}
	rules := newTestUnblockManager(t)
	rules.ipv6Enabled = true
	rules.ipsetStaleQueries = 2
	rules.cachedConf.Rules["Wireguard"] = VPNRuleSet{"lab": {
		"*.lab", "*.cdn.example", "192.0.2.1/32", "198.51.100.0/24", "2001:db8::1",
	}}
	rules.rebuildIndexLocked()
	before4, before6 := ManagedIpsetCounts()
	n, err := rules.ResyncStaticEntries()
	must(err)
	if n != 3 {
		t.Fatalf("static rules not registered: %d", n)
	}
	has(staticSet(name), "192.0.2.1", true)
	has(staticSet(name), "198.51.100.0/24", true)
	has(staticSet(name+"-6"), "2001:db8::1", true)
	if v4, v6 := ManagedIpsetCounts(); v4-before4 != 2 || v6-before6 != 1 {
		t.Fatalf("incorrect count changes after restore: v4=%d v6=%d", v4-before4, v6-before6)
	}
	m := NewIpRuleManager(rules, rules.RuntimeOptions(), rules.registry)
	const host = "a.lab"
	answer := func(ip string, pending bool) []net.IP {
		t.Helper()
		ips := []net.IP{net.ParseIP(ip), net.ParseIP("192.0.2.1")}
		got, err := m.PrepareAnswers(m.Policy(host), ips)
		must(err)
		if got != pending {
			t.Fatalf("answer %v: pending=%v, want %v", ips, got, pending)
		}
		return ips
	}
	const first, next = "203.0.113.1", "203.0.113.2"
	a := answer(first, true)
	must(m.SyncFromAnswers(host, a))
	answer(first, false)
	b := answer(next, true)
	must(m.SyncFromAnswers(host, a)) // old result arrived out of order
	has(name, next, true)
	must(m.SyncFromAnswers(host, b))
	has(name, first, true)
	must(m.SyncFromAnswers(host, answer(next, true)))
	has(name, first, false)
	has(name, next, true)
	has(name, "192.0.2.1", true)
	must(m.SyncFromAnswers(host, answer(next, true)))
	answer(next, false)
	must(exec.Command("ipset", "flush", name).Run())
	must(exec.Command("ipset", "flush", staticSet(name)).Run())
	must(rules.restoreStaticRules())
	has(staticSet(name), "192.0.2.1", true)
	has(name, "192.0.2.1", false)
	must(m.SyncFromAnswers(host, answer(next, true)))
	has(name, next, true)
	must(exec.Command("ipset", "add", name, "203.0.113.8", "comment", "other").Run())
	must(exec.Command("ipset", "add", name, "203.0.113.9", "comment", "img.cdn.example").Run())
	must(exec.Command("ipset", "add", name, "203.0.113.10", "comment", buildRuleComment("img.cdn.example", "img.cdn.example")).Run())
	must(m.ReconcileDNS(rules.Groups()))
	has(name, "203.0.113.10", true)
	stalePolicy := m.Policy(host)
	queued := answer("203.0.113.4", true)
	must(rules.DelChain("Wireguard", "lab"))
	// A legacy job may have looked up its rule before waiting for this
	// set's lock. Deletion invalidates its refresh record under that lock.
	must(m.syncResolvedIPs("Wireguard", "lab", "*.lab", host, filterIPs(queued, false), false))
	must(m.SyncFromAnswers(host, queued))
	has(name, "203.0.113.4", false)
	// A query that already obtained its policy can race deletion or a
	// move. It must not recreate addresses in the old chain after cleanup.
	if _, err := m.PrepareAnswers(stalePolicy, b); err != nil {
		t.Fatal(err)
	}
	has(name, "203.0.113.10", false)
	has(name, next, false)
	has(name, "192.0.2.1", false)
	has(staticSet(name), "192.0.2.1", false)
	has(staticSet(name+"-6"), "2001:db8::1", false)
	has(name, "203.0.113.8", true)
	has(name, "203.0.113.9", false)
	must(rules.AddRule("Wireguard", "moved", "*.lab"))
	if _, err := m.PrepareAnswers(stalePolicy, b); err != nil {
		t.Fatal(err)
	}
	has(name, next, false)
	has("vpner-Wireguard-moved", next, true)

	// ipset treats leading zeroes as octal and does not accept a mapped
	// IPv6 spelling in an inet set. All three edit paths must agree.
	for _, entry := range []struct{ rule, kernel string }{
		{"203.0.113.1/024", "203.0.113.0/24"},
		{"::ffff:198.51.100.1/120", "198.51.100.0/24"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
	} {
		must(rules.AddRule("Wireguard", "lab", entry.rule))
		has(staticSet(name), entry.kernel, true)
		must(exec.Command("ipset", "flush", staticSet(name)).Run())
		must(rules.restoreStaticRules())
		has(staticSet(name), entry.kernel, true)
		must(rules.DelRule("Wireguard", "lab", entry.rule))
		has(staticSet(name), entry.kernel, false)
	}

	t.Run("long DNS owners", testLongDNSOwners)

	// A similarly named chain must never be swapped or destroyed by a
	// timeout migration. Once free, the temporary name may be reused.
	const migration = "vpner-Wireguard-migrate"
	original, err := EnsureIPSet(migration, "inet", 3600)
	must(err)
	must(original.BulkAddComment([]string{first}, "tag timeout 42", 3600))
	other, err := EnsureIPSet(migration+"-tmp", "inet", 0)
	must(err)
	must(other.Add(next, 0))
	if _, err := EnsureIPSet(migration, "inet", 0); err == nil {
		t.Fatal("migration reused another chain's set")
	}
	has(migration, first, true)
	has(other.Name, next, true)
	must(destroyIPSet(other.Name))
	_, err = EnsureIPSet(migration, "inet", 0)
	must(err)
	entries, err := listSetEntries(migration, "")
	must(err)
	if len(entries) != 1 || entries[0].Entry != first || entries[0].Comment != "tag timeout 42" {
		t.Fatalf("migration lost entries or comments: %+v", entries)
	}
}

func testLongDNSOwners(t *testing.T) {
	const name, wildcard = "vpner-Wireguard-long", "*.example.com"
	const ip, next = "203.0.113.101", "203.0.113.102"
	host := strings.Repeat("a", 58) + "." + strings.Repeat("b", 58) + ".example.com"
	suffix := strings.Repeat("d", 61)
	longest := strings.Repeat(strings.Repeat("c", 63)+".", 3) + suffix
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(domain, address, comment string) {
		t.Helper()
		entries, err := listSetEntries(name, domain)
		must(err)
		if len(entries) != 1 || entries[0].Entry != address || entries[0].Comment != comment {
			t.Fatalf("want %s tagged %q, got %+v", address, comment, entries)
		}
	}
	rules := newTestUnblockManager(t)
	must(rules.AddRule("Wireguard", "long", wildcard))
	m := NewIpRuleManager(rules, rules.RuntimeOptions(), rules.registry)
	_, err := m.PrepareAnswers(m.Policy(host), []net.IP{net.ParseIP(ip)})
	must(err)
	check(host, ip, buildRuleComment(wildcard, host))

	// The user added an exact rule while stopped. Repeating the domain
	// in the new tag would exceed ipset's limit and abort startup.
	rules.cachedConf.Rules["Wireguard"]["long"] = []string{host, wildcard, "*." + suffix}
	rules.rebuildIndexLocked()
	m = NewIpRuleManager(rules, rules.RuntimeOptions(), rules.registry)
	must(m.ReconcileDNS(rules.Groups()))
	check(host, ip, "v|"+host)
	// Legacy sync should retire the first address even at the 253-byte
	// DNS limit, where the compact tag fills the whole comment.
	for _, address := range []string{"203.0.113.103", next} {
		answers := []net.IP{net.ParseIP(address)}
		_, err = m.PrepareAnswers(m.Policy(longest), answers)
		must(err)
		must(m.SyncFromAnswers(longest, answers))
	}
	must(m.ReconcileDNS(rules.Groups()))
	must(m.sweepLegacyEntries(name))
	must(rules.DelRule("Wireguard", "long", wildcard))
	check(host, ip, "v|"+host)
	check(longest, next, "v|"+longest)
	must(rules.DelRule("Wireguard", "long", host))
	// A queued answer for the deleted owner must not restore its IP.
	must(m.syncResolvedIPs("Wireguard", "long", host, host, []string{ip}, false))
	must(rules.DelRule("Wireguard", "long", "*."+suffix))
	entries, err := listSetEntries(name, "")
	must(err)
	if len(entries) != 0 {
		t.Fatalf("orphaned DNS entries: %+v", entries)
	}
}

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
	expect := func(ip, want string) {
		t.Helper()
		command("iptables -Z")
		c := session
		if c == nil {
			var err error
			c, err = net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP("192.0.2.2")}, &net.UDPAddr{IP: net.ParseIP(ip), Port: 443})
			must(err)
			defer c.Close()
		}
		_, err := c.Write([]byte("test"))
		must(err)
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
	reg := NewIPSetRegistry()
	reg.SetEntryTimeout(3600)
	dns := NewIpRuleManager(rules, RuleRuntimeOptions{KillSwitch: true, Exclude: []string{"cp.demo.test"}, IPSetEntryTimeout: 3600}, reg)
	previous := NewIpRuleManager(rules, RuleRuntimeOptions{IPSetEntryTimeout: 3600}, reg)
	prepared := func(_ bool, err error) { t.Helper(); must(err) }
	prepared(previous.PrepareAnswers(previous.Policy("cp.demo.test"), []net.IP{net.ParseIP(direct)}))
	expect(direct, "blocked")
	must(dns.PruneExcluded(rules.Groups()))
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
	must(m.ApplyXray("xray1", listener.Addr().(*net.TCPAddr).Port))
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.2")}, Timeout: time.Second}
	tcp, err := dialer.Dial("tcp4", public+":443")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, command("iptables -nvxL -t nat"), command("iptables -nvxL"))
	}
	tcp.Close()
	expect(public, "blocked") // UDP in REDIRECT mode
	must(m.RemoveXrayChain("xray1"))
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
	n, err := rules.ResyncStaticEntries()
	must(err)
	if n != 3 || !rules.registry.IsStaticEntry(name, "192.0.2.1") {
		t.Fatalf("static rules not registered: %d", n)
	}
	has(name, "192.0.2.1", true)
	has(name, "198.51.100.0/24", true)
	has(name+"-6", "2001:db8::1", true)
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
	must(rules.restoreStaticRules())
	has(name, "192.0.2.1", true)
	must(m.SyncFromAnswers(host, answer(next, true)))
	has(name, next, true)
	must(exec.Command("ipset", "add", name, "203.0.113.8", "comment", "other").Run())
	must(exec.Command("ipset", "add", name, "203.0.113.9", "comment", "img.cdn.example").Run())
	must(rules.DelChain("Wireguard", "lab"))
	has(name, next, false)
	has(name, "192.0.2.1", false)
	has(name+"-6", "2001:db8::1", false)
	has(name, "203.0.113.8", true)
	has(name, "203.0.113.9", false)
}

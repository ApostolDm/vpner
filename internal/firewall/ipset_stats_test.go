package firewall

import "testing"

func TestParseManagedCounts(t *testing.T) {
	const dump = `Name: vpner-Wireguard-eu-6
Type: hash:net
Header: family inet6 hashsize 1024 maxelem 65536 comment
Number of entries: 9

Name: vpnet-Wireguard-lab-6
Header: family inet hashsize 1024
Number of entries: 4
Name: unrelated
Number of entries: 888
Name: vpner-direct
Number of entries: 1
Name: vpn-domains
Number of entries: 76
Name: vpner-Xray-a
Number of entries: invalid
Name: vpnet-Xray-test-6
Number of entries: 3`
	if v4, v6 := parseManagedCounts(dump); v4 != 5 || v6 != 12 {
		t.Fatalf("got ipv4=%d, ipv6=%d", v4, v6)
	}
}

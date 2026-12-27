package resolver

import (
	"net"
	"net/netip"
	"slices"
)

func cloneIPs(ips []net.IP) []net.IP {
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		out = append(out, slices.Clone(ip))
	}
	return out
}

// dedupeIPs compacts a newly assembled list in place, preserving order.
func dedupeIPs(ips []net.IP) []net.IP {
	seen := make(map[netip.Addr]struct{}, len(ips))
	out := ips[:0]
	for _, ip := range ips {
		key, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		key = key.Unmap()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, ip)
	}
	clear(ips[len(out):])
	return out
}

func isIPv6(ip net.IP) bool {
	return ip != nil && ip.To4() == nil
}

package matcher

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Network returns the address range of an IP or CIDR rule. A domain
// returns the zero prefix. Treat mapped IPv4 addresses like net.IP.Equal.
func Network(pattern string) netip.Prefix {
	// Most rules are names. Don't build a ParseAddr error for each one.
	if !strings.Contains(pattern, ":") && (pattern == "" || pattern[0] < '0' || pattern[0] > '9') {
		return netip.Prefix{}
	}
	host, mask, cidr := strings.Cut(pattern, "/")
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}
	}
	if !cidr {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen())
	}
	// Like net.ParseCIDR, accept decimal mask lengths with leading zeros.
	bits, err := strconv.ParseUint(mask, 10, 8)
	if err != nil {
		return netip.Prefix{}
	}
	prefix := netip.PrefixFrom(addr, int(bits)).Masked()
	if addr := prefix.Addr(); addr.Is4In6() {
		return netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96)
	}
	return prefix
}

// Normalize leaves the meaning of wildcards intact and treats DNS names as
// case-insensitive, whether relative or fully qualified.
func Normalize(pattern string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
}

func Validate(pattern string) error {
	if strings.TrimSpace(pattern) == "" {
		return fmt.Errorf("pattern cannot be empty")
	}
	if strings.Contains(pattern, "/") && !Network(pattern).IsValid() {
		return fmt.Errorf("invalid domain pattern: contains '/'")
	}
	if strings.ContainsAny(pattern, "?[] \t\r\n\"\\|") {
		return fmt.Errorf("invalid characters: only '*' allowed")
	}
	stars := strings.Count(pattern, "*")
	if stars > 2 {
		return fmt.Errorf("maximum two '*' allowed")
	}
	if stars == 2 && !(strings.HasPrefix(pattern, "*") && strings.HasSuffix(pattern, "*")) {
		return fmt.Errorf("two '*' must be only at start and end")
	}
	if stars == 1 && !(strings.HasPrefix(pattern, "*") || strings.HasSuffix(pattern, "*")) {
		return fmt.Errorf("single '*' can be only at start or end")
	}
	return nil
}

func Overlap(a, b string) bool {
	x, y := Network(a), Network(b)
	if x.IsValid() || y.IsValid() {
		return x.Overlaps(y)
	}
	return OverlapDomains(a, b)
}

// OverlapDomains compares two rules already classified as domain patterns.
func OverlapDomains(a, b string) bool {
	hasWildcard1 := strings.Contains(a, "*")
	hasWildcard2 := strings.Contains(b, "*")

	switch {
	case !hasWildcard1 && !hasWildcard2:
		return a == b
	case !hasWildcard1 && hasWildcard2:
		return Match(b, a)
	case hasWildcard1 && !hasWildcard2:
		return Match(a, b)
	default:
		core1 := strings.Trim(a, "*")
		core2 := strings.Trim(b, "*")
		return strings.Contains(core1, core2) || strings.Contains(core2, core1)
	}
}

func Match(pattern, domain string) bool {
	if suffix, ok := strings.CutPrefix(pattern, "*"); ok {
		if core, anyEnd := strings.CutSuffix(suffix, "*"); anyEnd {
			return strings.Contains(domain, core)
		}
		return strings.HasSuffix(domain, suffix) || (strings.HasPrefix(suffix, ".") && domain == suffix[1:])
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(domain, prefix)
	}
	return domain == pattern
}

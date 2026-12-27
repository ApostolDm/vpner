package resolver

import (
	"cmp"
	"net"
	"slices"
	"strings"

	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/matcher"
)

type compiledResolverRule struct {
	Upstream string
	Pattern  string
}

func compileResolvers(config map[string][]string) []compiledResolverRule {
	var rules []compiledResolverRule
	for resolverAddr, entries := range config {
		upstream := normalizeResolverAddr(resolverAddr)
		if upstream == "" {
			logx.Errorf("empty custom resolver address")
			continue
		}
		for _, raw := range entries {
			pattern := matcher.Normalize(raw)
			if err := matcher.Validate(pattern); err != nil {
				logx.Errorf("invalid customResolve pattern %q: %v", raw, err)
				continue
			}
			rules = append(rules, compiledResolverRule{
				Upstream: upstream,
				Pattern:  pattern,
			})
		}
	}
	// A map has no stable order. Prefer exact names, then the longest
	// literal part of a wildcard. Break ties by resolver address.
	slices.SortFunc(rules, func(a, b compiledResolverRule) int {
		x, y := strings.Count(a.Pattern, "*"), strings.Count(b.Pattern, "*")
		if (x == 0) != (y == 0) {
			return cmp.Compare(x, y)
		}
		return cmp.Or(
			cmp.Compare(len(b.Pattern)-y, len(a.Pattern)-x),
			strings.Compare(a.Upstream, b.Upstream),
			strings.Compare(a.Pattern, b.Pattern),
		)
	})
	return rules
}

func normalizeResolverAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return addr
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
			addr = addr[1 : len(addr)-1]
		}
		return net.JoinHostPort(addr, "53")
	}
	return addr
}

func matchCustomResolver(rules []compiledResolverRule, domain string) string {
	for _, rule := range rules {
		if matcher.Match(rule.Pattern, domain) {
			return rule.Upstream
		}
	}
	return ""
}

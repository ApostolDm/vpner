package resolver

import (
	"net"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// Construct a DNS query rather than relaying client-specific ECS, cookies,
// MAC addresses or other EDNS options. DoH correlates responses via HTTP.
func upstreamQuery(r *dns.Msg) *dns.Msg {
	q := r.Question[0]
	q.Name = strings.ToLower(q.Name)
	m := &dns.Msg{Question: []dns.Question{q}}
	m.RecursionDesired = r.RecursionDesired
	m.CheckingDisabled = r.CheckingDisabled
	m.AuthenticatedData = r.AuthenticatedData
	if opt := r.IsEdns0(); opt != nil {
		m.SetEdns0(1232, opt.Do())
	}
	return m
}

func validReply(q, m *dns.Msg) bool {
	if m == nil || !m.Response || m.Truncated || m.Opcode != q.Opcode || len(m.Question) != 1 {
		return false
	}
	a, b := q.Question[0], m.Question[0]
	if a.Qtype != b.Qtype || a.Qclass != b.Qclass || !strings.EqualFold(a.Name, b.Name) {
		return false
	}
	// The wire decoder also supports DNS UPDATE and accepts empty RDATA.
	// Such records cannot be used as addresses or aliases in a query reply.
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			switch r := rr.(type) {
			case *dns.A:
				if r.A.To4() == nil {
					return false
				}
			case *dns.AAAA:
				if len(r.AAAA) != net.IPv6len {
					return false
				}
			case *dns.CNAME:
				if r.Target == "" {
					return false
				}
			}
		}
	}
	return true
}

func stripClientOptions(m *dns.Msg) {
	for _, rr := range m.Extra {
		if opt, ok := rr.(*dns.OPT); ok {
			opt.Option = slices.DeleteFunc(opt.Option, func(v dns.EDNS0) bool {
				return v.Option() != dns.EDNS0EDE
			})
		}
	}
}

// Allow an explicit local resolver to handle these names first. Do not send
// workstation names or reverse lookups for private addresses to public DoH.
func localOnly(domain string, qtype uint16) bool {
	if domain == "" {
		return false
	}
	if !strings.Contains(domain, ".") && (qtype == dns.TypeA || qtype == dns.TypeAAAA || qtype == dns.TypeHTTPS) {
		return true
	}
	for _, suffix := range []string{"localhost", "local", "home.arpa"} {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return true
		}
	}
	if qtype != dns.TypePTR {
		return false
	}
	if addr, ok := strings.CutSuffix(domain, ".in-addr.arpa"); ok {
		parts := strings.Split(addr, ".")
		slices.Reverse(parts)
		ip := net.ParseIP(strings.Join(parts, "."))
		return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	if addr, ok := strings.CutSuffix(domain, ".ip6.arpa"); ok {
		parts := strings.Split(addr, ".")
		if len(parts) != 32 {
			return false
		}
		slices.Reverse(parts)
		var groups []string
		for j := 0; j < len(parts); j += 4 {
			groups = append(groups, strings.Join(parts[j:j+4], ""))
		}
		ip := net.ParseIP(strings.Join(groups, ":"))
		return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	return false
}

func binding(rr dns.RR) *dns.SVCB {
	switch r := rr.(type) {
	case *dns.SVCB:
		return r
	case *dns.HTTPS:
		return &r.SVCB
	}
	return nil
}

func stripAAAA(msg *dns.Msg) {
	for _, section := range []*[]dns.RR{&msg.Answer, &msg.Ns, &msg.Extra} {
		filtered := (*section)[:0]
		for _, rr := range *section {
			if rr.Header().Rrtype == dns.TypeAAAA {
				msg.AuthenticatedData = false
				continue
			}
			if svc := binding(rr); svc != nil {
				mandatory := false
				for _, v := range svc.Value {
					if m, ok := v.(*dns.SVCBMandatory); ok && slices.Contains(m.Code, dns.SVCB_IPV6HINT) {
						mandatory = true
					}
				}
				if mandatory {
					msg.AuthenticatedData = false
					continue
				}
				before := len(svc.Value)
				svc.Value = slices.DeleteFunc(svc.Value, func(v dns.SVCBKeyValue) bool {
					return v.Key() == dns.SVCB_IPV6HINT
				})
				if before != len(svc.Value) {
					msg.AuthenticatedData = false
				}
			}
			filtered = append(filtered, rr)
		}
		*section = filtered
	}
}

type addressOwners struct {
	question dns.Question
	aliases  map[string]bool
}

func (owners addressOwners) matches(rr dns.RR) bool {
	h := rr.Header()
	if h.Class != owners.question.Qclass && owners.question.Qclass != dns.ClassANY {
		return false
	}
	if owners.aliases == nil {
		return strings.EqualFold(owners.question.Name, h.Name)
	}
	return owners.aliases[strings.ToLower(h.Name)]
}

// Follow aliases independently of record order and stop at cycles. Plain
// address responses need neither a map nor a traversal queue.
func relatedOwners(msg *dns.Msg, services bool) addressOwners {
	owners := addressOwners{question: msg.Question[0]}
	var targets map[string][]string
	for _, rr := range msg.Answer {
		var target string
		switch r := rr.(type) {
		case *dns.CNAME:
			target = r.Target
		case *dns.SVCB, *dns.HTTPS:
			if services {
				target = binding(rr).Target
			}
		}
		if target == "" || target == "." {
			continue
		}
		h := rr.Header()
		if h.Class != owners.question.Qclass && owners.question.Qclass != dns.ClassANY {
			continue
		}
		if targets == nil {
			targets = make(map[string][]string)
		}
		name := strings.ToLower(h.Name)
		targets[name] = append(targets[name], strings.ToLower(target))
	}
	if targets == nil {
		return owners
	}
	name := strings.ToLower(owners.question.Name)
	owners.aliases = map[string]bool{name: true}
	queue := []string{name}
	for len(queue) > 0 {
		for _, target := range targets[queue[0]] {
			if !owners.aliases[target] {
				owners.aliases[target] = true
				queue = append(queue, target)
			}
		}
		queue = queue[1:]
	}
	return owners
}

// HTTPS/SVCB hints are usable connection addresses too. Only accept addresses
// for the question and its alias/service targets, never unrelated glue as a
// permission to bypass the tunnel.
func extractIPs(msg *dns.Msg) []net.IP {
	if msg == nil || len(msg.Question) != 1 {
		return nil
	}
	owners := relatedOwners(msg, true)
	var ips []net.IP
	if qtype := msg.Question[0].Qtype; qtype == dns.TypeA || qtype == dns.TypeAAAA {
		ips = make([]net.IP, 0, len(msg.Answer))
	}
	for _, section := range [][]dns.RR{msg.Answer, msg.Extra} {
		for _, rr := range section {
			if !owners.matches(rr) {
				continue
			}
			switch r := rr.(type) {
			case *dns.A:
				ips = append(ips, r.A)
			case *dns.AAAA:
				ips = append(ips, r.AAAA)
			default:
				if svc := binding(rr); svc != nil {
					for _, v := range svc.Value {
						switch hint := v.(type) {
						case *dns.SVCBIPv4Hint:
							ips = append(ips, hint.Hint...)
						case *dns.SVCBIPv6Hint:
							ips = append(ips, hint.Hint...)
						}
					}
				}
			}
		}
	}
	if len(ips) > 1 {
		return dedupeIPs(ips)
	}
	return ips
}

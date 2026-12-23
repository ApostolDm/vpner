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
	if m == nil || !m.Response || m.Opcode != q.Opcode || len(m.Question) != 1 {
		return false
	}
	a, b := q.Question[0], m.Question[0]
	return a.Qtype == b.Qtype && a.Qclass == b.Qclass && strings.EqualFold(a.Name, b.Name)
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

func (s *Server) dropAAAA(domain string) bool {
	f, ok := s.ipManager.(aaaaFilter)
	return ok && domain != "" && f.DropAAAA(domain)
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

func (s *Server) maybeStripAAAA(domain string, msg *dns.Msg) {
	if msg == nil || !s.dropAAAA(domain) {
		return
	}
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

// HTTPS/SVCB hints are usable connection addresses too. Only accept addresses
// for the question and its alias/service targets, never unrelated glue as a
// permission to bypass the tunnel.
func extractIPs(msg *dns.Msg) []net.IP {
	if msg == nil || len(msg.Question) != 1 {
		return nil
	}
	owners := map[string]bool{strings.ToLower(msg.Question[0].Name): true}
	var targets map[string][]string
	for _, rr := range msg.Answer {
		var target string
		if alias, ok := rr.(*dns.CNAME); ok {
			target = alias.Target
		} else if svc := binding(rr); svc != nil {
			target = svc.Target
		}
		if target != "" && target != "." {
			if targets == nil {
				targets = make(map[string][]string)
			}
			owner := strings.ToLower(rr.Header().Name)
			targets[owner] = append(targets[owner], strings.ToLower(target))
		}
	}
	if targets != nil {
		queue := []string{strings.ToLower(msg.Question[0].Name)}
		for len(queue) > 0 {
			for _, target := range targets[queue[0]] {
				if !owners[target] {
					owners[target] = true
					queue = append(queue, target)
				}
			}
			queue = queue[1:]
		}
	}
	var ips []net.IP
	for _, section := range [][]dns.RR{msg.Answer, msg.Extra} {
		for _, rr := range section {
			if !owners[strings.ToLower(rr.Header().Name)] {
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

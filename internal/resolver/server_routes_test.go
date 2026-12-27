package resolver

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ApostolDmitry/vpner/internal/conf"
	"github.com/ApostolDmitry/vpner/internal/firewall"
	"github.com/miekg/dns"
)

type recordingSyncer struct {
	mu       sync.Mutex
	prepared []string
	synced   chan string
	manager  *firewall.IpRuleManager
}

func (r *recordingSyncer) Policy(domain string) firewall.DNSPolicy {
	if r.manager != nil {
		return r.manager.Policy(domain)
	}
	return firewall.DNSPolicy{Domain: domain, TrackIPs: true}
}

func (r *recordingSyncer) PrepareAnswers(policy firewall.DNSPolicy, ips []net.IP) (bool, error) {
	domain := policy.Domain
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ip := range ips {
		r.prepared = append(r.prepared, domain+"/"+ip.String())
	}
	return r.synced != nil, nil
}

func (r *recordingSyncer) SyncFromAnswers(domain string, ips []net.IP) error {
	if r.synced != nil {
		r.synced <- domain
	}
	return nil
}

type recordingWriter struct {
	dns.ResponseWriter
	mu      sync.Mutex
	written []*dns.Msg

	syncer          *recordingSyncer
	preparedAtWrite int
}

func (w *recordingWriter) WriteMsg(m *dns.Msg) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.syncer.mu.Lock()
	w.preparedAtWrite = len(w.syncer.prepared)
	w.syncer.mu.Unlock()
	w.written = append(w.written, m)
	return nil
}

func (w *recordingWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 5353}
}

func (w *recordingWriter) Close() error { return nil }

func newTestServer(syncer IPSyncer) *Server {
	cache := true
	return newServer(conf.ServerConfig{
		Port:              5300,
		MaxConcurrentConn: 4,
		Cache:             &cache,
	}, syncer, nil, nil)
}

func buildCachedAnswer(domain string, ip string) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	msg.Response = true
	rr, _ := dns.NewRR(domain + ". 300 IN A " + ip)
	msg.Answer = []dns.RR{rr}
	return msg
}

func TestCacheHitProgramsRouteBeforeReply(t *testing.T) {
	t.Parallel()

	syncer := &recordingSyncer{synced: make(chan string, 1)}
	s := newTestServer(syncer)

	answer := buildCachedAnswer("blocked.example.com", "203.0.113.9")
	s.cache.put(answer)

	req := new(dns.Msg)
	req.SetQuestion("blocked.example.com.", dns.TypeA)
	w := &recordingWriter{syncer: syncer}

	s.handleDNSRequest(t.Context(), w, req)

	if len(w.written) != 1 {
		t.Fatalf("expected one reply, got %d", len(w.written))
	}
	if w.preparedAtWrite == 0 {
		t.Fatal("route was not programmed before the DNS reply was written")
	}
	syncer.mu.Lock()
	got := append([]string(nil), syncer.prepared...)
	syncer.mu.Unlock()
	if len(got) != 1 || got[0] != "blocked.example.com/203.0.113.9" {
		t.Fatalf("unexpected prepared routes: %v", got)
	}

	select {
	case domain := <-syncer.synced:
		if domain != "blocked.example.com" {
			t.Fatalf("unexpected synced domain: %s", domain)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for route sync")
	}
}

type mutableRules struct {
	active bool
	calls  int
}

func (r *mutableRules) MatchDomain(domain string) (string, string, string, bool) {
	r.calls++
	return "Wireguard", "wg0", domain, r.active
}

func TestCacheHitUsesCurrentRules(t *testing.T) {
	rules := &mutableRules{}
	syncer := &recordingSyncer{manager: firewall.NewIpRuleManager(rules, firewall.RuleRuntimeOptions{DNSTTLClamp: 120}, nil)}
	s := newTestServer(syncer)
	req := new(dns.Msg).SetQuestion("site.example.", dns.TypeA)
	s.cache.put(positiveA("site.example", 300))
	for i, step := range []struct {
		active bool
		routes int
	}{{false, 0}, {true, 1}, {false, 1}} {
		rules.active = step.active
		w := &recordingWriter{syncer: syncer}
		s.handleDNSRequest(t.Context(), w, req)
		if len(w.written) != 1 || len(w.written[0].Answer) != 1 || rules.calls != i+1 {
			t.Fatalf("step %d: expected one answer and one rule lookup", i)
		}
		ttl := w.written[0].Answer[0].Header().Ttl
		if (step.active && ttl != 120) || (!step.active && ttl <= 120) || w.preparedAtWrite != step.routes {
			t.Fatalf("step %d: TTL=%d, prepared routes=%d", i, ttl, w.preparedAtWrite)
		}
	}
}

func TestClampTTL(t *testing.T) {
	msg := buildCachedAnswer("blocked.example.com", "203.0.113.9")
	opt := new(dns.OPT)
	opt.Hdr = dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Ttl: 4096}
	msg.Extra = []dns.RR{opt}
	clampMsgTTL(msg, 120)
	if msg.Answer[0].Header().Ttl != 120 || opt.Hdr.Ttl != 4096 {
		t.Fatal("incorrect TTL clamp")
	}
	clampMsgTTL(msg, 180)
	if msg.Answer[0].Header().Ttl != 120 {
		t.Fatal("clamp extended the TTL")
	}
}

func TestCacheStoresUnstrippedAnswer(t *testing.T) {
	t.Parallel()

	cache := newAnswerCache(16)
	msg := new(dns.Msg)
	msg.SetQuestion("v6.example.com.", dns.TypeAAAA)
	msg.Response = true
	rr, _ := dns.NewRR("v6.example.com. 300 IN AAAA 2001:db8::1")
	msg.Answer = []dns.RR{rr}

	cache.put(msg)

	msg.Answer = msg.Answer[:0]

	req := new(dns.Msg)
	req.SetQuestion("v6.example.com.", dns.TypeAAAA)
	cached := cache.get(cacheKey(req), req)
	if cached == nil {
		t.Fatal("expected cached answer")
	}
	if len(cached.Answer) != 1 {
		t.Fatalf("cache lost the answer after caller-side mutation: %v", cached.Answer)
	}
}

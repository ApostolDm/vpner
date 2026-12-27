package resolver

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func (c *answerCache) put(msg *dns.Msg) { c.store(cacheKey(msg), msg, false) }

func positiveA(name string, ttl uint32) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	m.Response = true
	m.Rcode = dns.RcodeSuccess
	m.Answer = append(m.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   net.ParseIP("1.2.3.4"),
	})
	return m
}

func TestAnswerCacheWireLimit(t *testing.T) {
	c := newAnswerCache(0)
	txt := &dns.TXT{Hdr: dns.RR_Header{Name: "large.test.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}}
	for range 60 {
		txt.Txt = append(txt.Txt, strings.Repeat("x", 200))
	}
	for i := range 200 {
		msg := positiveA(fmt.Sprintf("%d.test", i), 300)
		msg.Extra = []dns.RR{txt}
		c.put(msg)
	}
	check := func() {
		t.Helper()
		total := 0
		for _, e := range c.entries {
			total += cap(e.wire)
		}
		if c.order.Len() != len(c.entries) || total != c.wireBytes || total > answerCacheWireLimit {
			t.Fatalf("entries=%d order=%d retained=%d counted=%d", len(c.entries), c.order.Len(), total, c.wireBytes)
		}
	}
	check()
	last := positiveA("199.test", 300)
	key := cacheKey(last)
	if c.entries[cacheKey(positiveA("0.test", 300))] != nil || c.get(key, last) == nil {
		t.Fatal("expected the oldest response to be evicted and the newest retained")
	}
	c.put(last)
	check()
	c.entries[key].storedAt = time.Now().Add(-time.Hour)
	if c.get(key, last) != nil {
		t.Fatal("expired answer returned")
	}
	check()
}

func TestAnswerCacheHitMirrorsIdAndDecrementsTTL(t *testing.T) {
	c := newAnswerCache(16)
	c.put(positiveA("example.com", 100))

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.Id = 4242

	got := c.get(cacheKey(q), q)
	if got == nil {
		t.Fatal("expected a cache hit")
	}
	if got.Id != 4242 {
		t.Fatalf("Id not mirrored: got %d", got.Id)
	}
	if ttl := got.Answer[0].Header().Ttl; ttl == 0 || ttl > 100 {
		t.Fatalf("ttl should be decremented and within (0,100]: %d", ttl)
	}

	ci := new(dns.Msg)
	ci.SetQuestion("EXAMPLE.COM.", dns.TypeA)
	if cached := c.get(cacheKey(ci), ci); cached == nil || cached.Question[0] != ci.Question[0] {
		t.Fatal("expected case-insensitive hit")
	}

	aaaa := new(dns.Msg)
	aaaa.SetQuestion("example.com.", dns.TypeAAAA)
	if c.get(cacheKey(aaaa), aaaa) != nil {
		t.Fatal("different qtype must miss")
	}
}

func TestAnswerCacheExpiresWholePacket(t *testing.T) {
	m := positiveA("alias.example", 300)
	m.Extra = positiveA("target.example", 5).Answer
	m.SetEdns0(1232, false)
	key := cacheKey(m)
	c := newAnswerCache(1)
	c.put(m)
	if len(m.Question) != 1 || c.entries[key] == nil || c.entries[key].ttl != 5*time.Second {
		t.Fatal("cache should preserve the caller's question and respect the shortest real TTL")
	}
	c.entries[key].storedAt = time.Now().Add(-6 * time.Second)
	if got := c.get(key, m); got != nil {
		t.Fatalf("cached a stale additional address: %v", got)
	}
	m.Extra[0].Header().Ttl = 0
	c.put(m)
	if c.get(key, m) != nil {
		t.Fatal("cached an additional address with zero TTL")
	}
}

func TestAnswerCacheNegativeAlias(t *testing.T) {
	m := positiveA("alias.example", 300)
	m.Answer = []dns.RR{&dns.CNAME{
		Hdr:    dns.RR_Header{Name: "alias.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 7},
		Target: "missing.example.",
	}}
	m.Ns = []dns.RR{soaAuthority("example", 900, 60)}
	key := cacheKey(m)
	for _, code := range []int{dns.RcodeNameError, dns.RcodeSuccess} {
		m.Rcode = code
		c := newAnswerCache(1)
		c.store(key, m, true)
		if c.get(key, m) != nil {
			t.Fatal("cached a negative split DNS response with a CNAME")
		}
		c.put(m)
		if e := c.entries[key]; e == nil || e.ttl != 7*time.Second {
			t.Fatalf("negative answer ignored CNAME lifetime: %v", e)
		}
		c.entries[key].storedAt = time.Now().Add(-3 * time.Second)
		got := c.get(key, m)
		if got == nil || got.Ns[0].Header().Ttl > 57 {
			t.Errorf("negative answer extended SOA minimum TTL: %v", got)
		}
	}
}

func TestAnswerCacheSkipsNonPositive(t *testing.T) {
	c := newAnswerCache(16)

	nx := new(dns.Msg)
	nx.SetQuestion("nope.com.", dns.TypeA)
	nx.Response, nx.Rcode = true, dns.RcodeNameError
	c.put(nx)

	empty := new(dns.Msg)
	empty.SetQuestion("empty.com.", dns.TypeA)
	empty.Response = true
	c.put(empty)

	for _, name := range []string{"nope.com.", "empty.com."} {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		if c.get(cacheKey(q), q) != nil {
			t.Fatalf("%s should not be cached (non-positive)", name)
		}
	}
}

func soaAuthority(name string, ttl, minttl uint32) dns.RR {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns:      "ns." + dns.Fqdn(name),
		Mbox:    "hostmaster." + dns.Fqdn(name),
		Minttl:  minttl,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
	}
}

func TestAnswerCacheNegativeWithSOA(t *testing.T) {
	c := newAnswerCache(16)

	nx := new(dns.Msg)
	nx.SetQuestion("ghost.com.", dns.TypeA)
	nx.Response, nx.Rcode = true, dns.RcodeNameError
	nx.Ns = append(nx.Ns, soaAuthority("com", 900, 60))
	c.put(nx)

	nodata := new(dns.Msg)
	nodata.SetQuestion("noaaaa.com.", dns.TypeAAAA)
	nodata.Response, nodata.Rcode = true, dns.RcodeSuccess
	nodata.Ns = append(nodata.Ns, soaAuthority("com", 900, 60))
	c.put(nodata)

	q := new(dns.Msg)
	q.SetQuestion("ghost.com.", dns.TypeA)
	got := c.get(cacheKey(q), q)
	if got == nil || got.Rcode != dns.RcodeNameError {
		t.Fatalf("NXDOMAIN with SOA should be cached, got %v", got)
	}
	if ttl := got.Ns[0].Header().Ttl; ttl > 60 {
		t.Errorf("negative response's SOA TTL %d exceeds its minimum", ttl)
	}

	q2 := new(dns.Msg)
	q2.SetQuestion("noaaaa.com.", dns.TypeAAAA)
	if g := c.get(cacheKey(q2), q2); g == nil || g.Rcode != dns.RcodeSuccess || len(g.Answer) != 0 {
		t.Fatalf("NODATA with SOA should be cached as empty NoError, got %v", g)
	}
}

func TestAnswerCachePreservesEDNSOPT(t *testing.T) {
	c := newAnswerCache(16)
	resp := positiveA("edns.com", 100)
	opt := new(dns.OPT)
	opt.Hdr.Name = "."
	opt.Hdr.Rrtype = dns.TypeOPT
	opt.SetUDPSize(1232)
	opt.SetDo()
	resp.Extra = append(resp.Extra, opt)
	origTTLWord := opt.Hdr.Ttl
	c.put(resp)

	c.mu.Lock()
	for _, e := range c.entries {
		e.storedAt = time.Now().Add(-5 * time.Second)
	}
	c.mu.Unlock()

	q := new(dns.Msg)
	q.SetQuestion("edns.com.", dns.TypeA)
	if c.get(cacheKey(q), q) != nil {
		t.Fatal("non-EDNS request reused DNSSEC response")
	}
	q.SetEdns0(1232, true)
	got := c.get(cacheKey(q), q)
	if got == nil {
		t.Fatal("expected hit")
	}
	var gotOpt *dns.OPT
	for _, rr := range got.Extra {
		if o, ok := rr.(*dns.OPT); ok {
			gotOpt = o
		}
	}
	if gotOpt == nil {
		t.Fatal("OPT record dropped from cached response")
	}
	if gotOpt.Hdr.Ttl != origTTLWord || !gotOpt.Do() {
		t.Fatalf("EDNS word corrupted by cache: %#x -> %#x (DO=%v)", origTTLWord, gotOpt.Hdr.Ttl, gotOpt.Do())
	}
	if got.Answer[0].Header().Ttl >= 100 {
		t.Fatal("A record TTL was not decremented")
	}
}

func TestAnswerCacheExpires(t *testing.T) {
	c := newAnswerCache(16)
	c.put(positiveA("x.com", 1))

	c.mu.Lock()
	for _, e := range c.entries {
		e.storedAt = time.Now().Add(-2 * time.Second)
	}
	c.mu.Unlock()

	q := new(dns.Msg)
	q.SetQuestion("x.com.", dns.TypeA)
	if c.get(cacheKey(q), q) != nil {
		t.Fatal("expired entry must miss")
	}
}

func TestAnswerCacheLRU(t *testing.T) {
	c := newAnswerCache(2)
	a, b, d := positiveA("a.example", 60), positiveA("b.example", 60), positiveA("d.example", 60)
	c.put(a)
	c.put(b)
	c.put(b)
	if c.get(cacheKey(a), a) == nil {
		t.Fatal("updating an existing record evicted a different key")
	}
	c.put(d)
	if c.order.Len() != 2 || len(c.entries) != 2 || c.get(cacheKey(b), b) != nil || c.get(cacheKey(a), a) == nil {
		t.Fatal("cache should retain recently used answers at capacity")
	}
}

func TestCustomCacheLifetimeAndScope(t *testing.T) {
	c := newAnswerCache(8)
	m := positiveA("a.example", 600)
	key := "local\x00" + cacheKey(m)
	c.store(key, m, true)
	if c.entries[key] == nil || c.entries[key].ttl != 30*time.Second || c.get(cacheKey(m), m) != nil {
		t.Fatal("private answer escaped its cache scope or lifetime")
	}
	m.Answer[0].Header().Ttl = 5
	c.store(key, m, true)
	if c.entries[key].ttl != 5*time.Second {
		t.Fatal("a short upstream TTL was extended")
	}
	m.Answer = nil
	m.Ns = []dns.RR{soaAuthority("example", 600, 60)}
	c.store("negative", m, true)
	if c.entries["negative"] != nil {
		t.Fatal("negative private answers should not be cached")
	}
}

func listenTestUDP(t *testing.T) net.PacketConn {
	t.Helper()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("loopback UDP unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return udp
}

// A port assigned by the UDP stack can already be in use by TCP.
func listenTestDNS(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	for range 10 {
		udp := listenTestUDP(t)
		tcp, err := net.Listen("tcp4", udp.LocalAddr().String())
		if err == nil {
			return udp, tcp
		}
		udp.Close()
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
	}
	t.Fatal("no free loopback port shared by UDP and TCP")
	return nil, nil
}

func serveTestDNS(t *testing.T, server *dns.Server) {
	t.Helper()
	ready, done := make(chan struct{}), make(chan error, 1)
	server.NotifyStartedFunc = func() { close(ready) }
	go func() { done <- server.ActivateAndServe() }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("DNS fixture exited during startup: %v", err)
	}
	t.Cleanup(func() {
		_ = server.Shutdown()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
}

func TestBootstrapRetriesOnlyTruncatedResponse(t *testing.T) {
	udp, tcp := listenTestDNS(t)
	addr := udp.LocalAddr().String()
	var datagrams, retries atomic.Int32
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		reply := new(dns.Msg).SetReply(q)
		if w.RemoteAddr().Network() == "udp" {
			datagrams.Add(1)
			reply.Truncated = q.Question[0].Qtype == dns.TypeA
		} else {
			retries.Add(1)
			reply.Answer = positiveA(q.Question[0].Name, 90).Answer
		}
		if err := w.WriteMsg(reply); err != nil {
			t.Error(err)
		}
	})
	serveTestDNS(t, &dns.Server{PacketConn: udp, Handler: handler})
	serveTestDNS(t, &dns.Server{Listener: tcp, Handler: handler})
	r := &Upstream{}
	r.config.BootstrapTimeout, r.config.CacheTTL = 2, 300
	ips, ttl, err := r.queryBootstrap(t.Context(), addr, "dns.example")
	if err != nil || len(ips) != 1 || ips[0].String() != "1.2.3.4" || ttl != 90*time.Second || datagrams.Load() != 2 || retries.Load() != 1 {
		t.Fatalf("ips=%v ttl=%v udp=%d tcp=%d err=%v", ips, ttl, datagrams.Load(), retries.Load(), err)
	}
}

func TestCustomDNSRejectsTruncatedTCPReply(t *testing.T) {
	udp, tcp := listenTestDNS(t)
	addr := udp.LocalAddr().String()
	var retried atomic.Bool
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if w.RemoteAddr().Network() == "tcp" {
			retried.Store(true)
		}
		m := new(dns.Msg).SetReply(q)
		m.Truncated = true
		m.Answer = positiveA(q.Question[0].Name, 100).Answer
		if err := w.WriteMsg(m); err != nil {
			t.Error(err)
		}
	})
	serveTestDNS(t, &dns.Server{PacketConn: udp, Handler: handler})
	serveTestDNS(t, &dns.Server{Listener: tcp, Handler: handler})
	req := new(dns.Msg).SetQuestion("custom.example.", dns.TypeA)
	if resp, err := newTestServer(nil).lookup(t.Context(), req, addr); err == nil {
		t.Fatalf("accepted partial private DNS response after TCP retry: %v", resp)
	}
	if !retried.Load() {
		t.Fatal("missing TCP retry")
	}
}

func TestCustomDNSReusesOnlySameResolver(t *testing.T) {
	start := func(ip string) (string, *atomic.Int32) {
		t.Helper()
		conn := listenTestUDP(t)
		var count atomic.Int32
		server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			count.Add(1)
			m := new(dns.Msg).SetReply(q)
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)}}
			if err := w.WriteMsg(m); err != nil {
				t.Error(err)
			}
		})}
		serveTestDNS(t, server)
		return conn.LocalAddr().String(), &count
	}
	first, n1 := start("192.0.2.1")
	second, n2 := start("192.0.2.2")
	s := newTestServer(nil)
	req := new(dns.Msg).SetQuestion("custom.example.", dns.TypeA)
	for i := range 20 {
		resolver, want := first, "192.0.2.1"
		if i%2 == 1 {
			resolver, want = second, "192.0.2.2"
		}
		resp, err := s.lookup(t.Context(), req, resolver)
		if err != nil || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != want {
			t.Fatalf("incorrect response from %s: %v %v", resolver, resp, err)
		}
	}
	if n1.Load() != 1 || n2.Load() != 1 || s.Stats().CacheHits != 18 {
		t.Fatalf("private upstream counts: %d, %d, stats %+v", n1.Load(), n2.Load(), s.Stats())
	}
}

func TestBootstrapFollowsOnlyMatchingAliases(t *testing.T) {
	udp := listenTestUDP(t)
	addr := udp.LocalAddr().String()
	var records []dns.RR
	for _, text := range []string{
		"unrelated.example. 1 IN A 192.0.2.9",
		"target.example. 300 IN A 192.0.2.1",
		"dns.example. 7 CH CNAME unrelated.example.",
		"alias.example. 120 IN CNAME TARGET.example.",
		"dns.example. 60 IN CNAME alias.example.",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, rr)
	}
	serveTestDNS(t, &dns.Server{PacketConn: udp, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		reply := new(dns.Msg).SetReply(q)
		reply.Answer = records
		if err := w.WriteMsg(reply); err != nil {
			t.Error(err)
		}
	})})
	up := &Upstream{}
	up.config.BootstrapTimeout, up.config.CacheTTL = 2, 300
	ips, ttl, err := up.queryType(t.Context(), addr, "dns.example", dns.TypeA)
	if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.1" || ttl != time.Minute {
		t.Fatalf("ips=%v ttl=%v err=%v", ips, ttl, err)
	}
}

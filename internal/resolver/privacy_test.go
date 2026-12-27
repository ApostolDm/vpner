package resolver

import (
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ApostolDmitry/vpner/internal/conf"
	"github.com/ApostolDmitry/vpner/internal/firewall"
	"github.com/miekg/dns"
)

type strictSyncer struct{ recordingSyncer }

func (*strictSyncer) Policy(domain string) firewall.DNSPolicy {
	return firewall.DNSPolicy{Domain: domain, DropAAAA: true, TrackIPs: true, FailClosed: true}
}
func (*strictSyncer) PrepareAnswers(firewall.DNSPolicy, []net.IP) (bool, error) {
	return false, errors.New("ipset unavailable")
}

func TestGuardedDNS(t *testing.T) {
	syncer := new(strictSyncer)
	s := newTestServer(syncer)
	answer := positiveA("protected.example", 60)
	s.cache.put(answer)
	w := &recordingWriter{syncer: &syncer.recordingSyncer}
	q := new(dns.Msg).SetQuestion("Protected.Example.", dns.TypeA)
	s.handleDNSRequest(t.Context(), w, q)
	if len(w.written) != 1 || w.written[0].Rcode != dns.RcodeServerFailure || len(w.written[0].Answer) != 0 {
		t.Fatalf("unsafe reply with ipset down: %v", w.written)
	}
	q.SetQuestion("Protected.Example.", dns.TypeAAAA)
	s.handleDNSRequest(t.Context(), w, q)
	if len(w.written) != 2 || w.written[1].Rcode != dns.RcodeSuccess || len(w.written[1].Answer) != 0 || s.Stats().DoH != 0 {
		t.Fatal("blocked AAAA must be answered locally")
	}
}

func TestDNSAddressHints(t *testing.T) {
	m := new(dns.Msg).SetQuestion("host.example.", dns.TypeHTTPS)
	rr := func(v string) dns.RR {
		r, err := dns.NewRR(v)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	m.AuthenticatedData = true
	m.Answer = []dns.RR{
		rr("svc.example. 300 IN HTTPS 1 target.example. alpn=h2 ipv4hint=203.0.113.1 ipv6hint=2001:db8::1"),
		rr("host.example. 300 IN CNAME svc.example."),
		rr("svc.example. 300 IN SVCB 2 . mandatory=ipv6hint ipv6hint=2001:db8::2"),
	}
	m.Extra = []dns.RR{
		rr("target.example. 300 IN AAAA 2001:db8::3"),
		rr("unrelated.example. 300 IN A 203.0.113.99"),
		rr("target.example. 300 IN A 203.0.113.2"),
	}
	if got := extractIPs(m); len(got) != 5 {
		t.Fatalf("unfiltered addresses: %v", got)
	}
	stripAAAA(m)
	if m.AuthenticatedData || strings.Contains(m.String(), "ipv6hint") || strings.Contains(m.String(), "2001:db8") {
		t.Fatalf("IPv6 leaked in filtered answer: %s", m)
	}
	if got := extractIPs(m); len(got) != 2 || got[0].String() != "203.0.113.1" || got[1].String() != "203.0.113.2" {
		t.Fatalf("unexpected address set: %v", got)
	}
}

func TestLocalQueries(t *testing.T) {
	for _, name := range []string{"workstation", "mac.local", "my.home.arpa", "localhost"} {
		if !localOnly(name, dns.TypeA) {
			t.Errorf("forwarding %s", name)
		}
	}
	for _, ip := range []string{"192.168.9.4", "10.0.3.8", "172.30.0.2", "127.0.0.1", "fd01::5", "fe80::a", "::1"} {
		arpa, err := dns.ReverseAddr(ip)
		if err != nil || !localOnly(strings.TrimSuffix(arpa, "."), dns.TypePTR) {
			t.Errorf("forwarding %s", arpa)
		}
	}
	if localOnly("8.8.8.8.in-addr.arpa", dns.TypePTR) || localOnly("com", dns.TypeNS) || localOnly("example.local.com", dns.TypeA) {
		t.Fatal("public lookup blocked")
	}
}

type testTransport func(*http.Request) (*http.Response, error)

func (fn testTransport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestConcurrentDNSRequestsSharePrivateLookup(t *testing.T) {
	up := NewUpstream(conf.UpstreamConfig{Servers: []string{"https://resolver.example/query"}})
	defer up.Close()
	var calls atomic.Int32
	up.httpClient.Transport = testTransport(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		q := new(dns.Msg)
		if err = q.Unpack(body); err != nil {
			return nil, err
		}
		opt := q.IsEdns0()
		if req.UserAgent() != "" || q.Id != 0 || q.Question[0].Name != "host.example." || opt == nil || !opt.Do() || len(opt.Option) != 0 {
			t.Errorf("client metadata leaked upstream: %s", q)
		}
		time.Sleep(40 * time.Millisecond)
		ans := positiveA("host.example", 300)
		ans.SetEdns0(1232, true)
		ans.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"}}
		wire, err := ans.Pack()
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(wire)))}, nil
	})
	s := newServer(conf.ServerConfig{MaxConcurrentConn: 1}, nil, up, nil)
	const clients = 24
	var wg sync.WaitGroup
	for j := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := new(dns.Msg).SetQuestion("HosT.example.", dns.TypeA).SetEdns0(4096, true)
			q.Id = uint16(j + 1)
			q.IsEdns0().Option = []dns.EDNS0{
				&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("192.0.2.0")},
				&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "abcd"},
			}
			w := &recordingWriter{syncer: &recordingSyncer{}}
			s.handleDNSRequest(t.Context(), w, q)
			if len(w.written) != 1 {
				t.Errorf("client %d: missing response", j)
				return
			}
			got := w.written[0]
			if got.Id != q.Id || got.Question[0] != q.Question[0] || len(got.Answer) != 1 || got.IsEdns0() == nil || len(got.IsEdns0().Option) != 0 {
				t.Errorf("client %d got %v", j, got)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("%d clients produced %d upstream calls", clients, calls.Load())
	}
}

func TestCacheRejectsTruncationAndMixedZeroTTL(t *testing.T) {
	c := newAnswerCache(4)
	m := positiveA("example.com", 0)
	m.Answer = append(m.Answer, positiveA("example.com", 300).Answer...)
	c.put(m)
	if c.get(cacheKey(m), m) != nil {
		t.Fatal("cached a zero TTL")
	}
	m.Answer = m.Answer[1:]
	m.Truncated = true
	c.put(m)
	if c.get(cacheKey(m), m) != nil {
		t.Fatal("cached a truncated reply")
	}
}

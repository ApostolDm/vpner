package resolver

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ApostolDmitry/vpner/internal/firewall"
	"github.com/miekg/dns"
)

type benchWriter struct {
	dns.ResponseWriter
	addr  *net.UDPAddr
	count int
}

func (w *benchWriter) RemoteAddr() net.Addr { return w.addr }
func (w *benchWriter) WriteMsg(m *dns.Msg) error {
	if m.Rcode == dns.RcodeSuccess && len(m.Answer) == 1 {
		w.count++
	}
	return nil
}

// Exercise a cache hit on a site outside all VPN rules, including routing
// policy and UDP truncation. No queries or system firewall calls are needed.
func BenchmarkCachedDirect(b *testing.B) {
	path := filepath.Join(b.TempDir(), "rules.yaml")
	var rules strings.Builder
	rules.WriteString("Wireguard:\n  bench:\n")
	for i := range 149 {
		fmt.Fprintf(&rules, "    - '*asset%d.example'\n", i)
	}
	if err := os.WriteFile(path, []byte(rules.String()), 0600); err != nil {
		b.Fatal(err)
	}
	m := firewall.NewUnblockManager(path, false, false, 0, 0, 3300, nil)
	if err := m.Init(); err != nil {
		b.Fatal(err)
	}
	opts := m.RuntimeOptions()
	opts.Exclude = []string{"panel.example", "direct.example", "cdn.example"}
	s := newTestServer(firewall.NewIpRuleManager(m, opts, nil))
	q := new(dns.Msg).SetQuestion("www.public.example.", dns.TypeA)
	s.cache.put(positiveA(q.Question[0].Name, 300))
	w := &benchWriter{addr: &net.UDPAddr{}}
	ctx := b.Context()
	for b.Loop() {
		s.handleDNSRequest(ctx, w, q)
	}
	if w.count != b.N || s.Stats().CacheHits != int64(b.N) {
		b.Fatal("unexpected response")
	}
}

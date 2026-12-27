package resolver

import (
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/ApostolDmitry/vpner/internal/conf"
	"github.com/miekg/dns"
)

func TestServiceRestartsBothListeners(t *testing.T) {
	occupied, tcp := listenTestDNS(t)
	tcp.Close()
	addr := occupied.LocalAddr().String()
	svc := NewService(conf.ServerConfig{Listen: addr, MaxConcurrentConn: 2}, nil, nil)
	defer svc.Stop()
	if err := svc.Start(); err == nil || svc.IsRunning() {
		t.Fatal("reported success while the UDP port was occupied")
	}
	if err := occupied.Close(); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if err := svc.Start(); err != nil || !svc.IsRunning() {
			t.Fatalf("start %d: %v", i, err)
		}
		if err := svc.Start(); err != nil {
			t.Fatal(err)
		}
		for _, network := range []string{"udp", "tcp"} {
			client := dns.Client{Net: network, Timeout: time.Second}
			q := new(dns.Msg).SetQuestion("test.local.", dns.TypeA)
			reply, _, err := client.Exchange(q, addr)
			if err != nil || reply.Rcode != dns.RcodeSuccess {
				t.Fatalf("request over %s: %v, %v", network, reply, err)
			}
		}
		if svc.QueryStats().Total != 2 {
			t.Fatal("requests reached an old DNS server")
		}
		svc.Stop()
		if svc.IsRunning() {
			t.Fatal("reported running after stop")
		}
		l, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal("TCP socket not released:", err)
		}
		l.Close()
	}
}

func startPendingQuery(t *testing.T, svc *Service, name string) {
	t.Helper()
	if err := svc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	addr := svc.server.udpServer.PacketConn.LocalAddr().String()
	conn, err := dns.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.WriteMsg(new(dns.Msg).SetQuestion(name, dns.TypeA)); err != nil {
		t.Fatal(err)
	}
}

func TestServiceStopCancelsActiveDoH(t *testing.T) {
	up := NewUpstream(conf.UpstreamConfig{Servers: []string{"https://resolver.example/query"}})
	t.Cleanup(up.Close)
	received, canceled := make(chan struct{}), make(chan struct{})
	up.httpClient.Transport = testTransport(func(req *http.Request) (*http.Response, error) {
		close(received)
		<-req.Context().Done()
		close(canceled)
		return nil, req.Context().Err()
	})
	svc := NewService(conf.ServerConfig{Listen: "127.0.0.1:0", MaxConcurrentConn: 1}, nil, up)
	startPendingQuery(t, svc, "host.example.")
	select {
	case <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream request missing")
	}
	svc.Stop()
	select {
	case <-canceled:
	default:
		t.Fatal("DoH request outlived DNS shutdown")
	}
}

func TestCustomResolverOrderAndPreload(t *testing.T) {
	svc := NewService(conf.ServerConfig{CustomResolve: map[string][]string{
		"192.0.2.1": {"*.example"},
		"192.0.2.2": {"*.corp.example"},
		"192.0.2.3": {"*.corp.example"},
		"[fd00::4]": {" HOST.Corp.Example. "},
	}}, nil, nil)
	for name, want := range map[string]string{
		"www.example":       "192.0.2.1:53",
		"corp.example":      "192.0.2.2:53",
		"svc.corp.example":  "192.0.2.2:53",
		"host.corp.example": "[fd00::4]:53",
	} {
		if got := matchCustomResolver(svc.customRules, name); got != want {
			t.Errorf("%s matched %s, expected %s", name, got, want)
		}
	}
	for _, name := range []string{"", "Host.Local.", "my.Home.Arpa", "HOST.CORP.EXAMPLE."} {
		if svc.CanPreload(name) {
			t.Errorf("would send %q to public DNS", name)
		}
	}
	if !svc.CanPreload("public.test.") {
		t.Fatal("blocked public hostname")
	}
}

func TestServiceStopCancelsSplitDNS(t *testing.T) {
	upstream := listenTestUDP(t)
	defer upstream.Close()
	svc := NewService(conf.ServerConfig{
		Listen:               "127.0.0.1:0",
		MaxConcurrentConn:    1,
		CustomResolve:        map[string][]string{upstream.LocalAddr().String(): {"*.local"}},
		CustomResolveTimeout: 15,
	}, nil, nil)
	startPendingQuery(t, svc, "host.local.")
	if err := upstream.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := upstream.ReadFrom(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() {
		svc.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown blocked on a stale split DNS request")
	}
}

func TestServiceReportsEphemeralPort(t *testing.T) {
	svc := NewService(conf.ServerConfig{Listen: "127.0.0.1:0", MaxConcurrentConn: 1}, nil, nil)
	t.Cleanup(svc.Stop)
	for range 2 {
		if port := svc.BoundPort(); port != 0 {
			t.Fatalf("stopped DNS still reports port %d", port)
		}
		if err := svc.Start(); err != nil {
			t.Fatal(err)
		}
		port := svc.BoundPort()
		if port <= 0 || port != svc.server.udpServer.PacketConn.LocalAddr().(*net.UDPAddr).Port {
			t.Fatalf("incorrect bound port %d", port)
		}
		svc.Stop()
	}
}

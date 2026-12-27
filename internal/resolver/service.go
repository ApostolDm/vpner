package resolver

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/ApostolDmitry/vpner/internal/conf"
	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/matcher"
	"github.com/miekg/dns"
)

type Service struct {
	customRules []compiledResolverRule
	mu          sync.Mutex
	cfg         conf.ServerConfig
	syncer      IPSyncer
	upstream    *Upstream
	server      *Server
	cancel      context.CancelFunc
	done        chan struct{}
}

func NewService(cfg conf.ServerConfig, syncer IPSyncer, upstream *Upstream) *Service {
	return &Service{cfg: cfg, syncer: syncer, upstream: upstream, customRules: compileResolvers(cfg.CustomResolve)}
}

// Skip private and custom names in the public DoH pre-warm job.
func (d *Service) CanPreload(host string) bool {
	host = matcher.Normalize(host)
	return host != "" && !localOnly(host, dns.TypeA) && matchCustomResolver(d.customRules, host) == ""
}

func (d *Service) Start() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.runningLocked() {
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	server := newServer(d.cfg, d.syncer, d.upstream, d.customRules)
	started, done := make(chan struct{}), make(chan struct{})
	server.SetNotifyStartedFunc(func() { close(started) })
	var err error
	go func() {
		defer close(done)
		defer cancel()
		err = server.Run(ctx)
		if err != nil {
			logx.Errorf("DNS server exited: %v", err)
		}
	}()

	select {
	case <-done:
		return fmt.Errorf("dns server failed to start: %w", err)
	case <-time.After(2 * time.Second):
		cancel()
		return fmt.Errorf("dns server startup timed out")
	case <-started:
		d.server, d.cancel, d.done = server, cancel, done
		logx.Infof("DNS server listening on %s", server.udpServer.PacketConn.LocalAddr())
		return nil
	}
}

func (d *Service) Stop() {
	// Serialize Stop and Start so a restart never races an old listener.
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancel == nil {
		return
	}
	d.cancel()
	d.cancel = nil
	select {
	case <-d.done:
	case <-time.After(5 * time.Second):
		logx.Warnf("DNS server shutdown timed out after 5s")
	}
}

func (d *Service) runningLocked() bool {
	if d.cancel == nil {
		return false
	}
	select {
	case <-d.done:
		return false
	default:
		return true
	}
}

func (d *Service) IsRunning() bool {
	return d.BoundPort() != 0
}

// BoundPort returns zero while stopped and the actual UDP port after bind,
// including when an explicit :0 address requests an ephemeral port.
func (d *Service) BoundPort() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.runningLocked() {
		return 0
	}
	return d.server.udpServer.PacketConn.LocalAddr().(*net.UDPAddr).Port
}

func (d *Service) UpstreamStats() []ServerStat {
	if d.upstream == nil {
		return nil
	}
	return d.upstream.ServerStats()
}

func (d *Service) QueryStats() QueryStats {
	d.mu.Lock()
	srv := d.server
	d.mu.Unlock()
	if srv == nil {
		return QueryStats{}
	}
	return srv.Stats()
}

package agent

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/ApostolDmitry/vpner/internal/conf"
	"github.com/ApostolDmitry/vpner/internal/firewall"
	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/proxysvc"
	"github.com/ApostolDmitry/vpner/internal/resolver"
	"github.com/ApostolDmitry/vpner/internal/rpc"
)

const (
	defaultReconcileInterval = 45 * time.Second
	watchdogBaseThreshold    = 2
	watchdogMaxThreshold     = 32
)

type runtime struct {
	cfg conf.FullConfig

	dnsService *resolver.Service
	xraySvc    *proxysvc.Service
	serverImpl *rpc.VpnerServer
	upstream   *resolver.Upstream
	keepalive  *firewall.KeepaliveSweeper
}

// Run reserves the management endpoints before changing router state. A
// second daemon must fail here without disturbing the one already serving.
func Run(ctx context.Context, cfg conf.FullConfig) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	servers, err := buildGRPCServers(cfg.GRPC)
	if err != nil {
		return err
	}
	r, err := newRuntime(cfg)
	if err != nil {
		stopGRPC(servers)
		return err
	}
	defer r.shutdown()
	return r.run(ctx, servers)
}

func (r *runtime) run(ctx context.Context, servers []*grpcInstance) error {
	ctx, cancel := context.WithCancelCause(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancel(nil)
		stopGRPC(servers)
		workers.Wait()
	}()

	if err := context.Cause(ctx); err != nil {
		return err
	}
	r.serverImpl.RestoreMarkRouting("")
	if r.cfg.DNSServer.Running {
		logx.Infof("Auto-starting DNS server")
		if err := r.dnsService.Start(); err != nil {
			return fmt.Errorf("failed to start DNS server: %w", err)
		}
	}
	if err := r.xraySvc.StartAuto(ctx); err != nil && ctx.Err() == nil {
		logx.Errorf("Failed to autostart xray chains: %v", err)
	}
	if err := context.Cause(ctx); err != nil {
		return err
	}
	r.serverImpl.RestoreXrayRouting(true, true, "")

	workers.Go(func() { r.runWatchdog(ctx) })
	if r.keepalive != nil {
		workers.Go(func() { r.runKeepalive(ctx) })
	}
	startGRPC(servers, r.serverImpl, &workers, cancel)
	<-ctx.Done()
	return context.Cause(ctx)
}

type backoff struct {
	misses    int
	threshold int
}

func newBackoff() *backoff {
	return &backoff{threshold: watchdogBaseThreshold}
}

func (b *backoff) reset() {
	b.misses, b.threshold = 0, watchdogBaseThreshold
}

func (b *backoff) due() bool {
	b.misses++
	if b.misses < b.threshold {
		return false
	}
	b.misses = 0
	if b.threshold < watchdogMaxThreshold {
		b.threshold *= 2
	}
	return true
}

func (r *runtime) runWatchdog(ctx context.Context) {
	defer logx.Recover("routing watchdog")
	interval := defaultReconcileInterval
	switch n := r.cfg.Network.ReconcileInterval; {
	case n < 0:
		logx.Infof("routing watchdog disabled by config")
		return
	case n > 0:
		interval = time.Duration(n) * time.Second
	}

	// Keenetic can still be bringing up its interface API or rebuilding the
	// firewall when Entware starts. Check early instead of waiting two full
	// watchdog periods for the first repair.
	warmup := 3
	ticker := time.NewTicker(min(3*time.Second, interval))
	defer ticker.Stop()

	mark, xray := newBackoff(), newBackoff()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			early := warmup > 0
			if early {
				warmup--
				if warmup == 0 {
					ticker.Reset(interval)
				}
			}
			r.serverImpl.RefreshDefaultRoute()
			if r.serverImpl.MarkRoutingHealthy() {
				mark.reset()
			} else if early || mark.due() {
				logx.Warnf("routing watchdog: interface VPN routing incomplete; restoring")
				r.serverImpl.RestoreMarkRouting("")
			}

			if r.serverImpl.RoutingHealthy() {
				xray.reset()
			} else if early || xray.due() {
				logx.Warnf("routing watchdog: managed routing missing from kernel; reconciling")
				r.serverImpl.ReconcileRouting()
			}
		}
	}
}

func (r *runtime) runKeepalive(ctx context.Context) {
	defer logx.Recover("ipset keepalive")
	ticker := time.NewTicker(r.keepalive.Interval())
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !r.keepalive.SweepOnce() {
				return
			}
		}
	}
}

func (r *runtime) shutdown() {
	logx.Infof("Stopping DNS service")
	r.dnsService.Stop()
	r.serverImpl.DisableAllXrayRouting()
	logx.Infof("Stopping all Xray chains")
	r.xraySvc.StopAll()
	r.upstream.Close()
}

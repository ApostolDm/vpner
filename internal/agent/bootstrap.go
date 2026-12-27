package agent

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/ApostolDmitry/vpner/internal/buildinfo"
	"github.com/ApostolDmitry/vpner/internal/conf"
	"github.com/ApostolDmitry/vpner/internal/firewall"
	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/netif"
	"github.com/ApostolDmitry/vpner/internal/proxy"
	"github.com/ApostolDmitry/vpner/internal/proxysvc"
	"github.com/ApostolDmitry/vpner/internal/resolver"
	"github.com/ApostolDmitry/vpner/internal/rpc"
)

func newRuntime(cfg conf.FullConfig) (*runtime, error) {
	ipsetRegistry := firewall.NewIPSetRegistry()

	tproxyEnabled := cfg.Network.EnableTProxy
	if tproxyEnabled {
		if err := firewall.EnsureTProxySupport(cfg.Network.EnableIPv6); err != nil {
			logx.Warnf("TPROXY disabled, falling back to REDIRECT (TCP only: UDP traffic will NOT be proxied): %v", err)
			tproxyEnabled = false
		}
	}

	keepalive := firewall.NewKeepaliveSweeper(ipsetRegistry, firewall.KeepaliveOptions{
		EntryTimeout: cfg.Network.IPSetEntryTimeout,
		Interval:     cfg.Network.IPSetKeepaliveInterval,
		Enabled:      cfg.Network.IPSetKeepalive == nil || *cfg.Network.IPSetKeepalive,
		Debug:        cfg.Network.IPSetDebug,
	})
	if keepalive != nil {
		logx.Infof("ipset keepalive: interval=%s refresh-below=%ds", keepalive.Interval(), keepalive.Threshold())
	}

	xrayMgr, err := proxy.New(tproxyEnabled)
	if err != nil {
		return nil, fmt.Errorf("failed to init xray manager: %w", err)
	}

	iptables := firewall.NewIptablesManager(cfg.Network.EnableIPv6, tproxyEnabled, cfg.Network.IPSetEntryTimeout, cfg.Network.LocalExceptions, cfg.Network.LANInterfaces)

	ifManager := netif.NewInterfaceManager("")
	xraySvc := proxysvc.New(xrayMgr)

	unblockManager := firewall.NewUnblockManager(
		cfg.UnblockRulesPath,
		cfg.Network.EnableIPv6,
		cfg.Network.IPSetDebug,
		cfg.Network.IPSetStaleQueries,
		cfg.Network.IPSetEntryTimeout,
		cfg.Network.ClampDNSTTL,
		ipsetRegistry,
	)
	if err := unblockManager.Init(); err != nil {
		return nil, fmt.Errorf("failed to init unblock manager: %w", err)
	}

	opts := unblockManager.RuntimeOptions()
	opts.KillSwitch = cfg.Network.KillSwitch
	opts.Exclude = cfg.Network.Exclude
	ipRules := firewall.NewIpRuleManager(unblockManager, opts, ipsetRegistry)
	upstream := resolver.NewUpstream(cfg.DoH)
	dnsSvc := resolver.NewService(cfg.DNSServer, ipRules, upstream)

	srv := rpc.NewVpnerServer(rpc.Dependencies{
		DNS:        dnsSvc,
		Upstream:   upstream,
		IPRules:    ipRules,
		Unblock:    unblockManager,
		Interfaces: ifManager,
		Xray:       xraySvc,
		Iptables:   iptables,
		Info: rpc.StatusInfo{
			Version:       buildinfo.String(),
			StartedAt:     time.Now(),
			DNSPort:       cfg.DNSServer.Port,
			TProxyEnabled: tproxyEnabled,
		},
		IPSetCounts:      firewall.ManagedIpsetCounts,
		DefaultRouteFile: filepath.Join(filepath.Dir(cfg.UnblockRulesPath), rpc.DefaultRouteFileName),
	})
	iptables.SetDefaultRouteObserver(ipRules.SetDefaultRoute)
	if err := srv.LoadDefaultRoute(); err != nil {
		upstream.Close()
		return nil, err
	}
	groups := unblockManager.Groups()
	if err := iptables.ConfigurePolicy(opts.KillSwitch, len(opts.Exclude) != 0, groups); err != nil {
		upstream.Close()
		return nil, fmt.Errorf("configure LAN policy: %w", err)
	}
	if err := ipRules.ReconcileDNS(groups); err != nil {
		upstream.Close()
		return nil, fmt.Errorf("reconcile DNS routes: %w", err)
	}
	unblockManager.SetGroupObserver(iptables.SetProtectedGroups)
	if opts.KillSwitch {
		logx.Infof("Kill switch enabled for LAN interfaces %v", cfg.Network.LANInterfaces)
	}
	iptables.CleanupStaleState()

	return &runtime{
		cfg:        cfg,
		dnsService: dnsSvc,
		xraySvc:    xraySvc,
		serverImpl: srv,
		upstream:   upstream,
		keepalive:  keepalive,
	}, nil
}

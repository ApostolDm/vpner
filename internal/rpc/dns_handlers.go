package rpc

import (
	"context"
	"fmt"
	"strings"
	"sync"

	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/matcher"
)

func (s *VpnerServer) DnsManage(ctx context.Context, req *grpcpb.ManageRequest) (*grpcpb.GenericResponse, error) {
	switch req.Act {
	case grpcpb.ManageAction_START:
		if err := s.dns.Start(); err != nil {
			return errorGeneric(fmt.Sprintf("Failed to start DNS server: %v", err)), nil
		}
		return successGeneric("DNS server started successfully"), nil
	case grpcpb.ManageAction_STOP:
		s.dns.Stop()
		return successGeneric("DNS server stopped successfully"), nil
	case grpcpb.ManageAction_STATUS:
		status := "DOWN"
		if s.dns.IsRunning() {
			status = "RUNNING"
		}
		return successGeneric(fmt.Sprintf("DNS server status: %s", status)), nil
	case grpcpb.ManageAction_RESTART:
		s.dns.Stop()
		if err := s.dns.Start(); err != nil {
			return errorGeneric(fmt.Sprintf("Failed to restart DNS server: %v", err)), nil
		}
		return successGeneric("DNS server restarted successfully"), nil
	default:
		return errorGeneric("Unknown DNS management action"), nil
	}
}

type syncReport struct {
	staticEntries   int
	domainsTotal    int
	domainsResolved int
	ipsAdded        int
	failures        int
	errors          []string
	omitted         int
}

const (
	syncResolveWorkers = 8
	maxSyncErrors      = 5
)

func (r *syncReport) addError(format string, args ...any) {
	if len(r.errors) == maxSyncErrors {
		r.omitted++
		return
	}
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

func (s *VpnerServer) SyncRules(ctx context.Context, _ *grpcpb.Empty) (*grpcpb.GenericResponse, error) {
	report := s.resyncRules(ctx)
	msg := fmt.Sprintf(
		"Synced %d static entries; resolved %d/%d domains, added %d IPs",
		report.staticEntries, report.domainsResolved, report.domainsTotal, report.ipsAdded,
	)
	if report.failures > 0 {
		msg += fmt.Sprintf(" (%d failures)", report.failures)
	}
	if len(report.errors) > 0 {
		msg += ": " + strings.Join(report.errors, "; ")
		if report.omitted > 0 {
			msg += fmt.Sprintf("; and %d more", report.omitted)
		}
	}
	return successGeneric(msg), nil
}

func (s *VpnerServer) resyncRules(ctx context.Context) syncReport {
	n, err := s.unblock.ResyncStaticEntries()
	rep := syncReport{staticEntries: n}
	if err != nil {
		rep.addError("static entries: %v", err)
	}

	hosts := s.resolvableHosts()
	rep.domainsTotal = len(hosts)
	if len(hosts) == 0 {
		return rep
	}

	// Workers claim the next host directly. There is no separate sender
	// to strand on cancellation or when a worker unexpectedly exits.
	var wg sync.WaitGroup
	var mu sync.Mutex
	ipv6 := s.iptables.IPv6Enabled()
	for range min(syncResolveWorkers, len(hosts)) {
		wg.Go(func() {
			defer logx.Recover("resync worker")
			for ctx.Err() == nil {
				mu.Lock()
				if len(hosts) == 0 {
					mu.Unlock()
					return
				}
				host := hosts[0]
				hosts = hosts[1:]
				mu.Unlock()

				ips, err := s.upstream.Resolve(ctx, host, ipv6)
				if err == nil && len(ips) > 0 {
					if addErr := s.ipRules.ResyncAnswers(host, ips); addErr != nil {
						err = fmt.Errorf("add: %w", addErr)
					}
				}
				mu.Lock()
				if err != nil {
					rep.failures++
					rep.addError("%s: %v", host, err)
				} else if len(ips) > 0 {
					rep.domainsResolved++
					rep.ipsAdded += len(ips)
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		rep.addError("sync interrupted: %v", err)
	}
	return rep
}

func (s *VpnerServer) resolvableHosts() []string {
	seen := make(map[string]struct{})
	var hosts []string
	for _, group := range s.unblock.Groups() {
		for _, pattern := range group.Rules {
			host := resolvableHost(pattern)
			if host == "" || !s.dns.CanPreload(host) {
				continue
			}
			if _, ok := seen[host]; ok {
				continue
			}
			seen[host] = struct{}{}
			hosts = append(hosts, host)
		}
	}
	return hosts
}

func resolvableHost(pattern string) string {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" || matcher.Network(pattern).IsValid() {
		return ""
	}
	if !strings.Contains(pattern, "*") {
		return pattern
	}
	if strings.HasPrefix(pattern, "*.") && strings.Count(pattern, "*") == 1 {
		if host := strings.TrimPrefix(pattern, "*."); host != "" {
			return host
		}
	}
	return ""
}

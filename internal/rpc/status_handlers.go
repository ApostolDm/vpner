package rpc

import (
	"context"
	"runtime"
	"runtime/debug"
	"sort"
	"time"

	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
	"github.com/ApostolDmitry/vpner/internal/logx"
)

func (s *VpnerServer) Status(_ context.Context, _ *grpcpb.Empty) (*grpcpb.StatusResponse, error) {
	port := s.dns.BoundPort()
	resp := &grpcpb.StatusResponse{
		Version:       s.info.Version,
		UptimeSeconds: int64(time.Since(s.info.StartedAt).Seconds()),
		DnsRunning:    port != 0,
		DnsPort:       int32(port),
		TproxyEnabled: s.info.TProxyEnabled,
	}
	if !resp.DnsRunning {
		resp.DnsPort = int32(s.info.DNSPort)
	}

	runtimes := s.xrayService.Runtimes()
	infos, err := s.xrayService.ListInfo()
	if err != nil {
		logx.Warnf("list Xray configs for status: %v", err)
	}
	for name, info := range infos {
		rt := runtimes[name]
		resp.Chains = append(resp.Chains, &grpcpb.ChainStatus{
			Name:          name,
			Type:          info.Type,
			Host:          info.Host,
			Port:          int32(info.Port),
			InboundPort:   int32(info.InboundPort),
			AutoRun:       info.AutoRun,
			Running:       rt.Running,
			Restarts:      int32(rt.Restarts),
			UptimeSeconds: int64(rt.Uptime.Seconds()),
			LastExit:      rt.LastExit,
		})
	}

	for name, rt := range runtimes {
		if _, ok := infos[name]; ok {
			continue
		}
		resp.Chains = append(resp.Chains, &grpcpb.ChainStatus{
			Name:          name,
			Running:       rt.Running,
			Restarts:      int32(rt.Restarts),
			UptimeSeconds: int64(rt.Uptime.Seconds()),
			LastExit:      rt.LastExit,
		})
	}

	sort.Slice(resp.Chains, func(i, j int) bool { return resp.Chains[i].Name < resp.Chains[j].Name })
	for _, g := range s.unblock.GroupCounts() {
		resp.UnblockRuleCount += int32(g.Count)
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	resp.RuntimeStats = &grpcpb.RuntimeStats{
		HeapAllocBytes:   ms.HeapAlloc,
		HeapSysBytes:     ms.HeapSys,
		SysBytes:         ms.Sys,
		Goroutines:       int32(runtime.NumGoroutine()),
		NumGc:            ms.NumGC,
		MemoryLimitBytes: debug.SetMemoryLimit(-1),
	}

	for _, st := range s.dns.UpstreamStats() {
		resp.DohServers = append(resp.DohServers, &grpcpb.DohServerStatus{
			Server:        st.Server,
			Successes:     st.Successes,
			Failures:      st.Failures,
			LastLatencyMs: st.LastLatency.Milliseconds(),
		})
	}

	qs := s.dns.QueryStats()
	resp.QueryStats = &grpcpb.QueryStats{
		Total:     qs.Total,
		CacheHits: qs.CacheHits,
		Custom:    qs.Custom,
		Doh:       qs.DoH,
		Servfail:  qs.Servfail,
		Nxdomain:  qs.NXDomain,
	}

	for _, ev := range logx.Recent() {
		resp.RecentEvents = append(resp.RecentEvents, &grpcpb.LogEvent{
			UnixMs:  ev.UnixMs,
			Level:   ev.Level,
			Message: ev.Message,
		})
	}

	if s.ipsetCounts != nil {
		resp.IpsetEntriesV4, resp.IpsetEntriesV6 = s.ipsetCounts()
	}
	resp.DefaultRoute = s.defaultRouteStatus(runtimes)

	return resp, nil
}

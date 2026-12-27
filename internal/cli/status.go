package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
)

func (a *app) statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show a daemon-wide status overview",
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withClient(func(ctx context.Context, c grpcpb.VpnerManagerClient) error {
				resp, err := c.Status(ctx, &grpcpb.Empty{})
				if err != nil {
					return err
				}
				printStatus(resp)
				return nil
			})
		},
	}
}

func printStatus(s *grpcpb.StatusResponse) {
	dns := "stopped"
	if s.DnsRunning {
		dns = fmt.Sprintf("running :%d", s.DnsPort)
	}
	mode := "REDIRECT (tcp-only)"
	if s.TproxyEnabled {
		mode = "TPROXY"
	}
	fmt.Printf("vpnerd %s  (up %s)\n", s.Version, humanSeconds(s.UptimeSeconds))
	fmt.Printf("DNS: %s   mode: %s   unblock rules: %d\n", dns, mode, s.UnblockRuleCount)
	fmt.Println(formatDefaultRoute(s.DefaultRoute))
	if s.IpsetEntriesV4 > 0 || s.IpsetEntriesV6 > 0 {
		fmt.Printf("ipset entries: %d v4, %d v6\n", s.IpsetEntriesV4, s.IpsetEntriesV6)
	}
	if rs := s.RuntimeStats; rs != nil {
		limit := "off"
		if rs.MemoryLimitBytes > 0 && rs.MemoryLimitBytes < 1<<62 {
			limit = humanBytes(uint64(rs.MemoryLimitBytes))
		}
		fmt.Printf("memory: heap %s (reserved %s), rss-ish %s, limit %s, goroutines %d, GC runs %d\n",
			humanBytes(rs.HeapAllocBytes), humanBytes(rs.HeapSysBytes), humanBytes(rs.SysBytes), limit, rs.Goroutines, rs.NumGc)
	}
	if q := s.QueryStats; q != nil && q.Total > 0 {
		fmt.Printf("DNS queries: %d total  (cache %d, DoH %d, custom %d, NXDOMAIN %d, servfail %d)\n",
			q.Total, q.CacheHits, q.Doh, q.Custom, q.Nxdomain, q.Servfail)
	}

	if len(s.Chains) > 0 {
		var rows [][]string
		for _, ch := range s.Chains {
			state := "down"
			if ch.Running {
				state = "up"
			}
			rows = append(rows, []string{
				ch.Name, ch.Type, ch.Host,
				fmt.Sprintf("%d", ch.Port), fmt.Sprintf("%d", ch.InboundPort),
				yesNo(ch.AutoRun), state,
				fmt.Sprintf("%d", ch.Restarts), humanSeconds(ch.UptimeSeconds),
			})
		}
		fmt.Println()
		printTable([]string{"Chain", "Type", "Host", "Port", "In", "AutoRun", "State", "Restarts", "Uptime"}, rows)
	}

	if len(s.DohServers) > 0 {
		var rows [][]string
		for _, d := range s.DohServers {
			lat := "-"
			if d.LastLatencyMs > 0 {
				lat = fmt.Sprintf("%dms", d.LastLatencyMs)
			}
			rows = append(rows, []string{d.Server, fmt.Sprintf("%d", d.Successes), fmt.Sprintf("%d", d.Failures), lat})
		}
		fmt.Println()
		printTable([]string{"DoH server", "OK", "Fail", "Latency"}, rows)
	}

	if len(s.RecentEvents) > 0 {
		fmt.Println("\nRecent events:")
		for _, ev := range s.RecentEvents {
			ts := time.UnixMilli(ev.UnixMs).Format("15:04:05")
			fmt.Printf("  %s [%s] %s\n", ts, ev.Level, ev.Message)
		}
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func humanSeconds(sec int64) string {
	if sec <= 0 {
		return "0s"
	}
	d := time.Duration(sec) * time.Second
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%dd%dh", int(d.Hours())/24, int(d.Hours())%24)
	}
}

package hookcli

import (
	"flag"
	"fmt"
	"log"
	"time"

	"github.com/ApostolDmitry/vpner/internal/buildinfo"
	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
	"github.com/ApostolDmitry/vpner/internal/hookscope"
	"github.com/ApostolDmitry/vpner/internal/rpcclient"
)

func Execute() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	var (
		cfgPath  string
		addr     string
		unixPath string
		password string
		family   string
		table    string
		iface    string
		sysname  string
		event    string
		timeout  time.Duration
	)

	flag.StringVar(&cfgPath, "config", "", "path to CLI config (default ~/.vpner.cnf)")
	flag.StringVar(&addr, "addr", "", "vpnerd TCP address")
	flag.StringVar(&unixPath, "unix", "", "vpnerd unix socket")
	flag.StringVar(&password, "password", "", "password for vpnerd")
	flag.StringVar(&family, "family", "", "iptables family to restore (v4/v6)")
	flag.StringVar(&table, "table", "", "iptables table that was flushed (nat/mangle/filter)")
	flag.StringVar(&iface, "iface", "", "NDM interface id for an interface state event (e.g. OpenVPN0)")
	flag.StringVar(&sysname, "sysname", "", "kernel netdev for the interface event (e.g. ovpn_br0)")
	flag.StringVar(&event, "event", "", "interface state: up or down")
	flag.DurationVar(&timeout, "timeout", 5*time.Second, "RPC timeout")
	var showVersion bool
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Println("vpnerhookcli", buildinfo.String())
		return nil
	}

	family, err := hookscope.NormalizeFamily(family)
	if err != nil {
		return fmt.Errorf("invalid family: %v", err)
	}

	table, err = hookscope.NormalizeTable(table)
	if err != nil {
		return fmt.Errorf("invalid table: %v", err)
	}

	opts, err := rpcclient.ResolveOptions(rpcclient.Options{
		ConfigPath: cfgPath,
		Addr:       addr,
		Unix:       unixPath,
		Password:   password,
		Timeout:    timeout.String(),
	})
	if err != nil {
		return fmt.Errorf("resolve options: %v", err)
	}

	rt, err := rpcclient.NewRuntime(opts)
	if err != nil {
		return fmt.Errorf("dial vpnerd: %v", err)
	}
	defer rt.Close()

	ctx, cancel := rt.Context(opts.Timeout)
	defer cancel()
	ctx = hookscope.AppendOutgoingContext(ctx, hookscope.Scope{
		Family:     family,
		Table:      table,
		Interface:  iface,
		SystemName: sysname,
		Event:      hookscope.NormalizeEvent(event),
	})

	resp, err := rt.Client().HookRestore(ctx, &grpcpb.Empty{})
	if err != nil {
		return fmt.Errorf("hook restore failed: %v", err)
	}

	if success := resp.GetSuccess(); success != nil {
		fmt.Println(success.Message)
		return nil
	}
	if failure := resp.GetError(); failure != nil {
		return fmt.Errorf("hook restore error: %s", failure.Message)
	}
	return fmt.Errorf("empty hook restore response")
}

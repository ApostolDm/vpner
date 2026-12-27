package cli

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ApostolDmitry/vpner/internal/buildinfo"
	"github.com/ApostolDmitry/vpner/internal/rpcclient"
	"github.com/spf13/cobra"
)

// Each invocation owns its flags and connection. Help, version and update
// never need to open a connection to the daemon.
type app struct {
	rt           *rpcclient.Runtime
	timeout      time.Duration
	defaultChain string
}

func Execute() {
	if err := run(os.Args[1:]); err != nil {
		os.Exit(1)
	}
}

func run(args []string) error {
	var a app
	root := a.rootCmd()
	root.SetArgs(args)
	err := root.Execute()
	if a.rt != nil {
		a.rt.Close()
	}
	return err
}

func (a *app) rootCmd() *cobra.Command {
	var flags rpcclient.Options
	root := &cobra.Command{
		Use:          "vpnerctl",
		Short:        "CLI for managing vpnerd",
		Version:      buildinfo.String(),
		SilenceUsage: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			// A missing shell variable must not redirect a mutation to the
			// default router instead of the explicitly selected one.
			for _, name := range []string{"addr", "unix", "ssh"} {
				if f := cmd.Flags().Lookup(name); f != nil && f.Changed && strings.TrimSpace(f.Value.String()) == "" {
					return fmt.Errorf("--%s cannot be empty", name)
				}
			}
			opts, err := rpcclient.ResolveOptions(flags)
			if err != nil {
				return err
			}
			a.timeout, a.defaultChain = opts.Timeout, opts.DefaultChain
			a.rt, err = rpcclient.NewRuntime(opts)
			return err
		},
	}

	f := root.PersistentFlags()
	f.StringVar(&flags.SSH, "ssh", "", "SSH host for the router's local vpner socket")
	f.StringVarP(&flags.ConfigPath, "config", "c", "", "path to CLI config (default ~/.vpner.cnf)")
	f.StringVar(&flags.Addr, "addr", "", "vpnerd TCP address")
	f.StringVar(&flags.Unix, "unix", "", "vpnerd unix socket")
	f.StringVarP(&flags.Password, "password", "p", "", "password for vpnerd")
	f.StringVar(&flags.Timeout, "timeout", "", "RPC timeout (e.g. 30s or 10 for seconds)")
	f.StringVar(&flags.DefaultChain, "default-chain", "", "default chain for commands that require --chain")

	root.AddCommand(a.statusCmd(), updateCmd(), a.syncCmd(), a.routeCmd(), a.dnsCmd(), a.unblockCmd(), a.interfaceCmd(), a.xrayCmd())
	return root
}

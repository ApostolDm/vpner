package cli

import (
	"context"

	"github.com/spf13/cobra"

	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
)

func (a *app) dnsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dns",
		Short: "Manage embedded DNS resolver",
	}
	cmd.AddCommand(
		a.newDNSManageCmd("start", grpcpb.ManageAction_START),
		a.newDNSManageCmd("stop", grpcpb.ManageAction_STOP),
		a.newDNSManageCmd("status", grpcpb.ManageAction_STATUS),
		a.newDNSManageCmd("restart", grpcpb.ManageAction_RESTART),
	)
	return cmd
}

func (a *app) newDNSManageCmd(name string, action grpcpb.ManageAction) *cobra.Command {
	return &cobra.Command{
		Use:   name,
		Short: name + " DNS server",
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withClient(func(ctx context.Context, c grpcpb.VpnerManagerClient) error {
				return printGenericResponse(c.DnsManage(ctx, &grpcpb.ManageRequest{Act: action}))
			})
		},
	}
}

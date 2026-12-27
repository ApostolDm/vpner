package cli

import (
	"context"

	"github.com/spf13/cobra"

	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
)

func (a *app) interfaceCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "interface",
		Short: "Work with VPN interfaces",
	}
	cmd.AddCommand(
		a.interfaceListCmd(),
		a.interfaceScanCmd(),
		a.interfaceAddCmd(),
		a.interfaceDelCmd(),
	)
	return cmd
}

func (a *app) interfaceListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List tracked interfaces with live status",
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withClient(func(ctx context.Context, c grpcpb.VpnerManagerClient) error {
				resp, err := c.InterfaceList(ctx, &grpcpb.Empty{})
				if err != nil {
					return err
				}
				rows := make([][]string, 0, len(resp.Interfaces))
				for _, iface := range resp.Interfaces {
					rows = append(rows, []string{iface.Id, iface.Type, iface.Description, iface.Status.String()})
				}
				printTable([]string{"ID", "Type", "Description", "Status"}, rows)
				return nil
			})
		},
	}
}

func (a *app) interfaceScanCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "scan",
		Short: "Scan router interfaces",
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withClient(func(ctx context.Context, c grpcpb.VpnerManagerClient) error {
				resp, err := c.InterfaceScan(ctx, &grpcpb.Empty{})
				if err != nil {
					return err
				}
				rows := make([][]string, 0, len(resp.Interfaces))
				for _, iface := range resp.Interfaces {
					rows = append(rows, []string{iface.Id, iface.Type, iface.Description, iface.Status.String(), yesNo(iface.Added)})
				}
				printTable([]string{"ID", "Type", "Description", "Status", "Tracked"}, rows)
				return nil
			})
		},
	}
}

func (a *app) interfaceAddCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "add <id>",
		Short: "Add interface to vpner",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]
			return a.withClient(func(ctx context.Context, c grpcpb.VpnerManagerClient) error {
				return printGenericResponse(c.InterfaceAdd(ctx, &grpcpb.InterfaceActionRequest{Id: id}))
			})
		},
	}
}

func (a *app) interfaceDelCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "del <id>",
		Short: "Delete interface from vpner",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]
			return a.withClient(func(ctx context.Context, c grpcpb.VpnerManagerClient) error {
				return printGenericResponse(c.InterfaceDel(ctx, &grpcpb.InterfaceActionRequest{Id: id}))
			})
		},
	}
}

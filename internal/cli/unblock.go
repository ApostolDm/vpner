package cli

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
)

func (a *app) unblockCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "unblock",
		Short: "Manage unblock rules",
	}
	cmd.AddCommand(
		a.unblockListCmd(),
		a.unblockAddCmd(),
		a.unblockDelCmd(),
		a.unblockFileCmd(true),
		a.unblockFileCmd(false),
	)
	return cmd
}

func (a *app) unblockListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Show unblock rules",
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withClient(func(ctx context.Context, c grpcpb.VpnerManagerClient) error {
				resp, err := c.UnblockList(ctx, &grpcpb.Empty{})
				if err != nil {
					return err
				}
				var rows [][]string
				for _, rule := range resp.Rules {
					for _, pattern := range rule.Rules {
						rows = append(rows, []string{rule.TypeName, rule.ChainName, pattern})
					}
				}
				printTable([]string{"VPN Type", "Chain", "Pattern"}, rows)
				return nil
			})
		},
	}
}

func (a *app) unblockAddCmd() *cobra.Command {
	var chain string
	cmd := &cobra.Command{
		Use:   "add <pattern>",
		Short: "Add unblock pattern (domain, IP or subnet)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := a.resolveChainOrPrompt(chain)
			if err != nil {
				return err
			}
			pattern := args[0]
			return a.withClient(func(ctx context.Context, c grpcpb.VpnerManagerClient) error {
				return printGenericResponse(c.UnblockAdd(ctx, &grpcpb.UnblockAddRequest{
					Domain:    pattern,
					ChainName: target,
				}))
			})
		},
	}
	cmd.Flags().StringVar(&chain, "chain", "", "chain name (VPN interface)")
	return cmd
}

func (a *app) unblockDelCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "del <pattern>",
		Short: "Delete unblock pattern (domain, IP or subnet)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pattern := args[0]
			return a.withClient(func(ctx context.Context, c grpcpb.VpnerManagerClient) error {
				return printGenericResponse(c.UnblockDel(ctx, &grpcpb.UnblockDelRequest{Domain: pattern}))
			})
		},
	}
}

func (a *app) unblockFileCmd(add bool) *cobra.Command {
	var chain, file string
	var force bool
	use, short, verb := "delete-file", "Delete unblock patterns listed in a file", "Deleted"
	if add {
		use, short, verb = "import-file", "Import unblock patterns from a file", "Imported"
	}
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			target := ""
			if add {
				var err error
				target, err = a.resolveChainOrPrompt(chain)
				if err != nil {
					return err
				}
			}
			patterns, err := readPatternsFromFile(file)
			if err != nil {
				return err
			}
			failed := 0
			for _, pattern := range patterns {
				err := a.withClient(func(ctx context.Context, c grpcpb.VpnerManagerClient) error {
					if add {
						return checkGenericResponse(c.UnblockAdd(ctx, &grpcpb.UnblockAddRequest{Domain: pattern, ChainName: target}))
					}
					return checkGenericResponse(c.UnblockDel(ctx, &grpcpb.UnblockDelRequest{Domain: pattern}))
				})
				if err == nil {
					continue
				}
				if !force {
					return fmt.Errorf("%s: %w", pattern, err)
				}
				fmt.Printf("ERROR %s: %v\n", pattern, err)
				failed++
			}
			fmt.Printf("%s %d patterns from %s", verb, len(patterns)-failed, file)
			if failed > 0 {
				fmt.Printf(" (%d errors ignored)", failed)
			}
			fmt.Println()
			return nil
		},
	}
	if add {
		cmd.Flags().StringVar(&chain, "chain", "", "chain name (VPN interface)")
	}
	cmd.Flags().StringVar(&file, "file", "", "path to file with patterns")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "ignore errors and continue")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func readPatternsFromFile(path string) ([]string, error) {
	if path == "" {
		return nil, fmt.Errorf("--file is required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1024), 1024*1024)
	var result []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		result = append(result, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("no patterns found in %s", path)
	}
	return result, nil
}

package cli

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
)

func noDial(*cobra.Command, []string) error { return nil }

func (a *app) withClient(fn func(ctx context.Context, c grpcpb.VpnerManagerClient) error) error {
	if a.rt == nil {
		return fmt.Errorf("client is not initialized")
	}
	ctx, cancel := a.rt.Context(a.timeout)
	defer cancel()
	return fn(ctx, a.rt.Client())
}

func (a *app) resolveChainOrPrompt(chain string) (string, error) {
	chain = strings.TrimSpace(chain)
	if chain != "" {
		return chain, nil
	}
	if a.defaultChain != "" {
		return a.defaultChain, nil
	}
	if !isTerminal() {
		return "", fmt.Errorf("--chain is required")
	}
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Print("Enter chain: ")
		value, err := reader.ReadString('\n')
		if err != nil && value == "" {
			return "", fmt.Errorf("--chain is required")
		}
		value = strings.TrimSpace(value)
		if value != "" {
			return value, nil
		}
	}
}

func isTerminal() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func printGenericResponse(resp *grpcpb.GenericResponse, err error) error {
	if err := checkGenericResponse(resp, err); err != nil {
		return err
	}
	fmt.Println(resp.GetSuccess().Message)
	return nil
}

func checkGenericResponse(resp *grpcpb.GenericResponse, err error) error {
	if err != nil {
		return err
	}
	if failure := resp.GetError(); failure != nil {
		return fmt.Errorf("%s", failure.Message)
	}
	if resp.GetSuccess() == nil {
		return fmt.Errorf("unknown response type")
	}
	return nil
}

func printTable(headers []string, rows [][]string) {
	if len(rows) == 0 {
		fmt.Println("No data")
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, strings.Join(headers, "\t"))
	for _, row := range rows {
		fmt.Fprintln(w, strings.Join(row, "\t"))
	}
	w.Flush()
}

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

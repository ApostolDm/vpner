//go:build withcli

package main

import "github.com/ApostolDmitry/vpner/internal/cli"

func init() {
	runCLI = cli.Execute
}

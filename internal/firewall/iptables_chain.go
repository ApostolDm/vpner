package firewall

import (
	"bufio"
	"bytes"
	"fmt"
	"hash/adler32"
	"io"
	"os/exec"
	"strings"
)

func preroutingJumpSpec(chain, iface string) string {
	return fmt.Sprintf("-A %s -i %s -j %s", chainPrerouting, iface, chain)
}

// A hook may already have invalidated the application state without
// removing every jump. Use the live counts even when stopping mid-restore.
func removeManagedChain(f ipFamily, table, chain string, ifaces []string) {
	counts, err := chainRuleCounts(f, table, chainPrerouting)
	for _, iface := range ifaces {
		n := counts[preroutingJumpSpec(chain, iface)]
		if err != nil {
			// Best effort when iptables-save itself isn't available.
			n = 1
		}
		for range n {
			tryRun(f.iptablesCmd, "-t", table, "-D", chainPrerouting, "-i", iface, "-j", chain)
		}
	}
	tryRun(f.iptablesCmd, "-t", table, "-F", chain)
	tryRun(f.iptablesCmd, "-t", table, "-X", chain)
}

// A concurrent firmware reload can leave either missing or duplicated jumps.
func ensureJump(b *iptablesBatch, counts map[string]int, chain, iface string) {
	jump := preroutingJumpSpec(chain, iface)
	if counts[jump] == 0 {
		b.Add(jump)
	}
	for n := counts[jump]; n > 1; n-- {
		b.Add("-D" + jump[2:])
	}
	counts[jump] = 1
}

func checksumIPSetName(ipsetName string) uint32 {
	return adler32.Checksum([]byte(ipsetName))
}

func buildChainName(ipsetName string) string {
	return fmt.Sprintf("VPN_%08x", checksumIPSetName(ipsetName))
}

func chainRuleCounts(f ipFamily, table, chain string) (map[string]int, error) {
	out, err := exec.Command(f.iptablesSaveCmd, "-t", table).Output()
	if err != nil {
		return nil, fmt.Errorf("read %s %s: %w", table, chain, err)
	}
	return parseChainRules(bytes.NewReader(out), chain)
}

func parseChainRules(r io.Reader, chain string) (map[string]int, error) {
	result := make(map[string]int)
	scanner := bufio.NewScanner(r)
	prefix := "-A " + chain
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == prefix || strings.HasPrefix(line, prefix+" ") {
			result[line]++
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

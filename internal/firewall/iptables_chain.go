package firewall

import (
	"bufio"
	"fmt"
	"hash/adler32"
	"io"
	"os/exec"
	"strings"
)

func preroutingJumpSpec(chain, iface string) string {
	return fmt.Sprintf("-A %s -i %s -j %s", chainPrerouting, iface, chain)
}

func newJumpRule(iptablesCmd, table, chain, iface string) jumpRule {
	return jumpRule{
		Cmd:  iptablesCmd,
		Args: []string{"-t", table, "-A", chainPrerouting, "-i", iface, "-j", chain},
	}
}

func addJumpRuleIfMissing(b *iptablesBatch, existing map[string]bool, chainName, iface string) {
	jump := preroutingJumpSpec(chainName, iface)
	if !existing[jump] {
		b.Add(jump)
	}
}

func checksumIPSetName(ipsetName string) uint32 {
	return adler32.Checksum([]byte(ipsetName))
}

func buildChainName(ipsetName string) string {
	return fmt.Sprintf("VPN_%08x", checksumIPSetName(ipsetName))
}

func appendJumpRule(rules []jumpRule, rule jumpRule) []jumpRule {
	for _, existing := range rules {
		if existing.Cmd == rule.Cmd && strings.Join(existing.Args, " ") == strings.Join(rule.Args, " ") {
			return rules
		}
	}
	return append(rules, rule)
}

func listPreroutingRules(iptablesCmd, table string) map[string]bool {
	return listChainRules(iptablesCmd, table, chainPrerouting)
}

func listChainRules(iptablesCmd, table, chain string) map[string]bool {
	counts := chainRuleCounts(iptablesCmd, table, chain)
	if counts == nil {
		return nil
	}
	result := make(map[string]bool, len(counts))
	for rule := range counts {
		result[rule] = true
	}
	return result
}

func chainRuleCounts(iptablesCmd, table, chain string) map[string]int {
	out, err := exec.Command(iptablesSaveCmd(iptablesCmd), "-t", table).Output()
	if err != nil {
		return nil
	}
	return parseChainRules(strings.NewReader(string(out)), chain)
}

func parseChainRules(r io.Reader, chain string) map[string]int {
	result := make(map[string]int)
	scanner := bufio.NewScanner(r)
	prefix := "-A " + chain
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == prefix || strings.HasPrefix(line, prefix+" ") {
			result[line]++
		}
	}
	return result
}

func iptablesSaveCmd(iptablesCmd string) string {
	if iptablesCmd == "ip6tables" {
		return "ip6tables-save"
	}
	return "iptables-save"
}

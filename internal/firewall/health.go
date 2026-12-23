package firewall

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"

	"github.com/ApostolDmitry/vpner/internal/vpnkind"
)

func (i *IptablesManager) RoutingIntact() bool {
	type probe struct {
		iptablesCmd, table, chain, ipsetName string
		markIfaces                           []string
	}

	var probes []probe
	type defaultProbe struct {
		f     ipFamily
		table string
	}
	var defaults []defaultProbe
	var tproxyFamilies []ipFamily
	i.mu.Lock()
	names := i.guard.sets
	for _, fam := range i.defaultFamilies() {
		if spec, ok, _ := i.defaultSpecLocked(fam.f, fam.routing); ok {
			defaults = append(defaults, defaultProbe{fam.f, spec.table})
		}
	}
	for _, fam := range []struct {
		f       ipFamily
		routing map[string]vpnRoutingInfo
	}{
		{familyV4, i.routingV4},
		{familyV6, i.routingV6},
	} {
		for ipsetName, info := range fam.routing {
			p := probe{iptablesCmd: fam.f.iptablesCmd, table: info.Table, chain: info.ChainName, ipsetName: ipsetName}
			if info.VPNType != vpnkind.Xray {
				p.markIfaces = info.Ifaces
			}
			probes = append(probes, p)
		}
		if i.tproxyEnabled {
			for _, info := range fam.routing {
				if info.VPNType == vpnkind.Xray {
					tproxyFamilies = append(tproxyFamilies, fam.f)
					break
				}
			}
		}
	}
	i.mu.Unlock()

	if len(names) != 0 && !i.domainListsIntact(names) {
		return false
	}
	snapshots := make(map[string]string)
	for _, p := range probes {
		if !IPSetExists(p.ipsetName) {
			return false
		}
		if p.markIfaces == nil {
			if !chainExists(p.iptablesCmd, p.table, p.chain) {
				return false
			}
			continue
		}
		snapshot, ok := snapshots[p.iptablesCmd]
		if !ok {
			var err error
			snapshot, err = markSnapshot(p.iptablesCmd)
			if err != nil {
				return false
			}
			snapshots[p.iptablesCmd] = snapshot
		}
		if !markChainIntact(snapshot, p.chain, p.ipsetName, p.markIfaces, p.iptablesCmd == familyV6.iptablesCmd) {
			return false
		}
	}
	for _, d := range defaults {
		if !i.defaultIntact(d.f, d.table) {
			return false
		}
	}
	for _, f := range tproxyFamilies {
		if !tproxyLocalRoutingIntact(f) {
			return false
		}
	}
	return true
}

func chainExists(iptablesCmd, table, chain string) bool {
	return exec.Command(iptablesCmd, "-t", table, "-n", "-L", chain).Run() == nil
}

func routeTablePopulated(f ipFamily, tableID int) bool {
	args := append(f.ipFlags, "route", "show", "table", fmt.Sprintf("%d", tableID))
	out, err := exec.Command("ip", args...).Output()
	if err != nil {
		return false
	}
	return len(bytes.TrimSpace(out)) > 0
}

func markSnapshot(cmd string) (string, error) {
	data, err := exec.Command(iptablesSaveCmd(cmd), "-t", tableMangle).Output()
	return string(data), err
}

// A chain can still exist after the firmware has flushed its contents or
// removed a single LAN jump. Both cases require a fresh ruleset.
func markChainIntact(snapshot, chain, set string, ifaces []string, v6 bool) bool {
	for _, iface := range ifaces {
		jump := preroutingJumpSpec(chain, iface) + "\n"
		if strings.Count(snapshot, jump) != 1 {
			return false
		}
		for _, match := range destinationMatches(set, v6) {
			rule := "-A " + chain + " -i " + iface + " " + match + " -j MARK "
			if strings.Count(snapshot, rule) != 1 {
				return false
			}
		}
	}
	return len(ifaces) > 0
}

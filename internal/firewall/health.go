package firewall

import (
	"bytes"
	"fmt"
	"maps"
	"os/exec"
	"strconv"
	"strings"

	"github.com/ApostolDmitry/vpner/internal/vpnkind"
)

func (i *IptablesManager) RoutingIntact() bool {
	// Take immutable routing snapshots. Evaluating a fresh default spec here
	// used to repeat the watchdog's interface discovery and kernel probes.
	type familyProbe struct {
		f            ipFamily
		routing      map[string]vpnRoutingInfo
		defaultTable string
		target       routeProbe
	}
	var probes []familyProbe
	i.mu.Lock()
	names := i.guard.sets
	for _, fam := range i.defaultFamilies() {
		p := familyProbe{f: fam.f, routing: maps.Clone(fam.routing)}
		if fam.applied.key != "" {
			p.defaultTable = fam.applied.table
			p.target = markProbe
			if i.defaultTarget != nil && i.defaultTarget.kind == vpnkind.Xray {
				name := familySet(i.defaultTarget.ipsetName, fam.f.iptablesCmd == familyV6.iptablesCmd)
				p.target = xrayProbe(p.defaultTable, fam.routing[name].Port)
			}
		}
		probes = append(probes, p)
	}
	i.mu.Unlock()

	if len(names) != 0 && !i.domainListsIntact(names) {
		return false
	}
	var sets map[string]bool
	for _, p := range probes {
		if len(p.routing) > 0 && sets == nil {
			all, err := listIPSetNames()
			if err != nil {
				return false
			}
			sets = make(map[string]bool, len(all))
			for _, name := range all {
				sets[name] = true
			}
		}
		// Share a single iptables-save result across chains in one table.
		snapshots := make(map[string]string)
		snapshot := func(table string) string {
			if data, ok := snapshots[table]; ok {
				return data
			}
			data, err := tableSnapshot(p.f, table)
			if err != nil {
				return ""
			}
			snapshots[table] = data
			return data
		}
		tproxy := false
		for name, info := range p.routing {
			if !sets[name] || !sets[staticSet(name)] {
				return false
			}
			v6 := p.f.iptablesCmd == familyV6.iptablesCmd
			data := snapshot(info.Table)
			if info.VPNType == vpnkind.Xray {
				if !xrayChainIntact(data, info, name, v6) {
					return false
				}
				tproxy = tproxy || info.Table == tableMangle
			} else if !markChainIntact(data, info.ChainName, name, info.Ifaces, v6) {
				return false
			}
		}
		if p.defaultTable != "" && !defaultIntact(snapshot(p.defaultTable), i.lanIfaces, p.target) {
			return false
		}
		if tproxy && !tproxyLocalRoutingIntact(p.f) {
			return false
		}
	}
	return true
}

type routeProbe struct {
	action     string
	portOption string
	port       string
	protocols  []string
}

var markProbe = routeProbe{action: "MARK", protocols: []string{""}}

func xrayProbe(table string, port int) routeProbe {
	if table == tableMangle {
		return routeProbe{"TPROXY", "--on-port ", strconv.Itoa(port), []string{" -p tcp", " -p udp"}}
	}
	return routeProbe{"REDIRECT", "--to-ports ", strconv.Itoa(port), []string{" -p tcp"}}
}

// iptables-save may include other options around --on-port. Compare a
// complete value so port 123 does not also match a stale listener on 1234.
func (p routeProbe) matchesPort(options string) bool {
	if p.portOption == "" {
		return true
	}
	_, tail, ok := strings.Cut(options, p.portOption)
	port, _, _ := strings.Cut(strings.TrimSpace(tail), " ")
	return ok && port == p.port
}

func defaultIntact(snapshot string, ifaces []string, target routeProbe) bool {
	for _, iface := range ifaces {
		if strings.Count(snapshot, preroutingJumpSpec(chainDefault, iface)+"\n") != 1 {
			return false
		}
		// A firmware flush can leave both the declaration and LAN jumps.
		for _, proto := range target.protocols {
			prefix := "-A " + chainDefault + " -i " + iface + proto + " "
			found := false
			for line := range strings.Lines(snapshot) {
				if !strings.HasPrefix(line, prefix) {
					continue
				}
				if _, options, ok := strings.Cut(line, " -j "+target.action+" "); ok {
					if found || !target.matchesPort(options) {
						return false
					}
					found = true
				}
			}
			if !found {
				return false
			}
		}
	}
	return len(ifaces) > 0
}

func xrayChainIntact(snapshot string, info vpnRoutingInfo, set string, v6 bool) bool {
	return routeChainIntact(snapshot, info.ChainName, set, info.Ifaces, v6, xrayProbe(info.Table, info.Port))
}

func markChainIntact(snapshot, chain, set string, ifaces []string, v6 bool) bool {
	return routeChainIntact(snapshot, chain, set, ifaces, v6, markProbe)
}

// An existing chain can still have lost a LAN jump or one of its two
// destination rules. iptables-save normalizes mark values.
func routeChainIntact(snapshot, chain, set string, ifaces []string, v6 bool, target routeProbe) bool {
	matches := destinationMatches(set, v6)
	for _, iface := range ifaces {
		if strings.Count(snapshot, preroutingJumpSpec(chain, iface)+"\n") != 1 {
			return false
		}
		for _, proto := range target.protocols {
			for _, match := range matches {
				rule := "-A " + chain + " -i " + iface + proto + " " + match + " -j " + target.action + " "
				_, rest, found := strings.Cut(snapshot, rule)
				options, _, _ := strings.Cut(rest, "\n")
				if !found || !target.matchesPort(options) || strings.Contains(rest, rule) {
					return false
				}
			}
		}
	}
	return len(ifaces) > 0
}

func routeTablePopulated(f ipFamily, tableID int) bool {
	args := append(f.ipFlags, "route", "show", "table", fmt.Sprintf("%d", tableID))
	out, err := exec.Command("ip", args...).Output()
	if err != nil {
		return false
	}
	return len(bytes.TrimSpace(out)) > 0
}

func tableSnapshot(f ipFamily, table string) (string, error) {
	data, err := exec.Command(f.iptablesSaveCmd, "-t", table).Output()
	return string(data), err
}

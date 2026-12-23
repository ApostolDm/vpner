package firewall

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/vpnkind"
)

const guardChain = "VPN_GUARD"

// The guard lives in filter, independent of nat/mangle and of the VPN process.
// Keep the intended groups even when no corresponding route is installed.
type forwardGuard struct {
	enabled  bool
	sets     []string
	families []ipFamily
	applied  map[string]guardState
	err      error
}

type guardState struct {
	rules    string
	snapshot string
}

func (i *IptablesManager) KillSwitchEnabled() bool { return i.guard.enabled }

func (i *IptablesManager) KillSwitchError() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.guard.err != nil {
		return i.guard.err.Error()
	}
	return ""
}

// ConfigurePolicy runs once, before old routes are torn down or DNS starts.
func (i *IptablesManager) ConfigurePolicy(enabled, exclude bool, groups []RuleGroup) error {
	for _, iface := range i.lanIfaces {
		if err := validateIface(iface); err != nil {
			return err
		}
	}
	i.hasExclude = exclude
	if exclude {
		for _, fam := range i.defaultFamilies() {
			name, family := directSet(fam.f)
			if _, err := EnsureIPSet(name, family, directTimeout); err != nil {
				return err
			}
			// Never carry WAN permissions across a configuration change.
			if err := run(ipsetPath, "flush", name); err != nil {
				return err
			}
		}
	}
	i.guard = forwardGuard{enabled: enabled, families: []ipFamily{familyV4}, applied: make(map[string]guardState)}
	// Disabling IPv6 routing in vpner does not disable IPv6 on the host.
	if _, err := os.Stat("/proc/net/if_inet6"); i.ipv6Enabled || err == nil || commandExists(familyV6.iptablesSaveCmd) {
		i.guard.families = append(i.guard.families, familyV6)
	}
	if !enabled {
		for _, f := range i.guard.families {
			if err := i.reconcileGuard(f, "", true); err != nil {
				logx.Warnf("remove stale kill switch (%s): %v", f.iptablesCmd, err)
			}
		}
		return nil
	}
	return i.setProtectedGroupsLocked(groups, true)
}

func (i *IptablesManager) SetProtectedGroups(groups []RuleGroup) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.setProtectedGroupsLocked(groups, false)
}

func (i *IptablesManager) setProtectedGroupsLocked(groups []RuleGroup, startup bool) error {
	if !i.guard.enabled {
		return nil
	}
	var names []string
	for _, group := range groups {
		if len(group.Rules) == 0 {
			continue
		}
		name, err := IpsetName(group.TypeName, group.ChainName)
		if err != nil {
			return err
		}
		if startup {
			// A domain-only group may have no static entries to trigger
			// migration. Apply changed timeout settings before serving DNS.
			for _, fam := range i.defaultFamilies() {
				set, family, err := ipsetNameForFamily(group.TypeName, group.ChainName, fam.f.iptablesCmd == familyV6.iptablesCmd)
				if err != nil {
					return err
				}
				if _, err := EnsureIPSet(set, family, i.entryTimeout); err != nil {
					return err
				}
			}
		} else if err := i.EnsureMarkIPSets(name); err != nil {
			return err
		}
		names = append(names, name)
	}
	old := i.guard.sets
	i.guard.sets = names
	if err := i.syncGuardLocked(false); err != nil {
		// During startup keep any protection that could be installed.
		// At runtime an unsuccessful rule edit keeps the prior policy.
		if !startup {
			i.guard.sets = old
			i.updateGuardLocked()
		}
		return err
	}
	i.notifyDefaultLocked()
	return nil
}

// Packets intercepted locally by Xray never need FORWARD. An interface VPN
// may forward only through the selected device, even with an established
// conntrack entry and even if policy routing falls back to the main table.
func (i *IptablesManager) guardRules(f ipFamily) string {
	v6 := f.iptablesCmd == familyV6.iptablesCmd
	routing := i.routingV4
	if v6 {
		routing = i.routingV6
	}
	full := i.defaultTarget != nil
	if !full && len(i.guard.sets) == 0 {
		return ""
	}
	var rules strings.Builder
	add := func(rule string) {
		fmt.Fprintf(&rules, "-A %s %s\n", guardChain, rule)
	}
	exceptions := i.exceptionsFor(f)
	if full {
		exceptions = i.defaultExceptionsFor(f)
	}
	for _, cidr := range exceptions {
		add("-d " + cidr + " -j RETURN")
	}
	if v6 && !i.ipv6Enabled {
		add("-j DROP")
		return rules.String()
	}
	var marks []vpnRoutingInfo
	for _, info := range routing {
		if info.VPNType != vpnkind.Xray && info.Mark != 0 && info.Dev != "" {
			marks = append(marks, info)
		}
	}
	sort.Slice(marks, func(a, b int) bool { return marks[a].Mark < marks[b].Mark })
	// A stale CONNMARK can outlive an ipset entry. Never send these
	// packets out of an unapproved interface.
	for _, info := range marks {
		match := fmt.Sprintf("-m mark --mark %d", info.Mark)
		add(match + " -o " + info.Dev + " -j RETURN")
		add(match + " -j DROP")
	}
	if i.tproxyEnabled {
		add("-m mark --mark " + tproxyMark + " -j DROP")
	}
	// Explicit VPN destinations win over a direct name sharing a CDN IP.
	if !full || i.hasExclude {
		for _, name := range i.guard.sets {
			if v6 {
				name += ipv6Suffix
			}
			add("-m set --match-set " + name + " dst -j DROP")
		}
	}
	if full {
		if i.hasExclude {
			name, _ := directSet(f)
			add("-m set --match-set " + name + " dst -j RETURN")
		}
		add("-j DROP")
	}
	return rules.String()
}

func (i *IptablesManager) updateGuardLocked() {
	if err := i.syncGuardLocked(false); err != nil {
		logx.Errorf("kill switch: %v", err)
	}
}

// RefreshGuard also detects a flush, a removed rule or an ACCEPT inserted
// before our jumps. It runs immediately on filter hooks and on each watchdog tick.
func (i *IptablesManager) RefreshGuard() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.syncGuardLocked(true)
}

func (i *IptablesManager) syncGuardLocked(check bool) error {
	if !i.guard.enabled {
		return nil
	}
	check = check || i.guard.err != nil
	var errs []error
	for _, f := range i.guard.families {
		if err := i.reconcileGuard(f, i.guardRules(f), check); err != nil {
			errs = append(errs, fmt.Errorf("kill switch (%s): %w", f.iptablesCmd, err))
		}
	}
	i.guard.err = errors.Join(errs...)
	return i.guard.err
}

// Save only the owned chain and the position of its jumps. iptables-save
// normalizes e.g. decimal marks to hex, so compare against the installed form.
func guardSnapshot(f ipFamily) (string, []string, error) {
	out, err := exec.Command(f.iptablesSaveCmd, "-t", "filter").Output()
	if err != nil {
		return "", nil, fmt.Errorf("read filter: %w", err)
	}
	var b strings.Builder
	var jumps []string
	pos := 0
	for _, line := range strings.Split(string(out), "\n") {
		switch {
		case strings.HasPrefix(line, ":"+guardChain+" "), strings.HasPrefix(line, "-A "+guardChain+" "):
			b.WriteString(line + "\n")
		case strings.HasPrefix(line, "-A FORWARD "):
			pos++
			if strings.HasSuffix(line, " -j "+guardChain) {
				jumps = append(jumps, line)
				fmt.Fprintf(&b, "%d %s\n", pos, line)
			}
		}
	}
	return b.String(), jumps, nil
}

func (i *IptablesManager) reconcileGuard(f ipFamily, rules string, check bool) error {
	prev, known := i.guard.applied[f.iptablesCmd]
	if known && prev.rules == rules && !check {
		return nil
	}
	snapshot, jumps, err := guardSnapshot(f)
	if err != nil {
		return err
	}
	if known && prev.rules == rules && prev.snapshot == snapshot {
		return nil
	}
	if rules == "" && snapshot == "" {
		i.guard.applied[f.iptablesCmd] = guardState{}
		return nil
	}
	// A chain declaration under --noflush replaces just this chain. Delete
	// and reinsert its hooks in the same commit, ahead of ESTABLISHED rules.
	b := newBatch(f.iptablesCmd, "filter")
	b.Add(":" + guardChain + " - [0:0]")
	for _, jump := range jumps {
		b.Add("-D" + strings.TrimPrefix(jump, "-A"))
	}
	if rules == "" {
		b.Add("-X " + guardChain)
	} else {
		b.Add(strings.TrimSuffix(rules, "\n"))
		for _, iface := range i.lanIfaces {
			b.Add("-I FORWARD 1 -i " + iface + " -j " + guardChain)
		}
	}
	if err := b.Commit(); err != nil {
		return err
	}
	delete(i.guard.applied, f.iptablesCmd)
	snapshot, jumps, err = guardSnapshot(f)
	if err != nil {
		return err
	}
	if rules != "" && (len(jumps) != len(i.lanIfaces) || !strings.Contains(snapshot, "-A "+guardChain+" ")) {
		return fmt.Errorf("filter guard incomplete after commit")
	}
	i.guard.applied[f.iptablesCmd] = guardState{rules: rules, snapshot: snapshot}
	return nil
}

package firewall

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/vpnkind"
)

const (
	chainDefault      = "VPN_DEFAULT"
	defaultProbeChain = "VPN_DEFAULT_PROBE"
)

var ErrDefaultRoutePending = errors.New("default route pending")

var defaultOnlyExceptionsV4 = [...]string{"100.64.0.0/10"}

type defaultTarget struct {
	kind      vpnkind.Kind
	ipsetName string
}

type defaultApplied struct {
	table string
	key   string
}

type defaultSpec struct {
	table string
	key   string
	rules []string
}

type defaultFamily struct {
	f       ipFamily
	routing map[string]vpnRoutingInfo
	applied *defaultApplied
}

func (i *IptablesManager) defaultFamilies() []defaultFamily {
	out := []defaultFamily{{familyV4, i.routingV4, &i.defaultV4}}
	if i.ipv6Enabled {
		out = append(out, defaultFamily{familyV6, i.routingV6, &i.defaultV6})
	}
	return out
}

func (i *IptablesManager) SetDefaultRouteObserver(fn func(applied bool)) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.defaultObserver = fn
}

func (i *IptablesManager) SetDefaultTarget(kind vpnkind.Kind, ipsetName string) ([]string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()

	prev := i.defaultTarget
	i.defaultTarget = &defaultTarget{kind: kind, ipsetName: ipsetName}
	if err := i.syncGuardLocked(true); err != nil {
		i.defaultTarget = prev
		i.updateGuardLocked()
		return nil, err
	}
	i.ensureDefaultLocked()
	i.notifyDefaultLocked()

	var warnings []string
	if ctdir, conclusive := i.ctdirSupportedLocked(familyV4); conclusive && !ctdir {
		warnings = append(warnings, "conntrack --ctdir match unavailable on this kernel: replies to inbound port-forwards will also be tunnelled")
	}
	return warnings, i.defaultErr
}

func (i *IptablesManager) ClearDefaultTarget() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	prev := i.defaultTarget
	i.defaultTarget = nil
	err := i.ensureDefaultLocked()
	if err == nil {
		err = i.syncGuardLocked(false)
	}
	if err != nil {
		i.defaultTarget = prev
		i.updateGuardLocked()
		i.ensureDefaultLocked()
		return err
	}
	i.notifyDefaultLocked()
	return nil
}

// While the kill switch is on, keep filtering DNS even if a target is
// stopped, pending or being rebuilt after a netfilter flush.
func (i *IptablesManager) notifyDefaultLocked() {
	if i.defaultObserver != nil {
		// With IPv6 routing off the guard also blocks external IPv6 in
		// split mode. Avoid sending clients to an unusable address.
		blockV6 := !i.ipv6Enabled && i.guard.enabled && len(i.guard.sets) > 0
		i.defaultObserver(i.defaultV4.key != "" || (i.guard.enabled && i.defaultTarget != nil) || blockV6)
	}
}

func (i *IptablesManager) DefaultRouteApplied() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.defaultV4.key != ""
}

func (i *IptablesManager) DefaultRouteError() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.guard.err != nil {
		return i.guard.err.Error()
	}
	if i.defaultErr == nil {
		return ""
	}
	return i.defaultErr.Error()
}

func (i *IptablesManager) RefreshDefaultRoute() {
	i.mu.Lock()
	defer i.mu.Unlock()

	if i.defaultTarget == nil && i.defaultV4.table == "" && i.defaultV6.table == "" {
		return
	}
	for _, fam := range i.defaultFamilies() {
		i.ensureDefaultFamilyLocked(fam, false)
	}
}

func (i *IptablesManager) ensureDefaultLocked() error {
	var errs []error
	for _, fam := range i.defaultFamilies() {
		if err := i.ensureDefaultFamilyLocked(fam, true); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (i *IptablesManager) ensureDefaultFamilyLocked(fam defaultFamily, reorder bool) error {
	spec, ok, err := i.defaultSpecLocked(fam.f, fam.routing)
	if !ok {
		err = errors.Join(err, i.removeDefaultLocked(fam))
		i.setDefaultErrLocked(fam.f, err)
		return err
	}
	if !reorder && fam.applied.key == spec.key && (fam.f.iptablesCmd != familyV4.iptablesCmd || i.defaultErr == nil) {
		return nil
	}
	changed := fam.applied.key != spec.key
	if changed {
		if fam.applied.table != "" && fam.applied.table != spec.table {
			if err := i.removeDefaultLocked(fam); err != nil {
				i.setDefaultErrLocked(fam.f, err)
				return err
			}
		}
		if err := i.buildDefaultChain(fam.f, spec); err != nil {
			i.setAppliedLocked(fam, spec.table, "")
			i.setDefaultErrLocked(fam.f, err)
			return err
		}
	}
	err = i.placeDefaultJump(fam.f, spec.table)
	if err != nil {
		i.setAppliedLocked(fam, spec.table, "")
	} else if changed {
		i.setAppliedLocked(fam, spec.table, spec.key)
		logx.Infof("default route applied (%s table=%s)", fam.f.iptablesCmd, spec.table)
	}
	i.setDefaultErrLocked(fam.f, err)
	return err
}

func (i *IptablesManager) setAppliedLocked(fam defaultFamily, table, key string) {
	was := fam.applied.key != ""
	*fam.applied = defaultApplied{table: table, key: key}
	if fam.f.iptablesCmd == familyV4.iptablesCmd && i.defaultObserver != nil && was != (key != "") {
		i.notifyDefaultLocked()
	}
}

func (i *IptablesManager) setDefaultErrLocked(f ipFamily, err error) {
	if f.iptablesCmd != familyV4.iptablesCmd {
		if err != nil {
			logx.Warnf("default route %s: %v", f.iptablesCmd, err)
		}
		return
	}
	if err != nil && (i.defaultErr == nil || i.defaultErr.Error() != err.Error()) {
		logx.Errorf("default route: %v", err)
	}
	i.defaultErr = err
}

func (i *IptablesManager) defaultSpecLocked(f ipFamily, routing map[string]vpnRoutingInfo) (defaultSpec, bool, error) {
	if i.defaultTarget == nil {
		return defaultSpec{}, false, nil
	}
	name := i.defaultTarget.ipsetName
	if f.iptablesCmd == familyV6.iptablesCmd {
		name6, err := IpsetName6FromBase(name)
		if err != nil {
			return defaultSpec{}, false, nil
		}
		name = name6
	}
	info, ok := routing[name]
	if !ok {
		return defaultSpec{}, false, nil
	}

	xray := i.defaultTarget.kind == vpnkind.Xray
	switch {
	case xray && info.VPNType == vpnkind.Xray && info.Port != 0:
	case !xray && info.VPNType != vpnkind.Xray && info.Mark != 0:
	default:
		return defaultSpec{}, false, nil
	}

	ctdir, conclusive := i.ctdirSupportedLocked(f)
	if !conclusive {
		return defaultSpec{}, false, fmt.Errorf("%w: %s conntrack probe inconclusive (xtables busy?), retrying", ErrDefaultRoutePending, f.iptablesCmd)
	}
	exceptions := unionCIDRs(i.defaultExceptionsFor(f), localNetworks(f))
	tail := fmt.Sprintf("%s|%v|%s", strings.Join(i.lanIfaces, ","), ctdir, strings.Join(exceptions, ","))

	switch {
	case xray && info.Table == tableNat:
		return defaultSpec{
			table: tableNat,
			key:   fmt.Sprintf("redirect|%d|%s", info.Port, tail),
			rules: defaultRedirectRules(i.lanIfaces, exceptions, info.Port),
		}, true, nil
	case xray:
		connmark := i.connmarkSupported(f)
		return defaultSpec{
			table: tableMangle,
			key:   fmt.Sprintf("tproxy|%d|%v|%s", info.Port, connmark, tail),
			rules: defaultTProxyRules(i.lanIfaces, exceptions, info.Port, connmark, ctdir),
		}, true, nil
	default:
		connmark := i.connmarkSupported(f)
		return defaultSpec{
			table: tableMangle,
			key:   fmt.Sprintf("mark|%d|%v|%s", info.Mark, connmark, tail),
			rules: defaultMarkRules(i.lanIfaces, exceptions, info.Mark, connmark, ctdir),
		}, true, nil
	}
}

func (i *IptablesManager) defaultExceptionsFor(f ipFamily) []string {
	var base []string
	if f.iptablesCmd == familyV6.iptablesCmd {
		base = localExceptionsIPv6[:]
	} else {
		base = append(append([]string(nil), localExceptionsV4[:]...), defaultOnlyExceptionsV4[:]...)
	}
	return unionCIDRs(base, i.exceptionsFor(f))
}

func localNetworks(f ipFamily) []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	wantV6 := f.iptablesCmd == familyV6.iptablesCmd
	seen := make(map[string]struct{})
	var out []string
	add := func(n *net.IPNet) {
		s := n.String()
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP == nil {
				continue
			}
			ip := ipnet.IP.To4()
			bits := 32
			if ip == nil {
				ip = ipnet.IP.To16()
				bits = 128
			}
			if ip == nil || wantV6 == (bits == 32) {
				continue
			}
			add(&net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			add(&net.IPNet{IP: ip.Mask(ipnet.Mask), Mask: ipnet.Mask})
		}
	}
	sort.Strings(out)
	return out
}

func unionCIDRs(base, extra []string) []string {
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, list := range [][]string{base, extra} {
		for _, cidr := range list {
			if _, ok := seen[cidr]; ok {
				continue
			}
			seen[cidr] = struct{}{}
			out = append(out, cidr)
		}
	}
	return out
}

func ctdirMatch(ctdir bool) string {
	if ctdir {
		return " -m conntrack --ctdir ORIGINAL"
	}
	return ""
}

// Keep the same guard order in MARK, TPROXY and REDIRECT chains. The
// terminal actions are shared across LANs, while each rule remains scoped
// to the corresponding interface.
func defaultInterfaceRules(ifaces, exceptions []string, connmark bool, actions ...string) []string {
	perIface := 1 + len(exceptions) + len(actions)
	if connmark {
		perIface++
	}
	rules := make([]string, 0, len(ifaces)*perIface)
	for _, iface := range ifaces {
		prefix := "-A " + chainDefault + " -i " + iface
		if connmark {
			rules = append(rules, prefix+" -j CONNMARK --restore-mark --nfmask "+vpnerMarkMask+" --ctmask "+vpnerMarkMask)
		}
		rules = append(rules, prefix+" -m mark ! --mark 0/"+vpnerMarkMask+" -j RETURN")
		for _, cidr := range exceptions {
			rules = append(rules, prefix+" -d "+cidr+" -j RETURN")
		}
		for _, action := range actions {
			rules = append(rules, prefix+action)
		}
	}
	return rules
}

func defaultMarkRules(ifaces, exceptions []string, mark int, connmark, ctdir bool) []string {
	actions := []string{fmt.Sprintf("%s -j MARK --set-mark %d", ctdirMatch(ctdir), mark)}
	if connmark {
		actions = append(actions, fmt.Sprintf(" -m mark --mark %d -j CONNMARK --save-mark --nfmask %s --ctmask %s", mark, vpnerMarkMask, vpnerMarkMask))
	}
	return defaultInterfaceRules(ifaces, exceptions, connmark, actions...)
}

func defaultTProxyRules(ifaces, exceptions []string, port int, connmark, ctdir bool) []string {
	action := fmt.Sprintf("%s -j TPROXY --on-port %d --tproxy-mark %s", ctdirMatch(ctdir), port, tproxyMark)
	return defaultInterfaceRules(ifaces, exceptions, connmark, " -p tcp"+action, " -p udp"+action)
}

func defaultRedirectRules(ifaces, exceptions []string, port int) []string {
	return defaultInterfaceRules(ifaces, exceptions, false, fmt.Sprintf(" -p tcp -j REDIRECT --to-ports %d", port))
}

func (i *IptablesManager) buildDefaultChain(f ipFamily, spec defaultSpec) error {
	var err error
	delay := 100 * time.Millisecond
	for attempt := 0; attempt < runRetryAttempts; attempt++ {
		b := newBatch(f.iptablesCmd, spec.table)
		b.Add(":" + chainDefault + " - [0:0]")
		// An unavailable domain route must not fall through to a different VPN.
		if i.guard.enabled {
			b.Add("-A " + chainDefault + " -m set --match-set " + domainList(f.iptablesCmd == familyV6.iptablesCmd) + " dst -j RETURN")
		}
		if i.hasExclude {
			name, _ := directSet(f)
			b.Add("-A " + chainDefault + " -m set --match-set " + name + " dst -j RETURN")
		}
		for _, rule := range spec.rules {
			b.Add(rule)
		}
		if err = b.Commit(); err == nil {
			return nil
		}
		if attempt < runRetryAttempts-1 {
			time.Sleep(delay)
			delay *= 3
		}
	}
	return err
}

func (i *IptablesManager) placeDefaultJump(f ipFamily, table string) error {
	counts, err := chainRuleCounts(f, table, chainPrerouting)
	if err != nil {
		return err
	}
	for _, iface := range i.lanIfaces {
		had := counts[preroutingJumpSpec(chainDefault, iface)]
		if err := runWithRetry(f.iptablesCmd, "-t", table, "-A", chainPrerouting, "-i", iface, "-j", chainDefault); err != nil {
			return fmt.Errorf("default route jump on %s: %w", iface, err)
		}
		for n := 0; n < had; n++ {
			if err := runWithRetry(f.iptablesCmd, "-t", table, "-D", chainPrerouting, "-i", iface, "-j", chainDefault); err != nil {
				logx.Warnf("default route jump reorder on %s (duplicate left in place): %v", iface, err)
				break
			}
		}
	}
	if table != tableMangle || !i.tproxyEnabled {
		return nil
	}
	var udpIfaces []string
	for _, iface := range i.collectRoutedIfaces() {
		if counts[tproxySocketRuleSpecUDP(iface)] > 0 {
			udpIfaces = append(udpIfaces, iface)
		}
	}
	ensureUDPSocketDivert(f, counts, udpIfaces)
	return nil
}

func (i *IptablesManager) removeDefaultLocked(fam defaultFamily) error {
	table := fam.applied.table
	if table == "" {
		return nil
	}
	counts, err := chainRuleCounts(fam.f, table, chainPrerouting)
	if err != nil {
		return err
	}
	for _, iface := range i.lanIfaces {
		for n := counts[preroutingJumpSpec(chainDefault, iface)]; n > 0; n-- {
			if err := runWithRetry(fam.f.iptablesCmd, "-t", table, "-D", chainPrerouting, "-i", iface, "-j", chainDefault); err != nil {
				i.setAppliedLocked(fam, table, "")
				return fmt.Errorf("remove default route jump on %s: %w", iface, err)
			}
		}
	}
	tryRun(fam.f.iptablesCmd, "-t", table, "-F", chainDefault)
	tryRun(fam.f.iptablesCmd, "-t", table, "-X", chainDefault)
	logx.Infof("default route removed (%s table=%s)", fam.f.iptablesCmd, table)
	i.setAppliedLocked(fam, "", "")
	return nil
}

func (i *IptablesManager) resetDefaultLocked(table string, resetV4, resetV6 bool) {
	if resetV4 && (table == "" || i.defaultV4.table == table) {
		i.setAppliedLocked(defaultFamily{familyV4, i.routingV4, &i.defaultV4}, i.defaultV4.table, "")
	}
	if resetV6 && (table == "" || i.defaultV6.table == table) {
		i.setAppliedLocked(defaultFamily{familyV6, i.routingV6, &i.defaultV6}, i.defaultV6.table, "")
	}
}

func probeCtdirSupport(f ipFamily) (supported, conclusive bool) {
	tryRun(f.iptablesCmd, "-t", tableMangle, "-F", defaultProbeChain)
	tryRun(f.iptablesCmd, "-t", tableMangle, "-X", defaultProbeChain)

	if err := runWithRetry(f.iptablesCmd, "-t", tableMangle, "-N", defaultProbeChain); err != nil {
		return false, false
	}
	defer func() {
		tryRun(f.iptablesCmd, "-t", tableMangle, "-F", defaultProbeChain)
		tryRun(f.iptablesCmd, "-t", tableMangle, "-X", defaultProbeChain)
	}()

	if err := runWithRetry(f.iptablesCmd, "-t", tableMangle, "-A", defaultProbeChain,
		"-m", "conntrack", "--ctdir", "ORIGINAL", "-j", "RETURN"); err != nil {
		logx.Warnf("conntrack --ctdir unavailable (%s): replies to inbound port-forwards will also follow the default route: %v", f.iptablesCmd, err)
		return false, true
	}
	return true, true
}

func (i *IptablesManager) ctdirSupportedLocked(f ipFamily) (supported, conclusive bool) {
	cached := &i.ctdirV4
	if f.iptablesCmd == familyV6.iptablesCmd {
		cached = &i.ctdirV6
	}
	if *cached != nil {
		return **cached, true
	}
	supported, conclusive = probeCtdirSupport(f)
	if conclusive {
		*cached = &supported
	}
	return supported, conclusive
}

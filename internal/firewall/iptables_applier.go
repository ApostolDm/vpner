package firewall

import (
	"errors"
	"fmt"
	"time"

	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/vpnkind"
)

func (i *IptablesManager) addMarkChains(vpnType vpnkind.Kind, ipsetName string, ifaces []string, vpnIface string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	defer i.ensureDefaultLocked()
	defer i.updateGuardLocked()

	if err := i.addRulesForFamily(familyV4, i.routingV4, vpnType, ipsetName, ifaces, vpnIface); err != nil {
		return err
	}
	if !i.ipv6Enabled {
		return nil
	}

	ipsetName6, err := IpsetName6FromBase(ipsetName)
	if err != nil {
		return err
	}
	return i.addRulesForFamily(familyV6, i.routingV6, vpnType, ipsetName6, ifaces, vpnIface)
}

func (i *IptablesManager) RemoveRules(ipsetName string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	defer i.ensureDefaultLocked()
	defer i.updateGuardLocked()

	v4Err := i.removeRulesForFamily(familyV4, i.routingV4, ipsetName)
	if !i.ipv6Enabled {
		return v4Err
	}
	ipsetName6, err := IpsetName6FromBase(ipsetName)
	if err != nil {
		return errors.Join(v4Err, err)
	}
	return errors.Join(v4Err, i.removeRulesForFamily(familyV6, i.routingV6, ipsetName6))
}

func (i *IptablesManager) RemoveRulesV4(ipsetName string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.removeRulesForFamily(familyV4, i.routingV4, ipsetName)
}

func (i *IptablesManager) RemoveRulesV6(ipsetName string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.ipv6Enabled {
		return nil
	}

	ipsetName6, err := IpsetName6FromBase(ipsetName)
	if err != nil {
		return err
	}
	return i.removeRulesForFamily(familyV6, i.routingV6, ipsetName6)
}

func (i *IptablesManager) addRulesForFamily(f ipFamily, routing map[string]vpnRoutingInfo, vpnType vpnkind.Kind, ipsetName string, ifaces []string, vpnIface string) error {
	logx.Infof("add routing ipset=%s vpn=%s ifaces=%v", ipsetName, vpnType, ifaces)

	if !isSupportedVPNType(vpnType) {
		return fmt.Errorf("unsupported VPN type: %s", vpnType)
	}
	if vpnType == vpnkind.Xray {
		return fmt.Errorf("xray routing must use PrepareXrayChain and batch apply")
	}
	for _, iface := range ifaces {
		if err := validateIface(iface); err != nil {
			return err
		}
	}
	if err := validateIface(vpnIface); err != nil {
		return err
	}

	chainName := buildChainName(ipsetName)

	switch vpnType {
	case vpnkind.OpenVPN, vpnkind.WireGuard, vpnkind.IKE, vpnkind.SSTP, vpnkind.PPPoE, vpnkind.L2TP, vpnkind.PPTP:
		mark, err := pickMarkForFamily(routing, ipsetName)
		if err != nil {
			return err
		}
		jumps, err := i.applyMarkChain(f, chainName, ipsetName, mark, ifaces)
		if err != nil {
			return err
		}
		tableID := mark
		rollback := func(withIPRule bool) {
			for _, jmp := range jumps {
				tryRun(jmp.Cmd, jmp.deleteArgs()...)
			}
			tryRun(f.iptablesCmd, "-t", tableMangle, "-F", chainName)
			tryRun(f.iptablesCmd, "-t", tableMangle, "-X", chainName)
			if withIPRule {
				tryRun("ip", append(f.ipFlags, "rule", "del", "fwmark", fmt.Sprintf("%d", mark), "table", fmt.Sprintf("%d", tableID))...)
				tryRun("ip", append(f.ipFlags, "route", "flush", "table", fmt.Sprintf("%d", tableID))...)
			}
		}
		if !ipRuleExists(f, fmt.Sprintf("%d", mark), fmt.Sprintf("%d", tableID)) {
			if err := addIPRule(f, mark, tableID); err != nil && !isExistsError(err) {
				rollback(false)
				return err
			}
		}
		if err := addIPRoute(f, tableID, vpnIface); err != nil && !isExistsError(err) {
			rollback(true)
			return err
		}
		routing[ipsetName] = vpnRoutingInfo{
			VPNType:   vpnType,
			Mark:      mark,
			TableID:   tableID,
			Dev:       vpnIface,
			ChainName: chainName,
			Table:     tableMangle,
			Ifaces:    ifaces,
			JumpRules: jumps,
		}
		return nil
	default:
		return fmt.Errorf("unsupported VPN type: %s", vpnType)
	}
}

func (i *IptablesManager) removeRulesForFamily(f ipFamily, routing map[string]vpnRoutingInfo, ipsetName string) error {
	info, ok := routing[ipsetName]
	if !ok {
		if f.iptablesCmd == familyV4.iptablesCmd {
			return fmt.Errorf("no routing info found for ipset: %s", ipsetName)
		}
		return nil
	}

	for _, jmp := range info.JumpRules {
		tryRun(jmp.Cmd, jmp.deleteArgs()...)
	}

	table := info.Table
	if table == "" {
		table = tableNat
	}
	tryRun(f.iptablesCmd, "-t", table, "-F", info.ChainName)
	tryRun(f.iptablesCmd, "-t", table, "-X", info.ChainName)

	if info.Mark != 0 && info.TableID != 0 {
		deleteIPRule(f, info.Mark, info.TableID)
		flushArgs := append(f.ipFlags, "route", "flush", "table", fmt.Sprintf("%d", info.TableID))
		tryRun("ip", flushArgs...)
	}

	delete(routing, ipsetName)
	return nil
}

func (i *IptablesManager) BatchApplyAllTProxy(specs []ChainSpec) error {
	if !i.tproxyEnabled || len(specs) == 0 {
		return nil
	}

	i.mu.Lock()
	defer i.mu.Unlock()
	defer i.ensureDefaultLocked()

	return i.batchApplyBothFamilies(specs, i.buildTProxyBatch)
}

func (i *IptablesManager) BatchApplyAllRedirect(specs []ChainSpec) error {
	if i.tproxyEnabled || len(specs) == 0 {
		return nil
	}

	i.mu.Lock()
	defer i.mu.Unlock()
	defer i.ensureDefaultLocked()
	return i.batchApplyBothFamilies(specs, i.buildRedirectBatch)
}

type batchBuilder func(f ipFamily, routing map[string]vpnRoutingInfo, specs []ChainSpec) error

type xrayChainInit func(b *iptablesBatch, chainName string, spec ChainSpec)

type xrayChainIfaceRules func(b *iptablesBatch, chainName string, spec ChainSpec, iface string)

func (i *IptablesManager) batchApplyBothFamilies(specs []ChainSpec, build batchBuilder) error {
	if err := build(familyV4, i.routingV4, specs); err != nil {
		return err
	}
	if !i.ipv6Enabled {
		return nil
	}

	v6Specs := specsToV6(specs)
	if len(v6Specs) == 0 {
		return nil
	}
	return build(familyV6, i.routingV6, v6Specs)
}

func specsToV6(specs []ChainSpec) []ChainSpec {
	v6 := make([]ChainSpec, 0, len(specs))
	for _, spec := range specs {
		v6Name, err := IpsetName6FromBase(spec.IPSetName)
		if err != nil {
			logx.Warnf("skip v6 batch for %s: %v", spec.IPSetName, err)
			continue
		}
		v6 = append(v6, ChainSpec{IPSetName: v6Name, Port: spec.Port, Ifaces: spec.Ifaces})
	}
	return v6
}

func (i *IptablesManager) applyXrayBatch(f ipFamily, routing map[string]vpnRoutingInfo, specs []ChainSpec) error {
	if i.tproxyEnabled {
		return i.buildTProxyBatch(f, routing, specs)
	}
	return i.buildRedirectBatch(f, routing, specs)
}

func (i *IptablesManager) buildTProxyBatch(f ipFamily, routing map[string]vpnRoutingInfo, specs []ChainSpec) error {
	i.ensureTProxyLocalRouting(f)

	i.cleanupLegacyTProxySocketRule(f)
	cleanupGlobalSocketDivertRules(f)
	if err := i.ensureMangleInputBypass(f); err != nil {
		return fmt.Errorf("mangle INPUT bypass: %w", err)
	}

	existing := listPreroutingRules(f.iptablesCmd, tableMangle)

	b := newBatch(f.iptablesCmd, tableMangle)

	b.Add(fmt.Sprintf(":%s - [0:0]", chainDivert))
	b.Add(fmt.Sprintf("-A %s -j MARK --set-mark %s", chainDivert, tproxyMark))
	b.Add(fmt.Sprintf("-A %s -j ACCEPT", chainDivert))

	lanIfaces := uniqueSpecIfaces(specs)
	for _, iface := range lanIfaces {
		socketRule := tproxySocketRuleSpec(iface)
		if !existing[socketRule] {
			b.Add(socketRule)
		}
	}

	buildXrayChains(b, existing, specs,
		func(batch *iptablesBatch, chainName string, _ ChainSpec) {
			batch.Add(fmt.Sprintf("-A %s -m mark --mark %s -j RETURN", chainName, tproxyMark))
		},
		func(batch *iptablesBatch, chainName string, spec ChainSpec, iface string) {
			addReturnCIDRs(batch, chainName, iface, i.exceptionsFor(f))
			addTProxyProtocolRules(batch, chainName, iface, spec.IPSetName, spec.Port)
		},
	)

	if err := b.Commit(); err != nil {
		return err
	}
	ensureUDPSocketDivert(f, existing, lanIfaces)
	updateRoutingMap(routing, specs, tableMangle, f.iptablesCmd)
	return nil
}

func uniqueSpecIfaces(specs []ChainSpec) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, spec := range specs {
		for _, iface := range spec.Ifaces {
			if _, ok := seen[iface]; ok {
				continue
			}
			seen[iface] = struct{}{}
			out = append(out, iface)
		}
	}
	return out
}

func (i *IptablesManager) buildRedirectBatch(f ipFamily, routing map[string]vpnRoutingInfo, specs []ChainSpec) error {
	existing := listPreroutingRules(f.iptablesCmd, tableNat)

	b := newBatch(f.iptablesCmd, tableNat)

	buildXrayChains(b, existing, specs, nil,
		func(batch *iptablesBatch, chainName string, spec ChainSpec, iface string) {
			addReturnCIDRs(batch, chainName, iface, i.exceptionsFor(f))
			for _, match := range destinationMatches(spec.IPSetName, f.iptablesCmd == familyV6.iptablesCmd) {
				batch.Add(fmt.Sprintf("-A %s -i %s -p tcp %s -j REDIRECT --to-ports %d", chainName, iface, match, spec.Port))
			}
		},
	)

	if err := b.Commit(); err != nil {
		return err
	}
	updateRoutingMap(routing, specs, tableNat, f.iptablesCmd)
	return nil
}

func buildXrayChains(b *iptablesBatch, existing map[string]bool, specs []ChainSpec, initChain xrayChainInit, addIfaceRules xrayChainIfaceRules) {
	for _, spec := range specs {
		chainName := buildChainName(spec.IPSetName)
		b.Add(fmt.Sprintf(":%s - [0:0]", chainName))
		if initChain != nil {
			initChain(b, chainName, spec)
		}

		for _, iface := range spec.Ifaces {
			addJumpRuleIfMissing(b, existing, chainName, iface)
			addIfaceRules(b, chainName, spec, iface)
		}
	}
}

func updateRoutingMap(routing map[string]vpnRoutingInfo, specs []ChainSpec, table, iptablesCmd string) {
	for _, spec := range specs {
		chainName := buildChainName(spec.IPSetName)
		info := vpnRoutingInfo{
			VPNType:   vpnkind.Xray,
			ChainName: chainName,
			Table:     table,
			Port:      spec.Port,
			Ifaces:    spec.Ifaces,
		}
		for _, iface := range spec.Ifaces {
			info.JumpRules = appendJumpRule(info.JumpRules, newJumpRule(iptablesCmd, table, chainName, iface))
		}
		routing[spec.IPSetName] = info
	}
}

func addReturnCIDRs(b *iptablesBatch, chainName, iface string, cidrs []string) {
	for _, cidr := range cidrs {
		b.Add(fmt.Sprintf("-A %s -i %s -d %s -j RETURN", chainName, iface, cidr))
	}
}

const connmarkProbeChain = "VPN_CONNMARK_PROBE"

func probeConnmarkSupport(f ipFamily) (supported, conclusive bool) {
	tryRun(f.iptablesCmd, "-t", tableMangle, "-F", connmarkProbeChain)
	tryRun(f.iptablesCmd, "-t", tableMangle, "-X", connmarkProbeChain)

	if err := runWithRetry(f.iptablesCmd, "-t", tableMangle, "-N", connmarkProbeChain); err != nil {
		return false, false
	}
	defer func() {
		tryRun(f.iptablesCmd, "-t", tableMangle, "-F", connmarkProbeChain)
		tryRun(f.iptablesCmd, "-t", tableMangle, "-X", connmarkProbeChain)
	}()

	if err := runWithRetry(f.iptablesCmd, "-t", tableMangle, "-A", connmarkProbeChain,
		"-j", "CONNMARK", "--restore-mark", "--nfmask", vpnerMarkMask, "--ctmask", vpnerMarkMask); err != nil {
		return false, true
	}
	if err := runWithRetry(f.iptablesCmd, "-t", tableMangle, "-A", connmarkProbeChain,
		"-m", "mark", "!", "--mark", "0/"+vpnerMarkMask, "-j", "RETURN"); err != nil {
		return false, true
	}
	if err := runWithRetry(f.iptablesCmd, "-t", tableMangle, "-A", connmarkProbeChain,
		"-m", "mark", "--mark", "1", "-j", "CONNMARK", "--save-mark", "--nfmask", vpnerMarkMask, "--ctmask", vpnerMarkMask); err != nil {
		return false, true
	}
	return true, true
}

func (i *IptablesManager) connmarkSupported(f ipFamily) bool {
	cached := &i.connmarkV4
	if f.iptablesCmd == familyV6.iptablesCmd {
		cached = &i.connmarkV6
	}
	if *cached != nil {
		return **cached
	}
	supported, conclusive := probeConnmarkSupport(f)
	if !conclusive {
		logx.Warnf("CONNMARK probe inconclusive (%s); using plain marking until the next probe", f.iptablesCmd)
		return false
	}
	if !supported {
		logx.Errorf("CONNMARK unsupported (%s): established flows will not survive ipset entry expiry; using plain marking", f.iptablesCmd)
	}
	*cached = &supported
	return supported
}

// A Keenetic ruleset reload can delete a chain between separate iptables
// commands. Commit its definition, LAN jumps and marks together. On a race,
// take a fresh snapshot and retry the whole transaction.
func (i *IptablesManager) applyMarkChain(f ipFamily, chain, set string, mark int, ifaces []string) ([]jumpRule, error) {
	connmark := i.connmarkSupported(f)
	jumps := make([]jumpRule, 0, len(ifaces))
	for _, iface := range ifaces {
		jumps = appendJumpRule(jumps, newJumpRule(f.iptablesCmd, tableMangle, chain, iface))
	}
	var err error
	for attempt := 0; attempt < runRetryAttempts; attempt++ {
		if attempt != 0 {
			time.Sleep(time.Duration(attempt) * 150 * time.Millisecond)
		}
		counts := chainRuleCounts(f.iptablesCmd, tableMangle, chainPrerouting)
		if counts == nil {
			err = errors.New("cannot read PREROUTING")
			continue
		}
		b := newBatch(f.iptablesCmd, tableMangle)
		b.Add(":" + chain + " - [0:0]")
		for _, iface := range ifaces {
			jump := preroutingJumpSpec(chain, iface)
			if counts[jump] == 0 {
				b.Add(jump)
			}
			for n := counts[jump]; n > 1; n-- {
				b.Add("-D" + jump[2:])
			}
			appendMarkRules(b, chain, set, mark, iface, connmark, i.exceptionsFor(f))
		}
		if err = b.Commit(); err != nil {
			continue
		}
		snapshot, readErr := markSnapshot(f.iptablesCmd)
		if readErr == nil && markChainIntact(snapshot, chain, set, ifaces, f.iptablesCmd == familyV6.iptablesCmd) {
			return jumps, nil
		}
		err = fmt.Errorf("incomplete %s after firewall reload", chain)
	}
	return nil, fmt.Errorf("apply %s: %w", chain, err)
}

const vpnerMarkMask = "0x1fff"

func appendMarkRules(b *iptablesBatch, chainName, ipsetName string, mark int, iface string, withConnmark bool, exceptions []string) {
	if withConnmark {
		b.Add(fmt.Sprintf("-A %s -i %s -j CONNMARK --restore-mark --nfmask %s --ctmask %s",
			chainName, iface, vpnerMarkMask, vpnerMarkMask))
		b.Add(fmt.Sprintf("-A %s -i %s -m mark ! --mark 0/%s -j RETURN", chainName, iface, vpnerMarkMask))
	}

	addReturnCIDRs(b, chainName, iface, exceptions)

	for _, match := range destinationMatches(ipsetName, b.cmd == familyV6.iptablesCmd) {
		b.Add(fmt.Sprintf("-A %s -i %s %s -j MARK --set-mark %d", chainName, iface, match, mark))
	}

	if withConnmark {
		b.Add(fmt.Sprintf("-A %s -i %s -m mark --mark %d -j CONNMARK --save-mark --nfmask %s --ctmask %s",
			chainName, iface, mark, vpnerMarkMask, vpnerMarkMask))
	}

}

func addIPRule(f ipFamily, mark, tableID int) error {
	args := append(f.ipFlags, "rule", "add", "fwmark", fmt.Sprintf("%d", mark), "table", fmt.Sprintf("%d", tableID))
	return run("ip", args...)
}

func addIPRoute(f ipFamily, tableID int, iface string) error {
	args := append(f.ipFlags, "route", "add", "default", "dev", iface, "table", fmt.Sprintf("%d", tableID))
	return run("ip", args...)
}

const (
	markTableMin = 100
	markTableMax = 252
)

func markTableSpan() int { return markTableMax - markTableMin + 1 }

func seededMarkID(seed uint32) int {
	id := int(seed%uint32(markTableSpan())) + markTableMin
	if id == tproxyTableID {
		id = markTableMin
	}
	return id
}

func pickMarkForFamily(routing map[string]vpnRoutingInfo, ipsetName string) (int, error) {
	used := make(map[int]bool, len(routing))
	for name, info := range routing {
		if name == ipsetName || info.VPNType == vpnkind.Xray || info.Mark == 0 {
			continue
		}
		used[info.Mark] = true
	}
	base := seededMarkID(checksumIPSetName(ipsetName))
	span := markTableSpan()
	for offset := 0; offset < span; offset++ {
		id := (base-markTableMin+offset)%span + markTableMin
		if id == tproxyTableID {
			continue
		}
		if !used[id] {
			return id, nil
		}
	}
	return 0, fmt.Errorf("no free routing table id for %s: all %d slots in use", ipsetName, span-1)
}

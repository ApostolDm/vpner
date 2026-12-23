package firewall

import (
	"fmt"

	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/vpnkind"
)

func (i *IptablesManager) RestoreRouting(table string, restoreV4, restoreV6 bool) {
	i.mu.Lock()
	defer i.mu.Unlock()

	if restoreV6 && !i.ipv6Enabled {
		restoreV6 = false
	}
	if !restoreV4 && !restoreV6 {
		return
	}
	defer i.ensureDefaultLocked()

	i.restoreXrayFamily(restoreV4, familyV4, i.routingV4, table)
	i.restoreXrayFamily(restoreV6, familyV6, i.routingV6, table)
}

func (i *IptablesManager) restoreXrayFamily(enabled bool, f ipFamily, routing map[string]vpnRoutingInfo, table string) bool {
	if !enabled {
		return false
	}

	specs := i.restoreForFamily(f, routing, table)
	if len(specs) == 0 {
		return false
	}

	if err := i.applyXrayBatch(f, routing, specs); err != nil {
		logx.Errorf("restore Xray %s batch: %v", f.iptablesCmd, err)
		return false
	}
	return true
}

func (i *IptablesManager) restoreForFamily(f ipFamily, routing map[string]vpnRoutingInfo, table string) []ChainSpec {
	var xraySpecs []ChainSpec

	for ipsetName, info := range routing {
		if table != "" && info.Table != table {
			continue
		}
		if !IPSetExists(ipsetName) {
			logx.Warnf("restore: ipset %s missing; skip %s chain %s", ipsetName, info.VPNType, info.ChainName)
			continue
		}

		switch info.VPNType {
		case vpnkind.Xray:
			if info.Port == 0 {
				continue
			}
			xraySpecs = append(xraySpecs, ChainSpec{IPSetName: ipsetName, Port: info.Port, Ifaces: info.Ifaces})
		default:
			i.restoreMarkEntry(f, routing, ipsetName, info)
		}
	}

	return xraySpecs
}

func (i *IptablesManager) restoreMarkEntry(f ipFamily, routing map[string]vpnRoutingInfo, ipsetName string, info vpnRoutingInfo) {
	logx.Infof("restore routing: vpn=%s ipset=%s chain=%s", info.VPNType, ipsetName, info.ChainName)

	newJumps, err := i.applyMarkChain(f, info.ChainName, ipsetName, info.Mark, info.Ifaces)
	if err != nil {
		logx.Errorf("restore mark routing: %v", err)
		return
	}

	if info.Mark != 0 && info.TableID != 0 && info.Dev != "" {
		mark := fmt.Sprintf("%d", info.Mark)
		tableID := fmt.Sprintf("%d", info.TableID)
		if !ipRuleExists(f, mark, tableID) {
			_ = addIPRule(f, info.Mark, info.TableID)
		}
		if err := addIPRoute(f, info.TableID, info.Dev); err != nil && !isExistsError(err) {
			logx.Warnf("restore route table %d dev %s: %v", info.TableID, info.Dev, err)
		}
	}

	info.JumpRules = newJumps
	routing[ipsetName] = info
}

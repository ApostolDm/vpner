package rpc

import (
	"errors"

	"github.com/ApostolDmitry/vpner/internal/firewall"
	"github.com/ApostolDmitry/vpner/internal/hookscope"
	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/netif"
	"github.com/ApostolDmitry/vpner/internal/vpnkind"
)

// These helpers run with routeOpMu held so a restore cannot reintroduce
// a mark between removing a route and deleting its rules.
func (s *VpnerServer) applyMarkRouting(vpnType, chainName string) error {
	if !vpnkind.IsRouterManaged(vpnType) {
		return nil
	}
	resolve := s.ifManager.SystemNameResolver()

	return s.iptables.ApplyMark(vpnType, chainName, func() (string, error) {
		return resolve(chainName)
	})
}

func (s *VpnerServer) syncMarkRouting(vpnType, chainName string, resolve func(string) (string, error)) error {
	if !vpnkind.IsRouterManaged(vpnType) {
		return nil
	}
	return s.iptables.SyncMark(vpnType, chainName, func() (string, error) {
		return resolve(chainName)
	})
}

func (s *VpnerServer) removeMarkRouting(vpnType, chainName string) error {
	if !vpnkind.IsRouterManaged(vpnType) {
		return nil
	}

	return s.iptables.RemoveMark(vpnType, chainName)
}

func (s *VpnerServer) dropMarkRoutingIfUnused(vpnType, chainName string) error {
	if !vpnkind.IsRouterManaged(vpnType) || s.isDefaultRoute(vpnType, chainName) {
		return nil
	}

	if s.unblock.RuleCount(vpnType, chainName) > 0 {
		return nil
	}
	return s.iptables.RemoveMark(vpnType, chainName)
}

func (s *VpnerServer) logMarkSyncError(group firewall.RuleGroupCount, err error) {
	if !errors.Is(err, netif.ErrInterfaceDown) {
		logx.Warnf("restore %s routing for %s: %v", group.TypeName, group.ChainName, err)
		return
	}
	if s.isDefaultRoute(group.TypeName, group.ChainName) {
		logx.Warnf("default route via %s inactive: interface down, %s", group.ChainName, s.fallbackStatus())
		return
	}
	logx.Debugf("skip %s routing for %s: %v", group.TypeName, group.ChainName, err)
}

func (s *VpnerServer) handleInterfaceEvent(id, sysname, event string) {
	if id == "" {
		return
	}
	if event == hookscope.EventDown {
		logx.Infof("interface %s reported down; keeping routing until it returns", id)
		return
	}

	s.routeOpMu.Lock()
	defer s.routeOpMu.Unlock()

	base := s.ifManager.SystemNameResolver()
	resolve := func(chain string) (string, error) {
		name, err := base(chain)
		if err != nil && sysname != "" {
			return sysname, nil
		}
		return name, err
	}

	for _, group := range s.markRoutedGroups() {
		if group.ChainName != id {
			continue
		}
		if err := s.syncMarkRouting(group.TypeName, group.ChainName, resolve); err != nil {
			s.logMarkSyncError(group, err)
			continue
		}
		logx.Infof("interface %s up: routing restored", id)
	}
	s.iptables.RefreshDefaultRoute()
}

func (s *VpnerServer) RestoreMarkRouting(table string) {
	if table != "" && table != hookscope.TableMangle {
		return
	}

	s.routeOpMu.Lock()
	defer s.routeOpMu.Unlock()

	resolve := s.ifManager.SystemNameResolver()
	for _, group := range s.markRoutedGroups() {
		if err := s.syncMarkRouting(group.TypeName, group.ChainName, resolve); err != nil {
			s.logMarkSyncError(group, err)
		}
	}
}

func (s *VpnerServer) MarkRoutingHealthy() bool {
	for _, group := range s.markRoutedGroups() {
		if !s.iptables.MarkIntact(group.TypeName, group.ChainName) {
			return false
		}
	}
	return true
}

func (s *VpnerServer) markRoutedGroups() []firewall.RuleGroupCount {
	d := s.defaultRoute()
	defaultSeen := false
	groups := s.unblock.GroupCounts()
	out := groups[:0]
	for _, group := range groups {
		if !vpnkind.IsRouterManaged(group.TypeName) {
			continue
		}
		isDefault := d.set() && group.TypeName == d.Type && group.ChainName == d.Chain
		if group.Count == 0 && !isDefault {
			continue
		}
		defaultSeen = defaultSeen || isDefault
		out = append(out, group)
	}
	if d.set() && !defaultSeen && vpnkind.IsRouterManaged(d.Type) && s.targetExists(d) {
		out = append(out, firewall.RuleGroupCount{TypeName: d.Type, ChainName: d.Chain})
	}
	return out
}

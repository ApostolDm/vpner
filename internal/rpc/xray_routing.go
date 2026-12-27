package rpc

import (
	"fmt"

	"github.com/ApostolDmitry/vpner/internal/logx"
)

// Caller holds xrayMu across process launch and route installation.
func (s *VpnerServer) startXrayRouting(chain string) error {
	if err := s.xrayService.StartOne(chain); err != nil {
		return fmt.Errorf("failed to start Xray: %w", err)
	}
	if err := s.applyXrayRouting(chain); err != nil {
		_ = s.xrayService.StopOne(chain)
		_ = s.removeXrayRouting(chain)
		return fmt.Errorf("failed to configure routing: %w", err)
	}
	return nil
}

func (s *VpnerServer) applyXrayRouting(chain string) error {
	info, err := s.xrayService.GetInfo(chain)
	if err != nil {
		return err
	}
	return s.iptables.ApplyXray(chain, info.InboundPort)
}

func (s *VpnerServer) removeXrayRouting(chain string) error {
	return s.iptables.RemoveXrayChain(chain)
}

func (s *VpnerServer) RestoreXrayRouting(restoreV4, restoreV6 bool, table string) {
	s.xrayMu.Lock()
	defer s.xrayMu.Unlock()
	infos, err := s.xrayService.ListInfo()
	if err != nil {
		// Still restore known routes, including router-managed VPNs.
		logx.Errorf("failed to list Xray configs: %v", err)
		s.iptables.RestoreXray(nil, restoreV4, restoreV6, table)
		return
	}
	ports := make(map[string]int, len(infos))
	for name, info := range infos {
		if s.xrayService.IsRunning(name) {
			ports[name] = info.InboundPort
		}
	}
	s.iptables.RestoreXray(ports, restoreV4, restoreV6, table)
}

func (s *VpnerServer) DisableAllXrayRouting() {
	s.iptables.ShutdownXray()
}

func (s *VpnerServer) RoutingHealthy() bool {
	return s.iptables.RoutingIntact()
}

func (s *VpnerServer) ReconcileRouting() {
	if _, err := s.unblock.ResyncStaticEntries(); err != nil {
		logx.Errorf("restore static ipsets: %v", err)
	}
	s.iptables.ResetAfterFlush("", true, true)
	s.RestoreMarkRouting("")
	s.RestoreXrayRouting(true, true, "")
}

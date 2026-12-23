package rpc

import (
	"context"
	"fmt"
	"sort"

	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
	"github.com/ApostolDmitry/vpner/internal/hookscope"
	"github.com/ApostolDmitry/vpner/internal/vpnkind"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *VpnerServer) XrayList(_ context.Context, _ *grpcpb.Empty) (*grpcpb.XrayListResponse, error) {
	xrayList, err := s.xrayService.ListInfo()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to retrieve Xray list: %v", err)
	}
	var xrayConfigs []*grpcpb.XrayInfo
	for name, config := range xrayList {
		isRunning := s.xrayService.IsRunning(name)
		xrayConfigs = append(xrayConfigs, &grpcpb.XrayInfo{
			ChainName: name,
			Host:      config.Host,
			Port:      int32(config.Port),
			AutoRun:   config.AutoRun,
			Status:    isRunning,
			Type:      config.Type,
		})
	}
	sort.Slice(xrayConfigs, func(i, j int) bool {
		return xrayConfigs[i].ChainName < xrayConfigs[j].ChainName
	})
	return &grpcpb.XrayListResponse{List: xrayConfigs}, nil
}

func (s *VpnerServer) XrayManage(_ context.Context, req *grpcpb.XrayManageRequest) (*grpcpb.GenericResponse, error) {
	switch req.Act {
	case grpcpb.ManageAction_START:
		s.xrayMu.Lock()
		defer s.xrayMu.Unlock()
		if err := s.xrayService.StartOne(req.ChainName); err != nil {
			return errorGeneric(fmt.Sprintf("Failed to start Xray: %v", err)), nil
		}
		if err := s.applyXrayRouting(req.ChainName); err != nil {
			_ = s.xrayService.StopOne(req.ChainName)
			_ = s.removeXrayRouting(req.ChainName)
			return errorGeneric(fmt.Sprintf("Failed to configure routing: %v", err)), nil
		}
		return successGeneric(fmt.Sprintf("Xray started successfully: %s", req.ChainName)), nil
	case grpcpb.ManageAction_STOP:
		s.xrayMu.Lock()
		defer s.xrayMu.Unlock()
		if err := s.xrayService.StopOne(req.ChainName); err != nil {
			return errorGeneric(fmt.Sprintf("Failed to stop Xray: %v", err)), nil
		}
		if err := s.removeXrayRouting(req.ChainName); err != nil {
			return errorGeneric(fmt.Sprintf("Failed to cleanup routing: %v", err)), nil
		}
		return successGeneric(fmt.Sprintf("Xray stopped successfully: %s", req.ChainName)), nil
	case grpcpb.ManageAction_STATUS:
		if s.xrayService.IsRunning(req.ChainName) {
			return successGeneric(fmt.Sprintf("Xray is running: %s", req.ChainName)), nil
		}
		return errorGeneric(fmt.Sprintf("Xray is not running: %s", req.ChainName)), nil
	default:
		return errorGeneric("Unknown Xray management action"), nil
	}
}

func (s *VpnerServer) XraySetAutorun(_ context.Context, req *grpcpb.XrayAutoRunRequest) (*grpcpb.GenericResponse, error) {
	if req.ChainName == "" {
		return errorGeneric("Chain name is required"), nil
	}
	if err := s.xrayService.SetAutorun(req.ChainName, req.AutoRun); err != nil {
		return errorGeneric(fmt.Sprintf("Failed to update autorun: %v", err)), nil
	}
	state := "disabled"
	if req.AutoRun {
		state = "enabled"
	}
	return successGeneric(fmt.Sprintf("Xray autorun %s: %s", state, req.ChainName)), nil
}

func (s *VpnerServer) HookRestore(ctx context.Context, _ *grpcpb.Empty) (*grpcpb.GenericResponse, error) {
	scope := hookscope.FromIncomingContext(ctx)

	if scope.Interface != "" {
		s.handleInterfaceEvent(scope.Interface, scope.SystemName, scope.Event)
		return successGeneric("Interface event handled"), nil
	}

	if scope.Table == hookscope.TableFilter || scope.Table == "" {
		if err := s.iptables.RefreshGuard(); err != nil {
			return errorGeneric(err.Error()), nil
		}
		if scope.Table == hookscope.TableFilter {
			return successGeneric("Forwarding policy checked"), nil
		}
	}

	restoreV4 := scope.RestoreIPv4()
	restoreV6 := scope.RestoreIPv6()
	var setErr error
	if scope.Table == "" || (scope.Table == hookscope.TableMangle && (restoreV4 || s.iptables.IPv6Enabled())) {
		_, setErr = s.unblock.ResyncStaticEntries()
	}

	if scope.Table != "" {
		s.iptables.ResetAfterFlush(scope.Table, restoreV4, restoreV6)
	} else if restoreV4 && restoreV6 {
		s.iptables.ResetAfterFlush("", true, true)
	} else {
		s.iptables.ResetXrayFamilies(restoreV4, restoreV6)
	}

	s.RestoreMarkRouting(scope.Table)
	s.RestoreXrayRouting(restoreV4, restoreV6, scope.Table)
	if setErr != nil {
		return errorGeneric(fmt.Sprintf("Failed to restore static ipsets: %v", setErr)), nil
	}
	return successGeneric("Routing restore triggered"), nil
}

func (s *VpnerServer) XrayCreate(_ context.Context, req *grpcpb.XrayCreateRequest) (*grpcpb.GenericResponse, error) {
	name, err := s.xrayService.Create(req.Link, req.AutoRun)
	if err != nil {
		return errorGeneric(fmt.Sprintf("Failed to create Xray: %v", err)), nil
	}
	if req.AutoRun {
		s.xrayMu.Lock()
		defer s.xrayMu.Unlock()
		if err := s.xrayService.StartOne(name); err != nil {
			return errorGeneric(fmt.Sprintf("Xray created as %s but failed to start: %v", name, err)), nil
		}
		if err := s.applyXrayRouting(name); err != nil {
			_ = s.xrayService.StopOne(name)
			_ = s.removeXrayRouting(name)
			return errorGeneric(fmt.Sprintf("Failed to configure routing: %v", err)), nil
		}
	}
	return successGeneric(fmt.Sprintf("Xray created successfully: %s", name)), nil
}

func (s *VpnerServer) XrayUpdate(_ context.Context, req *grpcpb.XrayUpdateRequest) (*grpcpb.GenericResponse, error) {
	if req.ChainName == "" {
		return errorGeneric("Chain name is required"), nil
	}
	if req.Link == "" {
		return errorGeneric("Subscription link is required"), nil
	}
	if !s.xrayService.IsChain(req.ChainName) {
		return errorGeneric(fmt.Sprintf("No such Xray chain: %s", req.ChainName)), nil
	}
	if err := s.xrayService.Update(req.ChainName, req.Link); err != nil {
		return errorGeneric(fmt.Sprintf("Failed to update Xray: %v", err)), nil
	}
	s.xrayMu.Lock()
	defer s.xrayMu.Unlock()
	if s.xrayService.IsRunning(req.ChainName) {
		if err := s.xrayService.StopOne(req.ChainName); err != nil {
			return errorGeneric(fmt.Sprintf("Failed to stop Xray for restart: %v", err)), nil
		}
		if err := s.xrayService.StartOne(req.ChainName); err != nil {
			_ = s.removeXrayRouting(req.ChainName)
			return errorGeneric(fmt.Sprintf("Xray updated as %s but failed to restart (routing removed): %v", req.ChainName, err)), nil
		}
	}
	return successGeneric(fmt.Sprintf("Xray updated successfully: %s", req.ChainName)), nil
}

func (s *VpnerServer) XrayTest(_ context.Context, req *grpcpb.XrayRequest) (*grpcpb.GenericResponse, error) {
	report, err := s.xrayService.Test(req.ChainName)
	if err != nil {
		return errorGeneric(fmt.Sprintf("Failed to test %s: %v", req.ChainName, err)), nil
	}
	return successGeneric(report), nil
}

func (s *VpnerServer) XrayDelete(_ context.Context, req *grpcpb.XrayRequest) (*grpcpb.GenericResponse, error) {
	if s.isDefaultRoute(vpnkind.Xray.String(), req.ChainName) {
		return errorGeneric(fmt.Sprintf("Chain %s is the default route; run 'vpnerctl route split' first", req.ChainName)), nil
	}
	s.xrayMu.Lock()
	defer s.xrayMu.Unlock()
	if s.xrayService.IsRunning(req.ChainName) {
		if err := s.xrayService.StopOne(req.ChainName); err != nil {
			return errorGeneric(fmt.Sprintf("Failed to stop Xray: %v", err)), nil
		}
		if err := s.removeXrayRouting(req.ChainName); err != nil {
			return errorGeneric(fmt.Sprintf("Failed to cleanup routing: %v", err)), nil
		}
	}
	if err := s.xrayService.Delete(req.ChainName); err != nil {
		return errorGeneric(fmt.Sprintf("Failed to delete Xray: %v", err)), nil
	}
	if err := s.unblock.DelChain(vpnkind.Xray.String(), req.ChainName); err != nil {
		return errorGeneric(fmt.Sprintf("Failed to delete unblock chain: %v", err)), nil
	}
	return successGeneric(fmt.Sprintf("Xray deleted successfully: %s", req.ChainName)), nil
}

package rpc

import (
	"context"
	"fmt"
	"sort"

	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *VpnerServer) InterfaceList(ctx context.Context, _ *grpcpb.Empty) (*grpcpb.InterfaceListResponse, error) {
	interfaces, err := s.ifManager.LoadInterfacesFromFile()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to load interfaces: %v", err)
	}
	if len(interfaces.Interfaces) == 0 {
		return nil, status.Errorf(codes.Internal, "interfaces do not exist")
	}

	live, liveErr := s.ifManager.FetchInterfaces(ctx)

	result := make([]*grpcpb.InterfaceInfo, 0, len(interfaces.Interfaces))
	for id, iface := range interfaces.Interfaces {
		info := &grpcpb.InterfaceInfo{
			Id:          id,
			Type:        iface.Type,
			Description: iface.Description,
			Status:      returnIfStatus(iface.State),
		}
		if liveErr == nil {
			if cur, ok := live[id]; ok {
				info.Status = returnIfStatus(cur.State)
			} else {
				info.Status = grpcpb.InterfaceInfo_DOWN
			}
		}
		result = append(result, info)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Id < result[j].Id
	})
	return &grpcpb.InterfaceListResponse{Interfaces: result}, nil
}

func (s *VpnerServer) InterfaceScan(ctx context.Context, _ *grpcpb.Empty) (*grpcpb.InterfaceListResponse, error) {
	interfaceMan, err := s.ifManager.FetchInterfaces(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to scan interfaces: %v", err)
	}
	if len(interfaceMan) == 0 {
		return nil, status.Errorf(codes.Internal, "no interfaces found")
	}
	interfacesFile, err := s.ifManager.LoadInterfacesFromFile()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to load saved interfaces: %v", err)
	}
	interfaces := make([]*grpcpb.InterfaceInfo, 0, len(interfaceMan))
	for id, iface := range interfaceMan {
		_, added := interfacesFile.Interfaces[id]
		interfaces = append(interfaces, &grpcpb.InterfaceInfo{
			Id:          id,
			Type:        iface.Type,
			Description: iface.Description,
			Status:      returnIfStatus(iface.State),
			Added:       added,
		})
	}
	sort.Slice(interfaces, func(i, j int) bool {
		return interfaces[i].Id < interfaces[j].Id
	})
	return &grpcpb.InterfaceListResponse{Interfaces: interfaces}, nil
}

func (s *VpnerServer) InterfaceAdd(ctx context.Context, req *grpcpb.InterfaceActionRequest) (*grpcpb.GenericResponse, error) {
	if req.Id == "" {
		return errorGeneric("interface id is required"), nil
	}
	if err := s.ifManager.AddInterface(ctx, req.Id); err != nil {
		return errorGeneric(fmt.Sprintf("Failed to add interface: %v", err)), nil
	}
	return successGeneric(fmt.Sprintf("Interface added successfully: %s", req.Id)), nil
}

func (s *VpnerServer) InterfaceDel(ctx context.Context, req *grpcpb.InterfaceActionRequest) (*grpcpb.GenericResponse, error) {
	s.routeOpMu.Lock()
	defer s.routeOpMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.Id == "" {
		return errorGeneric("interface id is required"), nil
	}
	iface, tracked := s.ifManager.LookupTracked(req.Id)
	if tracked {
		if s.isDefaultRoute(iface.Type, req.Id) {
			return errorGeneric(fmt.Sprintf("Interface %s is the default route; run 'vpnerctl route split' first", req.Id)), nil
		}
		// A refused rules write must leave the working mark and route intact.
		if err := s.unblock.DelChain(iface.Type, req.Id); err != nil {
			return errorGeneric(fmt.Sprintf("Failed to delete unblock chain: %v", err)), nil
		}
		if err := s.removeMarkRouting(iface.Type, req.Id); err != nil {
			return errorGeneric(fmt.Sprintf("Rules cleared, but failed to remove routing: %v", err)), nil
		}
	}
	if err := s.ifManager.DeleteInterface(req.Id); err != nil {
		return errorGeneric(fmt.Sprintf("Failed to delete interface: %v", err)), nil
	}
	return successGeneric(fmt.Sprintf("Interface deleted successfully: %s", req.Id)), nil
}

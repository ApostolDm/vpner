package rpc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ApostolDmitry/vpner/internal/conf"
	"github.com/ApostolDmitry/vpner/internal/firewall"
	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
	"github.com/ApostolDmitry/vpner/internal/netif"
	"github.com/ApostolDmitry/vpner/internal/resolver"
)

func TestDefaultRouteProtectsTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vpn_interfaces.yaml")
	if err := os.WriteFile(path, []byte("interfaces:\n  wg0:\n    type: Wireguard\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s := NewVpnerServer(Dependencies{
		Interfaces: netif.NewInterfaceManager(path),
		Unblock:    firewall.NewUnblockManager("", false, false, 0, 0, 0, nil),
	})
	s.setRoute(defaultRoute{Type: "Wireguard", Chain: "wg0"})
	groups := s.markRoutedGroups()
	if len(groups) != 1 || groups[0].ChainName != "wg0" {
		t.Fatalf("missing default target without domain rules: %v", groups)
	}
	resp, err := s.InterfaceDel(t.Context(), &grpcpb.InterfaceActionRequest{Id: "wg0"})
	if err != nil || !strings.Contains(resp.GetError().GetMessage(), "route split") {
		t.Fatalf("delete default interface: %v, %v", resp, err)
	}
	s.setRoute(defaultRoute{Type: "Xray", Chain: "xray1"})
	resp, err = s.XrayDelete(t.Context(), &grpcpb.XrayRequest{ChainName: "xray1"})
	if err != nil || !strings.Contains(resp.GetError().GetMessage(), "route split") {
		t.Fatalf("delete default proxy: %v, %v", resp, err)
	}
}

func TestCanceledMutations(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s := &VpnerServer{}
	_, err := s.SetDefaultRoute(ctx, &grpcpb.DefaultRouteRequest{ChainName: "wg0"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("set route: %v", err)
	}
	_, err = s.UnblockAdd(ctx, &grpcpb.UnblockAddRequest{Domain: "example.org", ChainName: "wg0"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("add rule: %v", err)
	}
}

func TestSyncFiltersNamesAndBoundsErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	u := firewall.NewUnblockManager(path, false, false, 0, 0, 0, nil)
	for _, rule := range []string{"*.example.org", "host.local", "intranet", "custom.example", "*video*"} {
		if err := u.AddRule("Wireguard", "wg0", rule); err != nil {
			t.Fatal(err)
		}
	}
	s := NewVpnerServer(Dependencies{
		Unblock: u,
		DNS:     resolver.NewService(conf.ServerConfig{CustomResolve: map[string][]string{"127.0.0.1": {"custom.example"}}}, nil, nil),
	})
	if hosts := s.resolvableHosts(); len(hosts) != 1 || hosts[0] != "example.org" {
		t.Fatalf("preload names = %v", hosts)
	}
	var report syncReport
	for i := range 500 {
		report.addError("error %d", i)
	}
	if len(report.errors) != 5 || report.omitted != 495 {
		t.Fatalf("retained %d errors, omitted %d", len(report.errors), report.omitted)
	}
}

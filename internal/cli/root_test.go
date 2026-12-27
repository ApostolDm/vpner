package cli

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
	"google.golang.org/grpc"
)

type testDaemon struct {
	grpcpb.UnimplementedVpnerManagerServer
	mu    sync.Mutex
	calls []string
}

func (d *testDaemon) record(call string) (*grpcpb.GenericResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, call)
	return &grpcpb.GenericResponse{Result: &grpcpb.GenericResponse_Success{Success: &grpcpb.Success{Message: "ok"}}}, nil
}

func (d *testDaemon) UnblockAdd(_ context.Context, req *grpcpb.UnblockAddRequest) (*grpcpb.GenericResponse, error) {
	return d.record("add " + req.ChainName + " " + req.Domain)
}

func (d *testDaemon) UnblockDel(_ context.Context, req *grpcpb.UnblockDelRequest) (*grpcpb.GenericResponse, error) {
	return d.record("del " + req.Domain)
}

func (d *testDaemon) XrayCreate(_ context.Context, req *grpcpb.XrayCreateRequest) (*grpcpb.GenericResponse, error) {
	return d.record("create " + req.Link)
}

func (d *testDaemon) SetDefaultRoute(_ context.Context, req *grpcpb.DefaultRouteRequest) (*grpcpb.GenericResponse, error) {
	return d.record("route " + req.ChainName)
}

func localDaemon(t *testing.T) (*testDaemon, string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &testDaemon{}
	server := grpc.NewServer()
	grpcpb.RegisterVpnerManagerServer(server, d)
	go server.Serve(lis)
	t.Cleanup(server.Stop)
	return d, lis.Addr().String()
}

func TestInvalidTargetsDoNotChangeRouter(t *testing.T) {
	d, address := localDaemon(t)
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("addr: "+address+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"route", "all", ""}, "chain"},
		{[]string{"route", "all", " "}, "chain"},
		{[]string{"--addr", "", "route", "split"}, "--addr"},
		{[]string{"--ssh", "", "route", "split"}, "--ssh"},
		{[]string{"--unix", "", "route", "split"}, "--unix"},
		{[]string{"xray", "create", "--index", "0", "vless://u@a.test:80\nvless://u@b.test:80"}, "--index"},
		{[]string{"xray", "update", "xray1", "--index", "0", "vless://u@a.test:80"}, "--index"},
	} {
		if err := run(append([]string{"--config", path}, tt.args...)); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%q: expected an error mentioning %q, got %v", tt.args, tt.want, err)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.calls) != 0 {
		t.Fatalf("unexpected mutations: %v", d.calls)
	}
}

func TestIndependentCLIInvocations(t *testing.T) {
	d, address := localDaemon(t)

	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte("unix: /unused.sock\ndefault-chain: wg0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "rules")
	if err := os.WriteFile(file, []byte("# ignored\none.test\n\ntwo.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"unblock", "import-file", "--file", file, "--chain", "wg1"},
		{"unblock", "add", "three.test"},
		{"unblock", "delete-file", "--file", file},
		{"xray", "create", "vless://u@a.test:80\nvless://u@b.test:80"},
		{"xray", "create", "--index", "010", strings.Repeat("vless://u@a.test:80\n", 9) + "vless://u@z.test:80"},
		{"route", "all", "wg1"},
		{"route", "split"},
	} {
		if err := run(append([]string{"--config", path, "--addr", address}, args...)); err != nil {
			t.Fatalf("run(%v): %v", args, err)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	want := []string{
		"add wg1 one.test", "add wg1 two.test", "add wg0 three.test", "del one.test", "del two.test",
		"create vless://u@a.test:80", "create vless://u@b.test:80", "create vless://u@z.test:80",
		"route wg1", "route ",
	}
	if !slices.Equal(d.calls, want) {
		t.Fatalf("calls = %v, want %v", d.calls, want)
	}
}

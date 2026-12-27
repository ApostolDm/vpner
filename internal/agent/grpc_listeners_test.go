package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ApostolDmitry/vpner/internal/conf"
	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
)

func unixConfig(t *testing.T) conf.GRPCConfig {
	t.Helper()
	// The Unix socket path length is limited on macOS and Linux.
	dir, err := os.MkdirTemp("/tmp", "vpner-grpc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return conf.GRPCConfig{Unix: conf.GRPCUnixConfig{Enabled: true, Path: filepath.Join(dir, "server.sock")}}
}

func TestUnixListenerOwnership(t *testing.T) {
	cfg := unixConfig(t)
	path := cfg.Unix.Path
	if err := os.WriteFile(path, []byte("keep me"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildGRPCServers(cfg); err == nil {
		t.Fatal("replaced a regular file")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "keep me" {
		t.Fatalf("file changed: %q, %v", data, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close()

	servers, err := buildGRPCServers(cfg)
	if err != nil {
		t.Fatalf("failed to reclaim stale socket: %v", err)
	}
	defer stopGRPC(servers)
	if _, err := buildGRPCServers(cfg); err == nil {
		t.Fatal("took over active socket")
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("expected private Unix socket, got %v, %v", info, err)
	}
}

func TestGRPCListenerFailureCancelsSiblings(t *testing.T) {
	cfg := unixConfig(t)
	cfg.TCP = conf.GRPCTCPConfig{Enabled: true, Address: "127.0.0.1:0"}
	servers, err := buildGRPCServers(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	var wg sync.WaitGroup
	startGRPC(servers, &grpcpb.UnimplementedVpnerManagerServer{}, &wg, cancel)
	servers[0].lis.Close()
	select {
	case <-ctx.Done():
		if !errors.Is(context.Cause(ctx), net.ErrClosed) {
			t.Errorf("missing listener error: %v", context.Cause(ctx))
		}
	case <-time.After(2 * time.Second):
		t.Error("listener failure did not cancel runtime")
	}
	stopGRPC(servers)
	wg.Wait()
	if _, err := os.Stat(cfg.Unix.Path); !os.IsNotExist(err) {
		t.Errorf("Unix socket left behind: %v", err)
	}
}

func TestCheckAuth(t *testing.T) {
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "password"))
	if !checkAuth(ctx, "password") || checkAuth(ctx, "") || checkAuth(ctx, "other") || checkAuth(t.Context(), "password") {
		t.Fatal("unexpected authorization result")
	}
}

func TestCanceledStartupDoesNotAcquireListeners(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	want := errors.New("stop before startup")
	cancel(want)
	if err := Run(ctx, conf.FullConfig{}); !errors.Is(err, want) {
		t.Fatalf("canceled startup returned %v", err)
	}
}

func TestStopPreservesReplacementSocketPath(t *testing.T) {
	cfg := unixConfig(t)
	servers, err := buildGRPCServers(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer stopGRPC(servers)
	path := cfg.Unix.Path
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	stopGRPC(servers)
	if data, err := os.ReadFile(path); err != nil || string(data) != "replacement" {
		t.Fatalf("lost replacement at socket path: %q, %v", data, err)
	}
}

func TestStopDuringHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gs, err := newGRPCInstance("tcp", "127.0.0.1:0", false, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = gs.lis.Close()
		lis := bufconn.Listen(8192)
		gs.lis = lis
		done := make(chan error, 1)
		go func() { done <- gs.Serve() }()
		conn, err := lis.Dial()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		// The server sends HTTP/2 settings before waiting for a client preface.
		if _, err := conn.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		gs.Stop()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed > gracefulStopTimeout {
			t.Fatalf("idle handshake held shutdown for %s", elapsed)
		}
	})
}

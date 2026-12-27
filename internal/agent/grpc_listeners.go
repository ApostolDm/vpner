package agent

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/ApostolDmitry/vpner/internal/conf"
	grpcpb "github.com/ApostolDmitry/vpner/internal/grpc"
	"github.com/ApostolDmitry/vpner/internal/logx"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const gracefulStopTimeout = 5 * time.Second

type grpcInstance struct {
	network string
	address string
	server  *grpc.Server
	lis     net.Listener
}

func buildGRPCServers(cfg conf.GRPCConfig) ([]*grpcInstance, error) {
	if cfg.TCP.Enabled && cfg.TCP.Auth && cfg.Auth.Password == "" {
		logx.Warnf("grpc.tcp.auth is enabled but grpc.auth.password is empty: all TCP clients will be rejected")
	}
	var result []*grpcInstance
	if cfg.TCP.Enabled {
		inst, err := newGRPCInstance("tcp", cfg.TCP.Address, cfg.TCP.Auth, cfg.Auth.Password, &cfg.TCP.TLS)
		if err != nil {
			return nil, err
		}
		result = append(result, inst)
	}
	if cfg.Unix.Enabled {
		inst, err := newGRPCInstance("unix", cfg.Unix.Path, false, "", nil)
		if err != nil {
			stopGRPC(result)
			return nil, err
		}
		result = append(result, inst)
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("no gRPC listeners configured")
	}
	return result, nil
}

// Report the first listener exit immediately so the owner can shut down
// the others. Waiting for all listeners to exit first would deadlock.
func startGRPC(servers []*grpcInstance, handler grpcpb.VpnerManagerServer, workers *sync.WaitGroup, cancel context.CancelCauseFunc) {
	for _, inst := range servers {
		grpcpb.RegisterVpnerManagerServer(inst.server, handler)
		logx.Infof("gRPC listening on %s (%s)", inst.address, inst.network)
		workers.Go(func() { cancel(inst.Serve()) })
	}
}

func stopGRPC(servers []*grpcInstance) {
	var wg sync.WaitGroup
	for _, inst := range servers {
		wg.Go(inst.Stop)
	}
	wg.Wait()
}

func newGRPCInstance(network, addr string, authRequired bool, password string, tlsCfg *conf.GRPCTLSConfig) (*grpcInstance, error) {
	lis, err := listenRestricted(network, addr)
	if err != nil {
		return nil, fmt.Errorf("listen error (%s): %w", network, err)
	}
	unary := []grpc.UnaryServerInterceptor{recoveryUnary}
	stream := []grpc.StreamServerInterceptor{recoveryStream}
	if authRequired {
		unary = append(unary, authInterceptor(password))
		stream = append(stream, streamAuthInterceptor(password))
	}
	opts := []grpc.ServerOption{
		// Even a forced Stop waits for unfinished HTTP/2 handshakes. The
		// gRPC default (120s) exceeds the router's shutdown grace period.
		grpc.ConnectionTimeout(gracefulStopTimeout),
		grpc.ChainUnaryInterceptor(unary...),
		grpc.ChainStreamInterceptor(stream...),
	}
	if creds, err := serverTLSCreds(network, tlsCfg); err != nil {
		_ = lis.Close()
		return nil, err
	} else if creds != nil {
		opts = append(opts, grpc.Creds(creds))
	}

	return &grpcInstance{
		network: network,
		address: addr,
		server:  grpc.NewServer(opts...),
		lis:     lis,
	}, nil
}

func listenRestricted(network, addr string) (net.Listener, error) {
	if network != "unix" {
		return net.Listen(network, addr)
	}
	// Only reclaim a stale socket. Never unlink a regular file, a symlink
	// or an active daemon's management endpoint.
	if info, err := os.Lstat(addr); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s is not a Unix socket", addr)
		}
		conn, err := net.DialTimeout("unix", addr, time.Second)
		if err == nil {
			conn.Close()
			return nil, fmt.Errorf("%s is already in use", addr)
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		if current, err := os.Lstat(addr); err != nil || !os.SameFile(info, current) {
			return nil, fmt.Errorf("socket changed while checking %s", addr)
		}
		if err := os.Remove(addr); err != nil {
			return nil, err
		}
	}
	old := syscall.Umask(0o177)
	defer syscall.Umask(old)
	lis, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: addr})
	if err != nil {
		return nil, err
	}
	lis.SetUnlinkOnClose(false)
	info, err := os.Lstat(addr)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		_ = lis.Close()
		return nil, fmt.Errorf("socket path changed while binding %s", addr)
	}
	owned := &ownedUnixListener{UnixListener: lis, path: addr, info: info}
	if info.Mode().Perm() != 0600 {
		if err := os.Chmod(addr, 0600); err != nil {
			_ = owned.Close()
			return nil, fmt.Errorf("chmod unix socket: %w", err)
		}
	}
	return owned, nil
}

// net.UnixListener unlinks the path on close even if another file or
// a replacement daemon has taken that path in the meantime.
type ownedUnixListener struct {
	*net.UnixListener
	path   string
	info   os.FileInfo
	unlink sync.Once
}

func (l *ownedUnixListener) Close() error {
	l.unlink.Do(func() {
		if info, err := os.Lstat(l.path); err == nil && os.SameFile(info, l.info) {
			_ = os.Remove(l.path)
		}
	})
	return l.UnixListener.Close()
}

func (g *grpcInstance) Serve() error {
	if err := g.server.Serve(g.lis); err != nil {
		if errors.Is(err, grpc.ErrServerStopped) {
			return nil
		}
		return err
	}
	return nil
}

func (g *grpcInstance) Stop() {
	if g == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		g.server.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(gracefulStopTimeout):
		g.server.Stop()
		<-done
	}
	_ = g.lis.Close()
}

func recoveryUnary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
	defer func() {
		if r := recover(); r != nil {
			logx.Errorf("panic in RPC %s: %v\n%s", info.FullMethod, r, debug.Stack())
			err = status.Errorf(codes.Internal, "internal error")
		}
	}()
	return handler(ctx, req)
}

func recoveryStream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
	defer func() {
		if r := recover(); r != nil {
			logx.Errorf("panic in stream %s: %v\n%s", info.FullMethod, r, debug.Stack())
			err = status.Errorf(codes.Internal, "internal error")
		}
	}()
	return handler(srv, ss)
}

func authInterceptor(password string) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		if !checkAuth(ctx, password) {
			return nil, status.Error(codes.Unauthenticated, "invalid password")
		}
		return handler(ctx, req)
	}
}

func streamAuthInterceptor(password string) grpc.StreamServerInterceptor {
	return func(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if !checkAuth(ss.Context(), password) {
			return status.Error(codes.Unauthenticated, "invalid password")
		}
		return handler(srv, ss)
	}
}

func checkAuth(ctx context.Context, expected string) bool {
	if expected == "" {
		return false
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return false
	}
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return false
	}

	return subtle.ConstantTimeCompare([]byte(vals[0]), []byte(expected)) == 1
}

func serverTLSCreds(network string, cfg *conf.GRPCTLSConfig) (credentials.TransportCredentials, error) {
	if network != "tcp" || cfg == nil || *cfg == (conf.GRPCTLSConfig{}) {
		return nil, nil
	}
	if cfg.Cert == "" || cfg.Key == "" {
		return nil, fmt.Errorf("grpc.tcp.tls requires both cert and key")
	}
	cert, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
	if err != nil {
		return nil, fmt.Errorf("load gRPC TLS keypair: %w", err)
	}
	tc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if cfg.ClientCA != "" {
		pem, err := os.ReadFile(cfg.ClientCA)
		if err != nil {
			return nil, fmt.Errorf("read gRPC client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("gRPC client CA %s contains no usable certificates", cfg.ClientCA)
		}
		tc.ClientCAs = pool
		tc.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return credentials.NewTLS(tc), nil
}

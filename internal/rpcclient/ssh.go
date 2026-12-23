package rpcclient

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
)

// Keep the RPC endpoint on the router's Unix socket. No TCP listener, local
// forwarding port or client credentials are needed for this transport.
func sshDialer(host, knownHosts string) (func(context.Context, string) (net.Conn, error), error) {
	if host == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n\x00") {
		return nil, fmt.Errorf("invalid SSH host")
	}
	args := []string{"-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ConnectTimeout=8"}
	if knownHosts != "" {
		if strings.ContainsAny(knownHosts, "\r\n\x00") {
			return nil, fmt.Errorf("invalid SSH known hosts path")
		}
		args = append(args, "-o", "UserKnownHostsFile="+knownHosts)
	}
	args = append(args, "--", host, "/opt/bin/socat", "STDIO", "UNIX-CONNECT:/tmp/vpner.sock")
	return func(ctx context.Context, _ string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// gRPC cancels the dial context after connection setup. The connection
		// itself owns the child process until the transport closes.
		cmd := exec.Command("ssh", args...)
		cmd.Stderr = os.Stderr
		return startSSH(cmd)
	}, nil
}

type sshConn struct {
	net.Conn
	proc *os.Process
}

func (c *sshConn) Close() error {
	err := c.Conn.Close()
	_ = c.proc.Kill()
	return err
}

func startSSH(cmd *exec.Cmd) (net.Conn, error) {
	client, peer := net.Pipe()
	cmd.Stdin = peer
	out, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		client.Close()
		peer.Close()
		return nil, err
	}
	go func() {
		_, _ = io.Copy(peer, out)
		// Unblock os/exec's stdin copier even if the SSH server hung up first.
		peer.Close()
		_ = cmd.Wait()
	}()
	return &sshConn{Conn: client, proc: cmd.Process}, nil
}

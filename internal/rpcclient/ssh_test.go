package rpcclient

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSSHOptions(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(file, []byte("ssh: router\nssh-known-hosts: hosts\naddr: old:50051\npassword: old\ndefault-chain: wg0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	o, err := ResolveOptions(Options{ConfigPath: file})
	if err != nil || o.SSH != "router" || o.SSHKnownHosts != "hosts" || o.Password != "" || o.Addr != "" || o.Unix != "" || o.DefaultChain != "wg0" {
		t.Fatalf("SSH configuration not isolated from legacy TCP fields: %v", err)
	}
	if _, err := ResolveOptions(Options{ConfigPath: file, SSH: "router", Addr: "old:50051"}); err == nil {
		t.Fatal("accepted conflicting flags")
	}
	for _, host := range []string{"-Fconfig", "name arg", "router\ncmd"} {
		if _, err := sshDialer(host, ""); err == nil {
			t.Fatal("invalid destination accepted")
		}
	}
	dial, err := sshDialer("router", "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dial(ctx, ""); err != context.Canceled {
		t.Fatal("cancelled dial started a process")
	}
}

func TestSSHStream(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX cat")
	}
	c, err := startSSH(exec.Command("cat"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	payload := "binary\x00data\r\n"
	if _, err := io.WriteString(c, payload); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(payload))
	if _, err := io.ReadFull(c, out); err != nil || string(out) != payload {
		t.Fatalf("relay: %q, %v", out, err)
	}
}

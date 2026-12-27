package rpcclient

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestResolveOptionsMergesConfigAndFlags(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "vpnerctl.yaml")
	cfgBody := []byte("addr: router.local:50051\nunix: /tmp/from-config.sock\npassword: secret\ntimeout: 30s\ndefault-chain: ovpn0\n")
	if err := os.WriteFile(cfgPath, cfgBody, 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	opts, err := ResolveOptions(Options{
		ConfigPath:   cfgPath,
		Addr:         "10.0.0.2:9000",
		Timeout:      "45",
		DefaultChain: "wg0",
	})
	if err != nil {
		t.Fatalf("ResolveOptions: %v", err)
	}

	if opts.Addr != "10.0.0.2:9000" {
		t.Fatalf("unexpected addr: %s", opts.Addr)
	}
	if target := dialTarget(opts); target != "passthrough:///10.0.0.2:9000" {
		t.Fatalf("explicit --addr ignored: %s", target)
	}
	if opts.Password != "" {
		t.Fatal("sent a stored password to a different address")
	}
	same, err := ResolveOptions(Options{ConfigPath: cfgPath, Addr: "router.local:50051"})
	if err != nil || same.Password != "secret" {
		t.Fatal("missing password for the configured address")
	}
	override, err := ResolveOptions(Options{ConfigPath: cfgPath, Addr: opts.Addr, Password: "explicit"})
	if err != nil || override.Password != "explicit" {
		t.Fatal("explicit password ignored")
	}
	if opts.Timeout != 45*time.Second {
		t.Fatalf("unexpected timeout: %s", opts.Timeout)
	}
	if opts.DefaultChain != "wg0" {
		t.Fatalf("unexpected default chain: %s", opts.DefaultChain)
	}
}

func TestResolveOptionsDefaultsWhenConfigMissing(t *testing.T) {
	t.Parallel()

	opts, err := ResolveOptions(Options{
		ConfigPath: filepath.Join(t.TempDir(), "missing.yaml"),
	})
	if err != nil {
		t.Fatalf("ResolveOptions: %v", err)
	}

	if opts.Unix != "/tmp/vpner.sock" {
		t.Fatalf("unexpected default unix path: %s", opts.Unix)
	}
	if opts.Addr != ":50051" {
		t.Fatalf("unexpected default addr: %s", opts.Addr)
	}
	if opts.Timeout != defaultTimeout {
		t.Fatalf("unexpected default timeout: %s", opts.Timeout)
	}
}

func TestParseTimeout(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		value   string
		want    time.Duration
		wantErr bool
	}{
		{name: "duration", value: "30s", want: 30 * time.Second},
		{name: "seconds as number", value: "2.5", want: 2500 * time.Millisecond},
		{name: "negative", value: "-1", wantErr: true},
		{name: "zero", value: "0", want: 0},
		{name: "small seconds", value: "0.0000000001", wantErr: true},
		{name: "small duration", value: "0.1ns", wantErr: true},
		{name: "overflow", value: "1e25", wantErr: true},
		{name: "nan", value: "NaN", wantErr: true},
		{name: "infinite", value: "+Inf", wantErr: true},
		{name: "invalid", value: "abc", wantErr: true},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := parseTimeout(tc.value)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q", tc.value)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.value, err)
			}
			if got != tc.want {
				t.Fatalf("unexpected timeout for %q: got %s want %s", tc.value, got, tc.want)
			}
		})
	}
}

func TestConfigRejectsAmbiguousTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("addr: old:1234\n---\nssh: new\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveOptions(Options{ConfigPath: path}); err == nil {
		t.Fatal("selected a router from a multi-document configuration")
	}
}

func TestExplicitTransport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("ssh: router\nunix: /old\naddr: old:1234\n"), 0600); err != nil {
		t.Fatal(err)
	}
	o, err := ResolveOptions(Options{ConfigPath: path, Unix: "/new"})
	if err != nil || dialTarget(o) != "unix:///new" {
		t.Fatalf("explicit unix = %+v, %v", o, err)
	}
	if _, err := ResolveOptions(Options{ConfigPath: path, Addr: "old:1234", Unix: "/tmp/sock"}); err == nil {
		t.Fatal("conflicting transport flags accepted")
	}
}

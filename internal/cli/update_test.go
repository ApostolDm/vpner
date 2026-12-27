package cli

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ApostolDmitry/vpner/internal/selfupdate"
)

func TestUpdatePackage(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ipk-variant")
	rel := selfupdate.Release{Assets: []selfupdate.Asset{
		{Name: "vpnerd-cli-upx_v2_mips-3.4.ipk"},
		{Name: "vpnerd-upx_v2_aarch64-3.10_kn.ipk"},
		{Name: "vpnerd-cli_v2_aarch64-3.10_kn.ipk"},
		{Name: "vpnerd_v2_aarch64-3.10_kn.ipk"},
		{Name: "vpnerd-cli-upx_v2_aarch64-3.10_kn.ipk"},
	}}
	for _, tt := range []struct {
		installed, override, want string
		bundled                   bool
	}{
		{"", "", "vpnerd", false}, // no marker on older routers
		{"plain", "", "vpnerd", false},
		{"upx", "", "vpnerd-upx", false},
		{"cli", "", "vpnerd-cli", true},
		{"cli-upx", "", "vpnerd-cli-upx", true},
		{"upx", "cli", "vpnerd-cli", true},
		{"cli-upx", "plain", "vpnerd", false},
	} {
		if tt.installed != "" {
			if err := os.WriteFile(marker, []byte(tt.installed+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		name, bundled, err := updatePackage(dir, tt.override)
		asset, ok := rel.SelectIPK(name, []string{"aarch64-3.10"}, true)
		if err != nil || !ok || asset.Name != tt.want+"_v2_aarch64-3.10_kn.ipk" || bundled != tt.bundled {
			t.Errorf("%+v: selected %q bundled=%v err=%v", tt, asset.Name, bundled, err)
		}
	}
	if _, _, err := updatePackage(dir, "invalid"); err == nil {
		t.Fatal("invalid variant accepted")
	}
	if _, ok := rel.SelectIPK("vpnerd", []string{"mips-3.4"}, false); ok {
		t.Fatal("silently selected a different variant")
	}
}

func TestDownloadBeforeReplace(t *testing.T) {
	const payload = "valid package"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, payload)
	}))
	defer srv.Close()
	dir := t.TempDir()
	dest := filepath.Join(dir, "client")
	if err := os.WriteFile(dest, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(payload)))
	size := int64(len(payload))
	asset := selfupdate.Asset{Name: "client", DownloadURL: srv.URL, Size: size, Digest: fmt.Sprintf("sha256:%064d", 0)}
	if err := downloadVerify(t.Context(), srv.Client(), asset, dest, 0755); err == nil {
		t.Fatal("published an unverified asset")
	}
	if data, err := os.ReadFile(dest); err != nil || string(data) != "old" {
		t.Fatalf("damaged prior version: %q, %v", data, err)
	}
	asset.Digest = digest
	if err := downloadVerify(t.Context(), srv.Client(), asset, dest, 0755); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(dest); err != nil || string(data) != payload {
		t.Fatalf("downloaded file = %q, %v", data, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("left temporary files: %v, %v", entries, err)
	}
}

func TestBackupConfigsIncludesXrayProfiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "xray"), 0700); err != nil {
		t.Fatal(err)
	}
	files := []string{"vpner.yaml", "xray/xray1.json", "xray/xray1.meta.json", "xray/xray2.yaml"}
	for _, file := range append(files, "xray/ignore.txt", "vpnerd") {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(file), 0644); err != nil {
			t.Fatal(err)
		}
	}
	dest, err := backupConfigs(dir)
	if err != nil || dest == "" {
		t.Fatalf("backup: dir %q, err %v", dest, err)
	}
	for _, file := range files {
		path := filepath.Join(dest, file)
		if data, err := os.ReadFile(path); err != nil || string(data) != file {
			t.Errorf("missing backup of %s: %v", file, err)
		} else if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
			t.Errorf("backup permissions for %s: %v, %v", file, info, err)
		}
	}
	for _, file := range []string{"xray/ignore.txt", "vpnerd"} {
		if _, err := os.Stat(filepath.Join(dest, file)); !os.IsNotExist(err) {
			t.Errorf("unexpected backup of %s", file)
		}
	}

	// A partial backup must not look complete or affect the previous one.
	if err := os.Mkdir(filepath.Join(dir, "xray", "broken.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := backupConfigs(dir); err == nil {
		t.Fatal("accepted a non-regular profile")
	}
	if dirs, err := filepath.Glob(filepath.Join(dir, "backup-*")); err != nil || len(dirs) != 1 || dirs[0] != dest {
		t.Fatalf("unexpected backup directories after failure: %v, %v", dirs, err)
	}
}

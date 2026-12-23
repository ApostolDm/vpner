package cli

import (
	"os"
	"path/filepath"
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

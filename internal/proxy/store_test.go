package proxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFailedProfileUpdatePreservesOldData(t *testing.T) {
	t.Parallel()
	s := store{dir: t.TempDir()}
	if err := s.writeMeta("xray1", &chainMeta{Address: "old.example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s.configPath("xray1"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.writeProfile("xray1", &chainMeta{Address: "new.example.org"}, []byte("{}")); err == nil {
		t.Fatal("expected config write error")
	}
	if got, err := s.readMeta("xray1"); err != nil || got.Address != "old.example.org" {
		t.Fatalf("metadata changed on config failure: %+v, %v", got, err)
	}

	if err := s.writeConfig("xray2", []byte("old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s.metaPath("xray2"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.writeProfile("xray2", &chainMeta{}, []byte("new")); err == nil {
		t.Fatal("expected metadata write error")
	}
	if got, err := os.ReadFile(s.configPath("xray2")); err != nil || string(got) != "old" {
		t.Fatalf("config lost on metadata failure: %q, %v", got, err)
	}
}

func TestRestartReusesPrivateConfig(t *testing.T) {
	t.Parallel()
	s := store{dir: t.TempDir()}
	data := []byte("{}")
	if err := s.writeConfig("xray1", data); err != nil {
		t.Fatal(err)
	}
	path := s.configPath("xray1")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ensureConfig("xray1", data); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Stat(path); err != nil || !os.SameFile(before, got) {
		t.Fatalf("unnecessary replacement: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureConfig("xray1", data); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Stat(path); err != nil || got.Mode() != 0600 {
		t.Fatalf("wrong permissions: %v, %v", got, err)
	}
}

func TestIncompleteMigrationPreservesLegacyFile(t *testing.T) {
	t.Parallel()
	s := store{dir: t.TempDir()}
	for _, name := range []string{"xray1", "xray2"} {
		if err := os.WriteFile(s.legacyPath(name), []byte("auto_run: true"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.writeMeta("xray2", &chainMeta{Protocol: "vless"}); err != nil {
		t.Fatal(err)
	}
	s.migrateLegacy()
	for _, name := range []string{"xray1", "xray2"} {
		if _, err := os.Stat(s.legacyPath(name)); err != nil {
			t.Fatalf("lost legacy file %s: %v", name, err)
		}
	}
	if s.exists("xray1") {
		t.Fatal("migrated profile with no outbounds")
	}
}

func TestProfileScanReservesPortsAndComparesEndpoints(t *testing.T) {
	t.Parallel()
	mgr, err := newManager(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	link := "vless://uuid@h.example.com:443?security=tls&type=grpc"
	for name, m := range map[string]*chainMeta{
		"xray1": {Link: link, Address: "h.example.com", Port: 443, InboundPort: 1024},
		"xray2": {Link: "trojan://pw@other.example.com", Address: "other.example.com", Port: 443, InboundPort: 1025},
	} {
		if err := mgr.store.writeMeta(name, m); err != nil {
			t.Fatal(err)
		}
	}
	parsed, err := ParseLink("vless://uuid@h.example.com:443?type=grpc&security=tls")
	if err != nil {
		t.Fatal(err)
	}
	ob := buildOutbound(parsed)
	if _, err := mgr.scanProfiles(parsed, ob, ""); err != errDuplicate {
		t.Fatalf("duplicate not detected: %v", err)
	}
	used, err := mgr.scanProfiles(parsed, ob, "xray1")
	if err != nil || !used[1025] || used[1024] {
		t.Fatalf("reserved ports mismatch during update: %v, %v", used, err)
	}
}

func TestDeleteDoesNotReactivateLegacyProfile(t *testing.T) {
	t.Parallel()
	s := store{dir: t.TempDir()}
	const stale = "auto_run: true\noutbounds: [{protocol: vless}]\n"
	if err := os.WriteFile(s.legacyPath("xray1"), []byte(stale), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.writeProfile("xray1", &chainMeta{Protocol: "trojan"}, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	s.migrateLegacy()
	if err := s.remove("xray1"); err != nil {
		t.Fatal(err)
	}
	s.migrateLegacy()
	if s.exists("xray1") {
		t.Fatal("deleted chain resurrected on next launch")
	}
	files, err := os.ReadDir(s.dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("want backup of previous YAML, got %v, %v", files, err)
	}
	if data, err := os.ReadFile(filepath.Join(s.dir, files[0].Name())); err != nil || string(data) != stale {
		t.Fatalf("previous YAML was lost: %v", err)
	}
}

func TestMigrationPreservesAllDocuments(t *testing.T) {
	t.Parallel()
	s := store{dir: t.TempDir()}
	const multiple = "outbounds: [{protocol: vless}]\n---\noutbounds: [{protocol: trojan}]\n"
	if err := os.WriteFile(s.legacyPath("xray1"), []byte(multiple), 0600); err != nil {
		t.Fatal(err)
	}
	s.migrateLegacy()
	if data, err := os.ReadFile(s.legacyPath("xray1")); err != nil || string(data) != multiple || s.exists("xray1") {
		t.Fatalf("migration silently lost a YAML document: %v", err)
	}
}

func TestNewNameDoesNotClobberUnmanagedFiles(t *testing.T) {
	t.Parallel()
	m, err := newManager(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{m.store.configPath("xray1"), m.store.legacyPath("xray2")} {
		if err := os.WriteFile(path, []byte("manual"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if name := m.uniqueName(); name != "xray3" {
		t.Fatalf("name %q collides with an existing config", name)
	}
}

func TestMigrationDoesNotOverwriteConflictingConfig(t *testing.T) {
	t.Parallel()
	s := store{dir: t.TempDir()}
	if err := os.WriteFile(s.legacyPath("xray1"), []byte("outbounds: [{protocol: vless}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const other = `{"outbounds":[{"protocol":"vmess"}]}`
	if err := s.writeConfig("xray1", []byte(other)); err != nil {
		t.Fatal(err)
	}
	s.migrateLegacy()
	if data, err := os.ReadFile(s.configPath("xray1")); err != nil || string(data) != other || s.exists("xray1") {
		t.Fatalf("migration overwrote an unrelated config: %q, %v", data, err)
	}
	if _, err := os.Stat(s.legacyPath("xray1")); err != nil {
		t.Fatal(err)
	}
}

func TestDuplicateScanUsesLinkWhenDisplayMetadataIsStale(t *testing.T) {
	t.Parallel()
	m, err := newManager(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	meta := &chainMeta{
		Link:    "vless://uuid@new.example.org:443?security=tls&type=grpc",
		Address: "old.example.org", Port: 8443, InboundPort: 1080,
	}
	if err := m.store.writeMeta("xray1", meta); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseLink("vless://uuid@new.example.org:443?type=grpc&security=tls")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.scanProfiles(parsed, buildOutbound(parsed), ""); err != errDuplicate {
		t.Fatalf("same effective outbound accepted: %v", err)
	}
}

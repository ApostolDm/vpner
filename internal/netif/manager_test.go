package netif

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func benchmarkManager(b *testing.B) (*Manager, []string) {
	b.Helper()
	path := filepath.Join(b.TempDir(), "vpn_interfaces.yaml")
	m := NewInterfaceManager(path)
	var names []string
	for i := range 12 {
		id := fmt.Sprintf("Wireguard%d", i)
		if err := m.store.Add(id, Interface{Type: "Wireguard", SystemName: fmt.Sprintf("wg%d", i)}); err != nil {
			b.Fatal(err)
		}
		names = append(names, id)
	}
	return m, names
}

func BenchmarkResolveTrackedInterfaces(b *testing.B) {
	m, names := benchmarkManager(b)
	for b.Loop() {
		resolve := m.SystemNameResolver()
		for _, id := range names {
			if _, err := resolve(id); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func TestStorePreservesInvalidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "interfaces.yaml")
	store := newTrackedStore(path)
	const invalid = "interfaces: ["
	if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.Add("vpn", Interface{}); err == nil {
		t.Fatal("overwrote a malformed file")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != invalid {
		t.Fatalf("file changed: %q, %v", data, err)
	}
}

func TestResolverSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "interfaces.yaml")
	m := NewInterfaceManager(path)
	cfg, err := m.LoadInterfacesFromFile()
	if err != nil || len(cfg.Interfaces) != 0 {
		t.Fatalf("initial load: %v, %v", cfg, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("read created a file: %v", err)
	}
	if err := m.store.Add("vpn", Interface{SystemName: "wg0"}); err != nil {
		t.Fatal(err)
	}
	resolve := m.SystemNameResolver()
	if got, err := resolve("vpn"); err != nil || got != "wg0" {
		t.Fatalf("resolve = %q, %v", got, err)
	}
	if err := m.DeleteInterface("vpn"); err != nil {
		t.Fatal(err)
	}
	if got, err := resolve("vpn"); err != nil || got != "wg0" {
		t.Fatalf("snapshot changed: %q, %v", got, err)
	}
	if _, err := m.SystemNameResolver()("vpn"); err == nil {
		t.Fatal("new pass retained a stale interface")
	}
}

func TestStorePreservesSymlinkAndRejectsMultipleDocuments(t *testing.T) {
	dir := t.TempDir()
	data, path := filepath.Join(dir, "data"), filepath.Join(dir, "interfaces.yaml")
	if err := os.WriteFile(data, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("data", path); err != nil {
		t.Fatal(err)
	}
	store := newTrackedStore(path)
	if err := store.Add("vpn", Interface{Type: "Wireguard"}); err != nil {
		t.Fatal(err)
	}
	if link, err := os.Readlink(path); err != nil || link != "data" {
		t.Fatalf("configuration link replaced: %q, %v", link, err)
	}
	if _, found := newTrackedStore(data).LookupInterface("vpn"); !found {
		t.Fatal("missing interface in symlink target")
	}
	const multi = "interfaces: {}\n---\ninterfaces: {old: {}}\n"
	if err := os.WriteFile(data, []byte(multi), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.Add("vpn", Interface{}); err == nil {
		t.Fatal("overwriting multiple YAML documents")
	}
	if got, err := os.ReadFile(data); err != nil || string(got) != multi {
		t.Fatalf("lost user configuration: %q, %v", got, err)
	}
}

func TestStoreCreatesMissingSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "interfaces.yaml")
	target := filepath.Join(dir, "new.yaml")
	if err := os.Symlink("alias", path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := newTrackedStore(path).Add("vpn", Interface{Type: "Wireguard"}); err != nil {
		t.Fatal(err)
	}
	if _, found := newTrackedStore(target).LookupInterface("vpn"); !found {
		t.Fatal("missing interface in symlink target")
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, target); err != nil {
		t.Fatal(err)
	}
	if err := newTrackedStore(path).Add("vpn", Interface{}); err == nil {
		t.Fatal("overwrote a symlink loop")
	}
}

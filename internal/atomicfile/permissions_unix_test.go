//go:build unix

package atomicfile

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPrivateModeUnderRestrictiveUmask(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	previous := syscall.Umask(0777)
	defer syscall.Umask(previous)
	if err := Write(path, []byte("config"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private config not readable by its owner: %v, %v", info, err)
	}
}

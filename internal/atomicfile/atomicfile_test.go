package atomicfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if err := Write(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	fail := errors.New("validation failed")
	err := Replace(path, 0755, func(w io.Writer) error {
		if _, err := io.WriteString(w, "incomplete"); err != nil {
			return err
		}
		return fail
	})
	if !errors.Is(err, fail) {
		t.Fatalf("Replace returned %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "old" {
		t.Fatalf("old file = %q, %v", data, err)
	}
	if err := Write(path, []byte("new"), 0755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0755 {
		t.Fatalf("wrong file permissions: %v, %v", info, err)
	}
	if err := Write(dir, []byte("cannot replace a directory"), 0600); err == nil {
		t.Fatal("expected rename to fail")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("unexpected files: %v, %v", entries, err)
	}
}

func TestConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state")
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			if err := Write(path, []byte{byte(i)}, 0600); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	data, err := os.ReadFile(path)
	if err != nil || len(data) != 1 || data[0] >= 12 {
		t.Fatalf("state = %v, %v", data, err)
	}
}

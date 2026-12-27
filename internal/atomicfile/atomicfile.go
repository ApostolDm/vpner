// Package atomicfile publishes complete files with a rename on the same filesystem.
package atomicfile

import (
	"io"
	"os"
	"path/filepath"
)

// Write replaces path with data. The parent directory must already exist.
func Write(path string, data []byte, mode os.FileMode) error {
	return Replace(path, mode, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// Replace keeps the old file intact if writing or validating its replacement
// fails. The callback may stream data without buffering it all in memory.
func Replace(path string, mode os.FileMode, write func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".vpner-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := writeTemp(f, mode, write); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func writeTemp(f *os.File, mode os.FileMode, write func(io.Writer) error) (err error) {
	defer func() {
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
	}()
	if err := write(f); err != nil {
		return err
	}
	// Even CreateTemp's 0600 is subject to the process umask.
	return f.Chmod(mode)
}

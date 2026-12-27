package netif

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/ApostolDmitry/vpner/internal/atomicfile"
	"gopkg.in/yaml.v3"
)

type trackedStore struct {
	outputFile string
	mu         sync.RWMutex
}

func newTrackedStore(outputFile string) *trackedStore {
	return &trackedStore{outputFile: outputFile}
}

func (s *trackedStore) Load() (*VPNInterfaces, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return readInterfaces(s.outputFile)
}

func (s *trackedStore) Add(id string, iface Interface) error {
	return s.modify(func(items map[string]Interface) error {
		if _, exists := items[id]; exists {
			return fmt.Errorf("interface %s already added", id)
		}
		items[id] = iface
		return nil
	})
}

func (s *trackedStore) Delete(id string) error {
	return s.modify(func(items map[string]Interface) error {
		if _, exists := items[id]; !exists {
			return fmt.Errorf("interface %s not found", id)
		}
		delete(items, id)
		return nil
	})
}

func (s *trackedStore) LookupType(name string) (string, bool) {
	iface, exists := s.LookupInterface(name)
	return iface.Type, exists
}

func (s *trackedStore) LookupInterface(name string) (Interface, bool) {
	cfg, err := s.Load()
	if err != nil {
		return Interface{}, false
	}
	iface, exists := cfg.Interfaces[name]
	return iface, exists
}

func (s *trackedStore) modify(fn func(map[string]Interface) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	path, err := interfaceWritePath(s.outputFile)
	if err != nil {
		return err
	}
	cfg, err := readInterfaces(path)
	if err != nil {
		return err
	}
	if err := fn(cfg.Interfaces); err != nil {
		return err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("encode interfaces: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return atomicfile.Write(path, data, 0600)
}

// Follow the final component before replacing the file. The administrator
// may have linked a new store before the first interface has been added.
func interfaceWritePath(path string) (string, error) {
	for range 40 {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) || (err == nil && info.Mode()&os.ModeSymlink == 0) {
			return path, nil
		}
		if err != nil {
			return "", err
		}
		target, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			dir, _ := filepath.Split(path)
			target = dir + target
		}
		// Resolve the directory before cleaning ".." across another link.
		dir, file := filepath.Split(target)
		dir, err = filepath.EvalSymlinks(dir)
		if err != nil {
			return "", err
		}
		path = filepath.Join(dir, file)
	}
	return "", fmt.Errorf("too many symlinks resolving %s", path)
}

func readInterfaces(path string) (*VPNInterfaces, error) {
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return &VPNInterfaces{Interfaces: make(map[string]Interface)}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read interfaces: %w", err)
	}
	defer file.Close()
	var cfg VPNInterfaces
	dec := yaml.NewDecoder(file)
	if err := dec.Decode(&cfg); err != nil && err != io.EOF {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return nil, fmt.Errorf("expected a single YAML document in %s", path)
	}
	if cfg.Interfaces == nil {
		cfg.Interfaces = make(map[string]Interface)
	}
	return &cfg, nil
}

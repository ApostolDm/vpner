package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ApostolDmitry/vpner/internal/atomicfile"
)

const (
	configExt = ".json"
	metaExt   = ".meta.json"
	legacyExt = ".yaml"
)

type chainMeta struct {
	Link        string `json:"link,omitempty"`
	Protocol    string `json:"protocol"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	InboundPort int    `json:"inbound_port"`
	AutoRun     bool   `json:"auto_run"`
	XUDPBaseKey string `json:"xudp_base_key,omitempty"`
}

type store struct {
	dir string
}

func (s *store) configPath(name string) string { return filepath.Join(s.dir, name+configExt) }
func (s *store) metaPath(name string) string   { return filepath.Join(s.dir, name+metaExt) }
func (s *store) legacyPath(name string) string { return filepath.Join(s.dir, name+legacyExt) }

func validChainName(name string) bool {
	// "xray1.meta.json" is metadata for xray1, never a separate config.
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name &&
		!strings.HasSuffix(name, ".meta")
}

func (s *store) exists(name string) bool {
	if !validChainName(name) {
		return false
	}
	_, err := os.Stat(s.metaPath(name))
	return err == nil
}

func (s *store) readMeta(name string) (*chainMeta, error) {
	if !validChainName(name) {
		return nil, os.ErrInvalid
	}
	data, err := os.ReadFile(s.metaPath(name))
	if err != nil {
		return nil, err
	}
	var m chainMeta
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *store) writeMeta(name string, m *chainMeta) error {
	if !validChainName(name) {
		return os.ErrInvalid
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(s.metaPath(name), data, 0600)
}

func (s *store) writeConfig(name string, data []byte) error {
	if !validChainName(name) {
		return os.ErrInvalid
	}
	return atomicfile.Write(s.configPath(name), data, 0600)
}

// Publish metadata last. If that fails, restore the previous config, which
// may be the only source of outbound settings for a migrated profile.
func (s *store) writeProfile(name string, meta *chainMeta, data []byte) error {
	if !validChainName(name) {
		return os.ErrInvalid
	}
	path := s.configPath(name)
	previous, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read previous config: %w", err)
	}
	if err := s.writeConfig(name, data); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if err := s.writeMeta(name, meta); err != nil {
		var rollback error
		if previous == nil {
			rollback = removeIfExists(path)
		} else {
			rollback = s.writeConfig(name, previous)
		}
		return errors.Join(fmt.Errorf("write metadata: %w", err), rollback)
	}
	return nil
}

// Repeated starts need not rewrite unchanged profiles on the router's flash.
// Replace symlinks and files with unexpected permissions even if bytes match.
func (s *store) ensureConfig(name string, data []byte) error {
	if !validChainName(name) {
		return os.ErrInvalid
	}
	path := s.configPath(name)
	if info, err := os.Lstat(path); err == nil && info.Mode() == 0600 && info.Size() == int64(len(data)) {
		if previous, err := os.ReadFile(path); err == nil && bytes.Equal(previous, data) {
			return nil
		}
	}
	return s.writeConfig(name, data)
}

func (s *store) readOutbounds(name string) ([]jobj, error) {
	if !validChainName(name) {
		return nil, os.ErrInvalid
	}
	data, err := os.ReadFile(s.configPath(name))
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Outbounds []jobj `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	for _, ob := range cfg.Outbounds {
		flattenSettings(ob)
	}
	return cfg.Outbounds, nil
}

func (s *store) remove(name string) error {
	if !validChainName(name) {
		return os.ErrInvalid
	}
	if s.exists(name) {
		if err := s.archiveLegacy(name); err != nil {
			return fmt.Errorf("archive legacy config: %w", err)
		}
	}
	if err := removeIfExists(s.configPath(name)); err != nil {
		return err
	}
	return removeIfExists(s.metaPath(name))
}

func (s *store) chains() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if name, ok := strings.CutSuffix(e.Name(), metaExt); ok && validChainName(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

func (m *chainMeta) toInfo() ChainInfo {
	return ChainInfo{
		Type:        m.Protocol,
		Host:        m.Address,
		Port:        m.Port,
		AutoRun:     m.AutoRun,
		InboundPort: m.InboundPort,
	}
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

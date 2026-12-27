package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/ApostolDmitry/vpner/internal/logx"
	"gopkg.in/yaml.v3"
)

type legacyConfig struct {
	Inbounds  []map[string]any `yaml:"inbounds"`
	Outbounds []map[string]any `yaml:"outbounds"`
	AutoRun   bool             `yaml:"auto_run"`
	Metadata  struct {
		Protocol   string `yaml:"protocol"`
		RemoteHost string `yaml:"remote_host"`
		RemotePort int    `yaml:"remote_port"`
		SocksPort  int    `yaml:"socks_port"`
	} `yaml:"metadata"`
}

func (s *store) migrateLegacy() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name, ok := strings.CutSuffix(e.Name(), legacyExt)
		if !ok || !validChainName(name) || s.exists(name) {
			continue
		}
		if err := s.migrateOne(name); err != nil {
			logx.Warnf("xray: failed to migrate legacy chain %s: %v", name, err)
		}
	}
}

func (s *store) migrateOne(name string) error {
	data, err := os.ReadFile(s.legacyPath(name))
	if err != nil {
		return err
	}
	var legacy legacyConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&legacy); err != nil {
		return err
	}
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("expected a single YAML document")
	}

	if len(legacy.Outbounds) == 0 {
		return fmt.Errorf("legacy config has no outbounds")
	}
	protocol, host, port := legacyOutboundInfo(legacy.Outbounds)
	meta := &chainMeta{
		Protocol:    firstNonEmpty(legacy.Metadata.Protocol, protocol),
		Address:     firstNonEmpty(legacy.Metadata.RemoteHost, host),
		Port:        firstPositive(legacy.Metadata.RemotePort, port),
		InboundPort: firstPositive(legacy.Metadata.SocksPort, legacyInboundPort(legacy.Inbounds)),
		AutoRun:     legacy.AutoRun,
	}

	cfg := jobj{"inbounds": legacy.Inbounds, "outbounds": legacy.Outbounds}
	cfgJSON, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}

	// A previous migration may have stopped between writing the config and
	// its metadata. Only resume if this really is the same generated config.
	if existing, err := os.ReadFile(s.configPath(name)); err == nil {
		if !bytes.Equal(existing, cfgJSON) {
			return fmt.Errorf("conflicting JSON config already exists")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := s.writeProfile(name, meta, cfgJSON); err != nil {
		return err
	}
	_ = removeIfExists(s.legacyPath(name))
	logx.Infof("xray: migrated legacy chain %s to JSON config", name)
	return nil
}

// Keep a leftover YAML file as a backup when deleting a newer profile.
// Otherwise the next daemon start would import the old chain and its autorun.
func (s *store) archiveLegacy(name string) error {
	path := s.legacyPath(name)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) || (err == nil && info.IsDir()) {
		return nil
	}
	if err != nil {
		return err
	}
	backup, err := os.CreateTemp(s.dir, name+legacyExt+".bak-*")
	if err != nil {
		return err
	}
	if err = backup.Close(); err == nil {
		err = os.Rename(path, backup.Name())
	}
	if err != nil {
		_ = os.Remove(backup.Name())
	}
	return err
}

func legacyOutboundInfo(outbounds []map[string]any) (protocol, host string, port int) {
	if len(outbounds) == 0 {
		return
	}
	ob := outbounds[0]
	protocol, _ = ob["protocol"].(string)
	settings, _ := ob["settings"].(jobj)
	for _, key := range []string{"vnext", "servers"} {
		if list, _ := settings[key].([]any); len(list) > 0 {
			settings, _ = list[0].(jobj)
			break
		}
	}
	host, _ = settings["address"].(string)
	return protocol, host, numericPort(settings["port"])
}

func legacyInboundPort(inbounds []map[string]any) int {
	for _, in := range inbounds {
		if p := numericPort(in["port"]); p > 0 {
			return p
		}
	}
	return 0
}

func numericPort(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case int64:
		return int(t)
	case float64:
		return int(t)
	case string:
		return atoiDefault(t, 0)
	case json.Number:
		if n, err := strconv.Atoi(t.String()); err == nil {
			return n
		}
	}
	return 0
}

func firstPositive(values ...int) int {
	for _, v := range values {
		if v > 0 {
			return v
		}
	}
	return 0
}

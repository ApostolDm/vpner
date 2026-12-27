package rpcclient

import (
	"cmp"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Options struct {
	ConfigPath   string
	SSH          string
	Addr         string
	Unix         string
	Password     string
	Timeout      string
	DefaultChain string
}

type ResolvedOptions struct {
	SSH           string
	SSHKnownHosts string
	Addr          string
	Unix          string
	Password      string
	Timeout       time.Duration
	DefaultChain  string
}

type fileConfig struct {
	SSH           string `yaml:"ssh"`
	SSHKnownHosts string `yaml:"ssh-known-hosts"`
	Addr          string `yaml:"addr"`
	Unix          string `yaml:"unix"`
	Password      string `yaml:"password"`
	Timeout       string `yaml:"timeout"`
	DefaultChain  string `yaml:"default-chain"`
}

const defaultTimeout = 5 * time.Second

func ResolveOptions(opts Options) (ResolvedOptions, error) {
	cfgPath := opts.ConfigPath
	if cfgPath == "" {
		if home, err := os.UserHomeDir(); err == nil {
			cfgPath = filepath.Join(home, ".vpner.cnf")
		}
	}

	if opts.SSH != "" && (opts.Unix != "" || opts.Addr != "" || opts.Password != "") {
		return ResolvedOptions{}, fmt.Errorf("--ssh cannot be combined with --addr, --unix or --password")
	}
	if opts.Unix != "" && opts.Addr != "" {
		return ResolvedOptions{}, fmt.Errorf("--unix cannot be combined with --addr")
	}
	cfg, err := readConfig(cfgPath)
	if err != nil {
		return ResolvedOptions{}, err
	}
	resolved := ResolvedOptions{
		SSH:          opts.SSH,
		Unix:         opts.Unix,
		Addr:         opts.Addr,
		Timeout:      defaultTimeout,
		DefaultChain: cmp.Or(strings.TrimSpace(opts.DefaultChain), strings.TrimSpace(cfg.DefaultChain)),
	}
	if timeout := cmp.Or(strings.TrimSpace(opts.Timeout), strings.TrimSpace(cfg.Timeout)); timeout != "" {
		resolved.Timeout, err = parseTimeout(timeout)
		if err != nil {
			return ResolvedOptions{}, err
		}
	}

	// Select the transport as a unit. A stored Unix socket must not
	// silently override an explicit --addr, or vice versa.
	if opts.SSH == "" && opts.Unix == "" && opts.Addr == "" {
		resolved.SSH, resolved.Unix, resolved.Addr = cfg.SSH, cfg.Unix, cfg.Addr
	}
	if resolved.SSH != "" {
		resolved.SSHKnownHosts = cfg.SSHKnownHosts
		resolved.Addr, resolved.Unix = "", ""
		return resolved, nil
	}
	if resolved.Addr == "" {
		resolved.Unix = cmp.Or(resolved.Unix, "/tmp/vpner.sock")
		resolved.Addr = ":50051"
	}
	// A stored password belongs to its configured endpoint. Do not send
	// it to an unrelated server selected with --addr.
	if resolved.Unix == "" {
		resolved.Password = opts.Password
		if resolved.Addr == cfg.Addr && opts.Password == "" {
			resolved.Password = cfg.Password
		}
	}
	return resolved, nil
}

func readConfig(path string) (fileConfig, error) {
	var cfg fileConfig
	if path == "" {
		return cfg, nil
	}
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	defer file.Close()
	dec := yaml.NewDecoder(file)
	if err := dec.Decode(&cfg); err != nil && err != io.EOF {
		return cfg, err
	}
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return cfg, fmt.Errorf("expected a single YAML document in %s", path)
	}
	return cfg, nil
}

func parseTimeout(value string) (time.Duration, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0, nil
	}
	dur, err := time.ParseDuration(trimmed)
	if err != nil {
		seconds, err := strconv.ParseFloat(trimmed, 64)
		if err != nil || math.IsNaN(seconds) || seconds >= float64(math.MaxInt64)/float64(time.Second) {
			return 0, fmt.Errorf("invalid timeout %q (use 30s or number of seconds)", trimmed)
		}
		if seconds < 0 {
			return 0, fmt.Errorf("timeout must be >= 0")
		}
		dur = time.Duration(seconds * float64(time.Second))
		trimmed, _, _ = strings.Cut(strings.ToLower(trimmed), "e")
	}
	if dur < 0 {
		return 0, fmt.Errorf("timeout must be >= 0")
	}
	// Zero disables the deadline. Reject precision loss for nonzero input.
	if dur == 0 && strings.ContainsAny(trimmed, "123456789") {
		return 0, fmt.Errorf("nonzero timeout must be at least 1ns")
	}
	return dur, nil
}

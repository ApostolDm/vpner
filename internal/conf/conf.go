package conf

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/ApostolDmitry/vpner/internal/matcher"
	"gopkg.in/yaml.v3"
)

type ServerConfig struct {
	Port                 int                 `yaml:"port"`
	Listen               string              `yaml:"listen"`
	MaxConcurrentConn    int                 `yaml:"max-concurrent-connections"`
	Verbose              bool                `yaml:"verbose"`
	CustomResolve        map[string][]string `yaml:"custom-resolve"`
	CustomResolveTimeout int                 `yaml:"custom-resolve-timeout"`
	Cache                *bool               `yaml:"cache"`
	CacheMaxEntries      int                 `yaml:"cache-max-entries"`
	Running              bool                `yaml:"running"`
}

type UpstreamConfig struct {
	Servers            []string `yaml:"servers"`
	FailoverOnly       bool     `yaml:"failover-only"`
	Resolvers          []string `yaml:"resolvers"`
	CacheTTL           int      `yaml:"cache-ttl"`
	InsecureSkipVerify bool     `yaml:"insecure-skip-verify"`

	HTTPTimeout           int  `yaml:"http-timeout"`
	DialTimeout           int  `yaml:"dial-timeout"`
	TLSHandshakeTimeout   int  `yaml:"tls-handshake-timeout"`
	ResponseHeaderTimeout int  `yaml:"response-header-timeout"`
	BootstrapTimeout      int  `yaml:"bootstrap-timeout"`
	MaxCacheEntries       int  `yaml:"max-cache-entries"`
	StaleTTL              int  `yaml:"stale-ttl"`
	CleanupInterval       int  `yaml:"cleanup-interval"`
	MaxConcurrentRequests int  `yaml:"max-concurrent-requests"`
	PreferIPv6            bool `yaml:"prefer-ipv6"`
}

type GRPCTLSConfig struct {
	Cert     string `yaml:"cert"`
	Key      string `yaml:"key"`
	ClientCA string `yaml:"client-ca"`
}

type GRPCTCPConfig struct {
	Enabled bool          `yaml:"enabled"`
	Address string        `yaml:"address"`
	Auth    bool          `yaml:"auth"`
	TLS     GRPCTLSConfig `yaml:"tls"`
}

type GRPCUnixConfig struct {
	Enabled bool   `yaml:"enabled"`
	Path    string `yaml:"path"`
}

type GRPCAuthConfig struct {
	Password string `yaml:"password"`
}

type GRPCConfig struct {
	TCP  GRPCTCPConfig  `yaml:"tcp"`
	Unix GRPCUnixConfig `yaml:"unix"`
	Auth GRPCAuthConfig `yaml:"auth"`
}

type NetworkConfig struct {
	KillSwitch             bool     `yaml:"kill-switch"`
	Exclude                []string `yaml:"exclude"`
	LANInterface           string   `yaml:"lan-interface"`
	LANInterfaces          []string `yaml:"lan-interfaces"`
	EnableIPv6             bool     `yaml:"enable-ipv6"`
	EnableTProxy           bool     `yaml:"enable-tproxy"`
	IPSetDebug             bool     `yaml:"ipset-debug"`
	IPSetStaleQueries      int      `yaml:"ipset-stale-queries"`
	IPSetEntryTimeout      int      `yaml:"ipset-entry-timeout"`
	IPSetKeepalive         *bool    `yaml:"ipset-keepalive"`
	IPSetKeepaliveInterval int      `yaml:"ipset-keepalive-interval"`
	ClampDNSTTL            int      `yaml:"clamp-dns-ttl"`
	ReconcileInterval      int      `yaml:"reconcile-interval"`
	LocalExceptions        []string `yaml:"local-exceptions"`
}

type RuntimeConfig struct {
	MemoryLimitMB int `yaml:"memory-limit-mb"`
	GCPercent     int `yaml:"gc-percent"`
}

type FullConfig struct {
	DNSServer        ServerConfig   `yaml:"dnsServer"`
	GRPC             GRPCConfig     `yaml:"grpc"`
	DoH              UpstreamConfig `yaml:"doh"`
	UnblockRulesPath string         `yaml:"unblock-rules-path"`
	Network          NetworkConfig  `yaml:"network"`
	Runtime          RuntimeConfig  `yaml:"runtime"`
}

// LoadFullConfig validates the file strictly for --check-config.
func LoadFullConfig(path string) (*FullConfig, error) {
	return load(path, nil)
}

// LoadForStartup preserves compatibility with old configs by warning about
// unknown keys. Type errors and malformed YAML are always fatal.
func LoadForStartup(path string, warn func(error)) (*FullConfig, error) {
	return load(path, warn)
}

func load(path string, warn func(error)) (*FullConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config: %w", err)
	}

	var cfg FullConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if _, unknownFields := err.(*yaml.TypeError); warn == nil || !unknownFields {
			return nil, fmt.Errorf("invalid configuration: %w", err)
		}
		// Retry using the same bytes, only when strict decoding failed.
		cfg = FullConfig{}
		if parseErr := yaml.Unmarshal(data, &cfg); parseErr != nil {
			return nil, fmt.Errorf("failed to parse yaml: %w", parseErr)
		}
		warn(fmt.Errorf("unknown keys (ignored): %w", err))
	}
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return nil, fmt.Errorf("expected a single YAML document")
	}
	if err := cfg.DNSServer.normalize(); err != nil {
		return nil, err
	}
	if err := cfg.GRPC.normalize(); err != nil {
		return nil, err
	}
	if err := cfg.Network.normalize(); err != nil {
		return nil, err
	}
	if cfg.UnblockRulesPath == "" {
		cfg.UnblockRulesPath = "/opt/etc/vpner/vpner_unblock.yaml"
	}
	if cfg.DoH.CacheTTL == 0 {
		cfg.DoH.CacheTTL = 300
	}
	if cfg.Runtime.MemoryLimitMB == 0 {
		cfg.Runtime.MemoryLimitMB = 64
	}
	if cfg.Runtime.GCPercent == 0 {
		cfg.Runtime.GCPercent = 50
	}

	return &cfg, nil
}

func (cfg *ServerConfig) normalize() error {
	if cfg.Port == 0 {
		cfg.Port = 53
	}
	if cfg.Listen != "" {
		port, err := listenPort("udp", cfg.Listen)
		if err != nil {
			return fmt.Errorf("dnsServer.listen: %w", err)
		}
		cfg.Port = port
	}
	// Explicit listen addresses may request an ephemeral port with :0.
	if cfg.Port < 0 || cfg.Port > 65535 {
		return fmt.Errorf("DNS port must be between 1 and 65535")
	}
	if cfg.MaxConcurrentConn <= 0 {
		cfg.MaxConcurrentConn = 100
	}
	return nil
}

func listenPort(network, addr string) (int, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	if port == "" {
		return 0, fmt.Errorf("missing port in address %q", addr)
	}
	return net.LookupPort(network, port)
}

func (cfg *GRPCConfig) normalize() error {
	if cfg.TCP.Address == "" {
		cfg.TCP.Address = ":50051"
	}
	if cfg.Unix.Enabled && strings.TrimSpace(cfg.Unix.Path) == "" {
		return fmt.Errorf("grpc.unix.path is required when the Unix socket is enabled")
	}
	if tcp := cfg.TCP; tcp.Enabled {
		if _, err := listenPort("tcp", tcp.Address); err != nil {
			return fmt.Errorf("grpc.tcp.address: %w", err)
		}
		if tcp.TLS != (GRPCTLSConfig{}) && (tcp.TLS.Cert == "" || tcp.TLS.Key == "") {
			return fmt.Errorf("grpc.tcp.tls requires both cert and key")
		}
	}
	return nil
}

func (cfg *NetworkConfig) normalize() error {
	for j, raw := range cfg.Exclude {
		pattern := matcher.Normalize(raw)
		if matcher.Validate(pattern) != nil || matcher.Network(pattern).IsValid() || strings.Trim(pattern, "*.") == "" || strings.ContainsAny(pattern, ":@") {
			return fmt.Errorf("network.exclude: expected a domain or wildcard pattern, got %q", raw)
		}
		cfg.Exclude[j] = pattern
	}
	cfg.LANInterfaces = normalizeInterfaces(cfg.LANInterfaces, cfg.LANInterface)
	if len(cfg.LANInterfaces) == 0 {
		cfg.LANInterfaces = []string{"br0"}
	}
	switch {
	case cfg.IPSetEntryTimeout == 0:
		cfg.IPSetEntryTimeout = 3600
	case cfg.IPSetEntryTimeout < 0:
		cfg.IPSetEntryTimeout = 0
	case cfg.IPSetEntryTimeout < 60:
		cfg.IPSetEntryTimeout = 60
	}
	if cfg.IPSetKeepaliveInterval < 0 {
		cfg.IPSetKeepaliveInterval = 0
	}
	switch {
	case cfg.ClampDNSTTL == 0:
		cfg.ClampDNSTTL = autoClampTTL(cfg.IPSetEntryTimeout)
	case cfg.ClampDNSTTL < 0:
		cfg.ClampDNSTTL = 0
	}
	if cfg.KillSwitch && cfg.IPSetEntryTimeout > 0 {
		// A client must re-query before a throttled ipset entry can expire.
		if limit := autoClampTTL(cfg.IPSetEntryTimeout); cfg.ClampDNSTTL == 0 || cfg.ClampDNSTTL > limit {
			cfg.ClampDNSTTL = limit
		}
	}
	return nil
}

func autoClampTTL(entryTimeout int) int {
	if entryTimeout <= 0 {
		return 0
	}
	window := entryTimeout / 4
	if window < 30 {
		window = 30
	}
	if window > 300 {
		window = 300
	}
	if window > entryTimeout/2 {
		window = entryTimeout / 2
	}
	return entryTimeout - window
}

func normalizeInterfaces(list []string, fallback string) []string {
	var result []string
	seen := make(map[string]struct{})
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		if _, ok := seen[value]; ok {
			return
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	for _, value := range list {
		add(value)
	}
	if len(result) == 0 {
		add(fallback)
	}
	return result
}

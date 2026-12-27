package proxy

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ApostolDmitry/vpner/internal/logx"
)

const (
	defaultXrayBaseDir = "/opt/etc/vpner/xray"
	minInboundPort     = 1080
	maxInboundPort     = 20000
)

type ChainInfo struct {
	Type        string `json:"type"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	AutoRun     bool   `json:"auto_run"`
	InboundPort int    `json:"inbound_port"`
}

type Manager struct {
	mu             sync.RWMutex
	store          *store
	tproxyEnabled  bool
	xrayBinary     os.FileInfo
	legacySettings bool
}

func New(tproxyEnabled bool) (*Manager, error) {
	return newManager(defaultXrayBaseDir, tproxyEnabled)
}

func newManager(dir string, tproxyEnabled bool) (*Manager, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("failed to prepare xray directory %s: %w", dir, err)
	}
	m := &Manager{store: &store{dir: dir}, tproxyEnabled: tproxyEnabled}
	m.store.migrateLegacy()
	return m, nil
}

func (x *Manager) Create(link string, autoRun bool) (string, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.save("", link, &chainMeta{AutoRun: autoRun})
}

func (x *Manager) Update(name, link string) error {
	x.mu.Lock()
	defer x.mu.Unlock()

	meta, err := x.store.readMeta(name)
	if err != nil {
		return notFound(name, err)
	}
	_, err = x.save(name, link, meta)
	return err
}

func (x *Manager) save(name, raw string, meta *chainMeta) (string, error) {
	link, err := ParseLink(raw)
	if err != nil {
		return "", err
	}
	if err := x.checkXrayBinary(context.Background()); err != nil {
		return "", err
	}
	data, err := x.checkedConfig(link, meta, name)
	if err != nil {
		return "", err
	}
	if name == "" {
		name = x.uniqueName()
	}
	meta.Link = raw
	meta.Protocol = string(link.Protocol)
	meta.Address = link.Address
	meta.Port = link.Port
	if !validXUDPBaseKey(meta.XUDPBaseKey) {
		meta.XUDPBaseKey = newXUDPBaseKey()
	}
	if err := x.store.writeProfile(name, meta, data); err != nil {
		return "", err
	}
	return name, nil
}

func (x *Manager) checkedConfig(link *Link, meta *chainMeta, exclude string) ([]byte, error) {
	outbound := buildOutbound(link)
	used, err := x.scanProfiles(link, outbound, exclude)
	if err != nil {
		return nil, err
	}
	if meta.InboundPort == 0 {
		meta.InboundPort, err = findFreePort(used)
		if err != nil {
			return nil, err
		}
	}
	data, err := x.renderConfig(meta.InboundPort, outbound)
	if err != nil {
		return nil, err
	}
	return data, validateConfig(context.Background(), data)
}

// Xray accepts JSON on stdin. Keep validation copies of credentials off disk.
func validateConfig(ctx context.Context, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "xray", "run", "-test", "-config", "stdin:")
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	msg := strings.TrimSpace(string(out))
	if lines := strings.Split(msg, "\n"); len(lines) > 3 {
		msg = strings.Join(lines[len(lines)-3:], "\n")
	}
	return fmt.Errorf("xray rejected the generated config (%v): %s", err, msg)
}

func (x *Manager) Delete(name string) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.store.remove(name)
}

func (x *Manager) SetAutoRun(name string, autoRun bool) error {
	x.mu.Lock()
	defer x.mu.Unlock()

	meta, err := x.store.readMeta(name)
	if err != nil {
		return notFound(name, err)
	}
	if meta.AutoRun == autoRun {
		return nil
	}
	meta.AutoRun = autoRun
	return x.store.writeMeta(name, meta)
}

// Start calls launched once after the process has started and waits for exit.
func (x *Manager) Start(ctx context.Context, name string, launched func()) error {
	x.mu.Lock()
	err := ctx.Err()
	if err == nil {
		err = x.checkXrayBinary(ctx)
	}
	x.mu.Unlock()
	if err != nil {
		return err
	}
	path, xudpKey, err := x.prepareConfig(name)
	if err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, "xray", "run", "-config", path)
	cmd.Env = append(os.Environ(), xudpBaseKeyEnv+"="+xudpKey)
	prefix := fmt.Sprintf("xray-%s", name)
	cmd.Stdout = logx.NewStreamWriter(prefix, logx.LevelInfo)
	cmd.Stderr = logx.NewStreamWriter(prefix, logx.LevelWarn)

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start xray: %w", err)
	}
	launched()
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		logx.Errorf("[%s] exited with error: %v", prefix, err)
		return err
	}
	logx.Infof("[%s] exited cleanly", prefix)
	return nil
}

func (x *Manager) prepareConfig(name string) (string, string, error) {
	x.mu.Lock()
	defer x.mu.Unlock()

	meta, err := x.store.readMeta(name)
	if err != nil {
		return "", "", notFound(name, err)
	}
	if !validXUDPBaseKey(meta.XUDPBaseKey) {
		meta.XUDPBaseKey = newXUDPBaseKey()
		if err := x.store.writeMeta(name, meta); err != nil {
			return "", "", fmt.Errorf("failed to persist xudp key: %w", err)
		}
	}

	var outbounds []jobj
	if meta.Link != "" {
		parsed, err := ParseLink(meta.Link)
		if err != nil {
			return "", "", err
		}
		outbounds = []jobj{buildOutbound(parsed)}
	} else {
		outbounds, err = x.store.readOutbounds(name)
		if err != nil {
			return "", "", err
		}
		if len(outbounds) == 0 {
			return "", "", fmt.Errorf("config %s has no outbounds", name)
		}
	}
	data, err := x.renderConfig(meta.InboundPort, outbounds...)
	if err != nil {
		return "", "", err
	}
	if err := x.store.ensureConfig(name, data); err != nil {
		return "", "", err
	}
	return x.store.configPath(name), meta.XUDPBaseKey, nil
}

const xudpBaseKeyEnv = "XRAY_XUDP_BASEKEY"

func newXUDPBaseKey() string {
	key := make([]byte, 32)
	if _, err := cryptorand.Read(key); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(key)
}

func validXUDPBaseKey(key string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(key)
	return err == nil && len(decoded) == 32
}

func (x *Manager) List() ([]string, error) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.store.chains()
}

func (x *Manager) ListAuto() ([]string, error) {
	x.mu.RLock()
	defer x.mu.RUnlock()

	names, err := x.store.chains()
	if err != nil {
		return nil, err
	}
	var auto []string
	for _, n := range names {
		if m, err := x.store.readMeta(n); err == nil && m.AutoRun {
			auto = append(auto, n)
		}
	}
	return auto, nil
}

func (x *Manager) Infos() (map[string]ChainInfo, error) {
	x.mu.RLock()
	defer x.mu.RUnlock()

	names, err := x.store.chains()
	if err != nil {
		return nil, err
	}
	out := make(map[string]ChainInfo, len(names))
	for _, n := range names {
		if m, err := x.store.readMeta(n); err == nil {
			out[n] = m.toInfo()
		}
	}
	return out, nil
}

func (x *Manager) Get(name string) (ChainInfo, error) {
	x.mu.RLock()
	defer x.mu.RUnlock()

	meta, err := x.store.readMeta(name)
	if err != nil {
		return ChainInfo{}, notFound(name, err)
	}
	return meta.toInfo(), nil
}

func (x *Manager) Test(name string) (string, error) {
	x.mu.RLock()
	meta, err := x.store.readMeta(name)
	configPath := x.store.configPath(name)
	x.mu.RUnlock()
	if err != nil {
		return "", notFound(name, err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s):\n", name, meta.Protocol)

	if _, statErr := os.Stat(configPath); statErr != nil {
		b.WriteString("  config:  MISSING\n")
	} else if binary, _, err := xrayExecutable(); err != nil {
		fmt.Fprintf(&b, "  config:  could not validate (%v)\n", err)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, terr := exec.CommandContext(ctx, binary, "run", "-test", "-config", configPath).CombinedOutput()
		cancel()
		if terr == nil {
			b.WriteString("  config:  OK\n")
		} else {
			fmt.Fprintf(&b, "  config:  could not validate (%v): %s\n", terr, strings.TrimSpace(string(out)))
		}
	}

	if meta.Protocol == string(ProtoHysteria2) && meta.Address != "" {
		fmt.Fprintf(&b, "  server:  udp/quic endpoint %s (not probed)\n", net.JoinHostPort(meta.Address, strconv.Itoa(meta.Port)))
	} else if meta.Address != "" && meta.Port > 0 {
		addr := net.JoinHostPort(meta.Address, strconv.Itoa(meta.Port))
		conn, derr := net.DialTimeout("tcp", addr, 5*time.Second)
		if derr == nil {
			_ = conn.Close()
			fmt.Fprintf(&b, "  server:  reachable (%s)\n", addr)
		} else {
			fmt.Fprintf(&b, "  server:  UNREACHABLE (%s): %v\n", addr, derr)
		}
	}

	if meta.InboundPort > 0 {
		if isPortFree(meta.InboundPort) {
			fmt.Fprintf(&b, "  inbound: not listening on :%d (chain stopped?)\n", meta.InboundPort)
		} else {
			fmt.Fprintf(&b, "  inbound: listening on :%d\n", meta.InboundPort)
		}
	}

	return b.String(), nil
}

func (x *Manager) IsChain(name string) bool {
	if !strings.HasPrefix(name, "xray") {
		return false
	}
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.store.exists(name)
}

func (x *Manager) uniqueName() string {
next:
	for i := 1; ; i++ {
		name := fmt.Sprintf("xray%d", i)
		// Incomplete migrations and manual configs have no metadata file.
		for _, path := range []string{x.store.metaPath(name), x.store.configPath(name), x.store.legacyPath(name)} {
			if _, err := os.Lstat(path); err == nil {
				continue next
			}
		}
		return name
	}
}

// scanProfiles checks duplicates and gathers reserved ports in a single
// pass. Only rebuild a stored link when it can represent the same endpoint.
func (x *Manager) scanProfiles(link *Link, outbound jobj, exclude string) (map[int]bool, error) {
	names, err := x.store.chains()
	if err != nil {
		return nil, err
	}
	used := make(map[int]bool, len(names))
	var fp string
	for _, name := range names {
		if name == exclude {
			continue
		}
		meta, err := x.store.readMeta(name)
		if err == nil {
			used[meta.InboundPort] = true
		}
		current := x.currentOutbound(name, meta, link)
		if current == nil {
			continue
		}
		if fp == "" {
			fp = fingerprint(outbound)
		}
		if fingerprint(current) == fp {
			return nil, errDuplicate
		}
	}
	return used, nil
}

var errDuplicate = errors.New("duplicate configuration exists")

func (x *Manager) currentOutbound(name string, meta *chainMeta, candidate *Link) jobj {
	if meta != nil && meta.Link != "" {
		if parsed, err := ParseLink(meta.Link); err == nil {
			// Start rebuilds the config from Link, even if the cached address
			// and port no longer match it after a manual edit.
			if parsed.Address != candidate.Address || parsed.Port != candidate.Port {
				return nil
			}
			return buildOutbound(parsed)
		}
	}
	outbounds, err := x.store.readOutbounds(name)
	if err != nil || len(outbounds) == 0 {
		return nil
	}
	return outbounds[0]
}

func findFreePort(used map[int]bool) (int, error) {
	span := maxInboundPort - minInboundPort
	for i := 0; i < 1000; i++ {
		port := minInboundPort + rand.Intn(span)
		if used[port] {
			continue
		}
		if isPortFree(port) {
			return port, nil
		}
	}
	return 0, fmt.Errorf("no free port found")
}

func fingerprint(ob jobj) string {
	data, _ := json.Marshal(ob)
	return string(data)
}

func xrayExecutable() (string, os.FileInfo, error) {
	path, err := exec.LookPath("xray")
	if err != nil {
		return "", nil, fmt.Errorf("xray binary not found in PATH: %w", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", nil, fmt.Errorf("xray binary %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("xray binary %s is not a regular file", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return "", nil, fmt.Errorf("xray binary %s is group/world-writable (%#o); refusing to run", path, info.Mode().Perm())
	}
	return path, info, nil
}

func (x *Manager) checkXrayBinary(ctx context.Context) error {
	_, info, err := xrayExecutable()
	if err != nil {
		return err
	}
	// Probe the installed parser once per executable. Entware may backport
	// config changes, so testing a local example is safer than version checks.
	if x.xrayBinary == nil || !os.SameFile(x.xrayBinary, info) || !x.xrayBinary.ModTime().Equal(info.ModTime()) {
		const probe = `{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}}]}`
		err := validateConfig(ctx, []byte(probe))
		if err != nil && !strings.Contains(err.Error(), "vnext") {
			return fmt.Errorf("check Xray settings format: %w", err)
		}
		x.legacySettings = err != nil
		x.xrayBinary = info
	}
	return nil
}

func isPortFree(port int) bool {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		return false
	}
	_ = udp.Close()
	return true
}

func notFound(name string, err error) error {
	if os.IsNotExist(err) {
		return fmt.Errorf("no such xray config: %s", name)
	}
	return err
}

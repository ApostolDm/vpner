package firewall

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ApostolDmitry/vpner/internal/logx"
)

const (
	keepaliveIntervalFloor = 30 * time.Second
	keepaliveIntervalCap   = 300 * time.Second
)

var conntrackPaths = []string{"/proc/net/nf_conntrack", "/proc/net/ip_conntrack"}

type KeepaliveOptions struct {
	EntryTimeout int
	Interval     int
	Enabled      bool
	Debug        bool
}

type KeepaliveSweeper struct {
	registry        *IPSetRegistry
	entryTimeout    int
	interval        time.Duration
	threshold       int
	debug           bool
	legacyAdd       bool
	disabled        bool
	conntrackMisses int
}

const conntrackMissLimit = 3

func NewKeepaliveSweeper(registry *IPSetRegistry, opts KeepaliveOptions) *KeepaliveSweeper {
	if !opts.Enabled || opts.EntryTimeout <= 0 || registry == nil {
		return nil
	}
	if err := initCheck(); err != nil {
		logx.Warnf("ipset keepalive disabled: %v", err)
		return nil
	}
	legacyAdd := false
	if version, err := getIpsetVersionString(); err == nil && compareVersions(version, timeoutRefreshVersion) < 0 {
		legacyAdd = true
	}
	interval := keepaliveInterval(opts.EntryTimeout, opts.Interval)
	return &KeepaliveSweeper{
		registry:     registry,
		entryTimeout: opts.EntryTimeout,
		interval:     interval,
		threshold:    refreshThreshold(opts.EntryTimeout, interval),
		debug:        opts.Debug,
		legacyAdd:    legacyAdd,
	}
}

func (k *KeepaliveSweeper) Interval() time.Duration {
	return k.interval
}

func (k *KeepaliveSweeper) Threshold() int {
	return k.threshold
}

func keepaliveInterval(entryTimeout, override int) time.Duration {
	timeout := time.Duration(entryTimeout) * time.Second
	interval := timeout / 6
	if override > 0 {
		interval = time.Duration(override) * time.Second
	} else if interval > keepaliveIntervalCap {
		interval = keepaliveIntervalCap
	}
	if max := timeout * 3 / 8; interval > max {
		interval = max
	}
	if interval < keepaliveIntervalFloor {
		interval = keepaliveIntervalFloor
	}
	return interval
}

func refreshThreshold(entryTimeout int, interval time.Duration) int {
	threshold := int64(2 * interval / time.Second)
	if limit := int64(entryTimeout) * 3 / 4; threshold > limit {
		threshold = limit
	}
	return int(threshold)
}

type keepaliveEntry struct {
	Entry   string
	Timeout int
	Comment string
}

func scanSaveEntries(r io.Reader, name string, fn func(keepaliveEntry)) error {
	return scanSetRows(r, name, "", func(row []byte) {
		timeout, ok := parseTimeoutValue(row)
		if !ok {
			return
		}
		line := string(row)
		ip, _, _ := strings.Cut(line, " ")
		fn(keepaliveEntry{Entry: ip, Timeout: timeout, Comment: parseCommentFromLine(line)})
	})
}

func (k *KeepaliveSweeper) isCandidate(entry keepaliveEntry) (string, bool) {
	if entry.Timeout <= 0 || entry.Timeout >= k.threshold {
		return "", false
	}
	if strings.Contains(entry.Entry, "/") {
		return "", false
	}
	ip := net.ParseIP(entry.Entry)
	if ip == nil {
		return "", false
	}
	if !managedRuleComment(entry.Comment) || !safeIPSetComment(entry.Comment) {
		return "", false
	}
	return ip.String(), true
}

func conntrackActive(r io.Reader, want map[string]keepaliveEntry) ([]keepaliveEntry, error) {
	var active []keepaliveEntry
	scanner := bufio.NewScanner(r)
	for len(want) > 0 && scanner.Scan() {
		_, rest, ok := bytes.Cut(scanner.Bytes(), []byte("dst="))
		if !ok {
			continue
		}
		dst, _, _ := bytes.Cut(rest, []byte(" "))
		// IPv4 is already canonical. Avoid copying and parsing every flow.
		if entry, ok := want[string(dst)]; ok {
			active = append(active, entry)
			delete(want, string(dst))
			continue
		}
		if !bytes.Contains(dst, []byte(":")) {
			continue
		}
		ip := net.ParseIP(string(dst))
		if ip == nil {
			continue
		}
		key := ip.String()
		if entry, ok := want[key]; ok {
			active = append(active, entry)
			delete(want, key)
		}
	}
	return active, scanner.Err()
}

func openConntrack() (*os.File, bool, error) {
	var errs []error
	missing := true
	for _, path := range conntrackPaths {
		file, err := os.Open(path)
		if err != nil {
			if !os.IsNotExist(err) {
				missing = false
			}
			errs = append(errs, err)
			continue
		}
		return file, false, nil
	}
	return nil, missing, errors.Join(errs...)
}

func managedSetNames() ([]string, error) {
	sets, err := listIPSetNames()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, name := range sets {
		if strings.HasPrefix(name, defaultTag+"-") && name != "vpner-direct" && name != "vpner-direct-6" {
			names = append(names, name)
		}
	}
	return names, nil
}

func buildKeepaliveScript(name string, entries []keepaliveEntry, timeout int, legacy bool) string {
	var buf strings.Builder
	seconds := strconv.Itoa(timeout)
	for _, entry := range entries {
		if legacy {
			buf.WriteString("del ")
			buf.WriteString(name)
			buf.WriteByte(' ')
			buf.WriteString(entry.Entry)
			buf.WriteByte('\n')
		}
		appendSetAdd(&buf, name, entry.Entry, seconds, entry.Comment)
	}
	return buf.String()
}

func (k *KeepaliveSweeper) SweepOnce() bool {
	if k == nil || k.disabled {
		return false
	}
	names, err := managedSetNames()
	if err != nil {
		logx.Debugf("keepalive: list sets: %v", err)
		return true
	}
	for _, name := range names {
		if !k.sweepSet(name) {
			return false
		}
	}
	return true
}

func (k *KeepaliveSweeper) collectCandidates(name string) (map[string]keepaliveEntry, error) {
	want := make(map[string]keepaliveEntry)
	err := readSet(name, func(r io.Reader) error {
		return scanSaveEntries(r, name, func(entry keepaliveEntry) {
			if key, ok := k.isCandidate(entry); ok {
				want[key] = entry
			}
		})
	})
	return want, err
}

func (k *KeepaliveSweeper) sweepSet(name string) bool {
	want, err := k.collectCandidates(name)
	if err != nil {
		logx.Debugf("keepalive: save %s: %v", name, err)
		return true
	}
	if len(want) == 0 {
		return true
	}

	file, missing, err := openConntrack()
	if err != nil {
		if missing {
			if k.conntrackMisses++; k.conntrackMisses >= conntrackMissLimit {
				k.disabled = true
				logx.Warnf("ipset keepalive disabled: conntrack unreadable: %v", err)
				return false
			}
		}
		logx.Warnf("keepalive: conntrack read failed, skipping sweep: %v", err)
		return true
	}
	k.conntrackMisses = 0
	active, err := conntrackActive(file, want)
	file.Close()
	if err != nil {
		logx.Warnf("keepalive: scanning conntrack failed: %v", err)
		return true
	}
	if len(active) == 0 {
		return true
	}
	k.refreshActive(name, active)
	return true
}

func (k *KeepaliveSweeper) refreshActive(name string, active []keepaliveEntry) {
	unlock := k.registry.LockSet(name)
	defer unlock()

	current, err := k.collectCandidates(name)
	if err != nil {
		logx.Debugf("keepalive: re-read %s: %v", name, err)
		return
	}
	entries := stillEligible(active, current)
	if len(entries) == 0 {
		return
	}
	if err := restoreEntries(buildKeepaliveScript(name, entries, k.entryTimeout, k.legacyAdd)); err != nil {
		logx.Warnf("keepalive: refresh %s: %v", name, err)
		return
	}
	if k.debug {
		for _, entry := range entries {
			logx.Infof("ipset add: set=%s entry=%s reason=keepalive remaining=%d timeout=%d", name, entry.Entry, entry.Timeout, k.entryTimeout)
		}
	}
}

func stillEligible(active []keepaliveEntry, current map[string]keepaliveEntry) []keepaliveEntry {
	var out []keepaliveEntry
	for _, entry := range active {
		ip := net.ParseIP(entry.Entry)
		if ip == nil {
			continue
		}
		if fresh, ok := current[ip.String()]; ok {
			out = append(out, fresh)
		}
	}
	return out
}

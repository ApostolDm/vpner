package firewall

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/ApostolDmitry/vpner/internal/logx"
)

const (
	minIpsetVersion       = "6.0"
	timeoutRefreshVersion = "6.20"
	maxIpsetNameLen       = 31
)

func tempSetName(base, suffix string) string {
	name := base + suffix
	if len(name) <= maxIpsetNameLen {
		return name
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(base))
	return fmt.Sprintf("vt%08x%s", h.Sum32(), suffix)
}

func warnIfTimeoutRefreshUnsupported() {
	if err := initCheck(); err != nil {
		return
	}
	version, err := getIpsetVersionString()
	if err != nil {
		return
	}
	if compareVersions(version, timeoutRefreshVersion) < 0 {
		logx.Warnf("ipset %s is older than %s: `add -exist` may not refresh entry timeouts; consider ipset-entry-timeout: -1", version, timeoutRefreshVersion)
	}
}

var (
	ipsetPath            string
	errIpsetNotFound     = errors.New("ipset utility not found")
	errIpsetNotSupported = fmt.Errorf("ipset version must be >= %s", minIpsetVersion)
)

const (
	ipsetHashSize = 1024
	ipsetMaxElem  = 65536
)

type IPSet struct {
	Name    string
	Family  string
	Timeout int
}

var initCheck = sync.OnceValue(func() error {
	path, err := exec.LookPath("ipset")
	if err != nil {
		return errIpsetNotFound
	}
	ipsetPath = path

	supported, err := getIpsetSupportedVersion()
	if err != nil {
		logx.Warnf("ipset: failed to detect version, assuming supported: %v", err)
	} else if !supported {
		return errIpsetNotSupported
	}

	return nil
})

func listIPSetNames() ([]string, error) {
	if err := initCheck(); err != nil {
		return nil, err
	}
	out, err := exec.Command(ipsetPath, "list", "-n").Output()
	if err != nil {
		return nil, fmt.Errorf("ipset list -n: %w", err)
	}
	return strings.Fields(string(out)), nil
}

func ipsetPresent(name string) bool {
	return exec.Command(ipsetPath, "-q", "-t", "list", name).Run() == nil
}

func EnsureIPSet(name, family string, timeout int) (*IPSet, error) {
	if err := initCheck(); err != nil {
		return nil, err
	}
	if family == "" {
		family = "inet"
	}
	s := &IPSet{Name: name, Family: family, Timeout: timeout}
	if ipsetPresent(name) {
		return s, ensureSetProperties(name, s)
	}
	return s, createSet(name, s, true)
}

func createSet(name string, s *IPSet, allowExisting bool) error {
	var args []string
	if allowExisting {
		args = append(args, "-exist")
	}
	args = append(args, "create", name, "hash:net",
		"family", s.Family,
		"hashsize", strconv.Itoa(ipsetHashSize),
		"maxelem", strconv.Itoa(ipsetMaxElem))
	if s.Timeout > 0 {
		args = append(args, "timeout", strconv.Itoa(s.Timeout))
	}
	args = append(args, "comment")
	if out, err := exec.Command(ipsetPath, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("failed to create ipset %s: %v (%s)", name, err, out)
	}
	return nil
}

func (s *IPSet) timeoutArgs(timeout int) []string {
	if s.Timeout > 0 || timeout > 0 {
		return []string{"timeout", strconv.Itoa(timeout)}
	}
	return nil
}

func (s *IPSet) Add(entry string, timeout int) error {
	args := []string{"add", s.Name, entry}
	args = append(args, s.timeoutArgs(timeout)...)
	args = append(args, "-exist")

	if out, err := exec.Command(ipsetPath, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("failed to add entry %s: %v (%s)", entry, err, out)
	}
	return nil
}

func appendSetAdd(b *strings.Builder, setName, entry, timeout, comment string) {
	b.WriteString("add ")
	b.WriteString(setName)
	b.WriteByte(' ')
	b.WriteString(entry)
	if timeout != "" {
		b.WriteString(" timeout ")
		b.WriteString(timeout)
	}
	if comment != "" {
		b.WriteString(" comment \"")
		b.WriteString(comment)
		b.WriteByte('"')
	}
	b.WriteByte('\n')
}

func buildBulkAddScript(setName string, entries []string, comment string, timeout int, hasTimeout bool) string {
	var b strings.Builder
	var seconds string
	perEntry := len("add  \n") + len(setName)
	if hasTimeout {
		seconds = strconv.Itoa(timeout)
		perEntry += len(" timeout ") + len(seconds)
	}
	if comment != "" {
		perEntry += len(" comment \"\"") + len(comment)
	}
	size := perEntry * len(entries)
	for _, entry := range entries {
		size += len(entry)
	}
	b.Grow(size)
	for _, entry := range entries {
		appendSetAdd(&b, setName, entry, seconds, comment)
	}
	return b.String()
}

func restoreEntries(script string) error {
	cmd := exec.Command(ipsetPath, "-exist", "restore")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ipset restore: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *IPSet) BulkAddComment(entries []string, comment string, timeout int) error {
	if len(entries) == 0 {
		return nil
	}
	if err := initCheck(); err != nil {
		return err
	}
	if !safeIPSetComment(comment) {
		return fmt.Errorf("invalid characters in ipset comment")
	}
	script := buildBulkAddScript(s.Name, entries, comment, timeout, s.Timeout > 0)
	if err := restoreEntries(script); err != nil {
		return fmt.Errorf("failed to bulk add %d entries to %s: %w", len(entries), s.Name, err)
	}
	return nil
}

func safeIPSetComment(comment string) bool {
	return !strings.ContainsAny(comment, "\"\\\r\n\x00")
}

func destroyIPSet(name string) error {
	out, err := exec.Command(ipsetPath, "destroy", name).CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to destroy ipset %s: %v (%s)", name, err, out)
	}
	return nil
}

func Swap(from, to string) error {
	out, err := exec.Command(ipsetPath, "swap", from, to).CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to swap ipsets %s -> %s: %v (%s)", from, to, err, out)
	}
	return nil
}

func IPSetExists(name string) bool {
	if err := initCheck(); err != nil {
		return false
	}
	return ipsetPresent(name)
}

func getIpsetSupportedVersion() (bool, error) {
	vstring, err := getIpsetVersionString()
	if err != nil {
		return false, err
	}
	return compareVersions(vstring, minIpsetVersion) >= 0, nil
}

func getIpsetVersionString() (string, error) {
	out, err := exec.Command(ipsetPath, "--version").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("failed to get ipset version: %v (%s)", err, out)
	}
	versionMatcher := regexp.MustCompile(`v?(\d+\.\d+)`)
	match := versionMatcher.FindStringSubmatch(string(out))
	if len(match) < 2 {
		return "", fmt.Errorf("could not parse ipset version from output: %s", out)
	}
	return match[1], nil
}

func compareVersions(v1, v2 string) int {
	parts1 := strings.Split(v1, ".")
	parts2 := strings.Split(v2, ".")

	for i := 0; i < len(parts1) && i < len(parts2); i++ {
		n1, _ := strconv.Atoi(parts1[i])
		n2, _ := strconv.Atoi(parts2[i])
		if n1 != n2 {
			if n1 > n2 {
				return 1
			}
			return -1
		}
	}
	return len(parts1) - len(parts2)
}

func ensureSetProperties(name string, set *IPSet) error {
	header, err := exec.Command(ipsetPath, "-t", "list", name).CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to inspect ipset %s: %v (%s)", name, err, header)
	}
	headerLine, err := findHeaderLine(header)
	if err != nil {
		return fmt.Errorf("failed to inspect ipset %s: %w", name, err)
	}
	timeoutValue, hasTimeout := parseTimeoutValue([]byte(headerLine))
	hasComment := strings.Contains(headerLine, " comment")
	needRecreate := false
	if set.Timeout > 0 {
		if !hasTimeout || timeoutValue != set.Timeout {
			needRecreate = true
		}
	} else if hasTimeout && timeoutValue > 0 {
		needRecreate = true
	}
	if !hasComment {
		needRecreate = true
	}
	if !needRecreate {
		return nil
	}
	logx.Infof("ipset %s missing required options; recreating", name)
	return recreateIPSetWithSwap(name, set)
}

func findHeaderLine(data []byte) (string, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "Header:") {
			return line, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("no Header line in ipset -t list output")
}

var timeoutOptionPattern = regexp.MustCompile(`\s+timeout\s+\d+`)

// Stop at the comment: a quoted description may itself contain "timeout 123".
func parseTimeoutValue(line []byte) (int, bool) {
	line, _, _ = bytes.Cut(line, []byte(` comment "`))
	wantValue := false
	for field := range bytes.FieldsSeq(line) {
		if wantValue {
			n, err := strconv.Atoi(string(field))
			return n, err == nil && n >= 0
		}
		wantValue = string(field) == "timeout"
	}
	return 0, false
}

func buildReplacementScript(r io.Reader, from, to string, withTimeout bool) (string, error) {
	var b strings.Builder
	err := scanSetRows(r, from, "", func(row []byte) {
		b.WriteString("add ")
		b.WriteString(to)
		b.WriteByte(' ')
		if !withTimeout {
			opts, comment, ok := bytes.Cut(row, []byte(" comment "))
			b.Write(timeoutOptionPattern.ReplaceAll(opts, nil))
			if ok {
				b.WriteString(" comment ")
				b.Write(comment)
			}
		} else {
			b.Write(row)
		}
		b.WriteByte('\n')
	})
	if err != nil {
		return "", err
	}
	return b.String(), nil
}

func recreateIPSetWithSwap(name string, set *IPSet) error {
	temp := tempSetName(name, "-tmp")
	var script string
	if err := readSet(name, func(r io.Reader) error {
		var err error
		script, err = buildReplacementScript(r, name, temp, set.Timeout > 0)
		return err
	}); err != nil {
		return err
	}
	// A temporary name can already belong to a live chain or a stale
	// migration. Never reuse, swap or destroy a set we did not create.
	if err := createSet(temp, set, false); err != nil {
		return err
	}
	defer func() {
		if err := destroyIPSet(temp); err != nil {
			logx.Warnf("ipset: failed to destroy temp ipset %s: %v", temp, err)
		}
	}()
	if script != "" {
		cmd := exec.Command(ipsetPath, "restore")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to restore ipset %s: %w (%s)", temp, err, out)
		}
	}
	return Swap(temp, name)
}

type ipsetEntry struct {
	Entry   string
	Comment string
}

func parseCommentFromLine(line string) string {
	const key = " comment "
	idx := strings.Index(line, key)
	if idx == -1 {
		return ""
	}
	rest := line[idx+len(key):]
	if rest == "" {
		return ""
	}
	if strings.HasPrefix(rest, "\"") {
		rest = rest[1:]
		end := strings.Index(rest, "\"")
		if end == -1 {
			return strings.TrimSpace(rest)
		}
		return rest[:end]
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// Read incrementally: an ipset dump may contain tens of thousands of
// unrelated entries. The optional domain is a cheap prefilter; callers
// still verify the exact comment before modifying any address.
func scanSetRows(r io.Reader, name, domain string, visit func([]byte)) error {
	scanner := bufio.NewScanner(r)
	prefix := []byte("add " + name + " ")
	needle := []byte(domain)
	for scanner.Scan() {
		row, ok := bytes.CutPrefix(scanner.Bytes(), prefix)
		if ok && len(row) > 0 && bytes.Contains(row, needle) {
			visit(row)
		}
	}
	return scanner.Err()
}

func scanSetEntries(r io.Reader, name, domain string) ([]ipsetEntry, error) {
	var entries []ipsetEntry
	err := scanSetRows(r, name, domain, func(row []byte) {
		line := string(row)
		ip, _, _ := strings.Cut(line, " ")
		entries = append(entries, ipsetEntry{Entry: ip, Comment: parseCommentFromLine(line)})
	})
	return entries, err
}

func listSetEntries(name, domain string) ([]ipsetEntry, error) {
	var entries []ipsetEntry
	// Deleting a rule can involve a family that was never created.
	err := readSet(name, func(r io.Reader) error {
		var err error
		entries, err = scanSetEntries(r, name, domain)
		return err
	})
	if err != nil {
		var exitErr *exec.ExitError
		if domain == "" && errors.As(err, &exitErr) && !ipsetPresent(name) {
			return nil, nil
		}
		return nil, err
	}
	return entries, nil
}

func readSet(name string, scan func(io.Reader) error) error {
	if err := initCheck(); err != nil {
		return err
	}
	cmd := exec.Command(ipsetPath, "save", name)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	scanErr := scan(stdout)
	// On a scanner error the producer may still be blocked on a full pipe.
	stdout.Close()
	waitErr := cmd.Wait()
	if scanErr != nil {
		return fmt.Errorf("read ipset %s: %w", name, scanErr)
	}
	if waitErr != nil {
		return fmt.Errorf("failed to inspect ipset %s: %w (%s)", name, waitErr, stderr.String())
	}
	return nil
}

func removeEntries(name string, entries []string) error {
	if len(entries) == 0 {
		return nil
	}
	if err := initCheck(); err != nil {
		return err
	}
	var script strings.Builder
	for _, entry := range entries {
		fmt.Fprintf(&script, "del %s %s\n", name, entry)
	}
	if err := restoreEntries(script.String()); err != nil {
		return fmt.Errorf("remove entries from %s: %w", name, err)
	}
	return nil
}

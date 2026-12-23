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
	return s, createSet(name, s)
}

func createSet(name string, s *IPSet) error {
	args := []string{
		"-exist",
		"create", name, "hash:net",
		"family", s.Family,
		"hashsize", strconv.Itoa(ipsetHashSize),
		"maxelem", strconv.Itoa(ipsetMaxElem),
	}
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

func buildBulkAddScript(setName string, entries []string, comment string, timeout int, hasTimeout bool) string {
	var buf bytes.Buffer
	for _, entry := range entries {
		buf.WriteString("add ")
		buf.WriteString(setName)
		buf.WriteByte(' ')
		buf.WriteString(entry)
		if hasTimeout {
			buf.WriteString(" timeout ")
			buf.WriteString(strconv.Itoa(timeout))
		}
		if comment != "" {
			buf.WriteString(" comment \"")
			buf.WriteString(comment)
			buf.WriteByte('"')
		}
		buf.WriteByte('\n')
	}
	return buf.String()
}

func (s *IPSet) BulkAddComment(entries []string, comment string, timeout int) error {
	if len(entries) == 0 {
		return nil
	}
	if err := initCheck(); err != nil {
		return err
	}
	if !safeKeepaliveComment(comment) {
		return fmt.Errorf("invalid characters in ipset comment")
	}
	script := buildBulkAddScript(s.Name, entries, comment, timeout, s.Timeout > 0)
	cmd := exec.Command(ipsetPath, "-exist", "restore")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to bulk add %d entries to %s: %v (%s)", len(entries), s.Name, err, out)
	}
	return nil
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
	timeoutValue, hasTimeout := parseTimeoutValue(headerLine)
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
	data, err := exec.Command(ipsetPath, "save", name).CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to dump ipset %s for recreate: %v (%s)", name, err, data)
	}
	entries := extractAddLines(data, name)
	if set.Timeout <= 0 {
		for i, line := range entries {
			entries[i] = stripTimeoutOption(line)
		}
	}
	if err := recreateIPSetWithSwap(name, set, entries); err != nil {
		return err
	}
	return nil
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

func extractAddLines(data []byte, name string) []string {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	var lines []string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "add ") {
			parts := strings.Fields(line)
			if len(parts) > 1 && parts[1] == name {
				lines = append(lines, line)
			}
		}
	}
	return lines
}

var timeoutOptionPattern = regexp.MustCompile(`\s+timeout\s+\d+`)
var timeoutValuePattern = regexp.MustCompile(`\stimeout\s+(\d+)`)

func stripTimeoutOption(line string) string {
	return timeoutOptionPattern.ReplaceAllString(line, "")
}

func parseTimeoutValue(line string) (int, bool) {
	match := timeoutValuePattern.FindStringSubmatch(line)
	if len(match) < 2 {
		return 0, false
	}
	val, err := strconv.Atoi(match[1])
	if err != nil {
		return 0, false
	}
	return val, true
}

func recreateIPSetWithSwap(name string, set *IPSet, entries []string) error {
	temp := tempSetName(name, "-tmp")
	if err := createSet(temp, set); err != nil {
		return err
	}

	if len(entries) > 0 {
		script := &bytes.Buffer{}
		for _, line := range entries {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			line = replaceAddSetName(line, name, temp)
			script.WriteString(line)
			script.WriteByte('\n')
		}
		cmd := exec.Command(ipsetPath, "restore")
		cmd.Stdin = script
		if out, err := cmd.CombinedOutput(); err != nil {
			if derr := destroyIPSet(temp); derr != nil {
				logx.Warnf("ipset: failed to destroy temp set %s after failed restore: %v", temp, derr)
			}
			return fmt.Errorf("failed to restore ipset %s: %v (%s)", temp, err, out)
		}
	}

	if err := Swap(temp, name); err != nil {
		if derr := destroyIPSet(temp); derr != nil {
			logx.Warnf("ipset: failed to destroy temp set %s after failed swap: %v", temp, derr)
		}
		return err
	}
	if err := destroyIPSet(temp); err != nil {
		logx.Warnf("ipset: failed to destroy temp ipset %s: %v", temp, err)
	}
	return nil
}

func replaceAddSetName(line, oldName, newName string) string {
	prefix := "add " + oldName + " "
	if strings.HasPrefix(line, prefix) {
		return "add " + newName + " " + line[len(prefix):]
	}
	return line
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
func scanCommentedEntries(r io.Reader, name, domain string) ([]ipsetEntry, error) {
	scanner := bufio.NewScanner(r)
	prefix := []byte("add " + name + " ")
	needle := []byte(domain)
	var entries []ipsetEntry
	for scanner.Scan() {
		line, ok := bytes.CutPrefix(scanner.Bytes(), prefix)
		if !ok || !bytes.Contains(line, needle) {
			continue
		}
		ip, _, ok := bytes.Cut(line, []byte(" "))
		if !ok {
			continue
		}
		comment := parseCommentFromLine(string(line))
		if comment != "" {
			entries = append(entries, ipsetEntry{Entry: string(ip), Comment: comment})
		}
	}
	return entries, scanner.Err()
}

func listEntriesWithComments(name, domain string) ([]ipsetEntry, error) {
	if err := initCheck(); err != nil {
		return nil, err
	}
	cmd := exec.Command(ipsetPath, "save", name)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	entries, scanErr := scanCommentedEntries(stdout, name, domain)
	stdout.Close()
	if err := cmd.Wait(); err != nil {
		// Deleting a rule can involve a family that was never created.
		if domain == "" && !ipsetPresent(name) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to inspect ipset %s: %w (%s)", name, err, stderr.String())
	}
	return entries, scanErr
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
	cmd := exec.Command(ipsetPath, "-exist", "restore")
	cmd.Stdin = strings.NewReader(script.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("remove entries from %s: %w (%s)", name, err, out)
	}
	return nil
}

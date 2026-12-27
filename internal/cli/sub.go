package cli

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const subMaxBody = 4 << 20

// Omission imports all nodes. A supplied index is always a positive
// decimal number, including zero-padded values such as 010.
type linkIndex int

func (i *linkIndex) Set(raw string) error {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return fmt.Errorf("--index must be a positive decimal integer")
	}
	*i = linkIndex(n)
	return nil
}

func (i linkIndex) String() string { return strconv.Itoa(int(i)) }
func (linkIndex) Type() string     { return "int" }

type linkSource struct {
	file     string
	index    linkIndex
	insecure bool
}

func (s linkSource) resolve(args []string) ([]string, error) {
	if s.index < 0 {
		return nil, fmt.Errorf("--index cannot be negative")
	}
	text, err := s.text(args)
	if err != nil {
		return nil, err
	}
	if isHTTPURL(text) {
		if text, err = fetchSubscription(text, s.insecure); err != nil {
			return nil, err
		}
	}
	links := splitLinks(text)
	if len(links) == 0 {
		return nil, fmt.Errorf("no links found (expected vless://, vmess://, trojan://, ss://, hysteria2:// lines or a base64 subscription)")
	}
	if s.index > 0 {
		if int(s.index) > len(links) {
			return nil, fmt.Errorf("--index %d is out of range: the subscription has %d links", s.index, len(links))
		}
		// Avoid retaining the whole subscription while importing one node.
		return []string{strings.Clone(links[s.index-1])}, nil
	}
	return links, nil
}

func (s linkSource) text(args []string) (string, error) {
	switch {
	case s.file != "" && len(args) > 0:
		return "", fmt.Errorf("pass either a link argument or --file, not both")
	case s.file == "" && len(args) == 0:
		return "", fmt.Errorf("a link, a subscription URL or --file is required")
	case s.file == "":
		return strings.TrimSpace(args[0]), nil
	}
	input := os.Stdin
	if s.file != "-" {
		file, err := os.Open(s.file)
		if err != nil {
			return "", err
		}
		defer file.Close()
		input = file
	}
	text, err := readSubscription(input)
	return strings.TrimSpace(text), err
}

func readSubscription(input io.Reader) (string, error) {
	// Read one extra byte so an oversized input cannot look like a valid
	// subscription ending exactly at the limit.
	var body strings.Builder
	if _, err := io.Copy(&body, io.LimitReader(input, subMaxBody+1)); err != nil {
		return "", err
	}
	if body.Len() > subMaxBody {
		return "", fmt.Errorf("subscription exceeds the %d MiB limit", subMaxBody>>20)
	}
	return body.String(), nil
}

func isHTTPURL(text string) bool {
	scheme, _, ok := strings.Cut(text, "://")
	return ok && (strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")) && !strings.ContainsAny(text, "\n\r")
}

func fetchSubscription(rawURL string, insecure bool) (string, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	if insecure {
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return "", fmt.Errorf("invalid subscription URL")
	}
	req.Header.Set("User-Agent", "vpnerctl")
	resp, err := client.Do(req)
	if err != nil {
		if u, ok := err.(*url.Error); ok {
			err = u.Err // The URL path often contains a bearer token.
		}
		return "", fmt.Errorf("fetch subscription: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch subscription: HTTP %s", resp.Status)
	}
	body, err := readSubscription(resp.Body)
	if err != nil {
		return "", fmt.Errorf("fetch subscription: %w", err)
	}
	return body, nil
}

func splitLinks(text string) []string {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	if !strings.Contains(text, "://") {
		text = strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, text)
		enc := base64.StdEncoding
		if strings.ContainsAny(text, "-_") {
			enc = base64.URLEncoding
		}
		if !strings.HasSuffix(text, "=") {
			enc = enc.WithPadding(base64.NoPadding)
		}
		decoded, err := enc.DecodeString(text)
		if err != nil {
			return nil
		}
		text = string(decoded)
	}
	var links []string
	for line := range strings.FieldsFuncSeq(text, func(r rune) bool { return r == '\r' || r == '\n' }) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "://") {
			continue
		}
		links = append(links, line)
	}
	return links
}

func describeLink(link string) string {
	u, err := url.Parse(link)
	if err != nil || u.Scheme == "" {
		return "[invalid link]"
	}
	// In VMess and legacy Shadowsocks the entire authority can be an
	// encoded credential. Do not print raw or partially parsed links.
	desc := u.Scheme + "://…"
	if u.User != nil && u.Host != "" && u.Scheme != "vmess" {
		desc = u.Scheme + "://" + u.Host
	}
	if u.Fragment != "" {
		desc += "  #" + strings.Map(func(r rune) rune {
			if r < 32 || r == 127 {
				return -1
			}
			return r
		}, u.Fragment)
	}
	if r := []rune(desc); len(r) > 48 {
		return string(r[:48]) + "…"
	}
	return desc
}

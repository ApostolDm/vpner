package cli

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSplitLinksPlainAndBase64(t *testing.T) {
	t.Parallel()

	plain := "# comment\nvless://u@a.example.com:443?security=none#one\r\n\nss://YWVzOnB3@b.example.com:8388#two\ngarbage line\n"
	got := splitLinks(plain)
	if len(got) != 2 || !strings.HasPrefix(got[0], "vless://") || !strings.HasPrefix(got[1], "ss://") {
		t.Fatalf("plain: %v", got)
	}

	encoded := base64.StdEncoding.EncodeToString([]byte(plain))
	if got := splitLinks(encoded); len(got) != 2 {
		t.Fatalf("base64: %v", got)
	}
	wrapped := base64.RawURLEncoding.EncodeToString([]byte(plain))
	wrapped = wrapped[:20] + "\n" + wrapped[20:]
	if got := splitLinks(wrapped); len(got) != 2 {
		t.Fatalf("wrapped raw-url base64: %v", got)
	}
	if got := splitLinks("   "); got != nil {
		t.Fatalf("empty input: %v", got)
	}
}

func TestSubscriptionEncodings(t *testing.T) {
	t.Parallel()
	want := []string{"ss://first#???~~~", "trojan://second"}
	body := strings.Join(want, "\r# comment\r")
	if len(body)%3 == 0 {
		body += "\n" // Exercise padding as well as both base64 alphabets.
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		text := enc.EncodeToString([]byte(body))
		text = text[:9] + " \t\r\n" + text[9:]
		if got := splitLinks(text); !slices.Equal(got, want) {
			t.Errorf("decoded %q, want %q", got, want)
		}
	}
	if got := splitLinks(base64.StdEncoding.EncodeToString([]byte(body)) + "!!!"); len(got) != 0 {
		t.Fatal("invalid base64 was accepted")
	}
}

func TestSubscriptionSizeLimit(t *testing.T) {
	const link = "vless://first.example"
	body := link + strings.Repeat(" ", subMaxBody-len(link))
	exact, err := readSubscription(strings.NewReader(body))
	if err != nil || len(exact) != subMaxBody {
		t.Fatalf("exact size limit: read %d bytes, err %v", len(exact), err)
	}

	// A truncated read would silently import the first valid link.
	oversized := body + "x"
	path := filepath.Join(t.TempDir(), "links.txt")
	if err := os.WriteFile(path, []byte(oversized), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, src linkSource, args []string) {
		t.Helper()
		links, err := src.resolve(args)
		if len(links) != 0 || err == nil || !strings.Contains(err.Error(), "4 MiB") {
			t.Fatalf("oversized subscription produced %d links and error %v", len(links), err)
		}
	}
	t.Run("file", func(t *testing.T) {
		check(t, linkSource{file: path}, nil)
	})
	t.Run("stdin", func(t *testing.T) {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		stdin := os.Stdin
		defer func() { os.Stdin = stdin }()
		os.Stdin = f
		check(t, linkSource{file: "-"}, nil)
	})
	t.Run("HTTP", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, oversized)
		}))
		defer server.Close()
		check(t, linkSource{index: 1}, []string{server.URL})
	})
}

func TestLinkSourceResolveIndex(t *testing.T) {
	t.Parallel()

	body := "vless://u@a.example.com:443#one\ntrojan://p@b.example.com:443#two\n"
	all, err := linkSource{}.resolve([]string{body})
	if err != nil || len(all) != 2 {
		t.Fatalf("all: %v %v", all, err)
	}
	second, err := linkSource{index: 2}.resolve([]string{body})
	if err != nil || len(second) != 1 || !strings.HasPrefix(second[0], "trojan://") {
		t.Fatalf("index 2: %v %v", second, err)
	}
	if _, err := (linkSource{index: 3}).resolve([]string{body}); err == nil {
		t.Fatal("index out of range must fail")
	}
	if links, err := (linkSource{index: -1}).resolve([]string{body}); len(links) != 0 || err == nil || !strings.Contains(err.Error(), "--index") {
		t.Fatal("negative --index must fail before importing links")
	}
	if _, err := (linkSource{}).resolve(nil); err == nil {
		t.Fatal("missing input must fail")
	}
	if _, err := (linkSource{file: "x"}).resolve([]string{"vless://u@a:1"}); err == nil {
		t.Fatal("link and --file together must fail")
	}
}

func TestDescribeLink(t *testing.T) {
	t.Parallel()

	if got := describeLink("vless://uuid@a.example.com:443?security=reality#for%20inbound"); got != "vless://a.example.com:443  #for inbound" {
		t.Fatalf("got %q", got)
	}
	long := "vmess://" + strings.Repeat("a", 100)
	for _, raw := range []string{long, "ss://secret", "trojan://secret@%bad:xyz", "vless://secret@host:443?token=secret"} {
		if got := describeLink(raw); strings.Contains(got, "secret") || strings.Contains(got, "aaaa") {
			t.Fatalf("credential leaked in %q", got)
		}
	}
	if _, err := fetchSubscription("https://example.com:bad/sub/token", false); err == nil || strings.Contains(err.Error(), "token") {
		t.Fatalf("subscription URL in error: %v", err)
	}
	if !isHTTPURL("https://panel.example.com/sub/abc") || isHTTPURL("vless://x@y:1") || isHTTPURL("https://a\nvless://b") {
		t.Fatal("isHTTPURL misclassified")
	}
}

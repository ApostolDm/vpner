package selfupdate

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAssetDownload(t *testing.T) {
	const payload = "release"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/asset" {
			http.NotFound(w, req)
			return
		}
		fmt.Fprint(w, payload)
	}))
	defer server.Close()
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(payload)))
	for _, test := range []struct {
		name, path, digest string
		size               int64
		wantError          string
	}{
		{"verified", "/asset", digest, 7, ""},
		{"legacy", "/asset", "", 7, ""},
		{"empty", "/asset", "", 0, "size"},
		{"missing", "/missing", "", 7, "404"},
		{"short", "/asset", "", 8, "size mismatch"},
		{"long", "/asset", "", 6, "size mismatch"},
		{"unsupported", "/asset", "other", 7, "digest"},
		{"checksum", "/asset", "sha256:" + strings.Repeat("0", 64), 7, "checksum mismatch"},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := Asset{Name: "client", Size: test.size, Digest: test.digest, DownloadURL: server.URL + test.path}
			var dst strings.Builder
			err := a.Download(t.Context(), server.Client(), &dst)
			if test.wantError == "" {
				if err != nil || dst.String() != payload {
					t.Fatalf("downloaded %q, err = %v", dst.String(), err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("want %q, got %v", test.wantError, err)
			}
		})
	}
}

func TestFetchReleases(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "test-token")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" || r.URL.Path != "/repos/"+DefaultRepo+"/releases" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		io.WriteString(w, `[{"tag_name":"v1.0.0","assets":[{"name":"client","size":7}]}]`)
	}))
	defer srv.Close()
	// Route only this test client's requests to the local fixture.
	client := &http.Client{Transport: releaseTransport{srv}}
	releases, err := FetchReleases(t.Context(), client, "")
	if err != nil || len(releases) != 1 {
		t.Fatalf("releases = %v, %v", releases, err)
	}
	if a, ok := releases[0].FindAsset("client"); !ok || a.Size != 7 {
		t.Fatalf("asset = %v, %v", a, ok)
	}
}

type releaseTransport struct{ server *httptest.Server }

func (r releaseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	local := req.Clone(req.Context())
	local.URL.Scheme, local.URL.Host = "http", r.server.Listener.Addr().String()
	return r.server.Client().Transport.RoundTrip(local)
}

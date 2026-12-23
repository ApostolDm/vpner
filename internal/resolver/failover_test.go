package resolver

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ApostolDmitry/vpner/internal/conf"
	"github.com/miekg/dns"
)

func TestOrderedDoH(t *testing.T) {
	for _, tc := range []struct {
		name   string
		code   int
		backup bool
	}{
		{"success", dns.RcodeSuccess, false},
		{"negative", dns.RcodeNameError, false},
		{"policy", dns.RcodeRefused, false},
		{"server failure", dns.RcodeServerFailure, true},
		{"network", -1, true},
		{"timeout", -2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewUpstream(conf.UpstreamConfig{Servers: []string{"https://first.test/dns-query", "https://backup.test/dns-query"}, FailoverOnly: true})
			defer r.Close()
			q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
			var calls []string
			r.httpClient.Transport = testTransport(func(req *http.Request) (*http.Response, error) {
				calls = append(calls, req.URL.Host)
				reply := new(dns.Msg).SetReply(q)
				if req.URL.Host == "first.test" {
					switch tc.code {
					case -1:
						return nil, errors.New("upstream unavailable")
					case -2:
						<-req.Context().Done()
						return nil, req.Context().Err()
					default:
						reply.Rcode = tc.code
					}
				}
				data, err := reply.Pack()
				if err != nil {
					return nil, err
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
			})
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			resp, err := r.forwardQuery(ctx, q)
			want := "first.test"
			code := tc.code
			if tc.backup {
				want += ",backup.test"
				code = dns.RcodeSuccess
			}
			if err != nil || resp.Rcode != code || strings.Join(calls, ",") != want {
				t.Fatalf("calls=%v response=%v err=%v", calls, resp, err)
			}
			if tc.backup && r.ServerStats()[0].Failures != 1 {
				t.Fatal("failure missing from status")
			}
		})
	}
}

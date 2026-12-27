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
	// Negative values denote failures outside the DNS response codes.
	const (
		networkFailure = -1 - iota
		timeout
		truncated
		emptyAddress
		oversized
		invalidContentType
	)
	for _, tc := range []struct {
		name   string
		code   int
		backup bool
	}{
		{"success", dns.RcodeSuccess, false},
		{"negative", dns.RcodeNameError, false},
		{"policy", dns.RcodeRefused, false},
		{"server failure", dns.RcodeServerFailure, true},
		{"network", networkFailure, true},
		{"timeout", timeout, true},
		{"truncated", truncated, true},
		{"empty A record", emptyAddress, true},
		{"oversized", oversized, true},
		{"invalid content-type", invalidContentType, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewUpstream(conf.UpstreamConfig{Servers: []string{"https://first.test/dns-query", "https://backup.test/dns-query"}, FailoverOnly: true})
			defer r.Close()
			q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
			var calls []string
			r.httpClient.Transport = testTransport(func(req *http.Request) (*http.Response, error) {
				calls = append(calls, req.URL.Host)
				reply := new(dns.Msg).SetReply(q)
				mediaType := "Application/DNS-Message; charset=binary"
				if req.URL.Host == "first.test" {
					switch tc.code {
					case networkFailure:
						return nil, errors.New("upstream unavailable")
					case timeout:
						<-req.Context().Done()
						return nil, req.Context().Err()
					case truncated:
						reply.Truncated = true
					case emptyAddress:
						reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{
							Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60,
						}}}
					case oversized:
						// Append junk after a valid DNS message below.
					case invalidContentType:
						mediaType = "text/plain; note=application/dns-message"
					default:
						reply.Rcode = tc.code
					}
				}
				data, err := reply.Pack()
				if err != nil {
					return nil, err
				}
				if tc.code == oversized && req.URL.Host == "first.test" {
					data = append(data, make([]byte, dns.MaxMsgSize)...)
				}
				return &http.Response{
					StatusCode: 200,
					Header:     http.Header{"Content-Type": {mediaType}},
					Body:       io.NopCloser(bytes.NewReader(data)),
				}, nil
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

func TestPreloadIgnoresNegativeReplies(t *testing.T) {
	up := NewUpstream(conf.UpstreamConfig{Servers: []string{"https://first.test/dns-query"}})
	defer up.Close()
	for _, code := range []int{dns.RcodeSuccess, dns.RcodeNameError, dns.RcodeRefused, dns.RcodeServerFailure} {
		up.httpClient.Transport = testTransport(func(req *http.Request) (*http.Response, error) {
			m := positiveA("host.test", 60)
			m.Rcode = code
			m.Extra, m.Answer = m.Answer, nil
			data, err := m.Pack()
			if err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
		})
		ips, err := up.Resolve(t.Context(), "host.test", false)
		if len(ips) != 0 {
			t.Errorf("preloaded routes from a %s response: %v", dns.RcodeToString[code], ips)
		}
		if wantErr := code == dns.RcodeRefused || code == dns.RcodeServerFailure; (err != nil) != wantErr {
			t.Errorf("%s returned %v, want error %v", dns.RcodeToString[code], err, wantErr)
		}
	}
}

func TestPreloadUsesOnlyRequestedFamilyAndAliases(t *testing.T) {
	up := NewUpstream(conf.UpstreamConfig{Servers: []string{"https://first.test/dns-query"}})
	defer up.Close()
	up.httpClient.Transport = testTransport(func(req *http.Request) (*http.Response, error) {
		query, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		q := new(dns.Msg)
		if err := q.Unpack(query); err != nil {
			return nil, err
		}
		m := new(dns.Msg).SetReply(q)
		for _, record := range []string{
			"host.test. 30 IN CNAME origin.test.",
			"origin.test. 60 IN A 192.0.2.1",
			"origin.test. 60 IN AAAA 2001:db8::1",
			"unrelated.test. 60 IN A 192.0.2.2",
		} {
			rr, err := dns.NewRR(record)
			if err != nil {
				return nil, err
			}
			m.Answer = append(m.Answer, rr)
		}
		data, err := m.Pack()
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})
	for _, ipv6 := range []bool{false, true} {
		ips, err := up.Resolve(t.Context(), "host.test", ipv6)
		want := 1
		if ipv6 {
			want = 2
		}
		if err != nil || len(ips) != want || ips[0].String() != "192.0.2.1" || (ipv6 && ips[1].String() != "2001:db8::1") {
			t.Errorf("IPv6 enabled=%v: preloaded %v, error %v", ipv6, ips, err)
		}
	}
}

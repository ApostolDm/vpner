package netif

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func TestFetchInterfaces(t *testing.T) {
	status := http.StatusOK
	client := newRouterClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.String() != interfaceStatusURL {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL)
		}
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		body := `{"wg0":{"type":"Wireguard","state":"up"},"lan":{"type":"Bridge"}}`
		return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	got, err := client.FetchInterfaces(t.Context())
	if err != nil || len(got) != 1 || got["wg0"].State != "up" {
		t.Fatalf("interfaces = %v, %v", got, err)
	}
	status = http.StatusServiceUnavailable
	if _, err := client.FetchInterfaces(t.Context()); err == nil {
		t.Fatal("accepted a non-success status containing valid JSON")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.FetchInterfaces(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled fetch returned %v", err)
	}
}

func TestResolverUsesCurrentSystemNameForLegacyProfiles(t *testing.T) {
	m := NewInterfaceManager(t.TempDir() + "/interfaces.yaml")
	if err := m.store.Add("vpn", Interface{Type: "Wireguard"}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	m.router = newRouterClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		body := `{"vpn":{"type":"Wireguard","system_name":"wg2","address":"192.0.2.1"}}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	resolve := m.SystemNameResolver()
	for range 2 {
		if got, err := resolve("vpn"); err != nil || got != "wg2" {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	if calls != 1 {
		t.Fatalf("got %d calls for one restore pass", calls)
	}
}

func TestRouterRequiresCompleteObject(t *testing.T) {
	for _, raw := range []string{"null", "{} {}", "{} broken"} {
		client := newRouterClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(raw))}, nil
		})})
		if _, err := client.FetchInterfaces(t.Context()); err == nil {
			t.Errorf("accepted router response %q", raw)
		}
	}
}

func TestCanceledRouterRequestDoesNotPersistInterface(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m := NewInterfaceManager(t.TempDir() + "/interfaces.yaml")
	m.router = newRouterClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		cancel()
		raw := `{"vpn":{"type":"Wireguard","system_name":"wg0"}}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(raw))}, nil
	})})
	if err := m.AddInterface(ctx, "vpn"); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled add: %v", err)
	}
	if _, found := m.LookupTracked("vpn"); found {
		t.Fatal("canceled request changed the local interface list")
	}
}

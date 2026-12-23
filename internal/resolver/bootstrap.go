package resolver

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/miekg/dns"
)

func (r *Upstream) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: secs(r.config.DialTimeout)}

	if net.ParseIP(host) != nil {
		return dialer.DialContext(ctx, network, addr)
	}

	ips, err := r.resolveHost(host)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, ip := range r.sortIPsForDial(ips) {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no bootstrap IPs available")
	}
	return nil, fmt.Errorf("all bootstrap IPs failed for %s: %w", host, lastErr)
}

func (r *Upstream) sortIPsForDial(ips []net.IP) []net.IP {
	out := slices.Clone(ips)
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })

	sort.SliceStable(out, func(i, j int) bool {
		i6, j6 := isIPv6(out[i]), isIPv6(out[j])
		if i6 == j6 {
			return false
		}
		if r.config.PreferIPv6 {
			return i6
		}
		return !i6
	})
	return out
}

func (r *Upstream) resolveHost(host string) ([]net.IP, error) {
	if ips, ok := r.cachedFresh(host); ok {
		return ips, nil
	}

	v, err, _ := r.sf.Do(host, func() (any, error) {
		if ips, ok := r.cachedFresh(host); ok {
			return ips, nil
		}
		ips, ttl, err := r.resolveHostUncached(host)
		if err != nil {
			if stale, ok := r.cachedStale(host); ok {
				logx.Warnf("bootstrap resolve failed for %s, serving stale cache: %v", host, err)
				return stale, nil
			}
			return nil, err
		}
		r.storeCache(host, ips, ttl)
		return ips, nil
	})
	if err != nil {
		return nil, err
	}
	ips, ok := v.([]net.IP)
	if !ok {
		return nil, errors.New("invalid singleflight result")
	}
	return ips, nil
}

func (r *Upstream) resolveHostUncached(host string) ([]net.IP, time.Duration, error) {
	var errs []string
	for _, resolver := range r.config.Resolvers {
		ips, ttl, err := r.queryBootstrap(resolver, host)
		if err == nil {
			return ips, ttl, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", resolver, err))
	}
	if len(errs) == 0 {
		return nil, 0, errors.New("bootstrap resolvers failed")
	}
	return nil, 0, fmt.Errorf("bootstrap resolvers failed: %s", strings.Join(errs, "; "))
}

func (r *Upstream) queryBootstrap(resolver, host string) ([]net.IP, time.Duration, error) {
	resolver = normalizeResolverAddr(resolver)
	if resolver == "" {
		return nil, 0, errors.New("resolver is empty")
	}
	type answer struct {
		ips []net.IP
		ttl time.Duration
		err error
	}
	query := func(qtype uint16) answer {
		ips, ttl, err := r.queryType(resolver, host, qtype)
		return answer{ips, ttl, err}
	}
	ch := make(chan answer, 1)
	go func() { ch <- query(dns.TypeA) }()
	aaaa := query(dns.TypeAAAA)
	a := <-ch
	if a.err != nil && aaaa.err != nil {
		return nil, 0, fmt.Errorf("bootstrap A failed: %v; AAAA failed: %v", a.err, aaaa.err)
	}
	ttl := a.ttl
	if a.err != nil || (aaaa.err == nil && aaaa.ttl < ttl) {
		ttl = aaaa.ttl
	}
	return dedupeIPs(append(a.ips, aaaa.ips...)), ttl, nil
}

func (r *Upstream) queryType(resolver, host string, qtype uint16) ([]net.IP, time.Duration, error) {
	msg := new(dns.Msg).SetQuestion(dns.Fqdn(host), qtype)
	resp, err := exchangeDNS(resolver, msg, secs(r.config.BootstrapTimeout), true)
	if err != nil {
		return nil, 0, err
	}
	if !validReply(msg, resp) || resp.Truncated {
		return nil, 0, errors.New("invalid bootstrap DNS response")
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, 0, fmt.Errorf("dns error: %s", dns.RcodeToString[resp.Rcode])
	}

	var ips []net.IP
	var minTTL uint32
	for _, ans := range resp.Answer {
		switch rr := ans.(type) {
		case *dns.A:
			if qtype == dns.TypeA {
				ips = append(ips, rr.A)
				minTTL = minTTL32(minTTL, rr.Hdr.Ttl)
			}
		case *dns.AAAA:
			if qtype == dns.TypeAAAA {
				ips = append(ips, rr.AAAA)
				minTTL = minTTL32(minTTL, rr.Hdr.Ttl)
			}
		}
	}
	if len(ips) == 0 {
		return nil, 0, errors.New("no records")
	}
	return ips, normalizeTTL(minTTL, r.config.CacheTTL), nil
}

// Retry truncated datagrams over TCP. Only bootstrap lookups also retry
// transport errors, so a failed split-DNS server keeps its existing timeout.
func exchangeDNS(resolver string, msg *dns.Msg, timeout time.Duration, retryOnError bool) (*dns.Msg, error) {
	client := dns.Client{Net: "udp", Timeout: timeout}
	resp, _, err := client.Exchange(msg, resolver)
	if (err != nil && retryOnError) || (err == nil && resp != nil && resp.Truncated) {
		client.Net = "tcp"
		resp, _, err = client.Exchange(msg, resolver)
	}
	return resp, err
}

func normalizeTTL(ttl uint32, fallbackSeconds int) time.Duration {
	if ttl == 0 {
		return secs(fallbackSeconds)
	}
	return max(30*time.Second, min(time.Duration(ttl)*time.Second, secs(fallbackSeconds)))
}

func minTTL32(current, next uint32) uint32 {
	if next == 0 {
		return current
	}
	if current == 0 || next < current {
		return next
	}
	return current
}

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

	ips, err := r.resolveHost(ctx, host)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, ip := range r.sortIPsForDial(ips) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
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

func (r *Upstream) resolveHost(ctx context.Context, host string) ([]net.IP, error) {
	if ips, ok := r.cachedFresh(host); ok {
		return ips, nil
	}

	result := r.sf.DoChan(host, func() (any, error) {
		if ips, ok := r.cachedFresh(host); ok {
			return ips, nil
		}
		ips, ttl, err := r.resolveHostUncached(host)
		if err != nil {
			if r.lifetime.Err() != nil {
				return nil, r.lifetime.Err()
			}
			if stale, ok := r.cachedStale(host); ok {
				logx.Warnf("bootstrap resolve failed for %s, serving stale cache: %v", host, err)
				return stale, nil
			}
			return nil, err
		}
		r.storeCache(host, ips, ttl)
		return ips, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.lifetime.Done():
		return nil, r.lifetime.Err()
	case res := <-result:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.([]net.IP), nil
	}
}

func (r *Upstream) resolveHostUncached(host string) ([]net.IP, time.Duration, error) {
	var errs []string
	for _, resolver := range r.config.Resolvers {
		if err := r.lifetime.Err(); err != nil {
			return nil, 0, err
		}
		ips, ttl, err := r.queryBootstrap(r.lifetime, resolver, host)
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

func (r *Upstream) queryBootstrap(ctx context.Context, resolver, host string) ([]net.IP, time.Duration, error) {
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
		ips, ttl, err := r.queryType(ctx, resolver, host, qtype)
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

func (r *Upstream) queryType(ctx context.Context, resolver, host string, qtype uint16) ([]net.IP, time.Duration, error) {
	msg := new(dns.Msg).SetQuestion(dns.Fqdn(host), qtype)
	resp, err := exchangeDNS(ctx, resolver, msg, secs(r.config.BootstrapTimeout), true)
	if err != nil {
		return nil, 0, err
	}
	if !validReply(msg, resp) {
		return nil, 0, errors.New("invalid bootstrap DNS response")
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, 0, fmt.Errorf("dns error: %s", dns.RcodeToString[resp.Rcode])
	}

	ips, minTTL := addressAnswers(resp)
	if len(ips) == 0 {
		return nil, 0, errors.New("no records")
	}
	return ips, normalizeTTL(minTTL, r.config.CacheTTL), nil
}

// Bootstrap and route preloading issue explicit A/AAAA queries. Only the
// requested address family in the answer section can satisfy such a query.
func addressAnswers(resp *dns.Msg) ([]net.IP, uint32) {
	qtype := resp.Question[0].Qtype
	var ips []net.IP
	var minTTL uint32
	owners := relatedOwners(resp, false)
	for _, ans := range resp.Answer {
		if !owners.matches(ans) {
			continue
		}
		switch rr := ans.(type) {
		case *dns.CNAME:
			minTTL = minTTL32(minTTL, rr.Hdr.Ttl)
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
	return ips, minTTL
}

// Retry truncated datagrams over TCP. Only bootstrap lookups also retry
// transport errors, so a failed split-DNS server keeps its existing timeout.
func exchangeDNS(ctx context.Context, resolver string, msg *dns.Msg, timeout time.Duration, retryOnError bool) (*dns.Msg, error) {
	exchange := func(network string) (*dns.Msg, error) {
		client := dns.Client{Net: network, Timeout: timeout}
		conn, err := client.DialContext(ctx, resolver)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		// ExchangeWithConnContext sets deadlines but a cancellation
		// without a deadline must also interrupt a blocked socket read.
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		resp, _, err := client.ExchangeWithConnContext(ctx, msg, conn)
		return resp, err
	}
	resp, err := exchange("udp")
	if ctx.Err() == nil && ((err != nil && retryOnError) || (err == nil && resp != nil && resp.Truncated)) {
		return exchange("tcp")
	}
	return resp, err
}

func normalizeTTL(ttl uint32, fallbackSeconds int) time.Duration {
	if ttl == 0 {
		return secs(fallbackSeconds)
	}
	return min(secs(fallbackSeconds), max(30*time.Second, time.Duration(ttl)*time.Second))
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

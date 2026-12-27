package resolver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/miekg/dns"
)

const hedgeDelay = 300 * time.Millisecond

func (r *Upstream) forwardQuery(parent context.Context, question *dns.Msg) (*dns.Msg, error) {
	query, err := question.Pack()
	if err != nil {
		return nil, err
	}
	if len(r.servers) == 0 {
		return nil, errors.New("no DoH servers configured")
	}

	ctx, cancel := context.WithTimeout(parent, secs(r.config.HTTPTimeout))
	defer cancel()

	if r.config.FailoverOnly || len(r.servers) == 1 {
		return r.forwardInOrder(ctx, question, query)
	}

	type result struct {
		server *upstreamState
		resp   *dns.Msg
		err    error
	}

	servers := r.orderServers()
	ch := make(chan result, len(servers))
	launch := func(s *upstreamState) {
		go func() {
			resp, err := r.queryServer(ctx, s, question, query)
			ch <- result{server: s, resp: resp, err: err}
		}()
	}

	hedge := time.NewTimer(hedgeDelay)
	defer hedge.Stop()

	launched, finished := 0, 0
	launch(servers[launched])
	launched++

	var errs []string
	for finished < launched {
		select {
		case res := <-ch:
			finished++
			if res.err == nil {
				logx.Debugf("doh server %s answered", res.server.displayName())
				return res.resp, nil
			}
			errs = append(errs, fmt.Sprintf("%s: %v", res.server.displayName(), res.err))
			if launched < len(servers) {
				launch(servers[launched])
				launched++
			}
		case <-hedge.C:
			if launched < len(servers) {
				launch(servers[launched])
				launched++
				hedge.Reset(hedgeDelay)
			}
		case <-ctx.Done():
			if len(errs) > 0 {
				return nil, fmt.Errorf("doh timeout: %s", strings.Join(errs, "; "))
			}
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("all DoH servers failed: %s", strings.Join(errs, "; "))
}

// Only try the next resolver on transport errors, malformed replies or
// SERVFAIL in failover mode. A negative answer or refusal is final.
func (r *Upstream) forwardInOrder(ctx context.Context, question *dns.Msg, query []byte) (*dns.Msg, error) {
	deadline, _ := ctx.Deadline()
	var errs []error
	for index, s := range r.servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remaining := len(r.servers) - index
		attempt := ctx
		cancel := func() {}
		if remaining > 1 {
			budget := time.Until(deadline) / time.Duration(remaining)
			attempt, cancel = context.WithTimeout(ctx, min(budget, 1500*time.Millisecond))
		}
		resp, err := r.queryServer(attempt, s, question, query)
		cancel()
		if err == nil {
			return resp, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", s.displayName(), err))
	}
	return nil, fmt.Errorf("all DoH servers failed: %w", errors.Join(errs...))
}

func (r *Upstream) queryServer(ctx context.Context, s *upstreamState, question *dns.Msg, query []byte) (*dns.Msg, error) {
	start := time.Now()
	resp, err := r.forwardToServer(ctx, s.server, query)
	if err == nil && !validReply(question, resp) {
		err = errors.New("invalid or truncated DoH reply")
	}
	if err == nil && r.config.FailoverOnly && resp.Rcode == dns.RcodeServerFailure {
		err = errors.New("upstream SERVFAIL")
	}
	if !errors.Is(err, context.Canceled) {
		r.updateServerStat(s, time.Since(start), err)
	}
	return resp, err
}

func (r *Upstream) Resolve(ctx context.Context, host string, ipv6 bool) ([]net.IP, error) {
	var ips []net.IP
	var lastErr error
	types := []uint16{dns.TypeA}
	if ipv6 {
		types = append(types, dns.TypeAAAA)
	}
	for _, qtype := range types {
		if err := ctx.Err(); err != nil {
			return ips, err
		}
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(host), qtype)
		msg.RecursionDesired = true
		msg.Id = 0
		resp, err := r.forwardQuery(ctx, msg)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.Rcode != dns.RcodeSuccess {
			if resp.Rcode != dns.RcodeNameError {
				lastErr = fmt.Errorf("DNS error: %s", formatRcode(resp))
			}
			continue
		}
		addrs, _ := addressAnswers(resp)
		ips = append(ips, addrs...)
	}
	if len(ips) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return dedupeIPs(ips), nil
}

func (s *upstreamState) healthy() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastError.IsZero() || s.lastSuccess.After(s.lastError)
}

func (r *Upstream) orderServers() []*upstreamState {
	out := append([]*upstreamState(nil), r.servers...)
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })

	sort.SliceStable(out, func(i, j int) bool {
		if hi, hj := out[i].healthy(), out[j].healthy(); hi != hj {
			return hi
		}
		if si, sj := out[i].successes.Load(), out[j].successes.Load(); si != sj {
			return si > sj
		}
		if fi, fj := out[i].failures.Load(), out[j].failures.Load(); fi != fj {
			return fi < fj
		}
		li, lj := out[i].lastLatency.Load(), out[j].lastLatency.Load()
		if (li == 0) != (lj == 0) {
			return li == 0
		}
		return li < lj
	})
	return out
}

func (r *Upstream) updateServerStat(s *upstreamState, latency time.Duration, err error) {
	s.lastLatency.Store(latency.Nanoseconds())

	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.successes.Add(1)
		s.lastSuccess = time.Now()
		return
	}
	s.failures.Add(1)
	s.lastError = time.Now()
}

func (r *Upstream) forwardToServer(ctx context.Context, serverURL string, query []byte) (*dns.Msg, error) {
	select {
	case r.reqSem <- struct{}{}:
		defer func() { <-r.reqSem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL, bytes.NewReader(query))
	if err != nil {
		return nil, errors.New("invalid DoH URL")
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		if u, ok := err.(*url.Error); ok {
			err = u.Err
		}
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		mediaType, _, _ := strings.Cut(ct, ";")
		if !strings.EqualFold(strings.TrimSpace(mediaType), "application/dns-message") {
			return nil, fmt.Errorf("unexpected DoH content-type %q", ct)
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		return nil, errors.New("empty DoH response")
	}
	if len(body) > dns.MaxMsgSize {
		return nil, errors.New("oversized DoH response")
	}

	var msg dns.Msg
	if err := msg.Unpack(body); err != nil {
		return nil, fmt.Errorf("invalid dns message in DoH response: %w", err)
	}
	return &msg, nil
}

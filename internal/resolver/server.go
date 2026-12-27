package resolver

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ApostolDmitry/vpner/internal/conf"
	"github.com/ApostolDmitry/vpner/internal/firewall"
	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/matcher"
	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
)

type QueryStats struct {
	Total     int64
	CacheHits int64
	Custom    int64
	DoH       int64
	Servfail  int64
	NXDomain  int64
}

type queryMetrics struct {
	total     atomic.Int64
	cacheHits atomic.Int64
	custom    atomic.Int64
	doh       atomic.Int64
	servfail  atomic.Int64
	nxdomain  atomic.Int64
}

const defaultCustomResolveTimeout = 3 * time.Second

type IPSyncer interface {
	Policy(domain string) firewall.DNSPolicy
	PrepareAnswers(firewall.DNSPolicy, []net.IP) (needsSync bool, err error)
	SyncFromAnswers(domain string, ips []net.IP) error
}

type Server struct {
	queries       singleflight.Group
	config        conf.ServerConfig
	connSemaphore chan struct{}
	ipManager     IPSyncer
	customRules   []compiledResolverRule
	customTimeout time.Duration
	resolver      *Upstream
	cache         *answerCache
	udpServer     *dns.Server
	tcpServer     *dns.Server
	notifyStarted func()
	metrics       queryMetrics
}

func (s *Server) Stats() QueryStats {
	return QueryStats{
		Total:     s.metrics.total.Load(),
		CacheHits: s.metrics.cacheHits.Load(),
		Custom:    s.metrics.custom.Load(),
		DoH:       s.metrics.doh.Load(),
		Servfail:  s.metrics.servfail.Load(),
		NXDomain:  s.metrics.nxdomain.Load(),
	}
}

func newServer(cfg conf.ServerConfig, ipManager IPSyncer, resolver *Upstream, rules []compiledResolverRule) *Server {
	s := &Server{
		config:        cfg,
		connSemaphore: make(chan struct{}, cfg.MaxConcurrentConn),
		ipManager:     ipManager,
		resolver:      resolver,
		customTimeout: defaultCustomResolveTimeout,
	}
	if cfg.CustomResolveTimeout > 0 {
		s.customTimeout = time.Duration(cfg.CustomResolveTimeout) * time.Second
	}
	if cfg.Cache == nil || *cfg.Cache {
		s.cache = newAnswerCache(cfg.CacheMaxEntries)
	}

	s.customRules = rules
	return s
}

func (s *Server) handleDNSRequest(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
	responded := false
	reply := func(m *dns.Msg) {
		responded = true
		if err := w.WriteMsg(m); err != nil {
			logx.Debugf("DNS write failed: %v", err)
		}
	}
	servfail := func() {
		s.metrics.servfail.Add(1)
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		reply(m)
	}
	s.metrics.total.Add(1)

	defer func() {
		if rec := recover(); rec != nil {
			logx.Errorf("panic in DNS handler: %v", rec)
			if !responded {
				servfail()
			}
		}
	}()

	var questions, source string
	if s.config.Verbose {
		questions = formatQuestions(r)
		source = formatRemoteAddr(w)
		logx.Infof("DNS query from %s: %s", source, questions)
	}

	if r.Opcode != dns.OpcodeQuery || len(r.Question) != 1 {
		reply(new(dns.Msg).SetRcode(r, dns.RcodeFormatError))
		return
	}
	domain := extractDomain(r)
	custom := matchCustomResolver(s.customRules, domain)
	if (custom == "" && localOnly(domain, r.Question[0].Qtype)) ||
		(r.Question[0].Qtype == dns.TypeAAAA && s.policy(domain).DropAAAA) {
		msg := new(dns.Msg).SetReply(r)
		msg.RecursionAvailable = true
		reply(msg)
		return
	}

	msg, err := s.lookup(ctx, r, custom)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		logx.Warnf("DNS lookup failed: %v", err)
		servfail()
		return
	}
	msg.Id, msg.Question = r.Id, r.Question
	if msg.Rcode == dns.RcodeNameError {
		s.metrics.nxdomain.Add(1)
	}
	// Rules can change while waiting for an upstream response.
	policy := s.policy(domain)
	if policy.DropAAAA {
		stripAAAA(msg)
	}
	if policy.TTL > 0 {
		clampMsgTTL(msg, uint32(policy.TTL))
	}

	var ips []net.IP
	var needsSync bool
	if policy.TrackIPs && msg.Rcode == dns.RcodeSuccess {
		ips = extractIPs(msg)
		if len(ips) != 0 {
			needsSync, err = s.ipManager.PrepareAnswers(policy, ips)
			if err != nil {
				logx.Warnf("DNS route installation failed: %v", err)
				if policy.FailClosed {
					servfail()
					return
				}
			}
		}
	}
	msg.Compress = true
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size := dns.MinMsgSize
		if opt := r.IsEdns0(); opt != nil {
			size = min(1232, int(opt.UDPSize()))
		}
		msg.Truncate(size)
	}
	reply(msg)
	if s.config.Verbose {
		logx.Infof("DNS response to %s for %s (%s): %s", source, questions, formatRcode(msg), formatAnswers(msg))
	}
	if needsSync {
		go s.processDomainAnswers(domain, ips)
	}
}

// Coalesce only the upstream lookup. Each client gets a private response
// and runs the current routing policy, including on cache hits.
func (s *Server) lookup(ctx context.Context, r *dns.Msg, custom string) (*dns.Msg, error) {
	key := cacheKey(r)
	if custom != "" {
		// Never share private answers with DoH or a different resolver.
		key = custom + "\x00" + key
	}
	if s.cache != nil {
		if cached := s.cache.get(key, r); cached != nil {
			s.metrics.cacheHits.Add(1)
			return cached, nil
		}
	}
	result, err, shared := s.queries.Do(key, func() (any, error) {
		// A previous flight can finish between the first read and Do.
		if s.cache != nil {
			if cached := s.cache.get(key, r); cached != nil {
				s.metrics.cacheHits.Add(1)
				return cached, nil
			}
		}
		select {
		case s.connSemaphore <- struct{}{}:
			defer func() { <-s.connSemaphore }()
		default:
			return nil, fmt.Errorf("DNS server overloaded")
		}
		query := upstreamQuery(r)
		var msg *dns.Msg
		var err error
		if custom != "" {
			query.Id = dns.Id()
			msg, err = exchangeDNS(ctx, custom, query, s.customTimeout, false)
			s.metrics.custom.Add(1)
			if err == nil && !validReply(query, msg) {
				return nil, fmt.Errorf("invalid or truncated custom DNS reply")
			}
		} else {
			msg, err = s.resolver.forwardQuery(ctx, query)
			s.metrics.doh.Add(1)
		}
		if err != nil {
			return nil, err
		}
		stripClientOptions(msg)
		clampNegativeSOA(msg)
		if s.cache != nil {
			s.cache.store(key, msg, custom != "")
		}
		return msg, nil
	})
	if err != nil {
		return nil, err
	}
	msg := result.(*dns.Msg)
	if shared {
		msg = msg.Copy()
	}
	return msg, nil
}

func (s *Server) processDomainAnswers(domain string, ips []net.IP) {
	defer logx.Recover("processDomainAnswers " + domain)
	if err := s.ipManager.SyncFromAnswers(domain, ips); err != nil {
		logx.Warnf("IP rule sync error: %v", err)
	}
}

func (s *Server) policy(domain string) firewall.DNSPolicy {
	if s.ipManager == nil || domain == "" {
		return firewall.DNSPolicy{}
	}
	return s.ipManager.Policy(domain)
}

func clampMsgTTL(m *dns.Msg, limit uint32) {
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if h.Ttl > limit {
				h.Ttl = limit
			}
		}
	}
}

func extractDomain(msg *dns.Msg) string {
	if len(msg.Question) > 0 {
		return matcher.Normalize(msg.Question[0].Name)
	}
	return ""
}

func formatQuestions(msg *dns.Msg) string {
	if msg == nil || len(msg.Question) == 0 {
		return "unknown"
	}
	items := make([]string, 0, len(msg.Question))
	for _, question := range msg.Question {
		name := strings.TrimSuffix(question.Name, ".")
		if name == "" {
			name = "."
		}
		qtype := dns.TypeToString[question.Qtype]
		if qtype == "" {
			qtype = fmt.Sprintf("TYPE%d", question.Qtype)
		}
		items = append(items, fmt.Sprintf("%s %s", name, qtype))
	}
	return strings.Join(items, ", ")
}

func formatAnswers(msg *dns.Msg) string {
	if msg == nil || len(msg.Answer) == 0 {
		return "no answers"
	}
	answers := make([]string, 0, len(msg.Answer))
	for _, rr := range msg.Answer {
		answers = append(answers, rr.String())
	}
	return strings.Join(answers, "; ")
}

func formatRcode(msg *dns.Msg) string {
	if msg == nil {
		return "unknown"
	}
	if code := dns.RcodeToString[msg.Rcode]; code != "" {
		return code
	}
	return fmt.Sprintf("RCODE%d", msg.Rcode)
}

func formatRemoteAddr(w dns.ResponseWriter) string {
	if w == nil {
		return "unknown"
	}
	addr := w.RemoteAddr()
	if addr == nil {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil && host != "" {
		return host
	}
	return addr.String()
}

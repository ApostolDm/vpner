package resolver

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ApostolDmitry/vpner/internal/conf"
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

type compiledResolverRule struct {
	Upstream string
	Pattern  string
}

type IPSyncer interface {
	PrepareAnswers(domain string, ips []net.IP) (needsSync bool, err error)
	SyncFromAnswers(domain string, ips []net.IP) error
}

type aaaaFilter interface {
	DropAAAA(domain string) bool
}

type ttlClamper interface {
	ClampTTL(domain string) int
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

func NewServer(cfg conf.ServerConfig, ipManager IPSyncer, resolver *Upstream) *Server {
	return newServer(cfg, ipManager, resolver, compileResolvers(cfg.CustomResolve))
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

func compileResolvers(config map[string][]string) []compiledResolverRule {
	var rules []compiledResolverRule
	for resolverAddr, entries := range config {
		for _, raw := range entries {
			if err := matcher.Validate(raw); err != nil {
				logx.Errorf("invalid customResolve pattern %q: %v", raw, err)
				continue
			}
			rules = append(rules, compiledResolverRule{
				Upstream: normalizeResolverAddr(resolverAddr),
				Pattern:  matcher.Normalize(raw),
			})
		}
	}
	return rules
}

func (s *Server) Run(ctx context.Context) error {
	handler := dns.HandlerFunc(s.handleDNSRequest)

	addr := s.config.Listen
	if addr == "" {
		addr = ":" + strconv.Itoa(s.config.Port)
	}
	s.udpServer = &dns.Server{Addr: addr, Net: "udp", Handler: handler, UDPSize: 1232}
	s.tcpServer = &dns.Server{Addr: addr, Net: "tcp", Handler: handler}
	if s.notifyStarted != nil {
		s.udpServer.NotifyStartedFunc = s.notifyStarted
	}

	go func() {
		<-ctx.Done()
		logx.Debugf("DNS server shutdown initiated")
		if err := s.udpServer.Shutdown(); err != nil {
			logx.Debugf("DNS udp shutdown: %v", err)
		}
		if err := s.tcpServer.Shutdown(); err != nil {
			logx.Debugf("DNS tcp shutdown: %v", err)
		}
	}()

	logx.Infof("DNS server starting on port %d", s.config.Port)
	go func() {
		if err := s.tcpServer.ListenAndServe(); err != nil {
			logx.Warnf("TCP DNS server exited: %v", err)
		}
	}()
	return s.udpServer.ListenAndServe()
}

func (s *Server) SetNotifyStartedFunc(fn func()) {
	s.notifyStarted = fn
}

func (s *Server) handleDNSRequest(w dns.ResponseWriter, r *dns.Msg) {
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
		(r.Question[0].Qtype == dns.TypeAAAA && s.dropAAAA(domain)) {
		msg := new(dns.Msg).SetReply(r)
		msg.RecursionAvailable = true
		reply(msg)
		return
	}

	msg, err := s.lookup(r, custom)
	if err != nil {
		logx.Warnf("DNS lookup failed: %v", err)
		servfail()
		return
	}
	msg.Id, msg.Question = r.Id, r.Question
	if msg.Rcode == dns.RcodeNameError {
		s.metrics.nxdomain.Add(1)
	}
	s.maybeStripAAAA(domain, msg)
	s.maybeClampTTL(domain, msg)

	var ips []net.IP
	var needsSync bool
	if s.ipManager != nil && domain != "" && msg.Rcode == dns.RcodeSuccess {
		ips = extractIPs(msg)
		if len(ips) != 0 {
			needsSync, err = s.ipManager.PrepareAnswers(domain, ips)
			if err != nil {
				logx.Warnf("DNS route installation failed: %v", err)
				if p, ok := s.ipManager.(interface{ FailClosed() bool }); ok && p.FailClosed() {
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
func (s *Server) lookup(r *dns.Msg, custom string) (*dns.Msg, error) {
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
			msg, err = exchangeDNS("udp", custom, query, s.customTimeout)
			if err == nil && msg.Truncated {
				msg, err = exchangeDNS("tcp", custom, query, s.customTimeout)
			}
			s.metrics.custom.Add(1)
		} else {
			msg, err = s.resolver.forwardQuery(context.Background(), query)
			s.metrics.doh.Add(1)
		}
		if err != nil {
			return nil, err
		}
		if !validReply(query, msg) {
			return nil, fmt.Errorf("mismatched upstream DNS reply")
		}
		stripClientOptions(msg)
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

func (s *Server) maybeClampTTL(domain string, msg *dns.Msg) {
	if domain == "" || msg == nil {
		return
	}
	clamper, ok := s.ipManager.(ttlClamper)
	if !ok {
		return
	}
	limit := clamper.ClampTTL(domain)
	if limit <= 0 {
		return
	}
	clampMsgTTL(msg, uint32(limit))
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

func normalizeResolverAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return addr
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return net.JoinHostPort(addr, "53")
	}
	return addr
}

func matchCustomResolver(rules []compiledResolverRule, domain string) string {
	for _, rule := range rules {
		if matcher.Match(rule.Pattern, domain) {
			return rule.Upstream
		}
	}
	return ""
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

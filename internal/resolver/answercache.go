package resolver

import (
	"container/list"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	answerCacheDefaultMax = 1024
	// Bound retained packet buffers even when most replies are large.
	answerCacheWireLimit = 2 << 20
	answerCacheTTLCap    = 3600
	answerCacheNegTTLCap = 300
)

type answerCache struct {
	mu        sync.Mutex
	entries   map[string]*cachedAnswer
	max       int
	wireBytes int
	order     list.List // most recently used first
}

type cachedAnswer struct {
	key      string
	order    *list.Element
	wire     []byte
	storedAt time.Time
	ttl      time.Duration
}

func newAnswerCache(max int) *answerCache {
	if max <= 0 {
		max = answerCacheDefaultMax
	}
	return &answerCache{entries: make(map[string]*cachedAnswer), max: max}
}

func cacheKey(m *dns.Msg) string {
	q := m.Question[0]
	var flags byte
	if m.RecursionDesired {
		flags |= 1
	}
	if m.CheckingDisabled {
		flags |= 2
	}
	if m.AuthenticatedData {
		flags |= 4
	}
	if opt := m.IsEdns0(); opt != nil {
		flags |= 8
		if opt.Do() {
			flags |= 16
		}
	}
	return strings.ToLower(q.Name) + string([]byte{byte(q.Qtype >> 8), byte(q.Qtype), byte(q.Qclass >> 8), byte(q.Qclass), flags})
}

func (c *answerCache) get(key string, req *dns.Msg) *dns.Msg {
	c.mu.Lock()
	e := c.entries[key]
	if e == nil {
		c.mu.Unlock()
		return nil
	}
	elapsed := time.Since(e.storedAt)
	if elapsed >= e.ttl {
		c.removeLocked(key)
		c.mu.Unlock()
		return nil
	}
	c.order.MoveToFront(e.order)
	wire := e.wire
	c.mu.Unlock()

	resp := new(dns.Msg)
	if err := resp.Unpack(wire); err != nil {
		c.mu.Lock()
		if c.entries[key] == e {
			c.removeLocked(key)
		}
		c.mu.Unlock()
		return nil
	}
	resp.Id = req.Id
	resp.Question = req.Question
	clampNegativeSOA(resp)
	if elapsed >= time.Second {
		decrementTTL(resp, uint32(elapsed/time.Second))
	}
	return resp
}

func (c *answerCache) store(key string, resp *dns.Msg, custom bool) {
	ttl := cacheableTTL(resp, custom)
	if ttl == 0 {
		return
	}
	// Each hit restores the client's original question (including casing).
	// Omit the upstream copy so we don't store or unpack it on every hit.
	packet := *resp
	packet.Question = nil
	wire, err := packet.Pack()
	if err != nil {
		return
	}
	e := &cachedAnswer{key: key, wire: wire, storedAt: time.Now(), ttl: time.Duration(ttl) * time.Second}
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.entries[key]
	if old == nil && len(c.entries) >= c.max {
		old = c.order.Back().Value.(*cachedAnswer)
		delete(c.entries, old.key)
	}
	if old != nil {
		c.wireBytes -= cap(old.wire)
		e.order = old.order
		e.order.Value = e
		c.order.MoveToFront(e.order)
	} else {
		e.order = c.order.PushFront(e)
	}
	c.entries[key] = e
	c.wireBytes += cap(wire)
	for c.wireBytes > answerCacheWireLimit {
		c.removeLocked(c.order.Back().Value.(*cachedAnswer).key)
	}
}

func (c *answerCache) removeLocked(key string) {
	e := c.entries[key]
	c.wireBytes -= cap(e.wire)
	c.order.Remove(e.order)
	delete(c.entries, key)
}

func cacheableTTL(m *dns.Msg, custom bool) uint32 {
	if m.Truncated || len(m.Question) != 1 || (m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError) {
		return 0
	}
	// We replay the packet as a whole. A stale additional address can
	// otherwise keep being installed as a route long after its own TTL.
	ttl := uint32(answerCacheTTLCap)
	for _, rr := range m.Answer {
		ttl = min(ttl, rr.Header().Ttl)
	}
	var soa *dns.SOA
	for _, rr := range m.Ns {
		ttl = min(ttl, rr.Header().Ttl)
		if record, ok := rr.(*dns.SOA); ok {
			soa = record
		}
	}
	for _, rr := range m.Extra {
		if h := rr.Header(); h.Rrtype != dns.TypeOPT {
			ttl = min(ttl, h.Ttl)
		}
	}
	// A CNAME chain may still terminate in NXDOMAIN or NODATA.
	if !hasPositiveAnswer(m) {
		if custom || soa == nil {
			return 0
		}
		return min(ttl, soa.Minttl, answerCacheNegTTLCap)
	}
	if custom {
		// Split DNS may change when a tunnel reconnects.
		return min(ttl, 30)
	}
	return ttl
}

func hasPositiveAnswer(m *dns.Msg) bool {
	if m.Rcode != dns.RcodeSuccess {
		return false
	}
	qtype := m.Question[0].Qtype
	for _, rr := range m.Answer {
		if qtype == dns.TypeANY || rr.Header().Rrtype == qtype {
			return true
		}
	}
	return false
}

func clampNegativeSOA(m *dns.Msg) {
	// Apply the negative lifetime even on the first reply and sub-second
	// cache hits, before subtracting any elapsed time.
	if len(m.Ns) == 0 || hasPositiveAnswer(m) {
		return
	}
	for _, rr := range m.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			soa.Hdr.Ttl = min(soa.Hdr.Ttl, soa.Minttl)
		}
	}
}

func decrementTTL(m *dns.Msg, by uint32) {
	// cacheableTTL expires the whole packet before any real RR can
	// reach zero. The OPT TTL word is flags, not a lifetime.
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			h := rr.Header()
			if h.Rrtype != dns.TypeOPT {
				h.Ttl -= min(by, h.Ttl)
			}
		}
	}
}

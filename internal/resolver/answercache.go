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
	if elapsed >= time.Second {
		decrementTTL(resp, uint32(elapsed/time.Second))
	}
	resp.Id = req.Id
	resp.Question = req.Question
	return resp
}

func (c *answerCache) store(key string, resp *dns.Msg, custom bool) {
	if resp.Truncated {
		return
	}
	ttl := cacheableTTL(resp)
	if custom {
		// Split DNS may change when a tunnel reconnects. Only cache
		// positive replies briefly, never a private zone's negative answer.
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
			return
		}
		ttl = min(ttl, 30)
	}
	if ttl == 0 {
		return
	}
	wire, err := resp.Pack()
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

func cacheableTTL(m *dns.Msg) uint32 {
	if m.Rcode == dns.RcodeSuccess && len(m.Answer) > 0 {
		ttl := uint32(answerCacheTTLCap)
		for _, rr := range m.Answer {
			ttl = min(ttl, rr.Header().Ttl)
		}
		return ttl
	}
	if m.Rcode == dns.RcodeNameError || m.Rcode == dns.RcodeSuccess {
		for _, rr := range m.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				return min(soa.Hdr.Ttl, soa.Minttl, answerCacheNegTTLCap)
			}
		}
	}
	return 0
}

func decrementTTL(m *dns.Msg, by uint32) {
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			h := rr.Header()

			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if h.Ttl > by {
				h.Ttl -= by
			} else {
				h.Ttl = 1
			}
		}
	}
}

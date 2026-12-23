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
	answerCacheTTLCap     = 3600
	answerCacheNegTTLCap  = 300
)

type answerCache struct {
	mu      sync.Mutex
	entries map[string]*cachedAnswer
	max     int
	order   list.List // most recently used first
}

type cachedAnswer struct {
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
	decrementTTL(resp, uint32(elapsed/time.Second))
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
	e := &cachedAnswer{wire: wire, storedAt: time.Now(), ttl: time.Duration(ttl) * time.Second}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.entries[key]; old != nil {
		e.order = old.order
		c.order.MoveToFront(e.order)
	} else {
		if len(c.entries) >= c.max {
			c.removeLocked(c.order.Back().Value.(string))
		}
		e.order = c.order.PushFront(key)
	}
	c.entries[key] = e
}

func (c *answerCache) removeLocked(key string) {
	c.order.Remove(c.entries[key].order)
	delete(c.entries, key)
}

func cacheableTTL(m *dns.Msg) uint32 {
	switch m.Rcode {
	case dns.RcodeSuccess:
		if len(m.Answer) > 0 {
			return minAnswerTTL(m)
		}
		return negativeTTL(m)
	case dns.RcodeNameError:
		return negativeTTL(m)
	default:
		return 0
	}
}

func negativeTTL(m *dns.Msg) uint32 {
	for _, rr := range m.Ns {
		soa, ok := rr.(*dns.SOA)
		if !ok {
			continue
		}
		ttl := soa.Hdr.Ttl
		if soa.Minttl < ttl {
			ttl = soa.Minttl
		}
		if ttl == 0 {
			return 0
		}
		if ttl > answerCacheNegTTLCap {
			ttl = answerCacheNegTTLCap
		}
		return ttl
	}
	return 0
}

func minAnswerTTL(m *dns.Msg) uint32 {
	var min uint32
	for _, rr := range m.Answer {
		t := rr.Header().Ttl
		if t == 0 {
			return 0
		}
		if min == 0 || t < min {
			min = t
		}
	}
	if min > answerCacheTTLCap {
		min = answerCacheTTLCap
	}
	return min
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

package resolver

import (
	"fmt"
	"testing"

	"github.com/miekg/dns"
)

func BenchmarkAnswerCache(b *testing.B) {
	const capacity = 1024
	msgs := make([]*dns.Msg, 2*capacity)
	for i := range msgs {
		msgs[i] = positiveA(fmt.Sprintf("host%d.example", i), 3600)
	}
	b.Run("full", func(b *testing.B) {
		c := newAnswerCache(capacity)
		for _, m := range msgs[:capacity] {
			c.put(m)
		}
		i := capacity
		for b.Loop() {
			c.put(msgs[i%len(msgs)])
			i++
		}
	})
	b.Run("hit", func(b *testing.B) {
		c := newAnswerCache(capacity)
		c.put(msgs[0])
		for b.Loop() {
			if c.get(cacheKey(msgs[0]), msgs[0]) == nil {
				b.Fatal("missing cached record")
			}
		}
	})
}

func BenchmarkExtractIPs(b *testing.B) {
	msg := positiveA("host.example", 300)
	msg.Answer = append(msg.Answer, positiveA("host.example", 300).Answer...)
	for b.Loop() {
		if got := extractIPs(msg); len(got) != 1 {
			b.Fatalf("expected one unique address, got %v", got)
		}
	}
}

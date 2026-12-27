package firewall

import (
	"fmt"
	"strings"
	"testing"
)

func BenchmarkMaintenance(b *testing.B) {
	m := benchmarkRules()
	addresses, _ := partitionRules(m.cachedConf.Rules["Wireguard"]["bench"])
	var data strings.Builder
	for i, ip := range addresses[0] {
		fmt.Fprintf(&data, "add test %s timeout %d comment \"vpner|rule=*.example.org|domain=host%d.example.org\"\n", ip, i, i)
	}
	dump := data.String()
	b.Run("groups", func(b *testing.B) {
		for b.Loop() {
			if len(m.Groups()) != 1 {
				b.Fatal("invalid group count")
			}
		}
	})
	b.Run("groupCounts", func(b *testing.B) {
		for b.Loop() {
			if len(m.GroupCounts()) != 1 {
				b.Fatal("invalid group count")
			}
		}
	})
	b.Run("save", func(b *testing.B) {
		for b.Loop() {
			count := 0
			err := scanSaveEntries(strings.NewReader(dump), "test", func(e keepaliveEntry) { count++ })
			if err != nil || count != len(addresses[0]) {
				b.Fatal("invalid dump")
			}
		}
	})
	b.Run("restore", func(b *testing.B) {
		for b.Loop() {
			if buildBulkAddScript("test", addresses[0], "", 0, false) == "" {
				b.Fatal("empty restore")
			}
		}
	})
	b.Run("overlap", func(b *testing.B) {
		for b.Loop() {
			if _, found := m.findOverlapLocked("new.example.org"); found {
				b.Fatal("unexpected overlap")
			}
		}
	})
}

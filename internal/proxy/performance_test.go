package proxy

import (
	"fmt"
	"testing"
)

func BenchmarkParseOutbound(b *testing.B) {
	for name, raw := range map[string]string{
		"VLESS":       "vless://uuid@h.example.com:443?type=grpc&path=%2Fx&security=tls&sni=edge.example.com",
		"Shadowsocks": "ss://YWVzLTI1Ni1nY206cHc@h.example.com:8388",
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				l, err := ParseLink(raw)
				if err != nil {
					b.Fatal(err)
				}
				buildOutbound(l)
			}
		})
	}
}

func BenchmarkCheckDuplicate(b *testing.B) {
	mgr, err := newManager(b.TempDir(), false)
	if err != nil {
		b.Fatal(err)
	}
	for i := 1; i <= 50; i++ {
		host := fmt.Sprintf("host%d.example.org", i)
		meta := &chainMeta{Protocol: "vless", Address: host, Port: 443, InboundPort: 1080 + i,
			Link: "vless://uuid@" + host + ":443?type=grpc&security=tls&sni=edge.example.org"}
		if err := mgr.store.writeMeta(fmt.Sprintf("xray%d", i), meta); err != nil {
			b.Fatal(err)
		}
	}
	link := &Link{Protocol: ProtoVLESS, Address: "new.example.org", Port: 443, UUID: "uuid"}
	ob := buildOutbound(link)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := mgr.scanProfiles(link, ob, ""); err != nil {
			b.Fatal(err)
		}
	}
}

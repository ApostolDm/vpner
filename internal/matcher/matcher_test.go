package matcher

import (
	"net/netip"
	"testing"
)

func TestNetwork(t *testing.T) {
	for pattern, want := range map[string]string{
		"203.0.113.8/024":      "203.0.113.0/24",
		"203.0.113.9":          "203.0.113.9/32",
		"fd00::7/56":           "fd00::/56",
		"::ffff:192.0.2.1/120": "192.0.2.0/24",
		"::ffff:192.0.2.1/80":  "::/80",
		"::ffff:192.0.2.1":     "192.0.2.1/32",
	} {
		if got := Network(pattern); got != netip.MustParsePrefix(want) {
			t.Errorf("Network(%q) = %v, want %s", pattern, got, want)
		}
	}
	for _, invalid := range []string{"", "*.example", "3.example", "fe80::1%eth0/64", "192.0.2.1/33", "::/129", "::/+10"} {
		if Network(invalid).IsValid() {
			t.Errorf("accepted %q", invalid)
		}
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		pattern string
		wantErr bool
	}{
		{name: "domain", pattern: "*.example.com"},
		{name: "ip", pattern: "203.0.113.10"},
		{name: "cidr", pattern: "203.0.113.0/24"},
		{name: "empty", pattern: "", wantErr: true},
		{name: "middle wildcard", pattern: "api.*.example.com", wantErr: true},
		{name: "slash in domain", pattern: "example.com/test", wantErr: true},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := Validate(tc.pattern)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %q", tc.pattern)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.pattern, err)
			}
		})
	}
}

func TestNetworkOverlap(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"192.0.2.7", "::ffff:192.0.2.7", true},
		{"192.0.2.0/24", "::ffff:192.0.2.128/121", true},
		{"192.0.2.1/24", "192.0.3.0/24", false},
		{"2001:db8::/32", "2001:db8:0:1::/64", true},
		{"2001:db8::/32", "2001:db9::1", false},
		{"::/0", "0.0.0.0/0", false},
		{"*.example", "192.0.2.0/24", false},
	} {
		if Overlap(tc.a, tc.b) != tc.want || Overlap(tc.b, tc.a) != tc.want {
			t.Errorf("overlap of %s and %s should be %v", tc.a, tc.b, tc.want)
		}
	}
}

func TestOverlapAndMatch(t *testing.T) {
	t.Parallel()

	if !Match("*.example.com", "api.example.com") {
		t.Fatalf("expected wildcard suffix match")
	}
	if !Match("*.example.com", "example.com") {
		t.Fatalf("expected wildcard to match its bare apex")
	}
	if Match("*.example.com", "notexample.com") {
		t.Fatalf("apex match must require an exact apex, not a suffix")
	}
	if Match("*.example.com", "example.net") {
		t.Fatalf("unexpected match for different domain")
	}
	if !Overlap("*.example.com", "api.example.com") {
		t.Fatalf("expected overlap between wildcard and concrete domain")
	}
	if !Overlap("203.0.113.0/24", "203.0.113.10") {
		t.Fatalf("expected overlap between cidr and ip")
	}
	if Overlap("*.example.com", "*.example.net") {
		t.Fatalf("unexpected overlap between unrelated patterns")
	}
}

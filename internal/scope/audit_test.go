package scope

import (
	"errors"
	"net/netip"
	"testing"
)

// Wildcard vs exact allow/deny interaction, as a decision matrix.
func TestWildcardDenylistMatrix(t *testing.T) {
	tests := []struct {
		name   string
		policy string
		target string
		ok     bool
	}{
		{"allow *.x: apex excluded", `{"allowlist":["*.example.com"]}`, "example.com", false},
		{"allow *.x: notexample excluded", `{"allowlist":["*.example.com"]}`, "notexample.com", false},
		{"allow *.x: dot-boundary", `{"allowlist":["*.example.com"]}`, "a.example.com", true},
		{"allow *.x: lookalike with hyphen", `{"allowlist":["*.example.com"]}`, "a-example.com", false},
		{"allow *.x: suffix-embedded", `{"allowlist":["*.example.com"]}`, "example.com.example.net", false},

		{"deny *.internal: child blocked", `{"allowlist":["*.example.com"],"denylist":["*.internal.example.com"]}`, "a.internal.example.com", false},
		{"deny *.internal: apex of subtree still allowed", `{"allowlist":["*.example.com"],"denylist":["*.internal.example.com"]}`, "internal.example.com", true},
		{"deny exact internal: apex blocked", `{"allowlist":["*.example.com"],"denylist":["internal.example.com"]}`, "internal.example.com", false},
		{"deny exact internal: children NOT blocked", `{"allowlist":["*.example.com"],"denylist":["internal.example.com"]}`, "a.internal.example.com", true},
		{"deny both: apex blocked", `{"allowlist":["*.example.com"],"denylist":["internal.example.com","*.internal.example.com"]}`, "internal.example.com", false},
		{"deny both: child blocked", `{"allowlist":["*.example.com"],"denylist":["internal.example.com","*.internal.example.com"]}`, "x.y.internal.example.com", false},
		{"deny both: sibling allowed", `{"allowlist":["*.example.com"],"denylist":["internal.example.com","*.internal.example.com"]}`, "internal2.example.com", true},
		{"deny *.x beats allow exact", `{"allowlist":["a.internal.example.com"],"denylist":["*.internal.example.com"]}`, "a.internal.example.com", false},
		{"deny whole wildcard blocks everything under", `{"allowlist":["example.com","*.example.com"],"denylist":["*.example.com"]}`, "www.example.com", false},
		{"deny whole wildcard keeps apex", `{"allowlist":["example.com","*.example.com"],"denylist":["*.example.com"]}`, "example.com", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := mustPolicy(t, tc.policy)
			_, err := NewValidatedTarget(tc.target, p)
			if (err == nil) != tc.ok {
				t.Fatalf("target %q: err=%v, want ok=%v", tc.target, err, tc.ok)
			}
			if err != nil && !errors.Is(err, ErrOutOfScope) {
				t.Fatalf("want ErrOutOfScope, got %v", err)
			}
			if got := p.InScope(tc.target); got != tc.ok {
				t.Fatalf("InScope(%q)=%v, want %v", tc.target, got, tc.ok)
			}
		})
	}
}

func TestPunycodeNormalization(t *testing.T) {
	p := mustPolicy(t, `{"allowlist":["*.Example.COM","XN--BCHER-KVA.example"],"denylist":["Xn--Bad-Deny.example.com"]}`)
	good := []struct{ raw, want string }{
		{"XN--BCHER-KVA.example.com", "xn--bcher-kva.example.com"},
		{"Xn--BcHeR-kVa.ExAmPlE.CoM.", "xn--bcher-kva.example.com"},
		{"https://XN--BCHER-KVA.EXAMPLE/", "xn--bcher-kva.example"},
		{"a.xn--bcher-kva.example.com", "a.xn--bcher-kva.example.com"},
	}
	for _, tc := range good {
		got, err := NewValidatedTarget(tc.raw, p)
		if err != nil || got.String() != tc.want {
			t.Errorf("%q: got %q err=%v, want %q", tc.raw, got.String(), err, tc.want)
		}
	}
	// Denylist entry is canonicalized case-insensitively.
	if _, err := NewValidatedTarget("xn--bad-deny.example.com", p); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("mixed-case punycode denylist not honoured: %v", err)
	}
	bad := []string{
		"xn--.example.com",           // empty payload
		"xn--a-.example.com",         // trailing hyphen
		"ab--cd.example.com",         // reserved "--" in positions 3-4, not xn
		"XN--ÄB.example.com",         // non-ASCII in punycode label
		"xn--bcher-kva.example.com​", // zero-width space
		"xn--bch er.example.com",
		"-xn--bcher.example.com",
	}
	for _, raw := range bad {
		if _, err := NewValidatedTarget(raw, p); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("%q: err=%v, want ErrInvalidTarget", raw, err)
		}
	}
}

func TestIPAndCIDRDeterminism(t *testing.T) {
	tests := []struct {
		name   string
		policy string
		target string
		want   string // "" = expect out-of-scope
	}{
		{"mapped target vs v4 cidr", `{"allowlist":["203.0.113.0/24"]}`, "::ffff:203.0.113.9", "203.0.113.9"},
		{"mapped target, hex form", `{"allowlist":["203.0.113.0/24"]}`, "::ffff:cb00:7109", "203.0.113.9"},
		{"mapped target, bracketed", `{"allowlist":["203.0.113.0/24"]}`, "[::ffff:203.0.113.9]:443", "203.0.113.9"},
		{"v4 target vs mapped cidr entry", `{"allowlist":["::ffff:203.0.113.0/120"]}`, "203.0.113.9", "203.0.113.9"},
		{"v4 target vs mapped cidr entry, outside", `{"allowlist":["::ffff:203.0.113.0/120"]}`, "203.0.114.9", ""},
		{"mapped single-ip entry", `{"allowlist":["::ffff:203.0.113.9"]}`, "203.0.113.9", "203.0.113.9"},
		{"deny via mapped entry", `{"allowlist":["203.0.113.0/24"],"denylist":["::ffff:203.0.113.9/128"]}`, "203.0.113.9", ""},
		{"host-bits cidr entry masked", `{"allowlist":["203.0.113.77/24"]}`, "203.0.113.1", "203.0.113.1"},
		{"/32 equals bare ip", `{"allowlist":["203.0.113.5/32"]}`, "203.0.113.5", "203.0.113.5"},
		{"/32 neighbour", `{"allowlist":["203.0.113.5/32"]}`, "203.0.113.6", ""},
		{"bare ip entry neighbour", `{"allowlist":["203.0.113.5"]}`, "203.0.113.4", ""},
		{"v6 host entry", `{"allowlist":["2001:db8::1"]}`, "2001:0DB8:0:0:0:0:0:1", "2001:db8::1"},
		{"v6 /128", `{"allowlist":["2001:db8::1/128"]}`, "2001:db8::2", ""},
		{"v6 host bits masked", `{"allowlist":["2001:db8::ffff/64"]}`, "2001:db8::5", "2001:db8::5"},
		{"v4 never matches v6 rule", `{"allowlist":["2001:db8::/32"]}`, "203.0.113.5", ""},
		{"v6 never matches v4 rule", `{"allowlist":["203.0.113.0/24"]}`, "2001:db8::1", ""},
		{"deny narrower than allow", `{"allowlist":["10.0.0.0/8"],"denylist":["10.9.0.0/16"]}`, "10.9.1.1", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := mustPolicy(t, tc.policy)
			got, err := NewValidatedTarget(tc.target, p)
			if tc.want == "" {
				if !errors.Is(err, ErrOutOfScope) {
					t.Fatalf("err=%v, want ErrOutOfScope", err)
				}
				return
			}
			if err != nil || got.String() != tc.want {
				t.Fatalf("got %q err=%v, want %q", got.String(), err, tc.want)
			}
		})
	}
}

func TestZonedIPv6Rejected(t *testing.T) {
	p := mustPolicy(t, `{"allowlist":["fe80::/10","2001:db8::/32"]}`)
	for _, raw := range []string{"fe80::1%eth0", "[fe80::1%eth0]", "[fe80::1%25eth0]:80", "fe80::1%", "2001:db8::1%1"} {
		if _, err := NewValidatedTarget(raw, p); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("%q: err=%v, want ErrInvalidTarget", raw, err)
		}
		if p.InScope(raw) {
			t.Errorf("InScope(%q) true", raw)
		}
	}
	if _, err := ParsePolicy([]byte(`{"allowlist":["fe80::1%eth0"]}`)); !errors.Is(err, ErrPolicy) {
		t.Errorf("zoned policy entry: %v", err)
	}
}

func TestDangerousPolicyEntriesRejected(t *testing.T) {
	for _, e := range []string{
		"0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96", "::ffff:0:0/0", // /0 in any spelling
		"::ffff:10.0.0.0/80",                                  // mapped prefix shorter than /96 can never match
		"3405803781", "010.0.0.1", "1.2.3.4.5", "example.123", // numeric-final-label "domains"
	} {
		if _, err := ParsePolicy([]byte(`{"allowlist":["` + e + `"]}`)); !errors.Is(err, ErrPolicy) {
			t.Errorf("allowlist %q accepted: %v", e, err)
		}
	}
	// A /0 deny is harmless (blocks everything), so it stays legal.
	if _, err := ParsePolicy([]byte(`{"allowlist":["10.0.0.0/8"],"denylist":["0.0.0.0/0"]}`)); err != nil {
		t.Errorf("/0 denylist should be accepted: %v", err)
	}
}

func TestAmbiguousNumericTargetsRejected(t *testing.T) {
	p := mustPolicy(t, `{"allowlist":["203.0.113.0/24","*.example.com"]}`)
	for _, raw := range []string{"3405803781", "010.0.0.1", "203.0.113.05", "203.0.113", "1.2.3.4.5", "example.123"} {
		if _, err := NewValidatedTarget(raw, p); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("%q: err=%v, want ErrInvalidTarget", raw, err)
		}
	}
}

func TestPrefixInScope(t *testing.T) {
	pol := `{"allowlist":["203.0.113.0/24","198.51.100.7","2001:db8::/32","example.com"],"denylist":["203.0.113.128/25","2001:db8:dead::/48"]}`
	tests := []struct {
		pfx  string
		want bool
	}{
		{"203.0.113.0/25", true},    // inside allow, below the denied half
		{"203.0.113.0/24", false},   // overlaps the denied /25
		{"203.0.113.128/25", false}, // exactly denied
		{"203.0.113.200/32", false}, // inside denied
		{"203.0.0.0/16", false},     // larger than the allowlisted /24
		{"203.0.113.64/26", true},
		{"198.51.100.7/32", true},  // single-IP allow rule covers only itself
		{"198.51.100.6/31", false}, // wider than the allowed single IP
		{"198.51.100.8/32", false},
		{"2001:db8::/32", false}, // overlaps denied dead::/48
		{"2001:db8:1::/48", true},
		{"2001:db8:dead::/64", false},
		{"2001:db8::/16", false}, // larger than allow
		{"0.0.0.0/0", false},
		{"::/0", false},
		{"::ffff:203.0.113.0/121", true}, // mapped form of 203.0.113.0/25
		{"::ffff:203.0.113.0/80", false}, // mapped prefix shorter than /96
		{"10.0.0.0/8", false},
	}
	p := mustPolicy(t, pol)
	for _, tc := range tests {
		pfx := netip.MustParsePrefix(tc.pfx)
		if got := p.PrefixInScope(pfx); got != tc.want {
			t.Errorf("PrefixInScope(%s) = %v, want %v", tc.pfx, got, tc.want)
		}
	}
	// Unmasked input is masked first; invalid / zero prefixes and unloaded policies fail closed.
	if !p.PrefixInScope(netip.MustParsePrefix("203.0.113.77/26")) { // masks to .64/26
		t.Error("unmasked prefix should be masked")
	}
	if p.PrefixInScope(netip.Prefix{}) {
		t.Error("zero prefix in scope")
	}
	if (Policy{}).PrefixInScope(netip.MustParsePrefix("203.0.113.0/25")) {
		t.Error("unloaded policy must reject")
	}
	// Domain rules never match prefixes.
	if mustPolicy(t, `{"allowlist":["example.com","*.example.com"]}`).PrefixInScope(netip.MustParsePrefix("203.0.113.0/24")) {
		t.Error("domain-only policy accepted a prefix")
	}
}

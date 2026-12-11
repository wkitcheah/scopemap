package scope

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const basePolicy = `{
  "allowlist": ["example.com", "*.example.com", "allowed.com", "*.corp.test", "203.0.113.0/24", "2001:db8::/32", "198.51.100.7"],
  "denylist":  ["admin.example.com", "*.internal.example.com", "203.0.113.128/25", "2001:db8:dead::/48"]
}`

func mustPolicy(t *testing.T, js string) Policy {
	t.Helper()
	p, err := ParsePolicy([]byte(js))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	return p
}

func TestNewValidatedTarget(t *testing.T) {
	p := mustPolicy(t, basePolicy)

	tests := []struct {
		name    string
		raw     string
		want    string // canonical String() on success
		wantErr error  // nil = success
	}{
		// Allowed, and canonicalization.
		{"exact domain", "example.com", "example.com", nil},
		{"subdomain via wildcard", "www.example.com", "www.example.com", nil},
		{"deep subdomain via wildcard", "a.b.c.example.com", "a.b.c.example.com", nil},
		{"uppercase", "WWW.EXAMPLE.COM", "www.example.com", nil},
		{"mixed case apex", "ExAmPlE.CoM", "example.com", nil},
		{"trailing dot", "example.com.", "example.com", nil},
		{"surrounding whitespace", "  \texample.com\n ", "example.com", nil},
		{"https scheme", "https://example.com", "example.com", nil},
		{"scheme with path and query", "HTTP://Example.com/a/b?x=1#f", "example.com", nil},
		{"with port", "example.com:8443", "example.com", nil},
		{"url with port and path", "https://www.example.com:443/login", "www.example.com", nil},
		{"userinfo stripped", "https://user:pw@example.com/", "example.com", nil},
		{"trailing dot and path", "https://example.com./x", "example.com", nil},
		{"wildcard-only suffix", "x.corp.test", "x.corp.test", nil},
		{"ipv4 in cidr", "203.0.113.5", "203.0.113.5", nil},
		{"ipv4 url form", "http://203.0.113.5:80/x", "203.0.113.5", nil},
		{"ipv4 single-ip rule", "198.51.100.7", "198.51.100.7", nil},
		{"ipv6 in cidr", "2001:db8::1", "2001:db8::1", nil},
		{"ipv6 bracketed with port", "[2001:DB8::1]:443", "2001:db8::1", nil},
		{"ipv4-mapped ipv6 in cidr", "::ffff:203.0.113.5", "203.0.113.5", nil},

		// Suffix / lookalike tricks.
		{"evil-allowed.com suffix trick", "evil-allowed.com", "", ErrOutOfScope},
		{"evilallowed.com suffix trick", "evilallowed.com", "", ErrOutOfScope},
		{"allowed.com.evil.com", "allowed.com.evil.com", "", ErrOutOfScope},
		{"example.com.evil.com", "example.com.evil.com", "", ErrOutOfScope},
		{"notexample.com vs wildcard", "notexample.com", "", ErrOutOfScope},
		{"userinfo trick: allowed in userinfo, evil host", "https://example.com@evil.com/", "", ErrOutOfScope},
		{"userinfo trick colon", "https://example.com:pw@evil.com/", "", ErrOutOfScope},
		{"path trick", "https://evil.com/example.com", "", ErrOutOfScope},
		{"query trick", "https://evil.com/?h=example.com", "", ErrOutOfScope},
		{"fragment trick", "https://evil.com#example.com", "", ErrOutOfScope},
		{"unrelated domain", "other.org", "", ErrOutOfScope},
		{"tld only", "com", "", ErrOutOfScope},

		// Wildcard edge cases.
		{"wildcard does not match apex", "corp.test", "", ErrOutOfScope},
		{"wildcard literal in target", "*.example.com", "", ErrInvalidTarget},
		{"wildcard star only", "*", "", ErrInvalidTarget},

		// Denylist precedence.
		{"deny exact beats wildcard allow", "admin.example.com", "", ErrOutOfScope},
		{"deny exact, uppercase", "ADMIN.Example.COM.", "", ErrOutOfScope},
		{"deny exact, url form", "https://admin.example.com/x", "", ErrOutOfScope},
		{"deny exact does not cover siblings", "admin2.example.com", "admin2.example.com", nil},
		{"deny exact does not cover children", "x.admin.example.com", "x.admin.example.com", nil},
		{"deny wildcard child", "db.internal.example.com", "", ErrOutOfScope},
		{"deny wildcard deep child", "a.b.internal.example.com", "", ErrOutOfScope},
		{"deny wildcard apex not covered", "internal.example.com", "internal.example.com", nil},
		{"deny cidr v4", "203.0.113.200", "", ErrOutOfScope},
		{"deny cidr boundary low", "203.0.113.128", "", ErrOutOfScope},
		{"allow just below deny cidr", "203.0.113.127", "203.0.113.127", nil},
		{"deny cidr v6", "2001:db8:dead::1", "", ErrOutOfScope},
		{"deny cidr via v4-mapped", "::ffff:203.0.113.200", "", ErrOutOfScope},

		// IP outside allowlist.
		{"ip outside allowlist", "203.0.114.1", "", ErrOutOfScope},
		{"single-ip rule neighbour", "198.51.100.8", "", ErrOutOfScope},
		{"domain never matches cidr", "203.0.113.5.example.org", "", ErrOutOfScope},

		// Invalid input.
		{"empty", "", "", ErrInvalidTarget},
		{"whitespace only", "   ", "", ErrInvalidTarget},
		{"scheme only", "https://", "", ErrInvalidTarget},
		{"double trailing dot", "example.com..", "", ErrInvalidTarget},
		{"leading dot", ".example.com", "", ErrInvalidTarget},
		{"empty label", "a..example.com", "", ErrInvalidTarget},
		{"inner whitespace", "exam ple.com", "", ErrInvalidTarget},
		{"null byte", "example.com\x00.evil.com", "", ErrInvalidTarget},
		{"backslash", "evil.com\\@example.com", "", ErrInvalidTarget},
		{"underscore", "a_b.example.com", "", ErrInvalidTarget},
		{"leading hyphen label", "-a.example.com", "", ErrInvalidTarget},
		{"bad port", "example.com:99999", "", ErrInvalidTarget},
		{"non-numeric port", "example.com:http", "", ErrInvalidTarget},
		{"unicode IDN rejected", "bücher.example.com", "", ErrInvalidTarget},
		{"unicode fullwidth dot", "example。com", "", ErrInvalidTarget},
		{"unicode lookalike", "ехаmple.com", "", ErrInvalidTarget}, // Cyrillic е, х, а
		{"label too long", string(make([]byte, 0)) + repeat("a", 64) + ".example.com", "", ErrInvalidTarget},
		{"bad punycode prefix", "ab--cd.example.com", "", ErrInvalidTarget},
		{"bare xn--", "xn--.example.com", "", ErrInvalidTarget},
		{"unterminated v6 bracket", "[2001:db8::1", "", ErrInvalidTarget},
		{"junk v6", "2001:zz::1", "", ErrInvalidTarget},
		{"zone id rejected", "2001:db8::1%eth0", "", ErrInvalidTarget},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NewValidatedTarget(tc.raw, p)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("NewValidatedTarget(%q) err = %v, want %v", tc.raw, err, tc.wantErr)
				}
				if !got.IsZero() {
					t.Fatalf("expected zero ValidatedTarget on error, got %q", got.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("NewValidatedTarget(%q) unexpected error: %v", tc.raw, err)
			}
			if got.String() != tc.want {
				t.Fatalf("NewValidatedTarget(%q) = %q, want %q", tc.raw, got.String(), tc.want)
			}
			if got.IsZero() {
				t.Fatal("successful target must not be zero")
			}
		})
	}
}

func repeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}

func TestPunycodeAccepted(t *testing.T) {
	p := mustPolicy(t, `{"allowlist":["*.example.com"]}`)
	got, err := NewValidatedTarget("XN--BCHER-KVA.example.com.", p)
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != "xn--bcher-kva.example.com" {
		t.Fatalf("got %q", got.String())
	}
	// Policy entries may be punycode too.
	p2 := mustPolicy(t, `{"allowlist":["xn--bcher-kva.example"]}`)
	if _, err := NewValidatedTarget("xn--bcher-kva.example", p2); err != nil {
		t.Fatal(err)
	}
}

func TestDomainAccessors(t *testing.T) {
	p := mustPolicy(t, basePolicy)
	d, _ := NewValidatedTarget("https://WWW.example.com/", p)
	if d.Domain() != "www.example.com" {
		t.Fatalf("Domain() = %q", d.Domain())
	}
	if _, isIP := d.Addr(); isIP {
		t.Fatal("domain target reported as IP")
	}
	ip, _ := NewValidatedTarget("203.0.113.5", p)
	if a, isIP := ip.Addr(); !isIP || a.String() != "203.0.113.5" || ip.Domain() != "" {
		t.Fatalf("ip accessors wrong: %v %v %q", a, isIP, ip.Domain())
	}
	var zero ValidatedTarget
	if !zero.IsZero() || zero.String() != "" {
		t.Fatal("zero value should be zero/empty")
	}
}

func TestUnloadedPolicyFailsClosed(t *testing.T) {
	var zero Policy
	for _, raw := range []string{"example.com", "203.0.113.5", ""} {
		got, err := NewValidatedTarget(raw, zero)
		if !errors.Is(err, ErrPolicy) {
			t.Fatalf("zero policy, %q: err = %v, want ErrPolicy", raw, err)
		}
		if !got.IsZero() {
			t.Fatal("expected zero target")
		}
	}
	if zero.InScope("example.com") {
		t.Fatal("zero policy must not put anything in scope")
	}
}

func TestParsePolicyFailsClosed(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"whitespace", "  \n\t "},
		{"not json", "allowlist: example.com"},
		{"json array", `["example.com"]`},
		{"json null", `null`},
		{"empty object", `{}`},
		{"empty allowlist", `{"allowlist": []}`},
		{"null allowlist", `{"allowlist": null, "denylist": ["a.com"]}`},
		{"only denylist", `{"denylist": ["a.example.com"]}`},
		{"unknown field", `{"allowlist": ["example.com"], "allow_list": ["x.com"]}`},
		{"wrong type", `{"allowlist": "example.com"}`},
		{"trailing garbage", `{"allowlist": ["example.com"]} {"x":1}`},
		{"truncated", `{"allowlist": ["example.com"`},
		{"blank entry", `{"allowlist": ["example.com", "  "]}`},
		{"bad cidr", `{"allowlist": ["10.0.0.0/33"]}`},
		{"bad cidr text", `{"allowlist": ["example.com/24"]}`},
		{"bare star", `{"allowlist": ["*"]}`},
		{"tld wildcard", `{"allowlist": ["*.com"]}`},
		{"mid wildcard", `{"allowlist": ["a.*.example.com"]}`},
		{"embedded wildcard", `{"allowlist": ["ex*.example.com"]}`},
		{"double wildcard", `{"allowlist": ["*.*.example.com"]}`},
		{"url as entry", `{"allowlist": ["https://example.com"]}`},
		{"trailing-dot entry", `{"allowlist": ["example.com."]}`},
		{"bad denylist entry", `{"allowlist": ["example.com"], "denylist": ["*.com"]}`},
		{"unicode entry", `{"allowlist": ["bücher.example"]}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePolicy([]byte(tc.in))
			if !errors.Is(err, ErrPolicy) {
				t.Fatalf("err = %v, want ErrPolicy", err)
			}
		})
	}
}

func TestLoadPolicy(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	if _, err := LoadPolicy(""); !errors.Is(err, ErrPolicy) {
		t.Fatalf("empty path: %v", err)
	}
	if _, err := LoadPolicy(filepath.Join(dir, "nope.json")); !errors.Is(err, ErrPolicy) {
		t.Fatalf("missing file: %v", err)
	}
	if _, err := LoadPolicy(dir); !errors.Is(err, ErrPolicy) {
		t.Fatalf("directory: %v", err)
	}
	if _, err := LoadPolicy(write("empty.json", "")); !errors.Is(err, ErrPolicy) {
		t.Fatalf("empty file: %v", err)
	}
	if _, err := LoadPolicy(write("bad.json", "{")); !errors.Is(err, ErrPolicy) {
		t.Fatalf("malformed file: %v", err)
	}
	p, err := LoadPolicy(write("ok.json", basePolicy))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewValidatedTarget("www.example.com", p); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyEntriesAreCanonicalized(t *testing.T) {
	p := mustPolicy(t, `{"allowlist": ["  Example.COM ", "*.Example.COM", " 203.0.113.77/24 "], "denylist": ["ADMIN.example.com"]}`)
	if _, err := NewValidatedTarget("example.com", p); err != nil {
		t.Fatal(err)
	}
	if _, err := NewValidatedTarget("a.example.com", p); err != nil {
		t.Fatal(err)
	}
	if _, err := NewValidatedTarget("203.0.113.1", p); err != nil { // host bits masked
		t.Fatal(err)
	}
	if _, err := NewValidatedTarget("admin.example.com", p); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("denylist case-insensitivity: %v", err)
	}
}

func TestDenylistOnlyApexEqualsAllowlistEntry(t *testing.T) {
	// Same entry in both lists: deny wins.
	p := mustPolicy(t, `{"allowlist": ["example.com"], "denylist": ["example.com"]}`)
	if _, err := NewValidatedTarget("example.com", p); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("err = %v", err)
	}
	p = mustPolicy(t, `{"allowlist": ["10.0.0.0/8"], "denylist": ["10.1.2.3"]}`)
	if _, err := NewValidatedTarget("10.1.2.3", p); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("err = %v", err)
	}
	if _, err := NewValidatedTarget("10.1.2.4", p); err != nil {
		t.Fatal(err)
	}
}

func TestInScope(t *testing.T) {
	p := mustPolicy(t, basePolicy)
	tests := []struct {
		raw  string
		want bool
	}{
		{"www.example.com", true},
		{"WWW.EXAMPLE.COM.", true},
		{"example.com", true},
		{"admin.example.com", false},
		{"x.internal.example.com", false},
		{"evil-allowed.com", false},
		{"", false},
		{"bücher.example.com", false},
		{"203.0.113.5", true},
		{"203.0.113.200", false},
		{"*.example.com", false},
	}
	for _, tc := range tests {
		if got := p.InScope(tc.raw); got != tc.want {
			t.Errorf("InScope(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

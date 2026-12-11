package rdap

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wkitcheah/scopemap/internal/collectors"
	"github.com/wkitcheah/scopemap/internal/model"
	"github.com/wkitcheah/scopemap/internal/scope"
)

const domainPolicy = `{"allowlist":["example.com","*.example.com"],"denylist":["admin.example.com","*.internal.example.com"]}`
const ipPolicy = `{"allowlist":["203.0.113.0/24","2001:db8::/32"]}`

func policyOf(t *testing.T, js string) scope.Policy {
	t.Helper()
	p, err := scope.ParsePolicy([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func fx(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../../testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var fixedNow = time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)

// newTest points a collector at a local httptest server (never the network).
func newTest(t *testing.T, policyJS, rawTarget string, h http.Handler) (*Collector, scope.ValidatedTarget, *httptest.Server) {
	t.Helper()
	pol := policyOf(t, policyJS)
	target, err := scope.NewValidatedTarget(rawTarget, pol)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := New(pol)
	c.bases = []string{srv.URL}
	c.client = collectors.NewClient(0, time.Second, nil)
	c.client.BaseBackoff = time.Millisecond
	c.client.MaxBody = maxBodyBytes
	c.now = func() time.Time { return fixedNow }
	return c, target, srv
}

func serve(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		w.Write([]byte(body))
	})
}

func day(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestCollectDomain(t *testing.T) {
	var path, accept, ua string
	c, target, _ := newTest(t, domainPolicy, "example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, accept, ua = r.URL.Path, r.Header.Get("Accept"), r.UserAgent()
		w.Write([]byte(fx(t, "rdap_domain_example.json")))
	}))
	assets, err := c.Collect(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if path != "/domain/example.com" || accept != "application/rdap+json, application/json" ||
		ua != "scopemap/0.1 (+https://github.com/wkitcheah/scopemap)" {
		t.Errorf("path=%q accept=%q ua=%q", path, accept, ua)
	}
	// Domain + ns1 + ns2 kept; awsdns (third party), admin (denylist) and *.internal (denylist) dropped.
	want := []model.Asset{
		{Domain: "example.com", Subdomain: "example.com", Source: "rdap", Type: "domain",
			FirstSeen: day("1995-08-14T04:00:00Z"), LastSeen: day("2026-01-16T18:26:50Z"),
			Handle: "2336799_DOMAIN_COM-VRSN", Registrar: "Example Registrar, Inc.",
			Status: []string{"client delete prohibited", "client transfer prohibited"}},
		{Domain: "example.com", Subdomain: "ns1.example.com", Source: "rdap", Type: "nameserver",
			FirstSeen: day("1995-08-14T04:00:00Z"), LastSeen: day("2026-01-16T18:26:50Z")},
		{Domain: "example.com", Subdomain: "ns2.example.com", Source: "rdap", Type: "nameserver",
			FirstSeen: day("1995-08-14T04:00:00Z"), LastSeen: day("2026-01-16T18:26:50Z")},
	}
	if !reflect.DeepEqual(assets, want) {
		got, _ := json.MarshalIndent(assets, "", " ")
		t.Fatalf("assets mismatch:\n%s", got)
	}
	// No personal data from non-registrar entities may leak into any output.
	b, _ := json.Marshal(assets)
	for _, pii := range []string{"Jane", "jane@", "REG-1", "Registrant"} {
		if strings.Contains(string(b), pii) {
			t.Errorf("output leaks %q: %s", pii, b)
		}
	}
}

func TestCollectIPNetblock(t *testing.T) {
	var path string
	c, target, _ := newTest(t, ipPolicy, "203.0.113.5", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.Write([]byte(fx(t, "rdap_ip_example.json")))
	}))
	assets, err := c.Collect(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if path != "/ip/203.0.113.5" {
		t.Errorf("path = %q", path)
	}
	want := []model.Asset{{
		Domain: "203.0.113.5", Source: "rdap", Type: "netblock", CIDR: "203.0.113.0/24",
		Handle: "NET-203-0-113-0-1", ASN: []uint32{64496, 64497}, Status: []string{"active"},
		FirstSeen: day("2010-05-01T00:00:00Z"), LastSeen: day("2024-03-04T05:06:07Z"),
	}}
	if !reflect.DeepEqual(assets, want) {
		got, _ := json.MarshalIndent(assets, "", " ")
		t.Fatalf("assets mismatch:\n%s", got)
	}
}

func TestIPScopeFiltering(t *testing.T) {
	tests := []struct {
		name, policy, target, body string
		wantCIDRs                  string
	}{
		{"block larger than allowlist is dropped", ipPolicy, "203.0.113.5", fx(t, "rdap_ip_large_block.json"), ""},
		{"block overlapping a denylist range is dropped", `{"allowlist":["203.0.113.0/24"],"denylist":["203.0.113.128/25"]}`, "203.0.113.5", fx(t, "rdap_ip_example.json"), ""},
		{"deny of a single ip inside block drops it", `{"allowlist":["203.0.113.0/24"],"denylist":["203.0.113.200"]}`, "203.0.113.5", fx(t, "rdap_ip_example.json"), ""},
		{"block equal to allowlist kept", `{"allowlist":["203.0.113.0/24"]}`, "203.0.113.5", fx(t, "rdap_ip_example.json"), "203.0.113.0/24"},
		{"block inside larger allowlist kept", `{"allowlist":["203.0.0.0/16"]}`, "203.0.113.5", fx(t, "rdap_ip_example.json"), "203.0.113.0/24"},
		{"deny elsewhere does not matter", `{"allowlist":["203.0.113.0/24"],"denylist":["198.51.100.0/24"]}`, "203.0.113.5", fx(t, "rdap_ip_example.json"), "203.0.113.0/24"},
		{"single-ip allowlist cannot cover a /24", `{"allowlist":["203.0.113.5"]}`, "203.0.113.5", fx(t, "rdap_ip_example.json"), ""},
		{"block not containing the queried ip is dropped", ipPolicy, "203.0.113.5",
			`{"objectClassName":"ip network","cidr0_cidrs":[{"v4prefix":"203.0.113.128","length":25}]}`, ""},
		{"v6 start/end range converted and kept", ipPolicy, "2001:db8::1", fx(t, "rdap_ip_v6_range.json"), "2001:db8::/32"},
		{"v6 range outside allowlist dropped", `{"allowlist":["2001:db8::/48"]}`, "2001:db8::1", fx(t, "rdap_ip_v6_range.json"), ""},
		{"cidr0 v6prefix", ipPolicy, "2001:db8::1", `{"objectClassName":"ip network","cidr0_cidrs":[{"v6prefix":"2001:db8::","length":32}]}`, "2001:db8::/32"},
		{"odd start/end splits into prefixes containing target", `{"allowlist":["203.0.113.0/24"]}`, "203.0.113.5",
			`{"objectClassName":"ip network","startAddress":"203.0.113.0","endAddress":"203.0.113.191"}`, "203.0.113.0/25"},
		{"cidr0 invalid entry ignored, start/end used", `{"allowlist":["203.0.113.0/24"]}`, "203.0.113.5",
			`{"objectClassName":"ip network","startAddress":"203.0.113.0","endAddress":"203.0.113.255","cidr0_cidrs":[{"v4prefix":"203.0.113.7","length":24}]}`, "203.0.113.0/24"},
		{"no addresses at all", ipPolicy, "203.0.113.5", `{"objectClassName":"ip network","handle":"X"}`, ""},
		{"zero-length block dropped", ipPolicy, "203.0.113.5", `{"objectClassName":"ip network","startAddress":"0.0.0.0","endAddress":"255.255.255.255"}`, ""},
		{"mixed family start/end dropped", ipPolicy, "203.0.113.5", `{"objectClassName":"ip network","startAddress":"203.0.113.0","endAddress":"2001:db8::1"}`, ""},
		{"reversed range dropped", ipPolicy, "203.0.113.5", `{"objectClassName":"ip network","startAddress":"203.0.113.255","endAddress":"203.0.113.0"}`, ""},
		{"zoned address dropped", ipPolicy, "203.0.113.5", `{"objectClassName":"ip network","startAddress":"fe80::1%eth0","endAddress":"fe80::2%eth0"}`, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, target, _ := newTest(t, tc.policy, tc.target, serve(tc.body))
			assets, err := c.Collect(context.Background(), target)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, a := range assets {
				got = append(got, a.CIDR)
			}
			if strings.Join(got, ",") != tc.wantCIDRs {
				t.Fatalf("CIDRs = %q, want %q", strings.Join(got, ","), tc.wantCIDRs)
			}
		})
	}
}

func TestDomainParseTable(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    string // "name:type" list
		wantErr bool
	}{
		{"minimal", `{"objectClassName":"domain","ldhName":"example.com"}`, "example.com:domain", false},
		{"no ldhName", `{"objectClassName":"domain"}`, "", false},
		{"unicodeName alone is not used", `{"objectClassName":"domain","unicodeName":"example.com"}`, "", false},
		{"ldhName case and dot", `{"objectClassName":"domain","ldhName":"WWW.Example.COM."}`, "www.example.com:domain", false},
		{"other domain dropped", `{"objectClassName":"domain","ldhName":"evil.com","nameservers":[{"ldhName":"ns.evil.com"}]}`, "", false},
		{"suffix tricks dropped", `{"objectClassName":"domain","ldhName":"evilexample.com","nameservers":[{"ldhName":"ns.example.com.evil.net"},{"ldhName":"notexample.com"}]}`, "", false},
		{"denylisted dropped", `{"objectClassName":"domain","ldhName":"admin.example.com","nameservers":[{"ldhName":"x.internal.example.com"}]}`, "", false},
		{"nameserver dedup and sort", `{"objectClassName":"domain","ldhName":"example.com","nameservers":[{"ldhName":"b.example.com"},{"ldhName":"A.example.com"},{"ldhName":"b.example.com"}]}`, "a.example.com:nameserver,b.example.com:nameserver,example.com:domain", false},
		{"malformed names dropped", `{"objectClassName":"domain","ldhName":"example.com","nameservers":[{"ldhName":"a..example.com"},{"ldhName":"*.example.com"},{"ldhName":"http://x.example.com"},{"ldhName":""},{}]}`, "example.com:domain", false},
		{"unknown fields tolerated", `{"objectClassName":"domain","ldhName":"example.com","secureDNS":{"delegationSigned":true},"zzz":[1,{"a":null}]}`, "example.com:domain", false},
		{"bad event date ignored", `{"objectClassName":"domain","ldhName":"example.com","events":[{"eventAction":"registration","eventDate":"last tuesday"}]}`, "example.com:domain", false},

		{"empty body", ``, "", true},
		{"not json", `<html>`, "", true},
		{"truncated", `{"objectClassName":"domain","ldhName":"exa`, "", true},
		{"array root", `[{"objectClassName":"domain"}]`, "", true},
		{"missing objectClassName", `{"ldhName":"example.com"}`, "", true},
		{"wrong objectClassName", `{"objectClassName":"ip network","ldhName":"example.com"}`, "", true},
		{"ldhName wrong type", `{"objectClassName":"domain","ldhName":5}`, "", true},
		{"nameservers wrong type", `{"objectClassName":"domain","nameservers":{"ldhName":"x"}}`, "", true},
		{"status wrong type", `{"objectClassName":"domain","status":"active"}`, "", true},
		{"events wrong type", `{"objectClassName":"domain","events":[{"eventAction":1}]}`, "", true},
		{"trailing data", `{"objectClassName":"domain"} {"x":1}`, "", true},
		{"rdap error body served as 200", `{"errorCode":404,"title":"Not Found"}`, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := New(policyOf(t, domainPolicy))
			c.now = func() time.Time { return fixedNow }
			assets, err := c.parseDomain([]byte(tc.body), "example.com")
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			var got []string
			for _, a := range assets {
				got = append(got, a.Subdomain+":"+a.Type)
			}
			if strings.Join(got, ",") != tc.want {
				t.Fatalf("got %q, want %q", strings.Join(got, ","), tc.want)
			}
		})
	}
}

func TestIPParseErrors(t *testing.T) {
	c := New(policyOf(t, ipPolicy))
	pol := policyOf(t, ipPolicy)
	target, _ := scope.NewValidatedTarget("203.0.113.5", pol)
	addr := netip.MustParseAddr("203.0.113.5")
	for name, body := range map[string]string{
		"empty": ``, "html": `<html>`, "array": `[]`, "missing class": `{"startAddress":"203.0.113.0"}`,
		"domain class":     `{"objectClassName":"domain"}`,
		"length string":    `{"objectClassName":"ip network","cidr0_cidrs":[{"v4prefix":"203.0.113.0","length":"24"}]}`,
		"cidrs wrong type": `{"objectClassName":"ip network","cidr0_cidrs":"203.0.113.0/24"}`,
		"asn negative":     `{"objectClassName":"ip network","arin_originas0_originautnums":[-1]}`,
		"asn string":       `{"objectClassName":"ip network","arin_originas0_originautnums":["AS1"]}`,
		"start not string": `{"objectClassName":"ip network","startAddress":1}`,
		"trailing":         `{"objectClassName":"ip network"} x`,
	} {
		if _, err := c.parseIP([]byte(body), target, addr); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestEventDates(t *testing.T) {
	c := New(policyOf(t, domainPolicy))
	c.now = func() time.Time { return fixedNow }
	ev := func(a, d string) event { return event{Action: a, Date: d} }
	tests := []struct {
		name        string
		events      []event
		first, last time.Time
	}{
		{"both", []event{ev("registration", "2000-01-01T00:00:00Z"), ev("last changed", "2020-02-02T00:00:00Z")}, day("2000-01-01T00:00:00Z"), day("2020-02-02T00:00:00Z")},
		{"case/space and offset", []event{ev(" Registration ", "2000-01-01T02:00:00+02:00"), ev("LAST CHANGED", "2020-02-02T00:00:00Z")}, day("2000-01-01T00:00:00Z"), day("2020-02-02T00:00:00Z")},
		{"only registration", []event{ev("registration", "2000-01-01T00:00:00Z")}, day("2000-01-01T00:00:00Z"), day("2000-01-01T00:00:00Z")},
		{"only last changed", []event{ev("last changed", "2020-02-02T00:00:00Z")}, day("2020-02-02T00:00:00Z"), day("2020-02-02T00:00:00Z")},
		{"none falls back to query time", nil, fixedNow, fixedNow},
		{"unrelated events ignored", []event{ev("expiration", "2030-01-01T00:00:00Z")}, fixedNow, fixedNow},
		{"last before first is clamped", []event{ev("registration", "2020-01-01T00:00:00Z"), ev("last changed", "2010-01-01T00:00:00Z")}, day("2020-01-01T00:00:00Z"), day("2020-01-01T00:00:00Z")},
		{"earliest registration, latest change", []event{ev("registration", "2005-01-01T00:00:00Z"), ev("registration", "2001-01-01T00:00:00Z"), ev("last changed", "2010-01-01T00:00:00Z"), ev("last changed", "2015-01-01T00:00:00Z")}, day("2001-01-01T00:00:00Z"), day("2015-01-01T00:00:00Z")},
		{"bad dates ignored", []event{ev("registration", "nope"), ev("last changed", "2015-01-01")}, fixedNow, fixedNow},
	}
	for _, tc := range tests {
		f, l := c.eventDates(tc.events)
		if !f.Equal(tc.first) || !l.Equal(tc.last) {
			t.Errorf("%s: got %v..%v, want %v..%v", tc.name, f, l, tc.first, tc.last)
		}
	}
}

func TestRangeToPrefixes(t *testing.T) {
	tests := []struct {
		start, end string
		want       string
		ok         bool
	}{
		{"203.0.113.0", "203.0.113.255", "203.0.113.0/24", true},
		{"203.0.113.5", "203.0.113.5", "203.0.113.5/32", true},
		{"203.0.113.0", "203.0.113.191", "203.0.113.0/25,203.0.113.128/26", true},
		{"203.0.113.1", "203.0.113.6", "203.0.113.1/32,203.0.113.2/31,203.0.113.4/31,203.0.113.6/32", true},
		{"10.0.0.0", "10.255.255.255", "10.0.0.0/8", true},
		{"0.0.0.0", "255.255.255.255", "0.0.0.0/0", true},
		{"255.255.255.254", "255.255.255.255", "255.255.255.254/31", true},
		{"2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db8::/32", true},
		{"::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::/0", true},
		{"2001:db8::1", "2001:db8::2", "2001:db8::1/128,2001:db8::2/128", true},
		{"203.0.113.9", "203.0.113.1", "", false},
		{"203.0.113.0", "2001:db8::1", "", false},
		{"::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", "", false}, // needs ~254 prefixes, over the cap
	}
	for _, tc := range tests {
		got, ok := rangeToPrefixes(netip.MustParseAddr(tc.start), netip.MustParseAddr(tc.end), maxPrefixesPerRange)
		var ss []string
		for _, p := range got {
			ss = append(ss, p.String())
		}
		if ok != tc.ok || strings.Join(ss, ",") != tc.want {
			t.Errorf("%s-%s: got %v ok=%v, want %q ok=%v", tc.start, tc.end, ss, ok, tc.want, tc.ok)
		}
	}
	if _, ok := rangeToPrefixes(netip.Addr{}, netip.Addr{}, 8); ok {
		t.Error("invalid addrs accepted")
	}
}

func TestNotFoundIsEmptyNotError(t *testing.T) {
	for _, tc := range []struct{ policy, target, path string }{
		{domainPolicy, "example.com", "/domain/example.com"},
		{ipPolicy, "203.0.113.5", "/ip/203.0.113.5"},
	} {
		var calls int32
		c, target, _ := newTest(t, tc.policy, tc.target, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(fx(t, "rdap_domain_notfound.json")))
		}))
		assets, err := c.Collect(context.Background(), target)
		if err != nil || len(assets) != 0 || calls != 1 {
			t.Errorf("%s: assets=%v err=%v calls=%d", tc.target, assets, err, calls)
		}
	}
}

func TestHTTPStatusHandling(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		wantErr   bool
		wantCalls int32
	}{
		{"400 is an error, no retry", 400, true, 1},
		{"403 is an error, no retry", 403, true, 1},
		{"429 retried then error", 429, true, 4},
		{"500 retried then error", 500, true, 4},
		{"503 retried then error", 503, true, 4},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls int32
			c, target, _ := newTest(t, domainPolicy, "example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&calls, 1)
				w.WriteHeader(tc.status)
			}))
			assets, err := c.Collect(context.Background(), target)
			if (err != nil) != tc.wantErr || calls != tc.wantCalls || len(assets) != 0 {
				t.Fatalf("err=%v calls=%d assets=%v", err, calls, assets)
			}
		})
	}
}

func TestRetryThenSuccess(t *testing.T) {
	var calls int32
	c, target, _ := newTest(t, domainPolicy, "example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte(`{"objectClassName":"domain","ldhName":"example.com"}`))
	}))
	assets, err := c.Collect(context.Background(), target)
	if err != nil || len(assets) != 1 || calls != 2 {
		t.Fatalf("assets=%v err=%v calls=%d", assets, err, calls)
	}
}

func TestBaseURLFailover(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }))
	defer bad.Close()
	good := httptest.NewServer(serve(`{"objectClassName":"domain","ldhName":"example.com"}`))
	defer good.Close()
	c, target, _ := newTest(t, domainPolicy, "example.com", http.NotFoundHandler())
	c.client.MaxRetries = 0
	c.bases = []string{bad.URL, good.URL}
	assets, err := c.Collect(context.Background(), target)
	if err != nil || len(assets) != 1 {
		t.Fatalf("failover: assets=%v err=%v", assets, err)
	}
	// All bases down: error mentions each.
	c.bases = []string{bad.URL, bad.URL + "/alt"}
	if _, err := c.Collect(context.Background(), target); err == nil || strings.Count(err.Error(), "502") < 2 {
		t.Fatalf("expected both failures in error, got %v", err)
	}
	// A 404 from the first base is definitive and does not fall through.
	nf := httptest.NewServer(http.NotFoundHandler())
	defer nf.Close()
	c.bases = []string{nf.URL, good.URL}
	if assets, err := c.Collect(context.Background(), target); err != nil || len(assets) != 0 {
		t.Fatalf("404 should stop failover: %v %v", assets, err)
	}
}

func TestBodyIsBounded(t *testing.T) {
	c, target, _ := newTest(t, domainPolicy, "example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"objectClassName":"domain","notices":"` + strings.Repeat("a", maxBodyBytes+10) + `"}`))
	}))
	if _, err := c.Collect(context.Background(), target); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("err = %v", err)
	}
}

func TestRejectsZeroTarget(t *testing.T) {
	c := New(policyOf(t, domainPolicy))
	if _, err := c.Collect(context.Background(), scope.ValidatedTarget{}); err == nil {
		t.Fatal("zero target accepted")
	}
}

func TestContextCancel(t *testing.T) {
	var calls int32
	c, target, _ := newTest(t, domainPolicy, "example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(429)
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Collect(ctx, target); err == nil || time.Since(start) > 3*time.Second || calls != 1 {
		t.Fatalf("err=%v elapsed=%v calls=%d", err, time.Since(start), calls)
	}
}

// ---- redirects ----

// With the production check, a redirect from an http test server is refused
// (not https) and the redirect target is never contacted or retried.
func TestRedirectsRefusedByDefaultPolicy(t *testing.T) {
	var hit, first int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hit, 1) }))
	defer other.Close()
	c, target, _ := newTest(t, domainPolicy, "example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&first, 1)
		http.Redirect(w, r, other.URL+"/domain/example.com", http.StatusFound)
	}))
	_, err := c.Collect(context.Background(), target)
	var re *collectors.RedirectError
	if err == nil || !errorsAs(err, &re) {
		t.Fatalf("err = %v, want RedirectError", err)
	}
	if hit != 0 || first != 1 {
		t.Fatalf("redirect target hit=%d first-server calls=%d (must not retry or follow)", hit, first)
	}
}

func errorsAs(err error, re **collectors.RedirectError) bool {
	for err != nil {
		if r, ok := err.(*collectors.RedirectError); ok {
			*re = r
			return true
		}
		switch u := err.(type) {
		case interface{ Unwrap() error }:
			err = u.Unwrap()
		case interface{ Unwrap() []error }:
			for _, e := range u.Unwrap() {
				if errorsAs(e, re) {
					return true
				}
			}
			return false
		default:
			return false
		}
	}
	return false
}

// With a permissive check the shared client follows bootstrap redirects, up to the hop limit.
func TestRedirectFollowingAndHopLimit(t *testing.T) {
	chain := func(hops int) (*Collector, scope.ValidatedTarget) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := 0
			if v := r.URL.Query().Get("hop"); v != "" {
				for _, ch := range v {
					n = n*10 + int(ch-'0')
				}
			}
			if n < hops {
				http.Redirect(w, r, srv.URL+r.URL.Path+"?hop="+string(rune('0'+n+1)), http.StatusFound)
				return
			}
			w.Write([]byte(`{"objectClassName":"domain","ldhName":"example.com"}`))
		}))
		t.Cleanup(srv.Close)
		c, target, _ := newTest(t, domainPolicy, "example.com", http.NotFoundHandler())
		c.bases = []string{srv.URL}
		c.redirectCheck = func(scope.Policy, *url.URL, string) error { return nil }
		return c, target
	}
	for hops := 0; hops <= 3; hops++ {
		c, target := chain(hops)
		if a, err := c.Collect(context.Background(), target); err != nil || len(a) != 1 {
			t.Errorf("%d hops: assets=%v err=%v", hops, a, err)
		}
	}
	c, target := chain(4)
	if _, err := c.Collect(context.Background(), target); err == nil || !strings.Contains(err.Error(), "more than 3 redirects") {
		t.Fatalf("4 hops: err = %v", err)
	}
}

func TestCheckPublicURL(t *testing.T) {
	pol := policyOf(t, `{"allowlist":["example.com","*.example.com","203.0.113.0/24"]}`)
	tests := []struct {
		raw     string
		wantErr string // "" = accepted
	}{
		{"https://rdap.verisign.com/com/v1/domain/example.com", ""},
		{"https://rdap.db.ripe.net/ip/203.0.113.5", ""},
		{"https://rdap.arin.net:443/registry/ip/1.2.3.4", ""},
		{"https://RDAP.Identitydigital.Services./x", ""},
		{"http://rdap.verisign.com/x", "not https"},
		{"ftp://rdap.verisign.com/x", "not https"},
		{"https://rdap.verisign.com:8443/x", "not 443"},
		{"https://user:pw@rdap.verisign.com/x", "credentials"},
		{"https://127.0.0.1/x", "IP-literal"},
		{"https://203.0.113.5/x", "IP-literal"},
		{"https://10.0.0.1/x", "IP-literal"},
		{"https://192.168.1.1/x", "IP-literal"},
		{"https://169.254.169.254/latest/meta-data", "IP-literal"},
		{"https://100.64.0.1/x", "IP-literal"},
		{"https://[::1]/x", "IP-literal"},
		{"https://[fe80::1]/x", "IP-literal"},
		{"https://[::ffff:10.0.0.1]/x", "IP-literal"},
		{"https://2130706433/x", "single-label"},
		{"https://0x7f.0.0.1/x", "TLD is not alphabetic"},
		{"https://127.1/x", "TLD is not alphabetic"},
		{"https://localhost/x", "single-label"},
		{"https://rdap/x", "single-label"},
		{"https://foo.localhost/x", "non-public TLD"},
		{"https://registry.internal/x", "non-public TLD"},
		{"https://printer.local/x", "non-public TLD"},
		{"https://nas.lan/x", "non-public TLD"},
		{"https://x.home.arpa/x", "non-public TLD"},
		{"https://a.example/x", "non-public TLD"},
		{"https://rdap.example.com/x", "in scope"},
		{"https://example.com/x", "in scope"},
		{"https://a.b.example.com/x", "in scope"},
		{"https://bad_host.verisign.com/x", "non-LDH"},
		{"https://a..verisign.com/x", "malformed host label"},
		{"https://-a.verisign.com/x", "malformed host label"},
		{"https:///x", "empty host"},
	}
	for _, tc := range tests {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatalf("%s: %v", tc.raw, err)
		}
		err = checkPublicURL(pol, u, "")
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: unexpected error %v", tc.raw, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: err = %v, want containing %q", tc.raw, err, tc.wantErr)
		}
	}
	// Target-domain check works even when the host is not allowlisted (e.g. denylisted subtree).
	pol2 := policyOf(t, `{"allowlist":["example.com","*.example.com"],"denylist":["*.example.com"]}`)
	u, _ := url.Parse("https://rdap.example.com/x")
	if err := checkPublicURL(pol2, u, "example.com"); err == nil || !strings.Contains(err.Error(), "target domain") {
		t.Errorf("host under target not refused: %v", err)
	}
	if err := checkPublicURL(pol, nil, ""); err == nil {
		t.Error("nil URL accepted")
	}
}

func TestBaseURLValidationAndDefaults(t *testing.T) {
	pol := policyOf(t, domainPolicy)
	for _, bad := range []string{
		"http://rdap.org", "rdap.org", "https://", "https://u:p@rdap.org", "https://rdap.org?x=1", "https://rdap.org#f",
		"https://127.0.0.1", "https://localhost", "https://rdap.example.com", "https://example.com/rdap", "https://[::1", "://",
	} {
		if _, err := NewWithOptions(pol, Options{BaseURLs: []string{bad}}); err == nil {
			t.Errorf("base URL %q accepted", bad)
		}
	}
	if _, err := NewWithOptions(pol, Options{BaseURLs: []string{"https://rdap.org", "http://bad.org"}}); err == nil {
		t.Error("one bad base among several must fail")
	}
	c, err := NewWithOptions(pol, Options{BaseURLs: []string{"https://rdap.verisign.com/com/v1/", "https://rdap.org"}})
	if err != nil || !reflect.DeepEqual(c.bases, []string{"https://rdap.verisign.com/com/v1", "https://rdap.org"}) {
		t.Fatalf("custom bases: %v %v", c, err)
	}
	d := New(pol)
	if !reflect.DeepEqual(d.bases, []string{"https://rdap.org"}) || d.Name() != "rdap" {
		t.Errorf("defaults: %v %q", d.bases, d.Name())
	}
	if DefaultMinInterval <= 0 || maxRedirects != 3 {
		t.Error("bad defaults")
	}
}

func TestRateSpacing(t *testing.T) {
	pol := policyOf(t, domainPolicy)
	var times []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		times = append(times, time.Now())
		w.WriteHeader(500)
	}))
	defer srv.Close()
	c, err := NewWithOptions(pol, Options{MinInterval: 40 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	c.bases = []string{srv.URL}
	c.client.BaseBackoff = time.Millisecond
	c.client.MaxRetries = 2
	target, _ := scope.NewValidatedTarget("example.com", pol)
	c.Collect(context.Background(), target)
	for i := 1; i < len(times); i++ {
		if gap := times[i].Sub(times[i-1]); gap < 35*time.Millisecond {
			t.Errorf("gap %d = %v", i, gap)
		}
	}
}

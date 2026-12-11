package certspotter

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wkitcheah/scopemap/internal/collectors"
	"github.com/wkitcheah/scopemap/internal/scope"
)

const policyJSON = `{"allowlist":["example.com","*.example.com"],"denylist":["admin.example.com","*.internal.example.com"]}`

func testPolicy(t *testing.T) scope.Policy {
	t.Helper()
	p, err := scope.ParsePolicy([]byte(policyJSON))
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
func newTest(t *testing.T, token string, h http.Handler) (*Collector, scope.ValidatedTarget) {
	t.Helper()
	pol := testPolicy(t)
	target, err := scope.NewValidatedTarget("example.com", pol)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := NewWithOptions(pol, Options{Token: token})
	if err != nil {
		t.Fatal(err)
	}
	c.baseURL = srv.URL // in-package tests only
	c.client = collectors.NewClient(0, time.Second, nil)
	c.client.BaseBackoff = time.Millisecond
	c.client.MaxBody = maxBodyBytes
	c.now = func() time.Time { return fixedNow }
	return c, target
}

// pagesHandler serves pages in order, keyed by the `after` query parameter.
func pagesHandler(t *testing.T, pages map[string]string, seen *[]string, mu *sync.Mutex) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		after := r.URL.Query().Get("after")
		if mu != nil {
			mu.Lock()
			*seen = append(*seen, after)
			mu.Unlock()
		}
		body, ok := pages[after]
		if !ok {
			http.Error(w, "unexpected after="+after, http.StatusBadRequest)
			return
		}
		w.Write([]byte(body))
	}
}

func names(t *testing.T, c *Collector, target scope.ValidatedTarget) (string, error) {
	t.Helper()
	assets, err := c.Collect(context.Background(), target)
	var n []string
	for _, a := range assets {
		n = append(n, a.Subdomain)
	}
	return strings.Join(n, ","), err
}

func TestCollectPaginatedFixtures(t *testing.T) {
	var mu sync.Mutex
	var afters []string
	var ua, accept, authz, path, domain, incl, expand string
	inner := pagesHandler(t, map[string]string{
		"":     fx(t, "certspotter_page1.json"),
		"1003": fx(t, "certspotter_page2.json"),
		"1005": fx(t, "certspotter_empty.json"),
	}, &afters, &mu)
	c, target := newTest(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ua, accept, authz, path = r.UserAgent(), r.Header.Get("Accept"), r.Header.Get("Authorization"), r.URL.Path
		domain, incl, expand = r.URL.Query().Get("domain"), r.URL.Query().Get("include_subdomains"), r.URL.Query().Get("expand")
		mu.Unlock()
		inner(w, r)
	}))
	assets, err := c.Collect(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if path != "/v1/issuances" || domain != "example.com" || incl != "true" || expand != "dns_names" {
		t.Errorf("path=%q domain=%q include_subdomains=%q expand=%q", path, domain, incl, expand)
	}
	if ua != "scopemap/0.1 (+https://github.com/wkitcheah/scopemap)" || accept != "application/json" {
		t.Errorf("ua=%q accept=%q", ua, accept)
	}
	if authz != "" {
		t.Errorf("unauthenticated run sent Authorization %q", authz)
	}
	if want := []string{"", "1003", "1005"}; !reflect.DeepEqual(afters, want) {
		t.Errorf("after params = %q, want %q", afters, want)
	}

	// Kept: apex, www, api (case-folded), mail, shop (wildcard stripped), ns1. Dropped: admin and
	// *.internal (denylist), evil-example.com / example.com.evil.net (lookalikes), x@, URL, *.*.
	var got []string
	byName := map[string]string{}
	for _, a := range assets {
		got = append(got, a.Subdomain)
		byName[a.Subdomain] = a.FirstSeen.Format("2006-01-02") + ".." + a.LastSeen.Format("2006-01-02")
		if a.Source != "certspotter" || a.Domain != "example.com" || a.Type != "" {
			t.Errorf("bad asset %+v", a)
		}
	}
	if want := "api.example.com,example.com,mail.example.com,ns1.example.com,shop.example.com,www.example.com"; strings.Join(got, ",") != want {
		t.Fatalf("subdomains = %s\nwant       %s", strings.Join(got, ","), want)
	}
	// www: issued 2025-01-10 and 2025-06-01. ns1: "-00:00" offset still parses.
	for name, want := range map[string]string{
		"www.example.com":  "2025-01-10..2025-06-01",
		"example.com":      "2025-01-10..2025-01-10",
		"mail.example.com": "2024-12-31..2024-12-31", // from a revoked cert: still evidence the name existed
		"ns1.example.com":  "2025-02-02..2025-02-02",
		"shop.example.com": "2025-06-01..2025-06-01",
	} {
		if byName[name] != want {
			t.Errorf("%s dates = %s, want %s", name, byName[name], want)
		}
	}
}

func TestStopsAtFirstEmptyPage(t *testing.T) {
	var n int32
	c, target := newTest(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			w.Write([]byte(fx(t, "certspotter_page1.json")))
			return
		}
		w.Write([]byte("[]"))
	}))
	got, err := names(t, c, target)
	if err != nil || n != 2 || got != "api.example.com,example.com,mail.example.com,www.example.com" {
		t.Fatalf("got=%q err=%v requests=%d", got, err, n)
	}
	// An empty first page: no assets, no error.
	c, target = newTest(t, "", serveBody("[]"))
	if got, err := names(t, c, target); err != nil || got != "" {
		t.Fatalf("empty: %q %v", got, err)
	}
}

func serveBody(b string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(b)) })
}

// A server that never runs out of pages: the cap holds, results found so far are
// returned, and the error says the results were truncated.
func TestPageCapAndTruncation(t *testing.T) {
	var n int32
	c, target := newTest(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := atomic.AddInt32(&n, 1)
		w.Write([]byte(`[{"id":"` + string(rune('a'+i)) + `","dns_names":["h` + string(rune('a'+i)) + `.example.com"],"not_before":"2025-01-01T00:00:00Z"}]`))
	}))
	assets, err := c.Collect(context.Background(), target)
	if n != maxPages || maxPages != 3 {
		t.Fatalf("requests = %d, want exactly %d", n, maxPages)
	}
	if !errors.Is(err, ErrTruncated) || len(assets) != 3 {
		t.Fatalf("err=%v assets=%d", err, len(assets))
	}
	if !strings.Contains(err.Error(), "truncated") {
		t.Errorf("error text: %v", err)
	}
}

func TestPaginationGuards(t *testing.T) {
	// Non-advancing cursor: page 2 repeats id 7, which equals the `after` just sent.
	var n int32
	c, target := newTest(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		w.Write([]byte(`[{"id":"7","dns_names":["a.example.com"]}]`))
	}))
	assets, err := c.Collect(context.Background(), target)
	if err == nil || !strings.Contains(err.Error(), "did not advance") || len(assets) != 1 || n != 2 {
		t.Fatalf("err=%v assets=%d requests=%d", err, len(assets), n)
	}
	// Missing id cannot paginate.
	c, target = newTest(t, "", serveBody(`[{"dns_names":["a.example.com"]}]`))
	assets, err = c.Collect(context.Background(), target)
	if err == nil || !strings.Contains(err.Error(), "no id") || len(assets) != 1 {
		t.Fatalf("err=%v assets=%v", err, assets)
	}
}

func TestPartialFailureKeepsEarlierPages(t *testing.T) {
	var n int32
	c, target := newTest(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			w.Write([]byte(fx(t, "certspotter_page1.json")))
			return
		}
		w.WriteHeader(http.StatusForbidden) // not retryable
	}))
	got, err := names(t, c, target)
	if err == nil || !strings.Contains(err.Error(), "page 2") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v", err)
	}
	if got != "api.example.com,example.com,mail.example.com,www.example.com" {
		t.Fatalf("assets from page 1 lost: %q", got)
	}
}

func TestParsePageTable(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantLen int
		wantErr bool
	}{
		{"empty array", `[]`, 0, false},
		{"null", `null`, 0, false},
		{"whitespace around", " \n[] \n", 0, false},
		{"string id", `[{"id":"1","dns_names":["a.example.com"]}]`, 1, false},
		{"numeric id tolerated", `[{"id":1,"dns_names":[]}]`, 1, false},
		{"unknown fields tolerated", `[{"id":"1","issuer":{"friendly_name":"x"},"pubkey":{"type":"rsa","bit_length":2048},"zzz":null}]`, 1, false},
		{"revoked null", `[{"id":"1","revoked":null}]`, 1, false},
		{"no dns_names", `[{"id":"1"}]`, 1, false},

		{"empty body", ``, 0, true},
		{"html", `<html>429</html>`, 0, true},
		{"truncated", `[{"id":"1","dns_names":["a.exam`, 0, true},
		{"object root (error body)", `{"code":"rate_limited","message":"slow down"}`, 0, true},
		{"array of strings", `["a.example.com"]`, 0, true},
		{"id object", `[{"id":{"x":1}}]`, 0, true},
		{"id bool", `[{"id":true}]`, 0, true},
		{"dns_names string", `[{"id":"1","dns_names":"a.example.com"}]`, 0, true},
		{"dns_names with number", `[{"id":"1","dns_names":["a.example.com",5]}]`, 0, true},
		{"not_before number", `[{"id":"1","not_before":5}]`, 0, true},
		{"revoked string", `[{"id":"1","revoked":"no"}]`, 0, true},
		{"trailing data", `[] []`, 0, true},
		{"trailing junk", `[] x`, 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parsePage([]byte(tc.body))
			if (err != nil) != tc.wantErr || len(got) != tc.wantLen {
				t.Fatalf("len=%d err=%v, want len=%d err=%v", len(got), err, tc.wantLen, tc.wantErr)
			}
		})
	}
}

func TestNameFilteringAndDates(t *testing.T) {
	tests := []struct {
		name, body, want string
	}{
		{"wildcard stripped", `[{"id":"1","dns_names":["*.foo.example.com"],"not_before":"2025-01-01T00:00:00Z"}]`, "foo.example.com"},
		{"wildcard apex merges with apex", `[{"id":"1","dns_names":["*.example.com","example.com"],"not_before":"2025-01-01T00:00:00Z"}]`, "example.com"},
		{"double wildcard rejected", `[{"id":"1","dns_names":["*.*.example.com"]}]`, ""},
		{"mid-label wildcard rejected", `[{"id":"1","dns_names":["w*.example.com"]}]`, ""},
		{"case and trailing dot", `[{"id":"1","dns_names":["WWW.Example.COM."]}]`, "www.example.com"},
		{"denylisted", `[{"id":"1","dns_names":["admin.example.com","a.internal.example.com","internal.example.com"]}]`, "internal.example.com"},
		{"out of scope", `[{"id":"1","dns_names":["example.org","evilexample.com","example.com.evil.net","notexample.com"]}]`, ""},
		{"malformed names", `[{"id":"1","dns_names":["a..example.com",".example.com","a_b.example.com","a b.example.com","user@example.com","a.example.com:443","","  "]}]`, ""},
		{"punycode kept, unicode dropped", `[{"id":"1","dns_names":["XN--BCHER-KVA.example.com","bücher.example.com"]}]`, "xn--bcher-kva.example.com"},
		{"overlong label", `[{"id":"1","dns_names":["` + strings.Repeat("a", 64) + `.example.com"]}]`, ""},
		{"duplicate names across issuances", `[{"id":"1","dns_names":["a.example.com"]},{"id":"2","dns_names":["a.example.com","A.EXAMPLE.COM"]}]`, "a.example.com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var n int32 // serve the page once, then an empty page
			c, target := newTest(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if atomic.AddInt32(&n, 1) == 1 {
					w.Write([]byte(tc.body))
					return
				}
				w.Write([]byte("[]"))
			}))
			got, err := names(t, c, target)
			if err != nil || got != tc.want {
				t.Fatalf("got %q err=%v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestDateFallbacks(t *testing.T) {
	var n int32
	c, target := newTest(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			w.Write([]byte(`[
			 {"id":"1","dns_names":["nodate.example.com"]},
			 {"id":"2","dns_names":["baddate.example.com"],"not_before":"yesterday"},
			 {"id":"3","dns_names":["mixed.example.com"],"not_before":"nope"},
			 {"id":"4","dns_names":["mixed.example.com"],"not_before":"2021-05-05T05:05:05+02:00"}]`))
			return
		}
		w.Write([]byte("[]"))
	}))
	assets, err := c.Collect(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range assets {
		got[a.Subdomain] = a.FirstSeen.Format(time.RFC3339) + ".." + a.LastSeen.Format(time.RFC3339)
	}
	want := map[string]string{
		"nodate.example.com":  "2026-06-07T08:09:10Z..2026-06-07T08:09:10Z", // falls back to query time
		"baddate.example.com": "2026-06-07T08:09:10Z..2026-06-07T08:09:10Z",
		"mixed.example.com":   "2021-05-05T03:05:05Z..2021-05-05T03:05:05Z", // unparseable date ignored; offset normalized to UTC
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
}

func TestRateLimitAndRetries(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		retryHdr  string
		wantCalls int32
	}{
		{"429 retried then error", 429, "0", 4},
		{"429 without Retry-After", 429, "", 4},
		{"500 retried", 500, "", 4},
		{"503 retried", 503, "", 4},
		{"400 not retried", 400, "", 1},
		{"401 not retried", 401, "", 1},
		{"403 not retried", 403, "", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls int32
			c, target := newTest(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&calls, 1)
				if tc.retryHdr != "" {
					w.Header().Set("Retry-After", tc.retryHdr)
				}
				w.WriteHeader(tc.status)
				w.Write([]byte(`{"code":"rate_limited","message":"too many requests"}`))
			}))
			assets, err := c.Collect(context.Background(), target)
			var se *collectors.StatusError
			if err == nil || !errors.As(err, &se) || se.Code != tc.status || calls != tc.wantCalls || len(assets) != 0 {
				t.Fatalf("err=%v calls=%d assets=%d", err, calls, len(assets))
			}
			if !strings.Contains(err.Error(), "page 1") {
				t.Errorf("error should name the page: %v", err)
			}
			if strings.Contains(err.Error(), "too many requests") {
				t.Errorf("response body must not be echoed into errors: %v", err)
			}
		})
	}
}

func TestRetryAfterHonouredThenSuccess(t *testing.T) {
	var calls int32
	c, target := newTest(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch atomic.AddInt32(&calls, 1) {
		case 1:
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			w.Write([]byte(`[{"id":"1","dns_names":["a.example.com"],"not_before":"2025-01-01T00:00:00Z"}]`))
		default:
			w.Write([]byte("[]"))
		}
	}))
	got, err := names(t, c, target)
	if err != nil || got != "a.example.com" || calls != 3 {
		t.Fatalf("got=%q err=%v calls=%d", got, err, calls)
	}
}

func TestContextCancelDuringRetryAfter(t *testing.T) {
	var calls int32
	c, target := newTest(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

func TestMalformedAndOversizedResponses(t *testing.T) {
	for name, body := range map[string]string{
		"html": "<html>", "object": `{"code":"x"}`, "empty": "", "truncated": `[{"id":"1"`,
	} {
		c, target := newTest(t, "", serveBody(body))
		assets, err := c.Collect(context.Background(), target)
		if err == nil || len(assets) != 0 {
			t.Errorf("%s: assets=%v err=%v", name, assets, err)
		}
	}
	c, target := newTest(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"id":"1","tbs_sha256":"` + strings.Repeat("a", maxBodyBytes+10) + `"}]`))
	}))
	if _, err := c.Collect(context.Background(), target); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized: %v", err)
	}
}

func TestDoesNotFollowRedirects(t *testing.T) {
	var hit int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hit, 1)
		if r.Header.Get("Authorization") != "" {
			t.Error("token forwarded across a redirect")
		}
	}))
	defer other.Close()
	c, target := newTest(t, "tok_secret123", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	if _, err := c.Collect(context.Background(), target); err == nil || hit != 0 {
		t.Fatalf("err=%v hit=%d", err, hit)
	}
}

func TestIPAndZeroTargets(t *testing.T) {
	var calls int32
	c, _ := newTest(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&calls, 1) }))
	if _, err := c.Collect(context.Background(), scope.ValidatedTarget{}); err == nil || errors.Is(err, collectors.ErrUnsupportedTarget) {
		t.Fatalf("zero target: %v", err)
	}
	pol, _ := scope.ParsePolicy([]byte(`{"allowlist":["203.0.113.0/24"]}`))
	for _, raw := range []string{"203.0.113.5", "[2001:db8::1]"} {
		pol2 := pol
		if strings.HasPrefix(raw, "[") {
			pol2, _ = scope.ParsePolicy([]byte(`{"allowlist":["2001:db8::/32"]}`))
		}
		ip, err := scope.NewValidatedTarget(raw, pol2)
		if err != nil {
			t.Fatal(err)
		}
		assets, err := c.Collect(context.Background(), ip)
		if !errors.Is(err, collectors.ErrUnsupportedTarget) || len(assets) != 0 {
			t.Errorf("%s: err=%v assets=%v (want a skip: ErrUnsupportedTarget)", raw, err, assets)
		}
	}
	if calls != 0 {
		t.Fatalf("IP target caused %d requests", calls)
	}
}

// ---- token handling ----

func TestTokenSentAsBearerAndNeverLeaked(t *testing.T) {
	const secret = "tok_SeCrEt-123.abc"
	var gotAuth, gotUA string
	var calls int32
	c, target := newTest(t, secret, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotUA = r.Header.Get("Authorization"), r.UserAgent()
		atomic.AddInt32(&calls, 1)
		// A hostile server that echoes the credential back in the body and a header.
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("bad token " + secret))
	}))
	assets, err := c.Collect(context.Background(), target)
	if gotAuth != "Bearer "+secret {
		t.Errorf("Authorization = %q", gotAuth)
	}
	if gotUA != "scopemap/0.1 (+https://github.com/wkitcheah/scopemap)" {
		t.Errorf("User-Agent overridden: %q", gotUA)
	}
	if err == nil || len(assets) != 0 || calls != 4 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "Bearer") {
		t.Fatalf("token leaked into error: %v", err)
	}
	// And not into asset output on success.
	c, target = newTest(t, secret, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") == "" {
			w.Write([]byte(`[{"id":"1","dns_names":["a.example.com"],"not_before":"2025-01-01T00:00:00Z"}]`))
			return
		}
		w.Write([]byte("[]"))
	}))
	assets, err = c.Collect(context.Background(), target)
	if err != nil || len(assets) != 1 || strings.Contains(strings.Join([]string{assets[0].Subdomain, assets[0].Source, assets[0].Domain}, " "), secret) {
		t.Fatalf("assets=%v err=%v", assets, err)
	}
}

func TestOptionsValidation(t *testing.T) {
	pol := testPolicy(t)
	for _, tok := range []string{"has space", "tab\there", "new\nline", "cr\rx", "unié", "del\x7f", strings.Repeat("a", maxTokenLen+1)} {
		_, err := NewWithOptions(pol, Options{Token: tok})
		if err == nil {
			t.Errorf("token %q accepted", tok)
		} else if tok != "" && strings.Contains(err.Error(), tok) {
			t.Errorf("error echoes the token: %v", err)
		}
	}
	if c, err := NewWithOptions(pol, Options{Token: "  padded-tok  "}); err != nil || c.token != "padded-tok" {
		t.Errorf("surrounding whitespace should be trimmed: %v %v", c, err)
	}
	for _, base := range []string{"http://api.certspotter.com", "api.certspotter.com", "https://", "https://u:p@api.certspotter.com", "https://api.certspotter.com?x=1", "https://api.certspotter.com#f", "://", "https://[::1"} {
		if _, err := NewWithOptions(pol, Options{BaseURL: base}); err == nil {
			t.Errorf("base URL %q accepted", base)
		}
	}
	c, err := NewWithOptions(pol, Options{BaseURL: "https://api.example.net/", MinInterval: time.Second})
	if err != nil || c.baseURL != "https://api.example.net" || c.token != "" {
		t.Fatalf("custom base: %v %v", c, err)
	}
	d, _ := NewWithOptions(pol, Options{})
	if d.baseURL != "https://api.certspotter.com" || d.Name() != "certspotter" || DefaultMinInterval <= 0 {
		t.Errorf("defaults: %q %q", d.baseURL, d.Name())
	}
}

func TestEnvTokenSelection(t *testing.T) {
	pol := testPolicy(t)
	clear := func() { t.Setenv(EnvToken, ""); t.Setenv(EnvTokenAlt, "") }

	clear()
	if c := New(pol); c.token != "" || c.tokenErr != nil {
		t.Fatalf("no env: token=%q err=%v", c.token, c.tokenErr)
	}
	clear()
	t.Setenv(EnvTokenAlt, "alt-token")
	if c := New(pol); c.token != "alt-token" {
		t.Errorf("alt env: %q", c.token)
	}
	t.Setenv(EnvToken, "  primary-token\n")
	if c := New(pol); c.token != "primary-token" {
		t.Errorf("primary must win and be trimmed: %q", c.token)
	}
	// NewWithOptions never reads the environment.
	if c, _ := NewWithOptions(pol, Options{}); c.token != "" {
		t.Errorf("NewWithOptions read the environment: %q", c.token)
	}
	// An unusable env token fails closed with a message that does not contain it.
	clear()
	const bad = "bad token with spaces"
	t.Setenv(EnvToken, bad)
	c := New(pol)
	target, _ := scope.NewValidatedTarget("example.com", pol)
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&calls, 1) }))
	defer srv.Close()
	c.baseURL = srv.URL
	_, err := c.Collect(context.Background(), target)
	if err == nil || calls != 0 || strings.Contains(err.Error(), bad) || !strings.Contains(err.Error(), EnvToken) {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestUnauthenticatedByDefaultInEnvFreeProcess(t *testing.T) {
	t.Setenv(EnvToken, "")
	t.Setenv(EnvTokenAlt, "")
	var auth string
	var seen int32
	c, target := newTest(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&seen, 1)
		auth = r.Header.Get("Authorization")
		w.Write([]byte("[]"))
	}))
	if _, err := c.Collect(context.Background(), target); err != nil || auth != "" || seen != 1 {
		t.Fatalf("err=%v auth=%q seen=%d", err, auth, seen)
	}
}

func TestRateSpacing(t *testing.T) {
	var times []time.Time
	var mu sync.Mutex
	pol := testPolicy(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		n := len(times)
		mu.Unlock()
		if n < 3 {
			w.Write([]byte(`[{"id":"` + string(rune('0'+n)) + `","dns_names":["a.example.com"]}]`))
			return
		}
		w.Write([]byte("[]"))
	}))
	defer srv.Close()
	c, _ := NewWithOptions(pol, Options{MinInterval: 40 * time.Millisecond})
	c.baseURL = srv.URL
	target, _ := scope.NewValidatedTarget("example.com", pol)
	if _, err := c.Collect(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	if len(times) != 3 {
		t.Fatalf("requests = %d", len(times))
	}
	for i := 1; i < len(times); i++ {
		if gap := times[i].Sub(times[i-1]); gap < 35*time.Millisecond {
			t.Errorf("gap %d = %v", i, gap)
		}
	}
}

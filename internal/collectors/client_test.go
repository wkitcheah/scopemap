package collectors

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	tests := []struct {
		name string
		in   string
		want time.Duration
	}{
		{"empty", "", 0},
		{"seconds", "7", 7 * time.Second},
		{"seconds with spaces", "  12 ", 12 * time.Second},
		{"zero", "0", 0},
		{"negative", "-5", 0},
		{"capped", "86400", maxRetryAfter},
		{"http-date future (IMF-fixdate)", now.Add(9 * time.Second).Format(http.TimeFormat), 9 * time.Second},
		{"http-date past", now.Add(-time.Hour).Format(http.TimeFormat), 0},
		{"http-date far future capped", now.Add(48 * time.Hour).Format(http.TimeFormat), maxRetryAfter},
		{"rfc850 date", now.Add(5 * time.Second).Format(time.RFC850), 5 * time.Second},
		{"asctime date", now.Add(6 * time.Second).Format(time.ANSIC), 6 * time.Second},
		{"garbage", "soon", 0},
		{"float", "1.5", 0},
		{"overflow-ish", "99999999999999999999", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseRetryAfter(tc.in, now); got != tc.want {
				t.Fatalf("parseRetryAfter(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func newTestClient() *Client {
	c := NewClient(0, time.Second, nil)
	c.BaseBackoff = time.Millisecond
	return c
}

// A Retry-After larger than the backoff must be honoured: with a 30s hint and
// a 150ms context the client must give up via the context after one request.
func TestRetryAfterIsHonoured(t *testing.T) {
	for _, hdr := range []string{"30", time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)} {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			w.Header().Set("Retry-After", hdr)
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		start := time.Now()
		_, err := newTestClient().Get(ctx, srv.URL)
		cancel()
		srv.Close()
		if err == nil || calls != 1 {
			t.Errorf("Retry-After %q: err=%v calls=%d, want 1 call then context error", hdr, err, calls)
		}
		if time.Since(start) > 2*time.Second {
			t.Errorf("Retry-After %q: took too long", hdr)
		}
	}
}

func TestBackoffDoublesAndSendsHeaders(t *testing.T) {
	var times []time.Time
	var ua, accept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		times = append(times, time.Now())
		ua, accept = r.UserAgent(), r.Header.Get("Accept")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	c := NewClient(0, time.Second, nil)
	c.BaseBackoff = 20 * time.Millisecond
	c.MaxRetries = 3
	if _, err := c.Get(context.Background(), srv.URL); err == nil {
		t.Fatal("expected error")
	}
	if len(times) != 4 {
		t.Fatalf("attempts = %d, want 4", len(times))
	}
	// gaps should be >= 20ms, 40ms, 80ms
	for i, min := range []time.Duration{20, 40, 80} {
		if gap := times[i+1].Sub(times[i]); gap < min*time.Millisecond {
			t.Errorf("gap %d = %v, want >= %vms", i, gap, min)
		}
	}
	if ua != UserAgent || accept == "" {
		t.Errorf("ua=%q accept=%q", ua, accept)
	}
}

func TestRateLimiterSpacesRequests(t *testing.T) {
	var times []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		times = append(times, time.Now())
	}))
	defer srv.Close()
	c := NewClient(60*time.Millisecond, time.Second, nil)
	for i := 0; i < 3; i++ {
		if _, err := c.Get(context.Background(), srv.URL); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i < len(times); i++ {
		if gap := times[i].Sub(times[i-1]); gap < 55*time.Millisecond {
			t.Errorf("gap %d = %v, want >= ~60ms", i, gap)
		}
	}
}

func TestNewClientClampsTimeout(t *testing.T) {
	for _, in := range []time.Duration{0, -1, time.Hour} {
		if got := NewClient(0, in, nil).http.Timeout; got != MaxTimeout {
			t.Errorf("timeout %v -> %v, want %v", in, got, MaxTimeout)
		}
	}
	if got := NewClient(0, 3*time.Second, nil).http.Timeout; got != 3*time.Second {
		t.Errorf("got %v", got)
	}
	if MaxTimeout > 10*time.Second {
		t.Fatal("MaxTimeout > 10s")
	}
}

func TestStatusErrorIsTyped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer srv.Close()
	_, err := newTestClient().Get(context.Background(), srv.URL)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 404 || err.Error() != "upstream status 404" {
		t.Fatalf("err = %v", err)
	}
}

// Redirects stay blocked unless a Client explicitly opts in.
func TestRedirectsBlockedByDefault(t *testing.T) {
	var hit int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hit, 1) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, 302) }))
	defer srv.Close()
	_, err := newTestClient().Get(context.Background(), srv.URL)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 302 || hit != 0 {
		t.Fatalf("err=%v hit=%d", err, hit)
	}
}

func TestAllowRedirects(t *testing.T) {
	var final int32
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&final, 1)
		w.Write([]byte("ok"))
	}))
	defer dst.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, dst.URL+"/x", 301) }))
	defer src.Close()

	// Allowed, and the check sees the redirect target.
	var seen string
	c := newTestClient()
	c.AllowRedirects(3, func(u *url.URL) error { seen = u.String(); return nil })
	if b, err := c.Get(context.Background(), src.URL); err != nil || string(b) != "ok" || seen != dst.URL+"/x" {
		t.Fatalf("b=%q err=%v seen=%q", b, err, seen)
	}

	// Refused by the check: typed, unwrappable, never retried, target not contacted.
	atomic.StoreInt32(&final, 0)
	var checks int32
	c = newTestClient()
	c.AllowRedirects(3, func(*url.URL) error { atomic.AddInt32(&checks, 1); return fmt.Errorf("nope") })
	_, err := c.Get(context.Background(), src.URL)
	var re *RedirectError
	if !errors.As(err, &re) || re.Err.Error() != "nope" || final != 0 || checks != 1 {
		t.Fatalf("err=%v final=%d checks=%d (must be refused exactly once, no retries)", err, final, checks)
	}

	// Body limit still applies after redirects.
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, 100)) }))
	defer big.Close()
	hop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, big.URL, 302) }))
	defer hop.Close()
	c = newTestClient()
	c.MaxBody = 10
	c.AllowRedirects(3, func(*url.URL) error { return nil })
	if _, err := c.Get(context.Background(), hop.URL); err == nil || err.Error() != "upstream response too large" {
		t.Fatalf("limit after redirect: %v", err)
	}
}

func TestAllowRedirectsHopLimit(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, srv.URL, 302) }))
	defer srv.Close()
	var checks int32
	c := newTestClient()
	c.AllowRedirects(2, func(*url.URL) error { atomic.AddInt32(&checks, 1); return nil })
	_, err := c.Get(context.Background(), srv.URL)
	var re *RedirectError
	if !errors.As(err, &re) || checks != 2 {
		t.Fatalf("err=%v checks=%d", err, checks)
	}
}

func TestGetWithSendsExtraHeadersButNotUAOverride(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	h := http.Header{"authorization": {"Bearer t0k"}, "User-Agent": {"evil/1.0"}, "Accept": {"text/evil"}}
	if _, err := newTestClient().GetWith(context.Background(), srv.URL, "application/json", h); err != nil {
		t.Fatal(err)
	}
	if got.Get("Authorization") != "Bearer t0k" {
		t.Errorf("Authorization = %q (header names must be canonicalized)", got.Get("Authorization"))
	}
	if got.Get("User-Agent") != UserAgent || got.Get("Accept") != "application/json" {
		t.Errorf("UA=%q Accept=%q must not be overridable", got.Get("User-Agent"), got.Get("Accept"))
	}
}

func TestErrorsNeverContainHeaderValues(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		w.Write([]byte(r.Header.Get("Authorization")))
	}))
	defer srv.Close()
	_, err := newTestClient().GetWith(context.Background(), srv.URL, "application/json", http.Header{"Authorization": {"Bearer s3cret"}})
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("err = %v", err)
	}
	// Transport-level errors (unreachable server) carry the URL only.
	srv.Close()
	_, err = newTestClient().GetWith(context.Background(), srv.URL, "application/json", http.Header{"Authorization": {"Bearer s3cret"}})
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("transport err = %v", err)
	}
}

func TestUserAgentFormat(t *testing.T) {
	tests := []struct{ in, want string }{
		{"v0.3.0", "scopemap/0.3.0 (+https://github.com/wkitcheah/scopemap)"},
		{"v0.3.1-0.20261212010203-abcdef123456+dirty", "scopemap/0.3.1-0.20261212010203-abcdef123456+dirty (+https://github.com/wkitcheah/scopemap)"},
		{"(devel)", "scopemap/dev (+https://github.com/wkitcheah/scopemap)"},
		{"", "scopemap/dev (+https://github.com/wkitcheah/scopemap)"},
		{"v1.0 evil\r\nX-Injected: 1", "scopemap/dev (+https://github.com/wkitcheah/scopemap)"},
		{strings.Repeat("1", 65), "scopemap/dev (+https://github.com/wkitcheah/scopemap)"},
	}
	for _, tc := range tests {
		if got := userAgentFor(tc.in); got != tc.want {
			t.Errorf("userAgentFor(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// The live value always has the required shape, whatever the build.
	if !strings.HasPrefix(UserAgent, "scopemap/") || !strings.HasSuffix(UserAgent, " (+https://github.com/wkitcheah/scopemap)") || strings.ContainsAny(UserAgent, "\r\n") {
		t.Errorf("UserAgent = %q", UserAgent)
	}
}

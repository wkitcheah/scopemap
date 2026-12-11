package collectors

import (
	"context"
	"net/http"
	"net/http/httptest"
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
	if ua != "scopemap/0.1 (+https://github.com/wkitcheah/scopemap)" || accept == "" {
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

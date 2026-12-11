package ctlogs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wkitcheah/scopemap/internal/collectors"
	"github.com/wkitcheah/scopemap/internal/scope"
)

const policyJSON = `{"allowlist": ["example.com", "*.example.com"], "denylist": ["admin.example.com", "*.internal.example.com"]}`

func setup(t *testing.T, handler http.Handler) (*Collector, scope.ValidatedTarget) {
	t.Helper()
	pol, err := scope.ParsePolicy([]byte(policyJSON))
	if err != nil {
		t.Fatal(err)
	}
	target, err := scope.NewValidatedTarget("example.com", pol)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c := New(pol)
	c.baseURL = srv.URL + "/"
	c.client = collectors.NewClient(0, time.Second, nil)
	c.client.BaseBackoff = time.Millisecond
	return c, target
}

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../../testdata/crtsh_example.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCollectFixture(t *testing.T) {
	var gotUA, gotQ, gotOut string
	c, target := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA, gotQ, gotOut = r.UserAgent(), r.URL.Query().Get("q"), r.URL.Query().Get("output")
		w.Write(fixture(t))
	}))
	assets, err := c.Collect(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if gotUA != "scopemap/0.1 (+https://github.com/wkitcheah/scopemap)" {
		t.Errorf("User-Agent = %q", gotUA)
	}
	if gotQ != "%.example.com" || gotOut != "json" {
		t.Errorf("query q=%q output=%q", gotQ, gotOut)
	}

	var names []string
	for _, a := range assets {
		names = append(names, a.Subdomain)
		if a.Domain != "example.com" || a.Source != "crt.sh" {
			t.Errorf("bad asset metadata: %+v", a)
		}
		if a.FirstSeen.IsZero() || a.LastSeen.Before(a.FirstSeen) {
			t.Errorf("bad times: %+v", a)
		}
	}
	want := "api.example.com,example.com,mail.example.com,www.example.com"
	if got := strings.Join(names, ","); got != want {
		t.Fatalf("subdomains = %s, want %s", got, want)
	}

	byName := map[string]int{}
	for i, a := range assets {
		byName[a.Subdomain] = i
	}
	www := assets[byName["www.example.com"]]
	if got := www.FirstSeen.Format(time.RFC3339); got != "2023-03-01T10:00:00Z" {
		t.Errorf("www FirstSeen = %s", got)
	}
	if got := www.LastSeen.Format(time.RFC3339); got != "2024-06-15T12:30:00Z" {
		t.Errorf("www LastSeen = %s", got)
	}
	mail := assets[byName["mail.example.com"]] // empty entry_timestamp falls back to not_before
	if got := mail.FirstSeen.Format(time.RFC3339); got != "2021-11-11T11:11:11Z" {
		t.Errorf("mail FirstSeen = %s", got)
	}
}

func TestRetryWithBackoffOn429(t *testing.T) {
	var calls int32
	c, target := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write(fixture(t))
	}))
	assets, err := c.Collect(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 3 || len(assets) == 0 {
		t.Fatalf("calls=%d assets=%d", calls, len(assets))
	}
}

func TestGivesUpAfterRetries(t *testing.T) {
	var calls int32
	c, target := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	if _, err := c.Collect(context.Background(), target); err == nil {
		t.Fatal("expected error")
	}
	if want := int32(c.client.MaxRetries + 1); calls != want {
		t.Fatalf("calls = %d, want %d", calls, want)
	}
}

func TestNoRetryOn4xx(t *testing.T) {
	var calls int32
	c, target := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	if _, err := c.Collect(context.Background(), target); err == nil || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestDoesNotFollowRedirects(t *testing.T) {
	var hit int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hit, 1)
	}))
	defer other.Close()
	c, target := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	if _, err := c.Collect(context.Background(), target); err == nil {
		t.Fatal("expected error on redirect")
	}
	if hit != 0 {
		t.Fatal("redirect was followed")
	}
}

func TestEmptyAndMalformedBodies(t *testing.T) {
	c, target := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	if a, err := c.Collect(context.Background(), target); err != nil || len(a) != 0 {
		t.Fatalf("empty body: %v %v", a, err)
	}
	c, target = setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) }))
	if _, err := c.Collect(context.Background(), target); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestRejectsZeroAndIPTargets(t *testing.T) {
	c, _ := setup(t, http.NotFoundHandler())
	if _, err := c.Collect(context.Background(), scope.ValidatedTarget{}); err == nil {
		t.Fatal("zero target accepted")
	}
	pol, _ := scope.ParsePolicy([]byte(`{"allowlist": ["203.0.113.0/24"]}`))
	ip, err := scope.NewValidatedTarget("203.0.113.5", pol)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Collect(context.Background(), ip); err == nil {
		t.Fatal("IP target accepted")
	}
}

func TestContextCancel(t *testing.T) {
	c, target := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	c.client.BaseBackoff = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Collect(ctx, target); err == nil {
		t.Fatal("expected error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("did not honour context cancellation")
	}
}

func TestMaxTimeoutCeiling(t *testing.T) {
	// Constructing with an over-long timeout must still work; the ceiling is a constant.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	cl := collectors.NewClient(0, time.Hour, nil)
	if _, err := cl.Get(context.Background(), srv.URL); err != nil {
		t.Fatal(err)
	}
	if collectors.MaxTimeout > 10*time.Second {
		t.Fatal("MaxTimeout exceeds 10s")
	}
}

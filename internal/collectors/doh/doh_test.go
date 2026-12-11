package doh

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wkitcheah/scopemap/internal/collectors"
	"github.com/wkitcheah/scopemap/internal/scope"
)

const policyJSON = `{"allowlist": ["example.com", "*.example.com"], "denylist": ["admin.example.com", "*.internal.example.com"]}`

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

// newTest wires a collector to a local httptest server (never the network).
func newTest(t *testing.T, h http.Handler) (*Collector, scope.ValidatedTarget) {
	t.Helper()
	pol := testPolicy(t)
	target, err := scope.NewValidatedTarget("example.com", pol)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := New(pol)
	c.endpoint = srv.URL + "/dns-query"
	c.client = collectors.NewClient(0, time.Second, nil)
	c.client.BaseBackoff = time.Millisecond
	c.client.MaxBody = maxBodyBytes
	c.now = func() time.Time { return time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC) }
	return c, target
}

func byType(t *testing.T, m map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, ok := m[r.URL.Query().Get("type")]
		if !ok {
			http.Error(w, "unexpected type", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-json")
		w.Write([]byte(body))
	}
}

func names(a []string) string { return strings.Join(a, ",") }

func TestCollectFixtures(t *testing.T) {
	var mu sync.Mutex
	var types []string
	var ua, accept, qname, path string
	files := map[string]string{"NS": "doh_ns_example.json", "MX": "doh_mx_example.json", "CNAME": "doh_cname_example.json", "TXT": "doh_txt_example.json"}
	m := map[string]string{}
	for k, f := range files {
		m[k] = fx(t, f)
	}
	inner := byType(t, m)
	c, target := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		types = append(types, r.URL.Query().Get("type"))
		ua, accept, qname, path = r.UserAgent(), r.Header.Get("Accept"), r.URL.Query().Get("name"), r.URL.Path
		mu.Unlock()
		inner(w, r)
	}))
	assets, err := c.Collect(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(types, ","); got != "NS,MX,CNAME,TXT" {
		t.Errorf("query types = %s", got)
	}
	if ua != "scopemap/0.1 (+https://github.com/wkitcheah/scopemap)" || accept != "application/dns-json" || qname != "example.com" || path != "/dns-query" {
		t.Errorf("ua=%q accept=%q name=%q path=%q", ua, accept, qname, path)
	}
	var got []string
	for _, a := range assets {
		got = append(got, a.Subdomain)
		if a.Source != "doh" || a.Domain != "example.com" || !a.FirstSeen.Equal(c.now()) || !a.LastSeen.Equal(c.now()) {
			t.Errorf("bad asset %+v", a)
		}
	}
	// NS: ns1, ns2 (case-folded); MX: mail; CNAME: edge; TXT: mailer, legacy, spf (joined chunks) + owner.
	// Dropped: awsdns, google, admin (denylist), relay.internal (denylist), evil.net, notspf (not SPF), garbage MX.
	want := "edge.example.com,example.com,legacy.example.com,mail.example.com,mailer.example.com,ns1.example.com,ns2.example.com,spf.example.com"
	if names(got) != want {
		t.Fatalf("got  %s\nwant %s", names(got), want)
	}
}

func TestParseTable(t *testing.T) {
	c := New(testPolicy(t))
	tests := []struct {
		name    string
		body    string
		want    string
		wantErr bool
	}{
		{"noerror empty answer", `{"Status":0}`, "", false},
		{"noerror null answer", `{"Status":0,"Answer":null}`, "", false},
		{"nxdomain ignored", fx(t, "doh_nxdomain.json"), "", false},
		{"servfail ignored even with answers", `{"Status":2,"Answer":[{"name":"a.example.com","type":2,"data":"b.example.com"}]}`, "", false},
		{"refused", `{"Status":5}`, "", false},
		{"unknown fields tolerated", `{"Status":0,"Comment":"x","EDE":[{"code":1}],"Answer":[{"name":"a.example.com","type":5,"TTL":1,"data":"b.example.com","extra":[1]}]}`, "a.example.com,b.example.com", false},
		{"trailing dots and case", `{"Status":0,"Answer":[{"name":"A.EXAMPLE.COM.","type":2,"data":"NS.Example.Com."}]}`, "a.example.com,ns.example.com", false},
		{"A/AAAA data ignored", `{"Status":0,"Answer":[{"name":"a.example.com","type":1,"data":"mail.example.com"}]}`, "a.example.com", false},
		{"out of scope owner dropped", `{"Status":0,"Answer":[{"name":"evil.com","type":2,"data":"ns.evil.com"}]}`, "", false},
		{"suffix tricks dropped", `{"Status":0,"Answer":[{"name":"evilexample.com","type":2,"data":"example.com.evil.net"},{"name":"x.example.com.evil.net","type":5,"data":"notexample.com"}]}`, "", false},
		{"denylisted dropped", `{"Status":0,"Answer":[{"name":"admin.example.com","type":5,"data":"a.internal.example.com"}]}`, "", false},
		{"malformed hostnames dropped", `{"Status":0,"Answer":[{"name":"a.example.com","type":5,"data":"http://b.example.com/x"},{"name":"c..example.com","type":2,"data":"*.example.com"},{"name":"d_e.example.com","type":2,"data":"x y.example.com"}]}`, "a.example.com", false},
		{"mx wrong arity", `{"Status":0,"Answer":[{"name":"example.com","type":15,"data":"10 a.example.com b.example.com"},{"name":"example.com","type":15,"data":"mail.example.com"}]}`, "example.com", false},
		{"duplicates merged", `{"Status":0,"Answer":[{"name":"a.example.com","type":2,"data":"b.example.com"},{"name":"b.example.com","type":2,"data":"a.example.com"}]}`, "a.example.com,b.example.com", false},
		{"txt not spf ignored", `{"Status":0,"Answer":[{"name":"example.com","type":16,"data":"\"include:x.example.com\""}]}`, "example.com", false},
		{"spf qualifiers and cidr", `{"Status":0,"Answer":[{"name":"example.com","type":16,"data":"\"v=spf1 +include:a.example.com -a:b.example.com/28 ~mx:c.example.com ?redirect=d.example.com ip4:203.0.113.0/24 exists:%{i}.e.example.com\""}]}`, "a.example.com,b.example.com,c.example.com,d.example.com,example.com", false},

		{"mx non-numeric preference dropped", `{"Status":0,"Answer":[{"name":"example.com","type":15,"data":"abc mail.example.com."}]}`, "example.com", false},
		{"mx preference too large dropped", `{"Status":0,"Answer":[{"name":"example.com","type":15,"data":"65536 mail.example.com."}]}`, "example.com", false},
		{"mx negative preference dropped", `{"Status":0,"Answer":[{"name":"example.com","type":15,"data":"-1 mail.example.com."}]}`, "example.com", false},
		{"mx max preference ok", `{"Status":0,"Answer":[{"name":"example.com","type":15,"data":"65535 mail.example.com."}]}`, "example.com,mail.example.com", false},
		{"mx zero preference ok", `{"Status":0,"Answer":[{"name":"example.com","type":15,"data":"0 mail.example.com"}]}`, "example.com,mail.example.com", false},
		{"null mx (0 .) yields only owner", `{"Status":0,"Answer":[{"name":"example.com","type":15,"data":"0 ."}]}`, "example.com", false},
		{"mx extra spaces", `{"Status":0,"Answer":[{"name":"example.com","type":15,"data":"  10    mail.example.com.  "}]}`, "example.com,mail.example.com", false},
		{"mx exchange out of scope", `{"Status":0,"Answer":[{"name":"example.com","type":15,"data":"10 mail.evil-example.com."}]}`, "example.com", false},
		{"mx exchange denylisted", `{"Status":0,"Answer":[{"name":"example.com","type":15,"data":"10 admin.example.com."}]}`, "example.com", false},
		{"truncated flag still parsed", `{"Status":0,"TC":true,"Answer":[{"name":"a.example.com","type":2,"data":"b.example.com"}]}`, "a.example.com,b.example.com", false},
		{"overlong label dropped", `{"Status":0,"Answer":[{"name":"` + strings.Repeat("a", 64) + `.example.com","type":2,"data":"ok.example.com"}]}`, "ok.example.com", false},
		{"overlong name dropped", `{"Status":0,"Answer":[{"name":"example.com","type":2,"data":"` + strings.Repeat("a.", 130) + `example.com"}]}`, "example.com", false},
		{"cname to out-of-scope host dropped", `{"Status":0,"Answer":[{"name":"www.example.com","type":5,"data":"cdn.evil.net."}]}`, "www.example.com", false},
		{"cname trailing dot and case", `{"Status":0,"Answer":[{"name":"WWW.example.com.","type":5,"data":"EDGE.Example.com."}]}`, "edge.example.com,www.example.com", false},
		{"unquoted txt spf", `{"Status":0,"Answer":[{"name":"example.com","type":16,"data":"V=SPF1 INCLUDE:A.Example.com -all"}]}`, "a.example.com,example.com", false},
		{"txt chunk split mid-token is rejoined", `{"Status":0,"Answer":[{"name":"example.com","type":16,"data":"\"v=spf1 include:mx.exa\" \"mple.com -all\""}]}`, "example.com,mx.example.com", false},
		{"txt chunks joined without space (RFC 7208): not spf", `{"Status":0,"Answer":[{"name":"example.com","type":16,"data":"\"v=spf1\" \"include:a.example.com\""}]}`, "example.com", false},
		{"spf macro host dropped", `{"Status":0,"Answer":[{"name":"example.com","type":16,"data":"\"v=spf1 include:%{i}._spf.example.com a:%{d} -all\""}]}`, "example.com", false},
		{"spf include out of scope and denylisted", `{"Status":0,"Answer":[{"name":"example.com","type":16,"data":"\"v=spf1 include:_spf.google.com include:x.internal.example.com include:admin.example.com -all\""}]}`, "example.com", false},
		{"spf bare mechanisms ignored", `{"Status":0,"Answer":[{"name":"example.com","type":16,"data":"\"v=spf1 a mx ptr ip4:203.0.113.1 -all\""}]}`, "example.com", false},
		{"status float rejected", `{"Status":0.0}`, "", true},
		{"empty body", ``, "", true},
		{"whitespace body", "  \n", "", true},
		{"html page", `<html>502</html>`, "", true},
		{"truncated", `{"Status":0,"Answer":[{"name":"a.exam`, "", true},
		{"missing status", `{"Answer":[{"name":"a.example.com","type":2,"data":"b.example.com"}]}`, "", true},
		{"status wrong type", `{"Status":"0"}`, "", true},
		{"status null", `{"Status":null}`, "", true},
		{"status negative", `{"Status":-1}`, "", true},
		{"status huge", `{"Status":70000}`, "", true},
		{"array root", `[{"Status":0}]`, "", true},
		{"answer is object", `{"Status":0,"Answer":{}}`, "", true},
		{"answer item wrong types", `{"Status":0,"Answer":[{"name":5,"type":2,"data":"x"}]}`, "", true},
		{"type is string", `{"Status":0,"Answer":[{"name":"a.example.com","type":"NS","data":"x"}]}`, "", true},
		{"trailing garbage", `{"Status":0} {"Status":0}`, "", true},
		{"trailing junk", `{"Status":0} x`, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := c.parse([]byte(tc.body), "example.com")
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			if names(got) != tc.want {
				t.Fatalf("got %q want %q", names(got), tc.want)
			}
		})
	}
}

func TestPartialFailureKeepsResults(t *testing.T) {
	c, target := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("type") {
		case "NS":
			w.Write([]byte(fx(t, "doh_ns_example.json")))
		case "MX":
			w.Write([]byte(`<html>`)) // malformed
		case "CNAME":
			w.WriteHeader(http.StatusBadRequest) // non-retryable
		default:
			w.Write([]byte(`{"Status":3}`))
		}
	}))
	assets, err := c.Collect(context.Background(), target)
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"doh MX", "doh CNAME"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err, want)
		}
	}
	var got []string
	for _, a := range assets {
		got = append(got, a.Subdomain)
	}
	if names(got) != "example.com,ns1.example.com,ns2.example.com" {
		t.Fatalf("assets = %s", names(got))
	}
}

func TestAllFailReturnsErrorAndNoAssets(t *testing.T) {
	c, target := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	assets, err := c.Collect(context.Background(), target)
	if err == nil || len(assets) != 0 {
		t.Fatalf("assets=%v err=%v", assets, err)
	}
}

func TestAllNXDOMAINIsSuccessWithNoAssets(t *testing.T) {
	c, target := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(fx(t, "doh_nxdomain.json"))) }))
	assets, err := c.Collect(context.Background(), target)
	if err != nil || len(assets) != 0 {
		t.Fatalf("assets=%v err=%v", assets, err)
	}
}

func TestRetriesOn429And5xx(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]int{}
	c, target := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		typ := r.URL.Query().Get("type")
		calls[typ]++
		n := calls[typ]
		mu.Unlock()
		if typ == "NS" && n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if typ == "MX" && n == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Write([]byte(`{"Status":0,"Answer":[{"name":"example.com","type":2,"data":"ns1.example.com"}]}`))
	}))
	assets, err := c.Collect(context.Background(), target)
	if err != nil || len(assets) != 2 {
		t.Fatalf("assets=%v err=%v", assets, err)
	}
	if calls["NS"] != 2 || calls["MX"] != 2 || calls["CNAME"] != 1 {
		t.Fatalf("calls = %v", calls)
	}
}

func TestResponseBodyIsBounded(t *testing.T) {
	c, target := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"Status":0,"Comment":"` + strings.Repeat("a", maxBodyBytes+10) + `"}`))
	}))
	assets, err := c.Collect(context.Background(), target)
	if err == nil || !strings.Contains(err.Error(), "too large") || len(assets) != 0 {
		t.Fatalf("assets=%v err=%v", assets, err)
	}
}

func TestDoesNotFollowRedirects(t *testing.T) {
	var hit int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit++ }))
	defer other.Close()
	c, target := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	if _, err := c.Collect(context.Background(), target); err == nil || hit != 0 {
		t.Fatalf("err=%v hit=%d", err, hit)
	}
}

func TestRejectsZeroAndIPTargets(t *testing.T) {
	c, _ := newTest(t, http.NotFoundHandler())
	if _, err := c.Collect(context.Background(), scope.ValidatedTarget{}); err == nil {
		t.Fatal("zero target accepted")
	}
	pol, _ := scope.ParsePolicy([]byte(`{"allowlist":["203.0.113.0/24"]}`))
	ip, _ := scope.NewValidatedTarget("203.0.113.5", pol)
	if _, err := c.Collect(context.Background(), ip); err == nil {
		t.Fatal("IP target accepted")
	}
}

func TestContextCancelStopsEarly(t *testing.T) {
	var calls int
	c, target := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Collect(ctx, target); err == nil {
		t.Fatal("expected error")
	}
	if time.Since(start) > 3*time.Second || calls > 4 {
		t.Fatalf("did not stop promptly: %v, %d calls", time.Since(start), calls)
	}
}

func TestEndpointValidationAndDefaults(t *testing.T) {
	pol := testPolicy(t)
	bad := []string{
		"http://dns.example/dns-query", "ftp://x/y", "dns.example/dns-query", "https://", "https:///x",
		"https://user:pw@dns.example/q", "https://dns.example/q?x=1", "https://dns.example/q#f", "://", "https://[::1",
	}
	for _, ep := range bad {
		if _, err := NewWithOptions(pol, Options{Endpoint: ep}); err == nil {
			t.Errorf("endpoint %q accepted", ep)
		}
	}
	c, err := NewWithOptions(pol, Options{Endpoint: "https://dns.google/resolve"})
	if err != nil || c.endpoint != "https://dns.google/resolve" {
		t.Fatalf("custom endpoint: %v %v", c, err)
	}
	d := New(pol)
	if d.endpoint != DefaultEndpoint || !strings.HasPrefix(DefaultEndpoint, "https://") {
		t.Errorf("default endpoint = %q", d.endpoint)
	}
	if d.Name() != "doh" {
		t.Errorf("Name = %q", d.Name())
	}
}

func TestRateSpacingDefaultsAndOverride(t *testing.T) {
	// Unset / non-positive spacing falls back to DefaultMinInterval; verify via real spacing
	// with an explicit small value, and the default constant is positive.
	if DefaultMinInterval <= 0 {
		t.Fatal("DefaultMinInterval must be positive")
	}
	pol := testPolicy(t)
	var times []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		times = append(times, time.Now())
		w.Write([]byte(`{"Status":3}`))
	}))
	defer srv.Close()
	c, err := NewWithOptions(pol, Options{MinInterval: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	c.endpoint = srv.URL
	target, _ := scope.NewValidatedTarget("example.com", pol)
	if _, err := c.Collect(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	if len(times) != 4 {
		t.Fatalf("requests = %d", len(times))
	}
	for i := 1; i < len(times); i++ {
		if gap := times[i].Sub(times[i-1]); gap < 45*time.Millisecond {
			t.Errorf("gap %d = %v", i, gap)
		}
	}
}

package ctlogs

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/wkitcheah/scopemap/internal/scope"
)

func newParser(t *testing.T) *Collector {
	t.Helper()
	pol, err := scope.ParsePolicy([]byte(policyJSON))
	if err != nil {
		t.Fatal(err)
	}
	return New(pol)
}

func TestParseNameFiltering(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string // comma-joined sorted subdomains
	}{
		{"wildcard SAN becomes its base name", `[{"common_name":"*.foo.example.com","name_value":"*.foo.example.com","entry_timestamp":"2024-01-01T00:00:00"}]`, "foo.example.com"},
		{"wildcard apex merges with apex", `[{"name_value":"*.example.com\nexample.com","entry_timestamp":"2024-01-01T00:00:00"}]`, "example.com"},
		{"multi-line SANs, CRLF and blanks", `[{"name_value":"a.example.com\r\n\nb.example.com\n  \nc.example.com.","entry_timestamp":"2024-01-01T00:00:00"}]`, "a.example.com,b.example.com,c.example.com"},
		{"double wildcard rejected", `[{"name_value":"*.*.example.com","entry_timestamp":"2024-01-01T00:00:00"}]`, ""},
		{"mid-label wildcard rejected", `[{"name_value":"a*.example.com\nw*w.example.com","entry_timestamp":"2024-01-01T00:00:00"}]`, ""},
		{"denylisted names dropped", `[{"name_value":"admin.example.com\nx.internal.example.com\ninternal.example.com","entry_timestamp":"2024-01-01T00:00:00"}]`, "internal.example.com"},
		{"suffix tricks dropped", `[{"name_value":"evilexample.com\nexample.com.evil.com\nnot-example.com\nexample.co","entry_timestamp":"2024-01-01T00:00:00"}]`, ""},
		{"non-hostname garbage dropped", `[{"name_value":"a@example.com\nhttps://a.example.com\na.example.com/x\na.example.com:443\n.example.com\na..example.com\na_b.example.com\n-a.example.com","entry_timestamp":"2024-01-01T00:00:00"}]`, ""},
		{"uppercase normalized", `[{"name_value":"WWW.Example.COM","entry_timestamp":"2024-01-01T00:00:00"}]`, "www.example.com"},
		{"common_name only", `[{"common_name":"cn.example.com","name_value":"","entry_timestamp":"2024-01-01T00:00:00"}]`, "cn.example.com"},
		{"punycode kept, unicode dropped", `[{"name_value":"XN--BCHER-KVA.example.com\nbücher.example.com","entry_timestamp":"2024-01-01T00:00:00"}]`, "xn--bcher-kva.example.com"},
		{"missing fields tolerated", `[{}, {"id": 5}, {"name_value": null}]`, ""},
		{"unknown fields tolerated", `[{"name_value":"a.example.com","entry_timestamp":"2024-01-01T00:00:00","extra":{"x":[1,2]}}]`, "a.example.com"},
		{"overlong label dropped", `[{"name_value":"` + strings.Repeat("a", 64) + `.example.com","entry_timestamp":"2024-01-01T00:00:00"}]`, ""},
	}
	c := newParser(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assets, err := c.parse([]byte(tc.body), "example.com")
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, a := range assets {
				names = append(names, a.Subdomain)
			}
			if got := strings.Join(names, ","); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParsePayloads(t *testing.T) {
	c := newParser(t)
	tests := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{"empty body", ``, false},
		{"whitespace body", " \n\t ", false},
		{"empty array", `[]`, false},
		{"null", `null`, false},
		{"truncated array", `[{"name_value":"a.example.com"`, true},
		{"html error page", `<html><body>502 Bad Gateway</body></html>`, true},
		{"object not array", `{"error":"rate limited"}`, true},
		{"array of strings", `["a.example.com"]`, true},
		{"wrong field type", `[{"name_value": 5}]`, true},
		{"trailing garbage", `[] x`, true},
		{"bad timestamps tolerated", `[{"name_value":"a.example.com","entry_timestamp":"yesterday","not_before":"??"}]`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.parse([]byte(tc.body), "example.com")
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// End to end through HTTP: an empty 200 and "[]" yield zero assets without error.
func TestCollectEmptyResults(t *testing.T) {
	for _, body := range []string{"", "[]", "null"} {
		c, target := setupBody(t, body)
		a, err := c.Collect(context.Background(), target)
		if err != nil || len(a) != 0 {
			t.Errorf("body %q: assets=%v err=%v", body, a, err)
		}
	}
}

func setupBody(t *testing.T, body string) (*Collector, scope.ValidatedTarget) {
	return setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
}

func TestFirstLastSeenAggregation(t *testing.T) {
	body := `[
	 {"name_value":"a.example.com","entry_timestamp":"2023-05-01T00:00:00"},
	 {"name_value":"a.example.com","entry_timestamp":"2021-01-01T00:00:00.5"},
	 {"name_value":"a.example.com","entry_timestamp":"2025-02-02T00:00:00"},
	 {"name_value":"a.example.com","entry_timestamp":"garbage","not_before":"2022-01-01T00:00:00"}
	]`
	assets, err := newParser(t).parse([]byte(body), "example.com")
	if err != nil || len(assets) != 1 {
		t.Fatalf("%v %v", assets, err)
	}
	if got := assets[0].FirstSeen.Format("2006-01-02"); got != "2021-01-01" {
		t.Errorf("FirstSeen = %s", got)
	}
	if got := assets[0].LastSeen.Format("2006-01-02"); got != "2025-02-02" {
		t.Errorf("LastSeen = %s", got)
	}
}

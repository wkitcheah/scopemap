package model

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"
)

// Hostname-only assets must serialize with exactly the original five keys.
func TestLegacyJSONShapeUnchanged(t *testing.T) {
	ts := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	b, err := json.Marshal(Asset{Domain: "example.com", Subdomain: "www.example.com", Source: "crt.sh", FirstSeen: ts, LastSeen: ts})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if want := []string{"domain", "first_seen", "last_seen", "source", "subdomain"}; !reflect.DeepEqual(keys, want) {
		t.Fatalf("keys = %v, want %v", keys, want)
	}
}

func TestNetblockJSONAndHelpers(t *testing.T) {
	a := Asset{Domain: "203.0.113.5", Source: "rdap", Type: TypeNetblock, CIDR: "203.0.113.0/24", ASN: []uint32{64496}, Handle: "NET-1", Status: []string{"active"}}
	b, _ := json.Marshal(a)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if _, has := m["subdomain"]; has {
		t.Error("empty subdomain should be omitted")
	}
	for _, k := range []string{"cidr", "asn", "handle", "status", "type"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing %q in %s", k, b)
		}
	}
	if a.Name() != "203.0.113.0/24" || a.TypeLabel() != "netblock" {
		t.Errorf("Name=%q TypeLabel=%q", a.Name(), a.TypeLabel())
	}
	h := Asset{Subdomain: "a.example.com"}
	if h.Name() != "a.example.com" || h.TypeLabel() != "host" {
		t.Errorf("host helpers: %q %q", h.Name(), h.TypeLabel())
	}
}

func TestDedupe(t *testing.T) {
	d := func(s string) time.Time {
		v, err := time.Parse("2006-01-02", s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	in := []Asset{
		{Domain: "example.com", Subdomain: "www.example.com", Source: "crt.sh", FirstSeen: d("2023-03-01"), LastSeen: d("2024-06-15")},
		{Domain: "example.com", Subdomain: "www.example.com", Source: "certspotter", FirstSeen: d("2025-01-10"), LastSeen: d("2025-06-01")},
		{Domain: "example.com", Subdomain: "www.example.com", Source: "crt.sh", FirstSeen: d("2022-01-01"), LastSeen: d("2022-02-01")},
		{Domain: "example.com", Subdomain: "www.example.com", Source: "doh"}, // zero dates are ignored
		// same name, different type: stays separate
		{Domain: "example.com", Subdomain: "example.com", Source: "rdap", Type: TypeDomain, Registrar: "Reg", Status: []string{"b", "a"}, FirstSeen: d("1995-08-14"), LastSeen: d("2026-01-16")},
		{Domain: "example.com", Subdomain: "example.com", Source: "crt.sh"},
		{Domain: "example.com", Subdomain: "example.com", Source: "doh", Type: TypeHost},
		// netblock
		{Domain: "203.0.113.7", CIDR: "203.0.113.0/24", Source: "rdap", Type: TypeNetblock, ASN: []uint32{64500}, Handle: "NET-1"},
		{Domain: "203.0.113.7", CIDR: "203.0.113.0/24", Source: "rdap", Type: TypeNetblock, ASN: []uint32{64496, 64500}, Status: []string{"active"}},
	}
	snapshot := append([]Asset(nil), in...)
	got := Dedupe(in)
	if len(got) != 4 {
		t.Fatalf("got %d rows, want 4: %+v", len(got), got)
	}
	www := got[0]
	if www.Subdomain != "www.example.com" || www.Source != "certspotter,crt.sh,doh" ||
		!www.FirstSeen.Equal(d("2022-01-01")) || !www.LastSeen.Equal(d("2025-06-01")) {
		t.Errorf("www merged wrongly: %+v", www)
	}
	dom := got[1]
	if dom.TypeLabel() != TypeDomain || dom.Source != "rdap" || dom.Registrar != "Reg" ||
		len(dom.Status) != 2 || dom.Status[0] != "a" || dom.Status[1] != "b" {
		t.Errorf("domain row wrong: %+v", dom)
	}
	host := got[2]
	if host.TypeLabel() != TypeHost || host.Source != "crt.sh,doh" || !host.FirstSeen.IsZero() || !host.LastSeen.IsZero() {
		t.Errorf("apex host row wrong: %+v", host)
	}
	nb := got[3]
	if nb.CIDR != "203.0.113.0/24" || nb.Handle != "NET-1" || nb.Source != "rdap" ||
		len(nb.ASN) != 2 || nb.ASN[0] != 64496 || nb.ASN[1] != 64500 || len(nb.Status) != 1 {
		t.Errorf("netblock row wrong: %+v", nb)
	}
	for i := range in {
		if in[i].Source != snapshot[i].Source || len(in[i].Status) != len(snapshot[i].Status) {
			t.Fatalf("input modified at %d", i)
		}
	}
	if Dedupe(nil) == nil || len(Dedupe(nil)) != 0 {
		t.Error("Dedupe(nil) should be an empty, non-nil slice (JSON [])")
	}
}

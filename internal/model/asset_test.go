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

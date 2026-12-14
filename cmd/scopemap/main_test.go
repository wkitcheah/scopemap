package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wkitcheah/scopemap/internal/collectors"
	"github.com/wkitcheah/scopemap/internal/model"
	"github.com/wkitcheah/scopemap/internal/scope"
)

type fake struct {
	err   error
	calls *int
}

func (f fake) Name() string { return "fake" }
func (f fake) Collect(_ context.Context, t scope.ValidatedTarget) ([]model.Asset, error) {
	*f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return []model.Asset{{Domain: t.Domain(), Subdomain: "b." + t.Domain(), Source: "fake", FirstSeen: time.Unix(0, 0).UTC(), LastSeen: time.Unix(0, 0).UTC()},
		{Domain: t.Domain(), Subdomain: "a." + t.Domain(), Source: "fake"}}, nil
}

func policyFile(t *testing.T, content string) string {
	p := filepath.Join(t.TempDir(), "p.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRun(t *testing.T) {
	good := policyFile(t, `{"allowlist":["example.com","*.example.com"]}`)
	tests := []struct {
		name      string
		args      []string
		colErr    error
		wantCode  int
		wantCalls int
		wantOut   string
	}{
		{"missing flags", nil, nil, 2, 0, ""},
		{"missing target", []string{"--scope", good}, nil, 2, 0, ""},
		{"missing policy file", []string{"--scope", "/nonexistent.json", "--target", "example.com"}, nil, 2, 0, ""},
		{"out of scope never reaches collectors", []string{"--scope", good, "--target", "evil.com"}, nil, 2, 0, ""},
		{"ok table sorted", []string{"--scope", good, "--target", "https://Example.com/"}, nil, 0, 1, "a.example.com"},
		{"ok json", []string{"--scope", good, "--target", "example.com", "--json"}, nil, 0, 1, `"subdomain": "a.example.com"`},
		{"collector failure", []string{"--scope", good, "--target", "example.com"}, errors.New("boom"), 1, 1, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var out, errb bytes.Buffer
			code := run(context.Background(), tc.args, &out, &errb, func(scope.Policy) []collectors.Collector {
				return []collectors.Collector{fake{err: tc.colErr, calls: &calls}}
			})
			if code != tc.wantCode || calls != tc.wantCalls {
				t.Fatalf("code=%d calls=%d stderr=%s", code, calls, errb.String())
			}
			if !strings.Contains(out.String(), tc.wantOut) {
				t.Fatalf("stdout = %q, want contains %q", out.String(), tc.wantOut)
			}
		})
	}
}

// Exit-code contract: 0 success, 1 any collector failed (partial output still
// printed), 2 usage / policy / scope errors (collectors never invoked).
func TestExitCodes(t *testing.T) {
	good := policyFile(t, `{"allowlist":["example.com","*.example.com"],"denylist":["admin.example.com"]}`)
	empty := policyFile(t, "")
	malformed := policyFile(t, `{"allowlist":`)
	noAllow := policyFile(t, `{"denylist":["a.example.com"]}`)
	tests := []struct {
		name      string
		args      []string
		errs      []error // one fake collector per entry
		wantCode  int
		wantCalls int
		wantOut   string
		wantErr   string
	}{
		{"ok", []string{"--scope", good, "--target", "example.com"}, []error{nil}, 0, 1, "a.example.com", ""},
		{"ok json empty list is []", []string{"--scope", good, "--target", "example.com", "--json"}, []error{}, 0, 0, "[]", ""},
		{"help is 0", []string{"-h"}, nil, 0, 0, "", "Usage"},
		{"unknown flag is 2", []string{"--bogus"}, nil, 2, 0, "", "not defined"},
		{"no args is 2", nil, nil, 2, 0, "", "required"},
		{"empty --target is 2", []string{"--scope", good, "--target", ""}, nil, 2, 0, "", "required"},
		{"empty policy is 2", []string{"--scope", empty, "--target", "example.com"}, nil, 2, 0, "", "policy"},
		{"malformed policy is 2", []string{"--scope", malformed, "--target", "example.com"}, nil, 2, 0, "", "policy"},
		{"policy without allowlist is 2", []string{"--scope", noAllow, "--target", "example.com"}, nil, 2, 0, "", "allowlist"},
		{"invalid target is 2", []string{"--scope", good, "--target", "exa mple.com"}, nil, 2, 0, "", "invalid target"},
		{"denylisted target is 2", []string{"--scope", good, "--target", "admin.example.com"}, nil, 2, 0, "", "denylist"},
		{"out-of-scope is 2", []string{"--scope", good, "--target", "evil-example.com"}, nil, 2, 0, "", "out of scope"},
		{"--timeout 0 is 2", []string{"--scope", good, "--target", "example.com", "--timeout", "0s"}, nil, 2, 0, "", "--timeout"},
		{"--timeout negative is 2", []string{"--scope", good, "--target", "example.com", "--timeout", "-5s"}, nil, 2, 0, "", "--timeout"},
		{"--timeout above max is 2", []string{"--scope", good, "--target", "example.com", "--timeout", "31m"}, nil, 2, 0, "", "--timeout"},
		{"--timeout not a duration is 2", []string{"--scope", good, "--target", "example.com", "--timeout", "soon"}, nil, 2, 0, "", "timeout"},
		{"--timeout valid is accepted", []string{"--scope", good, "--target", "example.com", "--timeout", "90s"}, []error{nil}, 0, 1, "a.example.com", ""},
		{"all collectors fail is 1", []string{"--scope", good, "--target", "example.com"}, []error{errors.New("x"), errors.New("y")}, 1, 2, "", "failed"},
		{"partial failure is 1 but keeps results", []string{"--scope", good, "--target", "example.com"}, []error{nil, errors.New("y")}, 1, 2, "a.example.com", "failed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var out, errb bytes.Buffer
			code := run(context.Background(), tc.args, &out, &errb, func(scope.Policy) []collectors.Collector {
				var cs []collectors.Collector
				for _, e := range tc.errs {
					cs = append(cs, fake{err: e, calls: &calls})
				}
				return cs
			})
			if code != tc.wantCode || calls != tc.wantCalls {
				t.Fatalf("code=%d (want %d) calls=%d (want %d) stderr=%s", code, tc.wantCode, calls, tc.wantCalls, errb.String())
			}
			if !strings.Contains(out.String(), tc.wantOut) {
				t.Errorf("stdout %q missing %q", out.String(), tc.wantOut)
			}
			if !strings.Contains(errb.String(), tc.wantErr) {
				t.Errorf("stderr %q missing %q", errb.String(), tc.wantErr)
			}
		})
	}
}

type partial struct{}

func (partial) Name() string { return "partial" }
func (partial) Collect(_ context.Context, t scope.ValidatedTarget) ([]model.Asset, error) {
	return []model.Asset{{Domain: t.Domain(), Subdomain: "p." + t.Domain(), Source: "partial"}}, errors.New("one query failed")
}

// A collector that returns assets together with an error: exit 1, results still printed.
func TestPartialResultsWithErrorAreKept(t *testing.T) {
	good := policyFile(t, `{"allowlist":["example.com","*.example.com"]}`)
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"--scope", good, "--target", "example.com"}, &out, &errb,
		func(scope.Policy) []collectors.Collector { return []collectors.Collector{partial{}} })
	if code != 1 || !strings.Contains(out.String(), "p.example.com") || !strings.Contains(errb.String(), "one query failed") {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errb.String())
	}
}

// One collector succeeds and another fails after returning partial results:
// every returned asset is printed, warnings go only to stderr, and the exit
// code is 1. In --json mode stdout must remain a single valid JSON document.
func TestMixedSuccessAndPartialFailure(t *testing.T) {
	good := policyFile(t, `{"allowlist":["example.com","*.example.com"]}`)
	calls := 0
	build := func(scope.Policy) []collectors.Collector {
		return []collectors.Collector{fake{calls: &calls}, partial{}}
	}
	for _, asJSON := range []bool{false, true} {
		args := []string{"--scope", good, "--target", "example.com"}
		if asJSON {
			args = append(args, "--json")
		}
		var out, errb bytes.Buffer
		code := run(context.Background(), args, &out, &errb, build)
		if code != 1 {
			t.Fatalf("json=%v code=%d", asJSON, code)
		}
		for _, want := range []string{"a.example.com", "b.example.com", "p.example.com"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("json=%v stdout missing %q: %s", asJSON, want, out.String())
			}
		}
		if strings.Contains(out.String(), "warning") || !strings.Contains(errb.String(), "collector partial failed") {
			t.Errorf("json=%v warnings must be on stderr only: out=%q err=%q", asJSON, out.String(), errb.String())
		}
		if asJSON {
			var assets []model.Asset
			if err := json.Unmarshal(out.Bytes(), &assets); err != nil || len(assets) != 3 {
				t.Errorf("stdout is not a valid 3-asset JSON array: %v %s", err, out.String())
			}
		}
	}
}

// Usage and scope errors exit 2 before any collector runs, even if collectors would fail.
func TestScopeErrorsNeverReachCollectors(t *testing.T) {
	good := policyFile(t, `{"allowlist":["example.com"]}`)
	for _, target := range []string{"evil.com", "", "exa mple.com", "*.example.com"} {
		calls := 0
		var out, errb bytes.Buffer
		code := run(context.Background(), []string{"--scope", good, "--target", target}, &out, &errb,
			func(scope.Policy) []collectors.Collector { return []collectors.Collector{fake{calls: &calls}} })
		if code != 2 || calls != 0 || out.Len() != 0 {
			t.Errorf("target %q: code=%d calls=%d stdout=%q", target, code, calls, out.String())
		}
	}
}

type unsupported struct{}

func (unsupported) Name() string { return "domain-only" }
func (unsupported) Collect(context.Context, scope.ValidatedTarget) ([]model.Asset, error) {
	return nil, fmt.Errorf("domain-only: nope: %w", collectors.ErrUnsupportedTarget)
}

type netblocks struct{}

func (netblocks) Name() string { return "nb" }
func (netblocks) Collect(_ context.Context, t scope.ValidatedTarget) ([]model.Asset, error) {
	ts := time.Date(2024, 3, 4, 0, 0, 0, 0, time.UTC)
	return []model.Asset{
		{Domain: t.String(), Source: "nb", Type: model.TypeNetblock, CIDR: "203.0.113.0/24", Handle: "NET-1", ASN: []uint32{64496}, FirstSeen: ts, LastSeen: ts},
		{Domain: t.String(), Subdomain: "a.example.com", Source: "nb", Type: model.TypeNameserver},
	}, nil
}

// A collector that does not support the target kind is skipped with a note:
// it must not turn a clean run into exit code 1.
func TestUnsupportedTargetIsSkippedNotFailed(t *testing.T) {
	pol := policyFile(t, `{"allowlist":["203.0.113.0/24"]}`)
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"--scope", pol, "--target", "203.0.113.5"}, &out, &errb,
		func(scope.Policy) []collectors.Collector { return []collectors.Collector{unsupported{}, netblocks{}} })
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "note: collector domain-only skipped") || strings.Contains(errb.String(), "warning") {
		t.Errorf("stderr = %q", errb.String())
	}
	if !strings.Contains(out.String(), "203.0.113.0/24") {
		t.Errorf("stdout = %q", out.String())
	}
}

func TestNetblockOutputTableAndJSON(t *testing.T) {
	pol := policyFile(t, `{"allowlist":["203.0.113.0/24","*.example.com"]}`)
	build := func(scope.Policy) []collectors.Collector { return []collectors.Collector{netblocks{}} }

	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"--scope", pol, "--target", "203.0.113.5"}, &out, &errb, build); code != 0 {
		t.Fatalf("code=%d %s", code, errb.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "ASSET") || !strings.Contains(lines[0], "TYPE") {
		t.Fatalf("table = %q", out.String())
	}
	// Sorted by display name: "203.0.113.0/24" < "a.example.com"; empty dates show "-".
	if !strings.Contains(lines[1], "203.0.113.0/24") || !strings.Contains(lines[1], "netblock") || !strings.Contains(lines[1], "2024-03-04") ||
		!strings.Contains(lines[2], "a.example.com") || !strings.Contains(lines[2], "nameserver") || !strings.Contains(lines[2], "-") {
		t.Fatalf("rows = %q", lines)
	}

	out.Reset()
	run(context.Background(), []string{"--scope", pol, "--target", "203.0.113.5", "--json"}, &out, &errb, build)
	var got []map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || len(got) != 2 {
		t.Fatalf("json: %v %s", err, out.String())
	}
	nb := got[0]
	if nb["cidr"] != "203.0.113.0/24" || nb["handle"] != "NET-1" || nb["type"] != "netblock" || nb["domain"] != "203.0.113.5" {
		t.Errorf("netblock json = %v", nb)
	}
	if asn, ok := nb["asn"].([]any); !ok || len(asn) != 1 || asn[0].(float64) != 64496 {
		t.Errorf("asn = %v", nb["asn"])
	}
	if _, has := nb["subdomain"]; has {
		t.Error("netblock JSON should omit empty subdomain")
	}
}

func TestDefaultCollectorsIncludeAllPassiveSources(t *testing.T) {
	p, err := scope.ParsePolicy([]byte(`{"allowlist":["example.com"]}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range defaultCollectors(p) {
		got = append(got, c.Name())
	}
	if strings.Join(got, ",") != "crt.sh,certspotter,doh,rdap" {
		t.Fatalf("collectors = %v", got)
	}
}

func TestJSONOutputIsValid(t *testing.T) {
	good := policyFile(t, `{"allowlist":["example.com"]}`)
	calls := 0
	var out, errb bytes.Buffer
	run(context.Background(), []string{"--scope", good, "--target", "example.com", "--json"}, &out, &errb,
		func(scope.Policy) []collectors.Collector { return []collectors.Collector{fake{calls: &calls}} })
	var assets []model.Asset
	if err := json.Unmarshal(out.Bytes(), &assets); err != nil || len(assets) != 2 || assets[0].Subdomain != "a.example.com" {
		t.Fatalf("err=%v assets=%+v", err, assets)
	}
}

type blocker struct{}

func (blocker) Name() string { return "blocker" }
func (blocker) Collect(ctx context.Context, _ scope.ValidatedTarget) ([]model.Asset, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// --timeout bounds the whole run: a collector that never finishes is cut
// off, reported as a failure (exit 1), and the run still terminates.
func TestTimeoutFlagBoundsTheRun(t *testing.T) {
	good := policyFile(t, `{"allowlist":["example.com","*.example.com"]}`)
	var out, errb bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run(context.Background(), []string{"--scope", good, "--target", "example.com", "--timeout", "100ms"}, &out, &errb,
			func(scope.Policy) []collectors.Collector { return []collectors.Collector{blocker{}} })
	}()
	select {
	case code := <-done:
		if code != 1 || !strings.Contains(errb.String(), "failed") {
			t.Fatalf("code=%d stderr=%s", code, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not honour --timeout")
	}
}

type dupes struct{ name string }

func (d dupes) Name() string { return d.name }
func (d dupes) Collect(_ context.Context, t scope.ValidatedTarget) ([]model.Asset, error) {
	return []model.Asset{{Domain: t.Domain(), Subdomain: "www." + t.Domain(), Source: d.name,
		FirstSeen: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), LastSeen: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}}, nil
}

func TestDedupeFlag(t *testing.T) {
	good := policyFile(t, `{"allowlist":["example.com","*.example.com"]}`)
	build := func(scope.Policy) []collectors.Collector {
		return []collectors.Collector{dupes{name: "crt.sh"}, dupes{name: "certspotter"}}
	}
	run2 := func(args ...string) (int, string) {
		var out, errb bytes.Buffer
		code := run(context.Background(), append([]string{"--scope", good, "--target", "example.com"}, args...), &out, &errb, build)
		return code, out.String()
	}

	code, out := run2("--json")
	var plain []model.Asset
	if err := json.Unmarshal([]byte(out), &plain); err != nil || code != 0 || len(plain) != 2 {
		t.Fatalf("default must keep one row per source: code=%d err=%v out=%s", code, err, out)
	}

	code, out = run2("--json", "--dedupe")
	var merged []model.Asset
	if err := json.Unmarshal([]byte(out), &merged); err != nil || code != 0 {
		t.Fatalf("code=%d err=%v out=%s", code, err, out)
	}
	if len(merged) != 1 || merged[0].Source != "certspotter,crt.sh" || merged[0].Subdomain != "www.example.com" {
		t.Fatalf("merged = %+v", merged)
	}

	code, out = run2("--dedupe")
	if code != 0 || strings.Count(out, "www.example.com") != 1 || !strings.Contains(out, "certspotter,crt.sh") {
		t.Fatalf("table: code=%d out=%s", code, out)
	}
}

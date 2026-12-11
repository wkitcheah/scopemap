package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

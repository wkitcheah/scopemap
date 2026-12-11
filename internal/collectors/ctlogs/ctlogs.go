// Package ctlogs is a passive collector that queries the crt.sh Certificate
// Transparency search JSON API. It only talks to crt.sh; discovered names are
// never resolved or contacted.
package ctlogs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/wkitcheah/scopemap/internal/collectors"
	"github.com/wkitcheah/scopemap/internal/model"
	"github.com/wkitcheah/scopemap/internal/scope"
)

const (
	// SourceName is recorded in model.Asset.Source.
	SourceName = "crt.sh"
	// endpoint is the single hardcoded upstream host.
	endpoint = "https://crt.sh/"
	// minInterval is the per-provider rate limit (crt.sh is a shared, volunteer-run service).
	minInterval = 5 * time.Second
)

var _ collectors.Collector = (*Collector)(nil)

// Collector queries crt.sh.
type Collector struct {
	policy  scope.Policy
	client  *collectors.Client
	baseURL string // overridden only by in-package tests
}

// New returns a crt.sh collector. Results outside policy are dropped.
func New(policy scope.Policy) *Collector {
	return &Collector{
		policy:  policy,
		client:  collectors.NewClient(minInterval, collectors.MaxTimeout, nil),
		baseURL: endpoint,
	}
}

func (c *Collector) Name() string { return SourceName }

type entry struct {
	CommonName     string `json:"common_name"`
	NameValue      string `json:"name_value"`
	EntryTimestamp string `json:"entry_timestamp"`
	NotBefore      string `json:"not_before"`
}

// Collect returns the in-scope names found in CT logs for the target domain.
func (c *Collector) Collect(ctx context.Context, target scope.ValidatedTarget) ([]model.Asset, error) {
	if target.IsZero() {
		return nil, errors.New("ctlogs: zero-value target")
	}
	domain := target.Domain()
	if domain == "" {
		return nil, errors.New("ctlogs: IP targets are not supported by CT log search")
	}
	q := url.Values{}
	q.Set("q", "%."+domain)
	q.Set("output", "json")
	body, err := c.client.Get(ctx, c.baseURL+"?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("ctlogs: %w", err)
	}
	return c.parse(body, domain)
}

func (c *Collector) parse(body []byte, domain string) ([]model.Asset, error) {
	var entries []entry
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, nil // crt.sh returns an empty body for no results
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("ctlogs: decode response: %w", err)
	}
	byName := map[string]*model.Asset{}
	for _, e := range entries {
		ts := parseTime(e.EntryTimestamp)
		if ts.IsZero() {
			ts = parseTime(e.NotBefore)
		}
		names := strings.Split(e.NameValue, "\n")
		names = append(names, e.CommonName)
		for _, n := range names {
			name, ok := c.normalize(n, domain)
			if !ok {
				continue
			}
			a := byName[name]
			if a == nil {
				a = &model.Asset{Domain: domain, Subdomain: name, Source: SourceName, FirstSeen: ts, LastSeen: ts}
				byName[name] = a
				continue
			}
			if !ts.IsZero() && (a.FirstSeen.IsZero() || ts.Before(a.FirstSeen)) {
				a.FirstSeen = ts
			}
			if ts.After(a.LastSeen) {
				a.LastSeen = ts
			}
		}
	}
	out := make([]model.Asset, 0, len(byName))
	for _, a := range byName {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subdomain < out[j].Subdomain })
	return out, nil
}

// normalize cleans a certificate name and keeps it only if it is a plain
// hostname at or below domain and in scope.
func (c *Collector) normalize(n, domain string) (string, bool) {
	n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
	n = strings.TrimPrefix(n, "*.")
	if n == "" {
		return "", false
	}
	for i := 0; i < len(n); i++ { // plain LDH hostname only: drops emails, paths, ports, etc.
		ch := n[i]
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '.') {
			return "", false
		}
	}
	if n != domain && !strings.HasSuffix(n, "."+domain) {
		return "", false
	}
	if !c.policy.InScope(n) {
		return "", false
	}
	return n, true
}

func parseTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05", time.RFC3339Nano} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

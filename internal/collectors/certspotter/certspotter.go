// Package certspotter is a passive collector that queries SSLMate's Cert
// Spotter Certificate Transparency Search API v1
// (GET /v1/issuances?domain=...&include_subdomains=true&expand=dns_names).
// It complements crt.sh: it lists the unexpired public certificate issuances
// for a domain and its subdomains. It works unauthenticated; an optional API
// token raises limits. scopemap only talks to the Cert Spotter API, never to
// names found in certificates.
package certspotter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/wkitcheah/scopemap/internal/collectors"
	"github.com/wkitcheah/scopemap/internal/model"
	"github.com/wkitcheah/scopemap/internal/scope"
)

const (
	// SourceName is recorded in model.Asset.Source.
	SourceName = "certspotter"
	// DefaultBaseURL is the Cert Spotter API.
	DefaultBaseURL = "https://api.certspotter.com"
	// DefaultMinInterval spaces requests: unauthenticated use is limited per hour.
	DefaultMinInterval = 3 * time.Second

	// Environment variables read by New, in priority order.
	EnvToken    = "SCOPEMAP_CERTSPOTTER_TOKEN"
	EnvTokenAlt = "CERTSPOTTER_API_TOKEN"

	// maxPages caps requests per run (including the empty page that proves the
	// end), protecting the unauthenticated hourly quota.
	maxPages     = 3
	maxBodyBytes = 8 << 20
	maxTokenLen  = 512
)

// ErrTruncated is wrapped by the error returned when the page cap was hit
// while more issuances may remain. The assets found so far are still returned.
var ErrTruncated = errors.New("results truncated")

var _ collectors.Collector = (*Collector)(nil)

// Options configures the collector. The zero value is unauthenticated with safe defaults.
type Options struct {
	// BaseURL is the API root; it must be https. Empty means DefaultBaseURL.
	BaseURL string
	// Token is an optional API token sent as "Authorization: Bearer <token>".
	// It is never logged or included in errors.
	Token string
	// MinInterval is the minimum spacing between requests; <=0 means DefaultMinInterval.
	MinInterval time.Duration
}

// Collector queries Cert Spotter.
type Collector struct {
	policy   scope.Policy
	client   *collectors.Client
	baseURL  string
	token    string
	tokenErr error // set when a configured token is unusable; reported by Collect
	now      func() time.Time
}

// New returns a collector with defaults. If SCOPEMAP_CERTSPOTTER_TOKEN (or
// CERTSPOTTER_API_TOKEN) is set it is used as the API token; otherwise
// requests are unauthenticated.
func New(policy scope.Policy) *Collector {
	c, err := NewWithOptions(policy, Options{})
	if err != nil { // unreachable: defaults are valid
		panic(err)
	}
	name, tok := envToken()
	if tok != "" {
		if err := validToken(tok); err != nil {
			c.tokenErr = fmt.Errorf("certspotter: %s is set but is not a usable token (%v)", name, err)
		} else {
			c.token = tok
		}
	}
	return c
}

func envToken() (name, token string) {
	for _, n := range []string{EnvToken, EnvTokenAlt} {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return n, v
		}
	}
	return "", ""
}

// NewWithOptions validates opts and returns a collector. It never reads the environment.
func NewWithOptions(policy scope.Policy, opts Options) (*Collector, error) {
	base := opts.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	u, err := url.Parse(base)
	switch {
	case err != nil:
		return nil, fmt.Errorf("certspotter: invalid base URL: %w", err)
	case u.Scheme != "https":
		return nil, errors.New("certspotter: base URL must use https")
	case u.Hostname() == "":
		return nil, errors.New("certspotter: base URL has no host")
	case u.User != nil:
		return nil, errors.New("certspotter: base URL must not contain credentials")
	case u.RawQuery != "" || u.Fragment != "":
		return nil, errors.New("certspotter: base URL must not contain a query or fragment")
	}
	tok := strings.TrimSpace(opts.Token)
	if tok != "" {
		if err := validToken(tok); err != nil {
			return nil, fmt.Errorf("certspotter: invalid API token (%v)", err) // the token itself is never echoed
		}
	}
	interval := opts.MinInterval
	if interval <= 0 {
		interval = DefaultMinInterval
	}
	cl := collectors.NewClient(interval, collectors.MaxTimeout, nil)
	cl.MaxBody = maxBodyBytes
	return &Collector{policy: policy, client: cl, baseURL: strings.TrimRight(base, "/"), token: tok, now: time.Now}, nil
}

// validToken accepts only visible ASCII without spaces, so a token can never
// inject extra headers or break the Authorization header.
func validToken(t string) error {
	if len(t) > maxTokenLen {
		return errors.New("too long")
	}
	for i := 0; i < len(t); i++ {
		if t[i] <= 0x20 || t[i] >= 0x7f {
			return errors.New("contains spaces, control or non-ASCII characters")
		}
	}
	return nil
}

func (c *Collector) Name() string { return SourceName }

// Collect lists the target domain's issuances (at most maxPages requests) and
// returns the in-scope names found. On a failure after some pages succeeded,
// or when the page cap is hit, it returns the assets gathered so far together
// with an error.
func (c *Collector) Collect(ctx context.Context, target scope.ValidatedTarget) ([]model.Asset, error) {
	if target.IsZero() {
		return nil, errors.New("certspotter: zero-value target")
	}
	domain := target.Domain()
	if domain == "" {
		return nil, fmt.Errorf("certspotter: IP targets are not supported by CT search: %w", collectors.ErrUnsupportedTarget)
	}
	if c.tokenErr != nil {
		return nil, c.tokenErr
	}
	var hdr http.Header
	if c.token != "" {
		hdr = http.Header{"Authorization": {"Bearer " + c.token}}
	}

	agg := newAggregator(c, domain)
	after := ""
	var runErr error
pages:
	for page := 1; page <= maxPages; page++ {
		q := url.Values{}
		q.Set("domain", domain)
		q.Set("include_subdomains", "true")
		q.Set("expand", "dns_names")
		if after != "" {
			q.Set("after", after)
		}
		body, err := c.client.GetWith(ctx, c.baseURL+"/v1/issuances?"+q.Encode(), "application/json", hdr)
		if err != nil {
			runErr = fmt.Errorf("certspotter: page %d: %w", page, err)
			break
		}
		issuances, err := parsePage(body)
		if err != nil {
			runErr = fmt.Errorf("certspotter: page %d: %w", page, err)
			break
		}
		if len(issuances) == 0 {
			break // an empty page marks the end
		}
		agg.add(issuances)
		next := string(issuances[len(issuances)-1].ID)
		switch {
		case next == "":
			runErr = fmt.Errorf("certspotter: page %d: last issuance has no id; cannot paginate", page)
			break pages
		case next == after:
			runErr = fmt.Errorf("certspotter: page %d: pagination did not advance", page)
			break pages
		case page == maxPages:
			runErr = fmt.Errorf("certspotter: %w after %d pages (more issuances may exist; query limit protection)", ErrTruncated, maxPages)
		}
		after = next
	}
	return agg.assets(), runErr
}

// ---- strict parsing ----

// issuanceID is Cert Spotter's opaque issuance id: documented as a string,
// tolerated as a JSON number.
type issuanceID string

func (i *issuanceID) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*i = issuanceID(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return errors.New("id must be a string or number")
	}
	*i = issuanceID(n.String())
	return nil
}

type issuance struct {
	ID        issuanceID `json:"id"`
	TBSSHA256 string     `json:"tbs_sha256"`
	DNSNames  []string   `json:"dns_names"`
	NotBefore string     `json:"not_before"`
	NotAfter  string     `json:"not_after"`
	Revoked   *bool      `json:"revoked"`
}

// parsePage strictly decodes one /v1/issuances response: a JSON array of
// issuance objects, with no trailing data. An empty array ("[]") ends paging.
func parsePage(body []byte) ([]issuance, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	var out []issuance
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode response: trailing data after JSON value")
	}
	return out, nil
}

// ---- aggregation and scope filtering ----

type aggregator struct {
	c      *Collector
	domain string
	byName map[string]*model.Asset
}

func newAggregator(c *Collector, domain string) *aggregator {
	return &aggregator{c: c, domain: domain, byName: map[string]*model.Asset{}}
}

// add merges issuances: every dns_name must pass collectors.NormalizeHost
// (plain hostname, at or below the target, allowlisted, not denylisted).
// FirstSeen/LastSeen are the earliest/latest not_before (issuance) dates; the
// expiry date is not reported. Revoked certificates still count: the name
// existed publicly.
func (a *aggregator) add(issuances []issuance) {
	for _, is := range issuances {
		ts, _ := time.Parse(time.RFC3339, is.NotBefore)
		ts = ts.UTC() // zero value stays zero when unparseable
		for _, raw := range is.DNSNames {
			name, ok := collectors.NormalizeHost(strings.TrimPrefix(strings.TrimSpace(raw), "*."), a.domain, a.c.policy)
			if !ok {
				continue
			}
			as := a.byName[name]
			if as == nil {
				as = &model.Asset{Domain: a.domain, Subdomain: name, Source: SourceName, FirstSeen: ts, LastSeen: ts}
				a.byName[name] = as
				continue
			}
			if !ts.IsZero() && (as.FirstSeen.IsZero() || ts.Before(as.FirstSeen)) {
				as.FirstSeen = ts
			}
			if ts.After(as.LastSeen) {
				as.LastSeen = ts
			}
		}
	}
}

func (a *aggregator) assets() []model.Asset {
	now := a.c.now().UTC()
	out := make([]model.Asset, 0, len(a.byName))
	for _, as := range a.byName {
		v := *as
		if v.FirstSeen.IsZero() { // no parseable issuance date: fall back to query time
			v.FirstSeen = now
		}
		if v.LastSeen.IsZero() || v.LastSeen.Before(v.FirstSeen) {
			v.LastSeen = v.FirstSeen
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subdomain < out[j].Subdomain })
	return out
}

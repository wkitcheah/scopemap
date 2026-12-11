// Package doh is a passive collector that asks a public DNS-over-HTTPS JSON
// resolver (application/dns-json) for NS, MX, CNAME and TXT records of the
// validated target. scopemap only ever connects to the configured DoH
// endpoint over HTTPS; it never resolves or contacts names found in answers.
//
// Note: the public resolver itself performs recursive resolution and may
// query the target's authoritative nameservers. That traffic originates from
// the resolver operator, not from scopemap.
package doh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wkitcheah/scopemap/internal/collectors"
	"github.com/wkitcheah/scopemap/internal/model"
	"github.com/wkitcheah/scopemap/internal/scope"
)

const (
	// SourceName is recorded in model.Asset.Source.
	SourceName = "doh"
	// DefaultEndpoint is a public JSON DoH resolver.
	DefaultEndpoint = "https://cloudflare-dns.com/dns-query"
	// DefaultMinInterval is used when Options.MinInterval is unset.
	DefaultMinInterval = time.Second

	acceptType   = "application/dns-json"
	maxBodyBytes = 1 << 20 // DoH answers are small; 1 MiB is generous.
)

// DNS record type numbers handled when parsing answers.
const (
	typeNS    = 2
	typeCNAME = 5
	typeMX    = 15
	typeTXT   = 16
)

// queryTypes are the record types requested for the target.
var queryTypes = []string{"NS", "MX", "CNAME", "TXT"}

var _ collectors.Collector = (*Collector)(nil)

// Options configures the collector. The zero value uses safe defaults.
type Options struct {
	// Endpoint is the JSON DoH URL; it must be https. Empty means DefaultEndpoint.
	Endpoint string
	// MinInterval is the minimum spacing between requests; <=0 means DefaultMinInterval.
	MinInterval time.Duration
}

// Collector queries a DoH JSON endpoint.
type Collector struct {
	policy   scope.Policy
	client   *collectors.Client
	endpoint string
	now      func() time.Time
}

// New returns a collector using the default public endpoint and rate spacing.
func New(policy scope.Policy) *Collector {
	c, err := NewWithOptions(policy, Options{})
	if err != nil { // unreachable: defaults are valid
		panic(err)
	}
	return c
}

// NewWithOptions validates opts and returns a collector.
func NewWithOptions(policy scope.Policy, opts Options) (*Collector, error) {
	ep := opts.Endpoint
	if ep == "" {
		ep = DefaultEndpoint
	}
	if err := validateEndpoint(ep); err != nil {
		return nil, err
	}
	interval := opts.MinInterval
	if interval <= 0 {
		interval = DefaultMinInterval
	}
	cl := collectors.NewClient(interval, collectors.MaxTimeout, nil)
	cl.MaxBody = maxBodyBytes
	return &Collector{policy: policy, client: cl, endpoint: ep, now: time.Now}, nil
}

func validateEndpoint(ep string) error {
	u, err := url.Parse(ep)
	switch {
	case err != nil:
		return fmt.Errorf("doh: invalid endpoint: %w", err)
	case u.Scheme != "https":
		return errors.New("doh: endpoint must use https")
	case u.Hostname() == "":
		return errors.New("doh: endpoint has no host")
	case u.User != nil:
		return errors.New("doh: endpoint must not contain credentials")
	case u.RawQuery != "" || u.Fragment != "":
		return errors.New("doh: endpoint must not contain a query or fragment")
	}
	return nil
}

func (c *Collector) Name() string { return SourceName }

// Collect queries NS, MX, CNAME and TXT for the target and returns the
// in-scope hostnames found. If some queries fail, the assets from the
// successful ones are still returned together with a non-nil error.
func (c *Collector) Collect(ctx context.Context, target scope.ValidatedTarget) ([]model.Asset, error) {
	if target.IsZero() {
		return nil, errors.New("doh: zero-value target")
	}
	domain := target.Domain()
	if domain == "" {
		return nil, fmt.Errorf("doh: IP targets are not supported: %w", collectors.ErrUnsupportedTarget)
	}
	seen := map[string]struct{}{}
	var errs []error
	for _, qt := range queryTypes {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		q := url.Values{}
		q.Set("name", domain)
		q.Set("type", qt)
		body, err := c.client.GetAccept(ctx, c.endpoint+"?"+q.Encode(), acceptType)
		if err != nil {
			errs = append(errs, fmt.Errorf("doh %s: %w", qt, err))
			continue
		}
		names, err := c.parse(body, domain)
		if err != nil {
			errs = append(errs, fmt.Errorf("doh %s: %w", qt, err))
			continue
		}
		for _, n := range names {
			seen[n] = struct{}{}
		}
	}
	ts := c.now().UTC()
	assets := make([]model.Asset, 0, len(seen))
	for n := range seen {
		assets = append(assets, model.Asset{Domain: domain, Subdomain: n, Source: SourceName, FirstSeen: ts, LastSeen: ts})
	}
	sort.Slice(assets, func(i, j int) bool { return assets[i].Subdomain < assets[j].Subdomain })
	return assets, errors.Join(errs...)
}

type response struct {
	Status *int `json:"Status"`
	Answer []struct {
		Name string `json:"name"`
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

// parse strictly decodes one DoH JSON response and returns the deduplicated,
// normalized, in-scope names it mentions. A non-zero DNS status (NXDOMAIN,
// SERVFAIL, ...) is not an error: it simply yields no names.
func (c *Collector) parse(body []byte, domain string) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	var r response
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode response: trailing data after JSON value")
	}
	if r.Status == nil {
		return nil, errors.New("response has no Status field")
	}
	if *r.Status < 0 || *r.Status > 0xFFFF {
		return nil, fmt.Errorf("invalid DNS status %d", *r.Status)
	}
	if *r.Status != 0 {
		return nil, nil
	}
	set := map[string]struct{}{}
	add := func(raw string) {
		if n, ok := collectors.NormalizeHost(raw, domain, c.policy); ok {
			set[n] = struct{}{}
		}
	}
	for _, a := range r.Answer {
		add(a.Name) // owner name
		switch a.Type {
		case typeNS, typeCNAME:
			add(a.Data)
		case typeMX:
			// "<preference> <exchange>": preference must be a 16-bit unsigned integer.
			if f := strings.Fields(a.Data); len(f) == 2 && validMXPreference(f[0]) {
				add(f[1])
			}
		case typeTXT:
			for _, h := range spfHosts(a.Data) {
				add(h)
			}
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

func validMXPreference(s string) bool {
	_, err := strconv.ParseUint(s, 10, 16) // rejects signs, empty, non-digits and >65535
	return err == nil
}

// spfHosts extracts candidate hostnames from the include:, redirect=, a: and
// mx: terms of an SPF record. Other TXT records yield nothing. Candidates are
// untrusted and must still pass NormalizeHost.
func spfHosts(txt string) []string {
	txt = strings.ReplaceAll(strings.TrimSpace(txt), `" "`, "") // joined character-strings
	txt = strings.Trim(txt, `"`)
	fields := strings.Fields(txt)
	if len(fields) == 0 || !strings.EqualFold(fields[0], "v=spf1") {
		return nil
	}
	var out []string
	for _, f := range fields[1:] {
		f = strings.ToLower(strings.TrimLeft(f, "+-~?"))
		for _, p := range []string{"include:", "redirect=", "a:", "mx:"} {
			if v, ok := strings.CutPrefix(f, p); ok {
				v, _, _ = strings.Cut(v, "/") // drop CIDR suffix of a:/mx:
				out = append(out, v)
			}
		}
	}
	return out
}

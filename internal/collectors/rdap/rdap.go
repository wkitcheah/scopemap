// Package rdap is a passive collector that reads public RDAP (RFC 9083)
// registration records through an RDAP bootstrap/aggregator service
// (default https://rdap.org). For a domain target it reports the domain and
// its in-scope nameservers; for an IP target it reports the in-scope
// netblock(s) that contain it.
//
// scopemap only connects to the configured RDAP base URL(s). Public RDAP
// bootstrap services answer with redirects to the authoritative registry or
// RIR, so this is the one collector that follows redirects, under strict
// limits (see checkPublicURL). Only registry/organization data is extracted:
// registrar names, never registrant or other personal contact details.
package rdap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/netip"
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
	SourceName = "rdap"
	// DefaultBaseURL is the public RDAP bootstrap service.
	DefaultBaseURL = "https://rdap.org"
	// DefaultMinInterval is used when Options.MinInterval is unset.
	DefaultMinInterval = 2 * time.Second

	acceptType          = "application/rdap+json, application/json"
	maxBodyBytes        = 2 << 20
	maxRedirects        = 3
	maxPrefixesPerRange = 64
)

var _ collectors.Collector = (*Collector)(nil)

// Options configures the collector. The zero value uses safe defaults.
type Options struct {
	// BaseURLs are tried in order until one answers; empty means DefaultBaseURL.
	// Each must be a public https URL without credentials, query or fragment.
	BaseURLs []string
	// MinInterval is the minimum spacing between requests; <=0 means DefaultMinInterval.
	MinInterval time.Duration
}

// Collector queries RDAP.
type Collector struct {
	policy        scope.Policy
	client        *collectors.Client
	bases         []string
	now           func() time.Time
	redirectCheck func(policy scope.Policy, u *url.URL, domain string) error
}

// New returns a collector with the default base URL and rate spacing.
func New(policy scope.Policy) *Collector {
	c, err := NewWithOptions(policy, Options{})
	if err != nil { // unreachable: defaults are valid
		panic(err)
	}
	return c
}

// NewWithOptions validates opts and returns a collector.
func NewWithOptions(policy scope.Policy, opts Options) (*Collector, error) {
	raw := opts.BaseURLs
	if len(raw) == 0 {
		raw = []string{DefaultBaseURL}
	}
	var bases []string
	for _, b := range raw {
		u, err := url.Parse(b)
		if err != nil {
			return nil, fmt.Errorf("rdap: invalid base URL %q: %w", b, err)
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("rdap: base URL %q must not contain a query or fragment", b)
		}
		if err := checkPublicURL(policy, u, ""); err != nil {
			return nil, fmt.Errorf("rdap: base URL %q: %w", b, err)
		}
		bases = append(bases, strings.TrimRight(b, "/"))
	}
	interval := opts.MinInterval
	if interval <= 0 {
		interval = DefaultMinInterval
	}
	cl := collectors.NewClient(interval, collectors.MaxTimeout, nil)
	cl.MaxBody = maxBodyBytes
	return &Collector{policy: policy, client: cl, bases: bases, now: time.Now, redirectCheck: checkPublicURL}, nil
}

func (c *Collector) Name() string { return SourceName }

// Collect looks the target up in RDAP: /domain/<domain> for a domain target,
// /ip/<ip> for an IP target. A 404 (no such record) is an empty result, not
// an error; transient upstream failures are returned as errors.
func (c *Collector) Collect(ctx context.Context, target scope.ValidatedTarget) ([]model.Asset, error) {
	if target.IsZero() {
		return nil, errors.New("rdap: zero-value target")
	}
	domain := target.Domain()
	// Redirects (bootstrap -> registry) are followed only for public https hosts
	// that are not the target or in scope.
	c.client.AllowRedirects(maxRedirects, func(u *url.URL) error { return c.redirectCheck(c.policy, u, domain) })

	if addr, ok := target.Addr(); ok {
		body, found, err := c.fetch(ctx, "/ip/"+addr.String())
		if err != nil || !found {
			return nil, wrap(err)
		}
		a, err := c.parseIP(body, target, addr)
		return a, wrap(err)
	}
	body, found, err := c.fetch(ctx, "/domain/"+url.PathEscape(domain))
	if err != nil || !found {
		return nil, wrap(err)
	}
	a, err := c.parseDomain(body, domain)
	return a, wrap(err)
}

func wrap(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("rdap: %w", err)
}

// fetch tries each base URL in order. found=false with a nil error means 404.
func (c *Collector) fetch(ctx context.Context, path string) (body []byte, found bool, err error) {
	var errs []error
	for _, b := range c.bases {
		body, err := c.client.GetAccept(ctx, b+path, acceptType)
		if err == nil {
			return body, true, nil
		}
		var se *collectors.StatusError
		if errors.As(err, &se) && se.Code == http.StatusNotFound {
			return nil, false, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", b, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, false, errors.Join(errs...)
}

// ---- RFC 9083 structures (only the fields scopemap uses) ----

type event struct {
	Action string `json:"eventAction"`
	Date   string `json:"eventDate"`
}

type entity struct {
	Handle string          `json:"handle"`
	Roles  []string        `json:"roles"`
	VCard  json.RawMessage `json:"vcardArray"`
}

type common struct {
	ObjectClassName string   `json:"objectClassName"`
	Handle          string   `json:"handle"`
	Status          []string `json:"status"`
	Events          []event  `json:"events"`
	Entities        []entity `json:"entities"`
}

type domainResponse struct {
	common
	LDHName     string `json:"ldhName"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
}

type ipResponse struct {
	common
	StartAddress string `json:"startAddress"`
	EndAddress   string `json:"endAddress"`
	CIDRs        []struct {
		V4Prefix string `json:"v4prefix"`
		V6Prefix string `json:"v6prefix"`
		Length   *int   `json:"length"`
	} `json:"cidr0_cidrs"`
	OriginASNs []uint32 `json:"arin_originas0_originautnums"`
}

// decode strictly decodes one JSON value into v: no trailing data, and the
// RDAP objectClassName must be wantClass.
func decode(body []byte, v any, wantClass func() string) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("decode response: trailing data after JSON value")
	}
	if got, want := wantClass(), ""; got != want {
		return fmt.Errorf("unexpected objectClassName %q", got)
	}
	return nil
}

func (c *Collector) parseDomain(body []byte, domain string) ([]model.Asset, error) {
	var r domainResponse
	if err := decode(body, &r, func() string { return classMismatch(r.ObjectClassName, "domain") }); err != nil {
		return nil, err
	}
	first, last := c.eventDates(r.Events)
	registrar := registrarName(r.Entities)
	var out []model.Asset
	seen := map[string]bool{}
	add := func(raw, typ string, meta func(*model.Asset)) {
		name, ok := collectors.NormalizeHost(raw, domain, c.policy)
		if !ok || seen[typ+"|"+name] {
			return
		}
		seen[typ+"|"+name] = true
		a := model.Asset{Domain: domain, Subdomain: name, Source: SourceName, FirstSeen: first, LastSeen: last, Type: typ}
		if meta != nil {
			meta(&a)
		}
		out = append(out, a)
	}
	add(r.LDHName, model.TypeDomain, func(a *model.Asset) {
		a.Handle, a.Registrar, a.Status = r.Handle, registrar, r.Status
	})
	for _, ns := range r.Nameservers {
		add(ns.LDHName, model.TypeNameserver, nil)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Subdomain != out[j].Subdomain {
			return out[i].Subdomain < out[j].Subdomain
		}
		return out[i].Type < out[j].Type
	})
	return out, nil
}

func (c *Collector) parseIP(body []byte, target scope.ValidatedTarget, addr netip.Addr) ([]model.Asset, error) {
	var r ipResponse
	if err := decode(body, &r, func() string { return classMismatch(r.ObjectClassName, "ip network") }); err != nil {
		return nil, err
	}
	first, last := c.eventDates(r.Events)
	var out []model.Asset
	seen := map[netip.Prefix]bool{}
	for _, p := range networkPrefixes(r) {
		// Strict: the block must contain the queried IP and be entirely in scope.
		if seen[p] || !p.Contains(addr) || !c.policy.PrefixInScope(p) {
			continue
		}
		seen[p] = true
		out = append(out, model.Asset{
			Domain: target.String(), Source: SourceName, FirstSeen: first, LastSeen: last,
			Type: model.TypeNetblock, CIDR: p.String(), Handle: r.Handle, ASN: r.OriginASNs, Status: r.Status,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CIDR < out[j].CIDR })
	return out, nil
}

func classMismatch(got, want string) string {
	if got == want {
		return ""
	}
	if got == "" {
		return "(missing)"
	}
	return got
}

// networkPrefixes prefers cidr0_cidrs and falls back to startAddress-endAddress.
func networkPrefixes(r ipResponse) []netip.Prefix {
	var out []netip.Prefix
	for _, c := range r.CIDRs {
		if c.Length == nil {
			continue
		}
		raw := c.V4Prefix
		if raw == "" {
			raw = c.V6Prefix
		}
		p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", raw, *c.Length))
		if err != nil || p != p.Masked() || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			continue
		}
		if (c.V4Prefix != "") == (c.V6Prefix != "") || (c.V4Prefix != "") != p.Addr().Is4() {
			continue // exactly one of v4prefix/v6prefix, matching its family
		}
		out = append(out, p)
	}
	if len(out) > 0 {
		return out
	}
	s, err1 := netip.ParseAddr(r.StartAddress)
	e, err2 := netip.ParseAddr(r.EndAddress)
	if err1 != nil || err2 != nil || s.Zone() != "" || e.Zone() != "" || s.Is4In6() || e.Is4In6() {
		return nil
	}
	ps, _ := rangeToPrefixes(s, e, maxPrefixesPerRange)
	return ps
}

// rangeToPrefixes converts an inclusive address range into the minimal list of
// CIDR prefixes. ok is false for invalid ranges or more than max prefixes.
func rangeToPrefixes(start, end netip.Addr, max int) (out []netip.Prefix, ok bool) {
	if !start.IsValid() || !end.IsValid() || start.Is4() != end.Is4() {
		return nil, false
	}
	width := start.BitLen()
	s := new(big.Int).SetBytes(start.AsSlice())
	e := new(big.Int).SetBytes(end.AsSlice())
	if s.Cmp(e) > 0 {
		return nil, false
	}
	one := big.NewInt(1)
	for s.Cmp(e) <= 0 {
		if len(out) >= max {
			return nil, false
		}
		h := 0 // largest block (2^h addresses) that is aligned at s and ends at or before e
		for h < width {
			size := new(big.Int).Lsh(one, uint(h+1))
			if new(big.Int).And(s, new(big.Int).Sub(size, one)).Sign() != 0 {
				break
			}
			if new(big.Int).Add(s, new(big.Int).Sub(size, one)).Cmp(e) > 0 {
				break
			}
			h++
		}
		buf := make([]byte, width/8)
		s.FillBytes(buf)
		a, _ := netip.AddrFromSlice(buf)
		out = append(out, netip.PrefixFrom(a, width-h))
		s.Add(s, new(big.Int).Lsh(one, uint(h)))
	}
	return out, true
}

// eventDates maps the registration event to FirstSeen and the last-changed
// event to LastSeen, falling back to each other and then to the query time.
func (c *Collector) eventDates(events []event) (first, last time.Time) {
	var reg, chg time.Time
	for _, e := range events {
		t, err := time.Parse(time.RFC3339, e.Date)
		if err != nil {
			continue // ignore events with unparseable dates
		}
		t = t.UTC()
		switch strings.ToLower(strings.TrimSpace(e.Action)) {
		case "registration":
			if reg.IsZero() || t.Before(reg) {
				reg = t
			}
		case "last changed":
			if t.After(chg) {
				chg = t
			}
		}
	}
	now := c.now().UTC()
	first, last = reg, chg
	if first.IsZero() {
		first = chg
	}
	if last.IsZero() {
		last = reg
	}
	if first.IsZero() {
		first, last = now, now
	}
	if last.Before(first) {
		last = first
	}
	return first, last
}

// registrarName returns the registrar organization's name from the entity
// with the "registrar" role (vCard "fn", else its handle). Other entities
// (registrants, contacts) are deliberately ignored.
func registrarName(entities []entity) string {
	for _, e := range entities {
		isRegistrar := false
		for _, r := range e.Roles {
			if strings.EqualFold(r, "registrar") {
				isRegistrar = true
			}
		}
		if !isRegistrar {
			continue
		}
		if fn := vcardFN(e.VCard); fn != "" {
			return fn
		}
		return e.Handle
	}
	return ""
}

// vcardFN leniently extracts the "fn" property from a jCard (RFC 7095).
func vcardFN(raw json.RawMessage) string {
	var card []json.RawMessage
	if json.Unmarshal(raw, &card) != nil || len(card) < 2 {
		return ""
	}
	var props [][]json.RawMessage
	if json.Unmarshal(card[1], &props) != nil {
		return ""
	}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var name, val string
		if json.Unmarshal(p[0], &name) == nil && name == "fn" && json.Unmarshal(p[3], &val) == nil {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

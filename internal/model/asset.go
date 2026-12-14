// Package model holds scopemap's normalized data types.
package model

import (
	"sort"
	"strings"
	"time"
)

// Asset types. An empty Type means a plain observed hostname (ctlogs, doh).
const (
	TypeHost       = "host"
	TypeDomain     = "domain"
	TypeNameserver = "nameserver"
	TypeNetblock   = "netblock"
)

// Asset is one passively observed asset belonging to a validated target.
// The five original JSON fields keep their names; everything after LastSeen is
// optional metadata that is omitted from JSON when empty, so hostname-only
// collectors (ctlogs, doh) emit exactly the same JSON as before.
type Asset struct {
	Domain    string    `json:"domain"`              // the validated target (domain or IP) the asset was discovered under
	Subdomain string    `json:"subdomain,omitempty"` // fully-qualified observed name; empty for netblocks
	Source    string    `json:"source"`              // passive provider, e.g. "crt.sh"
	FirstSeen time.Time `json:"first_seen"`          // earliest record timestamp (UTC)
	LastSeen  time.Time `json:"last_seen"`           // latest record timestamp (UTC)

	Type      string   `json:"type,omitempty"`      // see Type* constants
	CIDR      string   `json:"cidr,omitempty"`      // netblock prefix, e.g. "203.0.113.0/24"
	ASN       []uint32 `json:"asn,omitempty"`       // origin AS numbers, when the registry provides them
	Handle    string   `json:"handle,omitempty"`    // registry object handle
	Registrar string   `json:"registrar,omitempty"` // registrar name (organization, never a person's contact data)
	Status    []string `json:"status,omitempty"`    // registry status values
}

// Name is the asset's display identity: its hostname, or its CIDR for a netblock.
func (a Asset) Name() string {
	if a.Subdomain != "" {
		return a.Subdomain
	}
	return a.CIDR
}

// TypeLabel is Type with the empty default made explicit.
func (a Asset) TypeLabel() string {
	if a.Type == "" {
		return TypeHost
	}
	return a.Type
}

// Dedupe merges assets that describe the same thing (same Name and TypeLabel)
// into one record, so a name reported by several sources appears once.
//
//   - Source becomes the sorted, comma-separated list of distinct sources.
//   - FirstSeen is the earliest and LastSeen the latest non-zero timestamp
//     (zero when no record had one).
//   - ASN and Status are the sorted union of the inputs; the other optional
//     fields keep the first non-empty value seen.
//
// Order of first appearance is preserved. The input slice is not modified.
func Dedupe(in []Asset) []Asset {
	type acc struct {
		a       Asset
		sources map[string]struct{}
		asn     map[uint32]struct{}
		status  map[string]struct{}
	}
	var order []string
	groups := map[string]*acc{}
	for _, a := range in {
		k := a.Name() + "\x00" + a.TypeLabel()
		g, ok := groups[k]
		if !ok {
			g = &acc{a: a, sources: map[string]struct{}{}, asn: map[uint32]struct{}{}, status: map[string]struct{}{}}
			g.a.ASN, g.a.Status = nil, nil
			g.a.FirstSeen, g.a.LastSeen = time.Time{}, time.Time{}
			groups[k] = g
			order = append(order, k)
		}
		g.sources[a.Source] = struct{}{}
		if !a.FirstSeen.IsZero() && (g.a.FirstSeen.IsZero() || a.FirstSeen.Before(g.a.FirstSeen)) {
			g.a.FirstSeen = a.FirstSeen
		}
		if !a.LastSeen.IsZero() && a.LastSeen.After(g.a.LastSeen) {
			g.a.LastSeen = a.LastSeen
		}
		for _, n := range a.ASN {
			g.asn[n] = struct{}{}
		}
		for _, s := range a.Status {
			g.status[s] = struct{}{}
		}
		if g.a.Type == "" {
			g.a.Type = a.Type
		}
		if g.a.CIDR == "" {
			g.a.CIDR = a.CIDR
		}
		if g.a.Handle == "" {
			g.a.Handle = a.Handle
		}
		if g.a.Registrar == "" {
			g.a.Registrar = a.Registrar
		}
	}
	out := make([]Asset, 0, len(order))
	for _, k := range order {
		g := groups[k]
		srcs := make([]string, 0, len(g.sources))
		for s := range g.sources {
			srcs = append(srcs, s)
		}
		sort.Strings(srcs)
		g.a.Source = strings.Join(srcs, ",")
		for n := range g.asn {
			g.a.ASN = append(g.a.ASN, n)
		}
		sort.Slice(g.a.ASN, func(i, j int) bool { return g.a.ASN[i] < g.a.ASN[j] })
		for s := range g.status {
			g.a.Status = append(g.a.Status, s)
		}
		sort.Strings(g.a.Status)
		out = append(out, g.a)
	}
	return out
}

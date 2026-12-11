// Package model holds scopemap's normalized data types.
package model

import "time"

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

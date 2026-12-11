// Package model holds scopemap's normalized data types.
package model

import "time"

// Asset is one passively observed hostname belonging to a target domain.
type Asset struct {
	Domain    string    `json:"domain"`     // the validated target the asset was discovered under
	Subdomain string    `json:"subdomain"`  // fully-qualified observed name (lowercase, no wildcard prefix)
	Source    string    `json:"source"`     // passive provider, e.g. "crt.sh"
	FirstSeen time.Time `json:"first_seen"` // earliest record timestamp (UTC)
	LastSeen  time.Time `json:"last_seen"`  // latest record timestamp (UTC)
}

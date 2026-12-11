// Package collectors defines the passive collector interface and the shared
// upstream HTTP client. Collectors only ever query fixed, hardcoded public
// OSINT API endpoints; they never contact the target or any discovered host.
package collectors

import (
	"context"
	"errors"

	"github.com/wkitcheah/scopemap/internal/model"
	"github.com/wkitcheah/scopemap/internal/scope"
)

// Collector is a passive source of assets. Implementations MUST accept only a
// scope.ValidatedTarget (never a raw string) and MUST NOT make any connection
// to the target or to hosts/IPs found in the data they retrieve.
type Collector interface {
	// Name is the provider identifier recorded in model.Asset.Source.
	Name() string
	Collect(ctx context.Context, target scope.ValidatedTarget) ([]model.Asset, error)
}

// ErrUnsupportedTarget is wrapped by a collector's error when it cannot handle
// the target's kind (e.g. an IP target for a domain-only source). The CLI
// treats it as "skipped", not as a failure.
var ErrUnsupportedTarget = errors.New("unsupported target type")

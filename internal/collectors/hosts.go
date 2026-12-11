package collectors

import (
	"strings"

	"github.com/wkitcheah/scopemap/internal/scope"
)

// NormalizeHost cleans a hostname observed in upstream data (lowercase, one
// trailing dot removed) and reports whether it may be emitted: it must be a
// plain LDH hostname (no wildcards, emails, URLs, ports), equal to or below
// domain, and in scope per policy (allowlisted, not denylisted).
func NormalizeHost(n, domain string, policy scope.Policy) (string, bool) {
	n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
	if n == "" {
		return "", false
	}
	for i := 0; i < len(n); i++ {
		ch := n[i]
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '.') {
			return "", false
		}
	}
	if n != domain && !strings.HasSuffix(n, "."+domain) {
		return "", false
	}
	if !policy.InScope(n) {
		return "", false
	}
	return n, true
}

package rdap

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/wkitcheah/scopemap/internal/scope"
)

// blockedTLDs are final labels that never name a public registry host.
var blockedTLDs = map[string]bool{
	"localhost": true, "local": true, "localdomain": true, "internal": true, "lan": true,
	"home": true, "corp": true, "intranet": true, "private": true, "test": true,
	"invalid": true, "example": true, "onion": true, "arpa": true,
}

// checkPublicURL vets a URL scopemap is about to talk to (a configured base
// URL, or a redirect target). It requires https on port 443, no credentials,
// and a public-looking DNS hostname: no IP literals, no single-label or
// internal-style names (localhost, *.internal, *.local, ...), and no TLD that
// is not alphabetic-first (which also rejects numeric/hex IP spellings).
// It also refuses any host that is in scope or at/under the target domain,
// because connecting to those would contact the target itself.
//
// Limitation: this is hostname-level validation only. scopemap never resolves
// DNS itself, so it cannot detect a public-looking name that resolves to a
// private address (DNS rebinding); the registry response is only ever parsed
// as strictly-typed JSON and never reflected or fetched further.
func checkPublicURL(policy scope.Policy, u *url.URL, domain string) error {
	if u == nil {
		return errors.New("nil URL")
	}
	if u.Scheme != "https" {
		return fmt.Errorf("scheme %q is not https", u.Scheme)
	}
	if u.User != nil {
		return errors.New("credentials in URL")
	}
	if p := u.Port(); p != "" && p != "443" {
		return fmt.Errorf("port %s is not 443", p)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return errors.New("empty host")
	}
	if _, err := netip.ParseAddr(host); err == nil || strings.ContainsAny(host, ":[]%") {
		return errors.New("IP-literal hosts are not allowed")
	}
	if len(host) > 253 {
		return errors.New("host too long")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return errors.New("single-label host")
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return errors.New("malformed host label")
		}
		for i := 0; i < len(l); i++ {
			ch := l[i]
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return errors.New("host has non-LDH characters")
			}
		}
	}
	tld := labels[len(labels)-1]
	if tld[0] < 'a' || tld[0] > 'z' {
		return errors.New("host TLD is not alphabetic (possible IP spelling)")
	}
	if blockedTLDs[tld] {
		return fmt.Errorf("non-public TLD %q", tld)
	}
	if policy.InScope(host) {
		return errors.New("host is in scope; scopemap never contacts in-scope hosts")
	}
	if domain != "" && (host == domain || strings.HasSuffix(host, "."+domain)) {
		return errors.New("host is the target domain or below it")
	}
	return nil
}

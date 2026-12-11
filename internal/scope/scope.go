// Package scope is scopemap's scope guardrail. A ValidatedTarget can only be
// obtained from NewValidatedTarget, which canonicalizes the raw input and
// checks it against an explicit allowlist and denylist (denylist wins).
// Collectors accept only ValidatedTarget, never a raw string.
package scope

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// ErrPolicy is wrapped by every policy loading/validation failure (fail closed).
var ErrPolicy = errors.New("invalid scope policy")

// ErrOutOfScope is returned when a target is not allowed by the policy.
var ErrOutOfScope = errors.New("target out of scope")

// ErrInvalidTarget is returned when a raw target cannot be canonicalized.
var ErrInvalidTarget = errors.New("invalid target")

type ruleKind int

const (
	kindExact    ruleKind = iota // exact domain
	kindWildcard                 // *.domain.tld: strict subdomains only, not the apex
	kindIP                       // single IP
	kindCIDR                     // CIDR block
)

type rule struct {
	kind   ruleKind
	domain string // exact: the domain; wildcard: the suffix without "*."
	prefix netip.Prefix
	raw    string
}

func (r rule) matchesDomain(host string) bool {
	switch r.kind {
	case kindExact:
		return host == r.domain
	case kindWildcard:
		// Require the dot boundary so "evil-allowed.com" never matches "*.allowed.com".
		return strings.HasSuffix(host, "."+r.domain)
	}
	return false
}

func (r rule) matchesAddr(a netip.Addr) bool {
	switch r.kind {
	case kindIP, kindCIDR:
		return r.prefix.Contains(a.Unmap())
	}
	return false
}

// Policy is a compiled scope policy. The zero value has no rules and rejects
// everything. Obtain one with LoadPolicy or ParsePolicy.
type Policy struct {
	allow []rule
	deny  []rule
}

type policyFile struct {
	Allowlist []string `json:"allowlist"`
	Denylist  []string `json:"denylist"`
}

// LoadPolicy reads and validates a policy file. A missing, unreadable, empty
// or malformed file is an error.
func LoadPolicy(path string) (Policy, error) {
	if strings.TrimSpace(path) == "" {
		return Policy{}, fmt.Errorf("%w: no policy path given", ErrPolicy)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	return ParsePolicy(data)
}

// ParsePolicy validates and compiles policy JSON:
//
//	{"allowlist": ["example.com", "*.example.com", "203.0.113.0/24"],
//	 "denylist":  ["admin.example.com", "*.internal.example.com"]}
func ParsePolicy(data []byte) (Policy, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return Policy{}, fmt.Errorf("%w: policy is empty", ErrPolicy)
	}
	var pf policyFile
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pf); err != nil {
		return Policy{}, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	if dec.More() {
		return Policy{}, fmt.Errorf("%w: trailing data after JSON object", ErrPolicy)
	}
	if len(pf.Allowlist) == 0 {
		return Policy{}, fmt.Errorf("%w: allowlist is empty", ErrPolicy)
	}
	var p Policy
	var err error
	if p.allow, err = compileRules(pf.Allowlist, "allowlist"); err != nil {
		return Policy{}, err
	}
	if p.deny, err = compileRules(pf.Denylist, "denylist"); err != nil {
		return Policy{}, err
	}
	return p, nil
}

func compileRules(entries []string, list string) ([]rule, error) {
	out := make([]rule, 0, len(entries))
	for _, e := range entries {
		r, err := compileRule(e)
		if err == nil && list == "allowlist" && r.prefix.IsValid() && r.prefix.Bits() == 0 {
			// A /0 allow rule puts an entire address family in scope; never intended.
			err = errors.New("allowlist prefix /0 would match every address")
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %s entry %q: %v", ErrPolicy, list, e, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func compileRule(entry string) (rule, error) {
	s := strings.ToLower(strings.TrimSpace(entry))
	if s == "" {
		return rule{}, errors.New("empty entry")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return rule{}, fmt.Errorf("bad CIDR: %v", err)
		}
		if p.Addr().Is4In6() && p.Bits() < 96 {
			// Targets are unmapped to IPv4 before matching, so this could never match.
			return rule{}, errors.New("IPv4-mapped IPv6 prefix must be /96 or longer")
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), unmapBits(p)).Masked()
		return rule{kind: kindCIDR, prefix: p, raw: s}, nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return rule{}, errors.New("zoned IPv6 addresses are not supported")
		}
		a = a.Unmap()
		return rule{kind: kindIP, prefix: netip.PrefixFrom(a, a.BitLen()), raw: s}, nil
	}
	if rest, ok := strings.CutPrefix(s, "*."); ok {
		d, err := canonDomain(rest)
		if err != nil {
			return rule{}, err
		}
		// "*.com" would put an entire TLD in scope; require at least two labels.
		if !strings.Contains(d, ".") {
			return rule{}, errors.New("wildcard must cover a registrable domain, not a bare TLD")
		}
		return rule{kind: kindWildcard, domain: d, raw: s}, nil
	}
	if strings.Contains(s, "*") {
		return rule{}, errors.New("wildcard only allowed as leading \"*.\" label")
	}
	d, err := canonDomain(s)
	if err != nil {
		return rule{}, err
	}
	return rule{kind: kindExact, domain: d, raw: s}, nil
}

// unmapBits adjusts the prefix length of a 4in6 prefix (::ffff:a.b.c.d/N).
func unmapBits(p netip.Prefix) int {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return p.Bits() - 96
	}
	return p.Bits()
}

func (p Policy) loaded() bool { return len(p.allow) > 0 }

func (p Policy) denied(host string, addr netip.Addr, isIP bool) bool {
	for _, r := range p.deny {
		if isIP && r.matchesAddr(addr) || !isIP && r.matchesDomain(host) {
			return true
		}
	}
	return false
}

func (p Policy) allowed(host string, addr netip.Addr, isIP bool) bool {
	for _, r := range p.allow {
		if isIP && r.matchesAddr(addr) || !isIP && r.matchesDomain(host) {
			return true
		}
	}
	return false
}

// InScope reports whether a discovered hostname or IP is allowed by the policy
// (allowlisted and not denylisted). Collectors use it to drop out-of-scope
// results. Unparseable input and unloaded policies yield false.
func (p Policy) InScope(raw string) bool {
	if !p.loaded() {
		return false
	}
	host, addr, isIP, err := canonicalize(raw)
	if err != nil {
		return false
	}
	return !p.denied(host, addr, isIP) && p.allowed(host, addr, isIP)
}

// PrefixInScope reports whether an entire netblock is in scope: some allowlist
// IP/CIDR rule must fully contain it and no denylist IP/CIDR rule may overlap
// it at all. Blocks larger than the allowlisted range, partially denylisted
// blocks, zoned, invalid and short IPv4-mapped prefixes are all out of scope
// (fail closed). Domain rules never apply to prefixes.
func (p Policy) PrefixInScope(pfx netip.Prefix) bool {
	if !p.loaded() || !pfx.IsValid() || pfx.Addr().Zone() != "" {
		return false
	}
	if pfx.Addr().Is4In6() && pfx.Bits() < 96 {
		return false
	}
	pfx = netip.PrefixFrom(pfx.Addr().Unmap(), unmapBits(pfx)).Masked()
	for _, r := range p.deny {
		if (r.kind == kindIP || r.kind == kindCIDR) && r.prefix.Overlaps(pfx) {
			return false
		}
	}
	for _, r := range p.allow {
		if (r.kind == kindIP || r.kind == kindCIDR) && r.prefix.Bits() <= pfx.Bits() && r.prefix.Contains(pfx.Addr()) {
			return true
		}
	}
	return false
}

// ValidatedTarget is a target that has passed the scope policy. Its fields are
// unexported, so the only way to get a non-zero value is NewValidatedTarget.
type ValidatedTarget struct {
	host string
	addr netip.Addr
	isIP bool
}

// NewValidatedTarget canonicalizes raw and checks it against policy.
// It fails closed on an unloaded policy, invalid input, denylist hit, or
// absence from the allowlist.
func NewValidatedTarget(raw string, policy Policy) (ValidatedTarget, error) {
	if !policy.loaded() {
		return ValidatedTarget{}, fmt.Errorf("%w: policy not loaded", ErrPolicy)
	}
	host, addr, isIP, err := canonicalize(raw)
	if err != nil {
		return ValidatedTarget{}, fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	label := host
	if isIP {
		label = addr.String()
	}
	if policy.denied(host, addr, isIP) {
		return ValidatedTarget{}, fmt.Errorf("%w: %q is denylisted", ErrOutOfScope, label)
	}
	if !policy.allowed(host, addr, isIP) {
		return ValidatedTarget{}, fmt.Errorf("%w: %q is not in the allowlist", ErrOutOfScope, label)
	}
	return ValidatedTarget{host: host, addr: addr, isIP: isIP}, nil
}

// String returns the canonical target (domain in ASCII/punycode form, or IP).
func (t ValidatedTarget) String() string {
	if t.isIP {
		return t.addr.String()
	}
	return t.host
}

// Domain returns the canonical domain, or "" for an IP or zero-value target.
func (t ValidatedTarget) Domain() string { return t.host }

// Addr returns the IP address for an IP target.
func (t ValidatedTarget) Addr() (netip.Addr, bool) { return t.addr, t.isIP }

// IsZero reports whether t is the zero value (not produced by the constructor).
func (t ValidatedTarget) IsZero() bool { return t.host == "" && !t.isIP }

package scope

import (
	"errors"
	"net/netip"
	"strings"
)

// canonicalize turns raw user/upstream input into a canonical lowercase ASCII
// domain or an IP address. It strips scheme, userinfo, path, query, fragment,
// port and one trailing dot. Non-ASCII (Unicode IDN) input is rejected: callers
// must supply the punycode (xn--) form, which avoids homograph/normalization
// ambiguities without a third-party IDNA dependency.
func canonicalize(raw string) (host string, addr netip.Addr, isIP bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", addr, false, errors.New("empty target")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			return "", addr, false, errors.New("non-ASCII input; supply IDN names in punycode (xn--) form")
		}
		if c <= 0x20 || c == 0x7f || c == '\\' {
			return "", addr, false, errors.New("illegal character in target")
		}
	}
	s = strings.ToLower(s)

	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}

	// Bracketed IPv6, optionally with port.
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 {
			return "", addr, false, errors.New("unterminated IPv6 bracket")
		}
		rest := s[end+1:]
		if rest != "" && !validPort(strings.TrimPrefix(rest, ":")) || rest != "" && rest[0] != ':' {
			return "", addr, false, errors.New("invalid port")
		}
		a, perr := netip.ParseAddr(s[1:end])
		if perr != nil || a.Zone() != "" {
			return "", addr, false, errors.New("invalid IPv6 address")
		}
		return "", a.Unmap(), true, nil
	}

	// Bare IPv6 (multiple colons) vs host:port.
	if strings.Count(s, ":") > 1 {
		a, perr := netip.ParseAddr(s)
		if perr != nil || a.Zone() != "" {
			return "", addr, false, errors.New("invalid IPv6 address")
		}
		return "", a.Unmap(), true, nil
	}
	if i := strings.Index(s, ":"); i >= 0 {
		if !validPort(s[i+1:]) {
			return "", addr, false, errors.New("invalid port")
		}
		s = s[:i]
	}

	s = strings.TrimSuffix(s, ".")

	if a, perr := netip.ParseAddr(s); perr == nil {
		return "", a.Unmap(), true, nil
	}
	d, derr := canonDomain(s)
	if derr != nil {
		return "", addr, false, derr
	}
	return d, addr, false, nil
}

func validPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n > 0 && n <= 65535
}

// canonDomain validates an already-lowercased ASCII hostname (LDH labels).
func canonDomain(s string) (string, error) {
	if s == "" {
		return "", errors.New("empty domain")
	}
	if len(s) > 253 {
		return "", errors.New("domain too long")
	}
	labels := strings.Split(s, ".")
	// An all-numeric final label is never a valid TLD and would make names like
	// "3405803781" or "010.0.0.1" ambiguous with non-canonical IP spellings.
	if last := labels[len(labels)-1]; strings.Trim(last, "0123456789") == "" {
		return "", errors.New("final label must not be all-numeric")
	}
	for _, l := range labels {
		if l == "" {
			return "", errors.New("empty label in domain")
		}
		if len(l) > 63 {
			return "", errors.New("label too long")
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return "", errors.New("label starts or ends with hyphen")
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("invalid character in domain")
			}
		}
		// Reserved "ab--" prefix is only valid as punycode "xn--" with a payload.
		if len(l) >= 4 && l[2] == '-' && l[3] == '-' && (!strings.HasPrefix(l, "xn--") || len(l) == 4) {
			return "", errors.New("invalid punycode label")
		}
	}
	return s, nil
}

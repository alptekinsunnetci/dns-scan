// Package domain validates and normalises domain names.
package domain

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/alptekinsunnetci/dns-scan/internal/core/errs"
)

var profile = idna.New(idna.MapForLookup(), idna.Transitional(false), idna.StrictDomainName(false))

// Normalize turns user input into a lower-case ASCII name without a trailing
// dot. It accepts pasted URLs and internationalised names.
func Normalize(in string) (string, error) {
	s := strings.TrimSpace(in)
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return "", fmt.Errorf("%w: %q", errs.ErrInvalidDomain, in)
		}
		s = u.Hostname()
	}
	s = strings.TrimSuffix(s, "/")
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", fmt.Errorf("%w: empty", errs.ErrInvalidDomain)
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", fmt.Errorf("%w: %q is an IP address", errs.ErrInvalidDomain, in)
	}
	a, err := profile.ToASCII(s)
	if err != nil {
		return "", fmt.Errorf("%w: %q", errs.ErrInvalidDomain, in)
	}
	if len(a) > 253 {
		return "", fmt.Errorf("%w: %q is longer than 253 characters", errs.ErrInvalidDomain, in)
	}
	for _, label := range strings.Split(a, ".") {
		if !validLabel(label) {
			return "", fmt.Errorf("%w: %q", errs.ErrInvalidDomain, in)
		}
	}
	return a, nil
}

// NormalizeTarget is Normalize for scan targets, which need at least two labels.
func NormalizeTarget(in string) (string, error) {
	d, err := Normalize(in)
	if err != nil {
		return "", err
	}
	if !strings.Contains(d, ".") {
		return "", fmt.Errorf("%w: %q is a single label", errs.ErrInvalidDomain, in)
	}
	return d, nil
}

func validLabel(l string) bool {
	if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
		return false
	}
	for _, c := range l {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// ValidLabel reports whether s is usable as a single hostname label.
func ValidLabel(s string) bool { return validLabel(s) }

// Clean lower-cases a name received from DNS and drops the trailing dot.
func Clean(name string) string {
	if name == "." {
		return name
	}
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// InScope reports whether name equals base or lies below it.
func InScope(name, base string) bool {
	return name == base || strings.HasSuffix(name, "."+base)
}

// Organizational returns the registrable domain (eTLD+1), or the name itself
// if it is a public suffix.
func Organizational(name string) string {
	d, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return name
	}
	return d
}

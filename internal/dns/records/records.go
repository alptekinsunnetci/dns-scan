// Package records normalises DNS resource records.
package records

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
)

// Supported lists the record types DNS-SCAN queries, in display order.
var Supported = []string{
	"A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA",
	"SRV", "PTR", "HTTPS", "SVCB", "TLSA", "DS", "DNSKEY",
}

// Default is the set queried for a domain when none is given. SRV, PTR, TLSA
// and SVCB only make sense at specific names, so they are opt-in.
var Default = []string{"A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA", "HTTPS", "DS", "DNSKEY"}

// ParseType converts a type name to its numeric value.
func ParseType(s string) (uint16, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if !slices.Contains(Supported, s) {
		return 0, fmt.Errorf("unsupported record type %q (supported: %s)", s, strings.Join(Supported, ", "))
	}
	return dns.StringToType[s], nil
}

// Value returns the record data in canonical presentation form. TXT strings
// are joined, and names have no trailing dot.
func Value(rr dns.RR) string {
	switch r := rr.(type) {
	case *dns.A:
		return r.A.String()
	case *dns.AAAA:
		return r.AAAA.String()
	case *dns.CNAME:
		return domain.Clean(r.Target)
	case *dns.NS:
		return domain.Clean(r.Ns)
	case *dns.PTR:
		return domain.Clean(r.Ptr)
	case *dns.MX:
		return fmt.Sprintf("%d %s", r.Preference, domain.Clean(r.Mx))
	case *dns.TXT:
		return TXT(r)
	case *dns.SOA:
		return fmt.Sprintf("%s %s %d %d %d %d %d", domain.Clean(r.Ns), domain.Clean(r.Mbox),
			r.Serial, r.Refresh, r.Retry, r.Expire, r.Minttl)
	case *dns.SRV:
		return fmt.Sprintf("%d %d %d %s", r.Priority, r.Weight, r.Port, domain.Clean(r.Target))
	case *dns.CAA:
		return fmt.Sprintf("%d %s %s", r.Flag, r.Tag, strconv.Quote(r.Value))
	}
	return strings.TrimSpace(strings.TrimPrefix(rr.String(), rr.Header().String()))
}

// TXT joins the strings of a TXT record and undoes the library's escaping.
// Bytes that are not printable stay escaped.
func TXT(r *dns.TXT) string {
	s := strings.Join(r.Txt, "")
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		if i+3 < len(s) && isDigit(s[i+1]) {
			b.WriteString(s[i : i+4])
			i += 3
			continue
		}
		i++
		b.WriteByte(s[i])
	}
	return b.String()
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// Signatures returns the RRSIGs in rrs that cover qtype.
func Signatures(rrs []dns.RR, qtype uint16) []*dns.RRSIG {
	var out []*dns.RRSIG
	for _, rr := range rrs {
		if s, ok := rr.(*dns.RRSIG); ok && s.TypeCovered == qtype {
			out = append(out, s)
		}
	}
	return out
}

// Package lookup offers typed helpers on top of a Querier. Every helper returns
// an error when the question was not answered, so that callers never mistake a
// failed query for a missing record.
package lookup

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
	"github.com/alptekinsunnetci/dns-scan/internal/core/interfaces"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/records"
)

// Answer returns the answer section for a question and its response code.
func Answer(ctx context.Context, q interfaces.Querier, name string, qtype uint16) ([]dns.RR, int, error) {
	resp, err := q.Exchange(ctx, interfaces.Query{Name: name, Type: qtype})
	if err != nil {
		return nil, 0, err
	}
	if rc := resp.Msg.Rcode; rc != dns.RcodeSuccess && rc != dns.RcodeNameError {
		return nil, rc, fmt.Errorf("query %s %s: server returned %s", domain.Clean(name), dns.TypeToString[qtype], dns.RcodeToString[rc])
	}
	return resp.Msg.Answer, resp.Msg.Rcode, nil
}

// TXT returns the TXT records of a name.
func TXT(ctx context.Context, q interfaces.Querier, name string) ([]string, error) {
	ans, _, err := Answer(ctx, q, name, dns.TypeTXT)
	var out []string
	for _, rr := range ans {
		if t, ok := rr.(*dns.TXT); ok {
			out = append(out, records.TXT(t))
		}
	}
	return out, err
}

// MX is a mail exchanger.
type MX struct {
	Host string
	Pref uint16
}

// MXs returns the mail exchangers of a name, by preference.
func MXs(ctx context.Context, q interfaces.Querier, name string) ([]MX, error) {
	ans, _, err := Answer(ctx, q, name, dns.TypeMX)
	var out []MX
	for _, rr := range ans {
		if m, ok := rr.(*dns.MX); ok {
			out = append(out, MX{domain.Clean(m.Mx), m.Preference})
		}
	}
	slices.SortFunc(out, func(a, b MX) int {
		if a.Pref != b.Pref {
			return int(a.Pref) - int(b.Pref)
		}
		return strings.Compare(a.Host, b.Host)
	})
	return out, err
}

// NS returns the nameservers of a zone, sorted.
func NS(ctx context.Context, q interfaces.Querier, zone string) ([]string, error) {
	ans, _, err := Answer(ctx, q, zone, dns.TypeNS)
	return NSHosts(ans, zone), err
}

// NSHosts extracts the nameservers of zone from a section.
func NSHosts(rrs []dns.RR, zone string) []string {
	var out []string
	for _, rr := range rrs {
		if n, ok := rr.(*dns.NS); ok && domain.Clean(n.Hdr.Name) == zone {
			out = append(out, domain.Clean(n.Ns))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Host is the address resolution of a hostname.
type Host struct {
	IPv4, IPv6 []string
	CNAMEs     []string // chain targets in order
	Exists     bool     // the name itself exists
	Dangling   bool     // a CNAME leads to a name that does not exist
}

// IPs returns all addresses, IPv4 first.
func (h Host) IPs() []string { return append(slices.Clone(h.IPv4), h.IPv6...) }

// Resolve looks up A and AAAA. When only the AAAA query fails, the IPv4 result
// is still returned.
func Resolve(ctx context.Context, q interfaces.Querier, name string) (Host, error) {
	return ResolveWith(ctx, q, interfaces.Query{Name: name})
}

// ResolveWith is Resolve with query options taken from base.
func ResolveWith(ctx context.Context, q interfaces.Querier, base interfaces.Query) (Host, error) {
	var h Host
	name := domain.Clean(base.Name)
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		base.Type = t
		resp, err := q.Exchange(ctx, base)
		if err == nil && resp.Msg.Rcode != dns.RcodeSuccess && resp.Msg.Rcode != dns.RcodeNameError {
			err = fmt.Errorf("query %s %s: server returned %s", name, dns.TypeToString[t], dns.RcodeToString[resp.Msg.Rcode])
		}
		if err != nil {
			if t == dns.TypeAAAA && len(h.IPv4) > 0 {
				break
			}
			return h, err
		}
		chain := Chain(resp.Msg.Answer, name)
		if len(chain) > len(h.CNAMEs) {
			h.CNAMEs = chain
		}
		for _, rr := range resp.Msg.Answer {
			switch r := rr.(type) {
			case *dns.A:
				h.IPv4 = append(h.IPv4, r.A.String())
			case *dns.AAAA:
				h.IPv6 = append(h.IPv6, r.AAAA.String())
			}
		}
		if resp.Msg.Rcode == dns.RcodeNameError {
			h.Exists = len(h.CNAMEs) > 0
			h.Dangling = h.Exists
			break // NXDOMAIN holds for every type
		}
		h.Exists = true
	}
	slices.Sort(h.IPv4)
	slices.Sort(h.IPv6)
	h.IPv4, h.IPv6 = slices.Compact(h.IPv4), slices.Compact(h.IPv6)
	return h, nil
}

// Chain follows the CNAMEs in an answer starting at name. Record order does
// not matter and loops are cut.
func Chain(ans []dns.RR, name string) []string {
	next := map[string]string{}
	for _, rr := range ans {
		if c, ok := rr.(*dns.CNAME); ok {
			next[domain.Clean(c.Hdr.Name)] = domain.Clean(c.Target)
		}
	}
	var out []string
	seen := map[string]bool{name: true}
	for t, ok := next[name]; ok && !seen[t]; t, ok = next[t] {
		seen[t] = true
		out = append(out, t)
	}
	return out
}

// PTR returns the reverse names of an address.
func PTR(ctx context.Context, q interfaces.Querier, ip string) ([]string, error) {
	rev, err := dns.ReverseAddr(ip)
	if err != nil {
		return nil, err
	}
	ans, _, err := Answer(ctx, q, rev, dns.TypePTR)
	var out []string
	for _, rr := range ans {
		if p, ok := rr.(*dns.PTR); ok {
			out = append(out, domain.Clean(p.Ptr))
		}
	}
	slices.Sort(out)
	return slices.Compact(out), err
}

// Zone returns the zone that contains name, and its SOA.
func Zone(ctx context.Context, q interfaces.Querier, name string) (string, *dns.SOA, error) {
	resp, err := q.Exchange(ctx, interfaces.Query{Name: name, Type: dns.TypeSOA})
	if err != nil {
		return "", nil, err
	}
	for _, sec := range [][]dns.RR{resp.Msg.Answer, resp.Msg.Ns} {
		for _, rr := range sec {
			if s, ok := rr.(*dns.SOA); ok {
				if z := domain.Clean(s.Hdr.Name); z == "." || domain.InScope(domain.Clean(name), z) {
					return z, s, nil
				}
			}
		}
	}
	return "", nil, fmt.Errorf("query %s SOA: no zone found (%s)", name, dns.RcodeToString[resp.Msg.Rcode])
}

// Server formats an address for Query.Server.
func Server(ip string) string { return net.JoinHostPort(ip, strconv.Itoa(Port)) }

// Port is the port of authoritative servers. Tests override it.
var Port = 53

// Special classifies addresses that are not globally routable; it returns ""
// for public addresses.
func Special(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "invalid"
	}
	a = a.Unmap()
	switch {
	case a.IsUnspecified():
		return "unspecified"
	case a.IsLoopback():
		return "loopback"
	case a.IsPrivate():
		return "private"
	case a.IsLinkLocalUnicast():
		return "link-local"
	case a.IsMulticast():
		return "multicast"
	}
	for _, s := range specialNets {
		if s.prefix.Contains(a) {
			return s.name
		}
	}
	return ""
}

var specialNets = []struct {
	prefix netip.Prefix
	name   string
}{
	{netip.MustParsePrefix("100.64.0.0/10"), "shared (CGNAT)"},
	{netip.MustParsePrefix("0.0.0.0/8"), "reserved"},
	{netip.MustParsePrefix("192.0.2.0/24"), "documentation"},
	{netip.MustParsePrefix("198.51.100.0/24"), "documentation"},
	{netip.MustParsePrefix("203.0.113.0/24"), "documentation"},
	{netip.MustParsePrefix("198.18.0.0/15"), "benchmarking"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved"},
	{netip.MustParsePrefix("2001:db8::/32"), "documentation"},
}

// Unvalidated returns a Querier that sets the CD bit on every query, so that a
// zone with broken DNSSEC can still be inspected.
func Unvalidated(q interfaces.Querier) interfaces.Querier { return unvalidated{q} }

type unvalidated struct{ interfaces.Querier }

func (u unvalidated) Exchange(ctx context.Context, q interfaces.Query) (*interfaces.Response, error) {
	q.CheckingDisabled = true
	return u.Querier.Exchange(ctx, q)
}

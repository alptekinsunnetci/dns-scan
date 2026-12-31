// Package intelligence enriches DNS data with routing, registration and
// resolver information.
package intelligence

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/interfaces"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/lookup"
)

// Origin is the routing origin of an address.
type Origin struct {
	ASN       uint32
	ASName    string
	Prefix    string
	Country   string
	Registry  string
	Allocated string
}

// OriginProvider maps an address to its origin AS and announced prefix.
type OriginProvider interface {
	Name() string
	Origin(ctx context.Context, ip netip.Addr) (Origin, error)
}

var errNoOrigin = errors.New("the address is not announced in the global routing table")

// Cymru uses Team Cymru's IP-to-ASN mapping, which is built from BGP feeds and
// published over DNS.
type Cymru struct {
	Q interfaces.Querier

	mu    sync.Mutex
	names map[uint32]string
}

// Name implements OriginProvider.
func (*Cymru) Name() string { return "Team Cymru IP to ASN mapping (DNS)" }

// Origin implements OriginProvider.
func (c *Cymru) Origin(ctx context.Context, ip netip.Addr) (Origin, error) {
	rev, err := dns.ReverseAddr(ip.String())
	if err != nil {
		return Origin{}, err
	}
	name := strings.TrimSuffix(rev, ".in-addr.arpa.") + ".origin.asn.cymru.com"
	if ip.Is6() {
		name = strings.TrimSuffix(rev, ".ip6.arpa.") + ".origin6.asn.cymru.com"
	}
	txt, err := lookup.TXT(ctx, c.Q, name)
	if err != nil {
		return Origin{}, err
	}
	best, bits := Origin{}, -1
	for _, t := range txt {
		o, p, err := parseOrigin(t)
		if err != nil {
			continue
		}
		// Several covering prefixes may be announced; routers use the longest.
		if p.Contains(ip) && p.Bits() > bits {
			best, bits = o, p.Bits()
		}
	}
	if bits < 0 {
		return Origin{}, errNoOrigin
	}
	best.ASName = c.asName(ctx, best.ASN)
	return best, nil
}

// parseOrigin reads "13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11". The first
// field may list several ASNs for multi-origin prefixes.
func parseOrigin(s string) (Origin, netip.Prefix, error) {
	f := fields(s)
	if len(f) < 5 {
		return Origin{}, netip.Prefix{}, fmt.Errorf("unexpected origin record %q", s)
	}
	first, _, _ := strings.Cut(f[0], " ")
	asn, err := strconv.ParseUint(first, 10, 32)
	if err != nil {
		return Origin{}, netip.Prefix{}, err
	}
	p, err := netip.ParsePrefix(f[1])
	if err != nil {
		return Origin{}, netip.Prefix{}, err
	}
	return Origin{ASN: uint32(asn), Prefix: p.String(), Country: f[2], Registry: f[3], Allocated: f[4]}, p, nil
}

func fields(s string) []string {
	f := strings.Split(s, "|")
	for i := range f {
		f[i] = strings.TrimSpace(f[i])
	}
	return f
}

func (c *Cymru) asName(ctx context.Context, asn uint32) string {
	c.mu.Lock()
	n, ok := c.names[asn]
	c.mu.Unlock()
	if ok {
		return n
	}
	txt, err := lookup.TXT(ctx, c.Q, fmt.Sprintf("AS%d.asn.cymru.com", asn))
	if err != nil || len(txt) == 0 {
		return ""
	}
	if f := fields(txt[0]); len(f) >= 5 {
		n = f[4]
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.names == nil {
		c.names = map[uint32]string{}
	}
	c.names[asn] = n
	return n
}

// Enricher adds routing and reverse DNS data to addresses.
type Enricher struct {
	Q       interfaces.Querier
	Origins OriginProvider
}

// IP enriches one address.
func (e *Enricher) IP(ctx context.Context, ip string) models.IPInfo {
	info := models.IPInfo{IP: ip, Hosts: []string{}, PTR: []string{},
		Provenance: models.Provenance{Source: e.Origins.Name(), RetrievedAt: time.Now().UTC()}}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	addr = addr.Unmap()
	if info.Special = lookup.Special(ip); info.Special != "" {
		info.Provenance = models.Provenance{Source: "IANA special-purpose address registries", RetrievedAt: time.Now().UTC(), Note: "built in"}
	} else if o, err := e.Origins.Origin(ctx, addr); err != nil {
		info.Error = err.Error()
	} else {
		info.ASN, info.ASName, info.Prefix = o.ASN, o.ASName, o.Prefix
		info.Country, info.Registry, info.Allocated = o.Country, o.Registry, o.Allocated
	}
	ptr, err := lookup.PTR(ctx, e.Q, ip)
	if err != nil {
		return info
	}
	info.PTR = append(info.PTR, ptr...)
	for _, p := range ptr[:min(5, len(ptr))] {
		h, err := lookup.Resolve(ctx, e.Q, p)
		if err != nil {
			continue
		}
		for _, got := range h.IPs() {
			if a, err := netip.ParseAddr(got); err == nil && a == addr {
				info.ForwardVerified = true
			}
		}
	}
	return info
}

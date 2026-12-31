package intelligence

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
	"github.com/alptekinsunnetci/dns-scan/internal/core/events"
	"github.com/alptekinsunnetci/dns-scan/internal/core/interfaces"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/core/pool"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/engine"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/lookup"
)

// MaxIPs bounds how many addresses are enriched in one scan.
const MaxIPs = 2000

// Options configures an analysis.
type Options struct {
	Origins     OriginProvider // default: Cymru
	RDAP        *RDAP          // nil: skip registration data
	Assets      []models.Asset // discovered hosts to include
	Concurrency int
}

type analysis struct {
	q    interfaces.Querier
	mu   sync.Mutex
	errs []models.ScanError
	// hosts lists the names that led to each address.
	hosts map[string][]string
}

func (a *analysis) fail(target string, err error) {
	if err == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.errs = append(a.errs, models.ScanError{Stage: events.StageIntelligence, Target: target, Message: err.Error()})
}

func (a *analysis) seen(host string, h lookup.Host) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, ip := range h.IPs() {
		if !slices.Contains(a.hosts[ip], host) {
			a.hosts[ip] = append(a.hosts[ip], host)
		}
	}
}

// Analyze collects network intelligence about a domain or an IP address.
func Analyze(ctx context.Context, q interfaces.Querier, target string, o Options, sink events.Sink) (*models.Intelligence, []models.ScanError) {
	start := time.Now()
	if o.Origins == nil {
		o.Origins = &Cymru{Q: q}
	}
	enr := &Enricher{Q: q, Origins: o.Origins}
	res := &models.Intelligence{Target: target, IPs: []models.IPInfo{}, Nameservers: []models.NameserverInfo{},
		Families: []models.FamilyComparison{}, Resolvers: []models.ResolverComparison{}}
	if ip, err := netip.ParseAddr(target); err == nil {
		res.IPs = append(res.IPs, enr.IP(ctx, ip.Unmap().String()))
		res.Duration = models.Millis(time.Since(start))
		return res, nil
	}

	a := &analysis{q: q, hosts: map[string][]string{}}
	web := &lookup.Host{}
	var nsHosts, mxHosts []lookup.Host
	var wg sync.WaitGroup
	wg.Go(func() {
		for _, name := range []string{target, "www." + target} {
			h, err := lookup.Resolve(ctx, q, name)
			if err != nil {
				a.fail(name, err)
				continue
			}
			a.seen(name, h)
			web.IPv4 = append(web.IPv4, h.IPv4...)
			web.IPv6 = append(web.IPv6, h.IPv6...)
		}
	})
	wg.Go(func() { res.Nameservers, nsHosts = a.nameservers(ctx, target) })
	wg.Go(func() {
		mxs, err := lookup.MXs(ctx, q, target)
		a.fail("MX", err)
		for _, m := range mxs {
			if m.Host == "." {
				continue
			}
			h, err := lookup.Resolve(ctx, q, m.Host)
			a.fail(m.Host, err)
			a.seen(m.Host, h)
			mxHosts = append(mxHosts, h)
		}
	})
	wg.Go(func() {
		types := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeNS, dns.TypeMX}
		res.Resolvers = make([]models.ResolverComparison, len(types))
		var cmp sync.WaitGroup
		for i, t := range types {
			cmp.Go(func() { res.Resolvers[i] = Compare(ctx, q, target, t, q.Resolvers()) })
		}
		cmp.Wait()
	})
	if o.RDAP != nil {
		wg.Go(func() {
			reg, err := o.RDAP.Domain(ctx, domain.Organizational(target))
			a.fail("registration", err)
			res.Registration = reg
		})
	}
	wg.Wait()
	for _, as := range o.Assets {
		a.seen(as.Host, lookup.Host{IPv4: as.IPv4, IPv6: as.IPv6})
	}

	ips := make([]string, 0, len(a.hosts))
	for ip := range a.hosts {
		ips = append(ips, ip)
	}
	slices.SortFunc(ips, compareIP)
	if len(ips) > MaxIPs {
		a.fail("addresses", errors.New("too many addresses; only the first 2000 were enriched"))
		ips = ips[:MaxIPs]
	}
	infos := make(map[string]models.IPInfo, len(ips))
	var mu sync.Mutex
	pool.Each(ctx, max(1, min(o.Concurrency, 32)), ips, func(ctx context.Context, ip string) {
		info := enr.IP(ctx, ip)
		if ctx.Err() != nil {
			return
		}
		info.Hosts = a.hosts[ip]
		slices.Sort(info.Hosts)
		mu.Lock()
		infos[ip] = info
		n := len(infos)
		mu.Unlock()
		sink.Emit(events.Event{Kind: events.Progress, Stage: events.StageIntelligence, Domain: target, Done: n, Total: len(ips)})
	})
	for _, ip := range ips {
		if info, ok := infos[ip]; ok {
			res.IPs = append(res.IPs, info)
		}
	}

	for i := range res.Nameservers {
		n := &res.Nameservers[i]
		n.ASNs = asns(infos, append(slices.Clone(n.IPv4), n.IPv6...))
		n.Prefixes = prefixes(infos, append(slices.Clone(n.IPv4), n.IPv6...))
	}
	res.Families = []models.FamilyComparison{
		family("web", infos, []lookup.Host{*web}),
		family("nameservers", infos, nsHosts),
		family("mail", infos, mxHosts),
	}
	slices.SortFunc(a.errs, func(x, y models.ScanError) int { return strings.Compare(x.Target, y.Target) })
	res.Duration = models.Millis(time.Since(start))
	return res, a.errs
}

func compareIP(a, b string) int {
	x, _ := netip.ParseAddr(a)
	y, _ := netip.ParseAddr(b)
	return x.Compare(y)
}

func (a *analysis) nameservers(ctx context.Context, target string) ([]models.NameserverInfo, []lookup.Host) {
	zone, _, err := lookup.Zone(ctx, a.q, target)
	if err != nil {
		a.fail("nameservers", err)
		return []models.NameserverInfo{}, nil
	}
	names, err := lookup.NS(ctx, a.q, zone)
	a.fail("nameservers", err)
	infos := make([]models.NameserverInfo, len(names))
	hosts := make([]lookup.Host, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() {
			n := models.NameserverInfo{Host: name, IPv4: []string{}, IPv6: []string{}, ASNs: []uint32{}, Prefixes: []string{}}
			defer func() { infos[i] = n }()
			h, err := lookup.Resolve(ctx, a.q, name)
			if err != nil {
				n.Error = err.Error()
				return
			}
			hosts[i] = h
			a.seen(name, h)
			n.IPv4, n.IPv6 = append(n.IPv4, h.IPv4...), append(n.IPv6, h.IPv6...)
			err = errors.New("the name has no address")
			for _, ip := range h.IPs() {
				var resp *interfaces.Response
				resp, err = a.q.Exchange(ctx, interfaces.Query{Name: zone, Type: dns.TypeSOA, Server: lookup.Server(ip), NoCache: true})
				if err != nil {
					continue
				}
				n.Latency, n.Authoritative = models.Millis(resp.Duration), resp.Msg.Authoritative
				for _, rr := range resp.Msg.Answer {
					if s, ok := rr.(*dns.SOA); ok {
						n.Serial = s.Serial
					}
				}
				break
			}
			if err != nil {
				n.Error = err.Error()
			}
		})
	}
	wg.Wait()
	return infos, hosts
}

func asns(infos map[string]models.IPInfo, ips []string) []uint32 {
	out := []uint32{}
	for _, ip := range ips {
		if n := infos[ip].ASN; n != 0 && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func prefixes(infos map[string]models.IPInfo, ips []string) []string {
	out := []string{}
	for _, ip := range ips {
		if p := infos[ip].Prefix; p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

func family(role string, infos map[string]models.IPInfo, hosts []lookup.Host) models.FamilyComparison {
	var v4, v6 []string
	for _, h := range hosts {
		v4, v6 = append(v4, h.IPv4...), append(v6, h.IPv6...)
	}
	slices.Sort(v4)
	slices.Sort(v6)
	v4, v6 = slices.Compact(v4), slices.Compact(v6)
	return models.FamilyComparison{Role: role, IPv4: len(v4), IPv6: len(v6), IPv4ASNs: asns(infos, v4), IPv6ASNs: asns(infos, v6)}
}

// Compare asks every resolver the same question, bypassing the cache. A silent
// resolver is itself a result, so it gets one retry rather than the usual number.
func Compare(ctx context.Context, q interfaces.Querier, name string, qtype uint16, rs []models.Resolver) models.ResolverComparison {
	c := models.ResolverComparison{Name: name, Type: dns.TypeToString[qtype], Consistent: true, Answers: make([]models.ResolverAnswer, len(rs))}
	var wg sync.WaitGroup
	for i, r := range rs {
		wg.Go(func() {
			if one := 1; r.Retries == nil || *r.Retries > one {
				r.Retries = &one
			}
			resp, err := q.Exchange(ctx, interfaces.Query{Name: name, Type: qtype, Resolver: &r, NoCache: true})
			set := engine.ToRecordSet(name, qtype, resp, err)
			ans := models.ResolverAnswer{Resolver: r.Name, Status: set.Status, Values: []string{}, Latency: set.Duration, Error: set.Error}
			for _, rec := range set.Records {
				if rec.Type == c.Type {
					ans.Values = append(ans.Values, rec.Value)
				}
			}
			c.Answers[i] = ans
		})
	}
	wg.Wait()
	var ref *models.ResolverAnswer
	for i := range c.Answers {
		a := &c.Answers[i]
		if a.Error != "" {
			continue
		}
		if ref == nil {
			ref = a
		} else if a.Status != ref.Status || !slices.Equal(a.Values, ref.Values) {
			c.Consistent = false
		}
	}
	return c
}

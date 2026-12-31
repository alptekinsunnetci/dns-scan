// Package security audits the DNS configuration of a domain.
package security

import (
	"context"
	"fmt"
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
	"github.com/alptekinsunnetci/dns-scan/internal/dns/lookup"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/records"
	"github.com/alptekinsunnetci/dns-scan/internal/security/dnssec"
	"github.com/alptekinsunnetci/dns-scan/internal/security/email"
	"github.com/alptekinsunnetci/dns-scan/internal/security/rule"
)

// Options configures an audit.
type Options struct {
	DNSSEC    bool
	Selectors []string // DKIM selectors in addition to the default ones
	// AXFR attempts zone transfers. The caller must have confirmed that the
	// user is authorised for the domain.
	AXFR bool

	Anchors []*dns.DS           // DNSSEC trust anchors, default: IANA root
	Fetch   email.PolicyFetcher // MTA-STS download, default: HTTPS
}

type auditor struct {
	q interfaces.Querier
	d string
	o Options

	mu       sync.Mutex
	findings []models.Finding
	errors   []models.ScanError
	dnssec   *models.DNSSECResult
}

func (a *auditor) add(fs ...models.Finding) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.findings = append(a.findings, fs...)
}

func (a *auditor) fail(target string, err error) {
	if err == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.errors = append(a.errors, models.ScanError{Stage: events.StageAudit, Target: target, Message: err.Error()})
}

// Audit runs all checks for d. Checks that could not be completed are returned
// as errors; they never produce a "missing record" finding.
func Audit(ctx context.Context, q interfaces.Querier, d string, o Options, sink events.Sink) (*models.Audit, []models.ScanError) {
	start := time.Now()
	if o.Fetch == nil {
		o.Fetch = email.FetchPolicy
	}
	// DNSSEC is judged by checkDNSSEC alone. The other checks look at what the zone
	// contains, even if validating resolvers would refuse to return it.
	q = lookup.Unvalidated(q)
	a := &auditor{q: q, d: d, o: o}
	simple := func(name string, f func() ([]models.Finding, error)) func() {
		return func() {
			fs, err := f()
			a.add(fs...)
			a.fail(name, err)
		}
	}
	checks := []func(){
		simple("SPF", func() ([]models.Finding, error) { return email.SPF(ctx, q, d) }),
		simple("DMARC", func() ([]models.Finding, error) { return email.DMARC(ctx, q, d) }),
		simple("DKIM", func() ([]models.Finding, error) {
			sel := append(slices.Clone(o.Selectors), email.DefaultSelectors...)
			seen := map[string]bool{}
			sel = slices.DeleteFunc(sel, func(s string) bool { dup := seen[s]; seen[s] = true; return dup })
			return email.DKIM(ctx, q, d, sel)
		}),
		func() { a.mail(ctx) },
		func() { a.caa(ctx) },
		func() { a.nameservers(ctx) },
		func() { a.zone(ctx) },
	}
	if o.DNSSEC {
		checks = append(checks, func() { a.checkDNSSEC(ctx) })
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for _, c := range checks {
		wg.Go(func() {
			c()
			mu.Lock()
			defer mu.Unlock()
			done++
			sink.Emit(events.Event{Kind: events.Progress, Stage: events.StageAudit, Domain: d, Done: done, Total: len(checks)})
		})
	}
	wg.Wait()
	if a.findings == nil {
		a.findings = []models.Finding{}
	}
	rule.Sort(a.findings)
	slices.SortFunc(a.errors, func(x, y models.ScanError) int { return strings.Compare(x.Target, y.Target) })
	return &models.Audit{Domain: d, Findings: a.findings, Counts: rule.Count(a.findings), DNSSEC: a.dnssec,
		Duration: models.Millis(time.Since(start))}, a.errors
}

func (a *auditor) checkDNSSEC(ctx context.Context) {
	v := &dnssec.Validator{Querier: a.q, Anchors: a.o.Anchors}
	r := v.Validate(ctx, a.d, dns.TypeSOA, dns.TypeA, dns.TypeAAAA, dns.TypeMX, dns.TypeTXT)
	if ctx.Err() != nil {
		return
	}
	a.mu.Lock()
	a.dnssec = r
	a.mu.Unlock()

	switch r.Status {
	case models.DNSSECSecure:
		a.add(rule.New("DNSSEC-003", a.d, r.Reason))
	case models.DNSSECBogus:
		a.add(rule.New("DNSSEC-002", a.d, r.Reason))
	case models.DNSSECIndeterminate:
		a.add(rule.New("DNSSEC-008", a.d, r.Reason))
	case models.DNSSECInsecure:
		resp, err := a.q.Exchange(ctx, interfaces.Query{Name: a.d, Type: dns.TypeDNSKEY, CheckingDisabled: true})
		if err != nil {
			a.fail("DNSKEY", err)
			break
		}
		keys := 0
		for _, rr := range resp.Msg.Answer {
			if _, ok := rr.(*dns.DNSKEY); ok {
				keys++
			}
		}
		if keys > 0 {
			a.add(rule.New("DNSSEC-004", a.d, fmt.Sprintf("%d DNSKEY records, no DS record at the parent", keys)))
		} else {
			a.add(rule.New("DNSSEC-001", a.d, r.Reason))
		}
	}

	if r.SignatureExpires != nil {
		if left := time.Until(*r.SignatureExpires); left > 0 && left < 72*time.Hour {
			a.add(rule.New("DNSSEC-006", a.d, "earliest expiry: "+r.SignatureExpires.Format(time.RFC3339)))
		}
	}
	if len(r.Chain) == 0 || r.Status != models.DNSSECSecure {
		return
	}
	last := r.Chain[len(r.Chain)-1]
	if last.Zone == "." || !strings.Contains(last.Zone, ".") {
		return // unsigned below a TLD; the TLD's choices are not the user's
	}
	for _, alg := range last.Algorithms {
		switch alg {
		case "RSAMD5", "DSA", "RSASHA1", "RSASHA1-NSEC3-SHA1", "DSA-NSEC3-SHA1", "ECC-GOST":
			a.add(rule.New("DNSSEC-005", last.Zone, alg))
		}
	}
	resp, err := a.q.Exchange(ctx, interfaces.Query{Name: last.Zone, Type: dns.TypeDS})
	if err != nil {
		a.fail("DS", err)
		return
	}
	var ev []string
	onlySHA1 := true
	for _, rr := range resp.Msg.Answer {
		if ds, ok := rr.(*dns.DS); ok {
			ev = append(ev, records.Value(ds))
			onlySHA1 = onlySHA1 && ds.DigestType == dns.SHA1
		}
	}
	if len(ev) > 0 && onlySHA1 {
		a.add(rule.New("DNSSEC-007", last.Zone, ev...))
	}
}

// mail checks the MX hosts and the policies that depend on them.
func (a *auditor) mail(ctx context.Context) {
	mxs, err := lookup.MXs(ctx, a.q, a.d)
	if err != nil {
		a.fail("MX", err)
		return
	}
	if len(mxs) == 0 {
		a.add(rule.New("MX-001", a.d, "no MX record"))
		return
	}
	if len(mxs) == 1 && mxs[0].Host == "." {
		a.add(rule.New("MX-001", a.d, "null MX record (RFC 7505)"))
		return
	}
	var hosts []string
	for _, m := range mxs {
		if !slices.Contains(hosts, m.Host) {
			hosts = append(hosts, m.Host)
		}
	}
	for _, h := range hosts {
		r, err := lookup.Resolve(ctx, a.q, h)
		if err != nil {
			a.fail("MX "+h, err)
			continue
		}
		if len(r.IPs()) == 0 {
			a.add(rule.New("MX-002", h, "MX of "+a.d+" without an address"))
			continue
		}
		if len(r.CNAMEs) > 0 {
			a.add(rule.New("MX-003", h, h+" → "+strings.Join(r.CNAMEs, " → ")))
		}
		a.internal(h, r)
	}
	fs, err := email.MTASTS(ctx, a.q, a.d, hosts, a.o.Fetch)
	a.add(fs...)
	a.fail("MTA-STS", err)
	fs, err = email.TLSRPT(ctx, a.q, a.d)
	a.add(fs...)
	a.fail("TLS-RPT", err)
}

func (a *auditor) internal(host string, h lookup.Host) {
	var ev []string
	for _, ip := range h.IPs() {
		if s := lookup.Special(ip); s != "" {
			ev = append(ev, ip+" ("+s+")")
		}
	}
	if len(ev) > 0 {
		a.add(rule.New("ZONE-001", host, ev...))
	}
}

// caa finds the CAA set that applies, climbing towards the registrable domain
// as certificate authorities do (RFC 8659).
func (a *auditor) caa(ctx context.Context) {
	stop := domain.Organizational(a.d)
	for name := a.d; ; {
		ans, _, err := lookup.Answer(ctx, a.q, name, dns.TypeCAA)
		if err != nil {
			a.fail("CAA", err)
			return
		}
		var ev, unknown []string
		for _, rr := range ans {
			c, ok := rr.(*dns.CAA)
			if !ok {
				continue
			}
			ev = append(ev, records.Value(c))
			switch strings.ToLower(c.Tag) {
			case "issue", "issuewild", "iodef", "issuemail", "issuevmc", "contactemail", "contactphone":
			default:
				if c.Flag&128 != 0 {
					unknown = append(unknown, records.Value(c))
				}
			}
		}
		if len(ev) > 0 {
			slices.Sort(ev)
			a.add(rule.New("CAA-002", name, ev...))
			if len(unknown) > 0 {
				a.add(rule.New("CAA-003", name, unknown...))
			}
			return
		}
		_, parent, ok := strings.Cut(name, ".")
		if name == stop || !ok {
			a.add(rule.New("CAA-001", a.d))
			return
		}
		name = parent
	}
}

// zone checks the content of the name itself.
func (a *auditor) zone(ctx context.Context) {
	h, err := lookup.Resolve(ctx, a.q, a.d)
	if err != nil {
		a.fail("address records", err)
	} else {
		a.internal(a.d, h)
	}
	r, err := lookup.Resolve(ctx, a.q, "dns-scan-wildcard-probe-7f3a."+a.d)
	if err != nil {
		a.fail("wildcard", err)
	} else if len(r.IPs()) > 0 || len(r.CNAMEs) > 0 {
		a.add(rule.New("ZONE-003", "*."+a.d, append(r.CNAMEs, r.IPs()...)...))
	}
}

// Assets returns findings about discovered hosts.
func Assets(assets []models.Asset) []models.Finding {
	var out []models.Finding
	for _, as := range assets {
		if as.Dangling {
			out = append(out, rule.New("ZONE-002", as.Host, as.Host+" → "+strings.Join(as.CNAMEs, " → ")+" (NXDOMAIN)"))
		}
		var ev []string
		for _, ip := range as.IPs() {
			if s := lookup.Special(ip); s != "" {
				ev = append(ev, ip+" ("+s+")")
			}
		}
		if len(ev) > 0 {
			out = append(out, rule.New("ZONE-001", as.Host, ev...))
		}
	}
	return out
}

type server struct {
	host   string
	h      lookup.Host
	serial uint32
	soa    *dns.SOA
	ok     bool
}

// nameservers checks the servers of the zone that starts at the domain. If the
// domain is not a zone of its own, its servers belong to a wider scope than
// the one requested and are left alone.
func (a *auditor) nameservers(ctx context.Context) {
	zone, _, err := lookup.Zone(ctx, a.q, a.d)
	if err != nil {
		a.fail("SOA", err)
		return
	}
	if zone != a.d {
		return
	}
	names, err := lookup.NS(ctx, a.q, zone)
	if err != nil || len(names) == 0 {
		if err == nil {
			err = fmt.Errorf("no NS records returned for %s", zone)
		}
		a.fail("NS", err)
		return
	}
	if len(names) == 1 {
		a.add(rule.New("NS-001", zone, names[0]))
	}
	a.delegation(ctx, zone, names)

	servers := make([]server, len(names))
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Go(func() { servers[i] = a.server(ctx, zone, n) })
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}

	nets, v6, total := map[string]bool{}, false, 0
	serials := map[uint32]bool{}
	var serialEv []string
	var soa *dns.SOA
	for _, s := range servers {
		for _, ip := range s.h.IPs() {
			total++
			if p := network(ip); p != "" {
				nets[p] = true
			}
		}
		v6 = v6 || len(s.h.IPv6) > 0
		if s.ok {
			serials[s.serial] = true
			serialEv = append(serialEv, fmt.Sprintf("%s: %d", s.host, s.serial))
			soa = s.soa
		}
	}
	if len(names) > 1 && total > 1 && len(nets) == 1 {
		for n := range nets {
			a.add(rule.New("NS-002", zone, n))
		}
	}
	if total > 0 && !v6 {
		a.add(rule.New("NS-007", zone, strings.Join(names, ", ")))
	}
	if len(serials) > 1 {
		a.add(rule.New("NS-005", zone, serialEv...))
	}
	if soa != nil {
		a.soa(zone, soa)
	}
	if a.o.AXFR {
		a.axfr(ctx, zone, servers)
	}
}

func network(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	bits := 24
	if addr.Is6() {
		bits = 48
	}
	p, _ := addr.Prefix(bits)
	return p.String()
}

// authoritative asks each address in turn and returns the first response.
func (a *auditor) authoritative(ctx context.Context, h lookup.Host, q interfaces.Query) (*interfaces.Response, string, error) {
	err := fmt.Errorf("no address")
	for _, ip := range h.IPs() {
		q.Server = lookup.Server(ip)
		var resp *interfaces.Response
		if resp, err = a.q.Exchange(ctx, q); err == nil {
			return resp, ip, nil
		}
	}
	return nil, "", err
}

func (a *auditor) server(ctx context.Context, zone, name string) server {
	s := server{host: name}
	h, err := lookup.Resolve(ctx, a.q, name)
	if err != nil {
		a.fail("NS "+name, err)
		return s
	}
	s.h = h
	if len(h.IPs()) == 0 {
		a.add(rule.New("NS-004", name, "the name has no address"))
		return s
	}
	resp, ip, err := a.authoritative(ctx, h, interfaces.Query{Name: zone, Type: dns.TypeSOA})
	if err != nil {
		if ctx.Err() == nil {
			a.add(rule.New("NS-004", name, err.Error()))
		}
		return s
	}
	for _, rr := range resp.Msg.Answer {
		if soa, ok := rr.(*dns.SOA); ok {
			s.soa, s.serial = soa, soa.Serial
		}
	}
	if !resp.Msg.Authoritative || s.soa == nil {
		a.add(rule.New("NS-003", name, fmt.Sprintf("%s answered %s for %s SOA, authoritative=%t", ip,
			dns.RcodeToString[resp.Msg.Rcode], zone, resp.Msg.Authoritative)))
		return s
	}
	s.ok = true
	if _, err := a.q.Exchange(ctx, interfaces.Query{Name: zone, Type: dns.TypeSOA, Server: lookup.Server(ip), ServerTCP: true}); err != nil && ctx.Err() == nil {
		a.add(rule.New("NS-009", name, ip+": "+err.Error()))
	}
	// Ask for a name the server has no reason to know.
	probe := "www.iana.org"
	if domain.InScope(probe, zone) {
		probe = "www.example.com"
	}
	rec, err := a.q.Exchange(ctx, interfaces.Query{Name: probe, Type: dns.TypeA, Server: lookup.Server(ip), Recurse: true})
	if err == nil && rec.Msg.RecursionAvailable && rec.Msg.Rcode == dns.RcodeSuccess && !rec.Msg.Authoritative &&
		slices.ContainsFunc(rec.Msg.Answer, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeA }) {
		a.add(rule.New("NS-006", name, fmt.Sprintf("%s resolved %s", ip, probe)))
	}
	return s
}

// delegation compares the NS set of the zone with the one at the parent.
func (a *auditor) delegation(ctx context.Context, zone string, names []string) {
	_, up, ok := strings.Cut(zone, ".")
	if !ok {
		return
	}
	parent, _, err := lookup.Zone(ctx, a.q, up)
	if err != nil {
		a.fail("delegation", err)
		return
	}
	pns, err := lookup.NS(ctx, a.q, parent)
	if err != nil {
		a.fail("delegation", err)
		return
	}
	for _, n := range pns[:min(3, len(pns))] {
		h, err := lookup.Resolve(ctx, a.q, n)
		if err != nil {
			continue
		}
		resp, _, err := a.authoritative(ctx, h, interfaces.Query{Name: zone, Type: dns.TypeNS})
		if err != nil {
			continue
		}
		got := lookup.NSHosts(append(slices.Clone(resp.Msg.Answer), resp.Msg.Ns...), zone)
		if len(got) == 0 {
			continue
		}
		if !slices.Equal(got, names) {
			a.add(rule.New("NS-008", zone, "parent: "+strings.Join(got, ", "), "zone: "+strings.Join(names, ", ")))
		}
		return
	}
	if ctx.Err() == nil {
		a.fail("delegation", fmt.Errorf("no nameserver of %s answered", parent))
	}
}

func (a *auditor) soa(zone string, s *dns.SOA) {
	var ev []string
	check := func(name string, v, lo, hi uint32) {
		if v < lo || v > hi {
			ev = append(ev, fmt.Sprintf("%s %d is outside %d-%d seconds", name, v, lo, hi))
		}
	}
	check("refresh", s.Refresh, 1200, 86400)
	check("retry", s.Retry, 120, 14400)
	check("expire", s.Expire, 604800, 4838400)
	check("negative TTL", s.Minttl, 60, 86400)
	if s.Retry >= s.Refresh {
		ev = append(ev, "retry is not lower than refresh")
	}
	if len(ev) > 0 {
		a.add(rule.New("SOA-001", zone, ev...))
	}
}

const axfrLimit = 100_000

func (a *auditor) axfr(ctx context.Context, zone string, servers []server) {
	open, tried := false, 0
	for _, s := range servers {
		if ips := s.h.IPs(); len(ips) > 0 && ctx.Err() == nil {
			tried++
			rrs, err := a.q.Transfer(ctx, zone, lookup.Server(ips[0]), axfrLimit)
			if err != nil || len(rrs) < 2 {
				continue
			}
			open = true
			ev := []string{fmt.Sprintf("%s returned %d records", ips[0], len(rrs))}
			for _, rr := range rrs[1:min(6, len(rrs))] {
				ev = append(ev, domain.Clean(rr.Header().Name)+" "+dns.TypeToString[rr.Header().Rrtype])
			}
			a.add(rule.New("AXFR-001", s.host, ev...))
		}
	}
	if !open && tried > 0 && ctx.Err() == nil {
		a.add(rule.New("AXFR-002", zone, fmt.Sprintf("%d nameservers tested", tried)))
	}
}

package intelligence

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/dnstest"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/engine"
)

func newEngine(t *testing.T, hs ...dnstest.Handler) *engine.Engine {
	t.Helper()
	var rs []models.Resolver
	for _, h := range hs {
		rs = append(rs, dnstest.Start(t, h).Resolver())
	}
	e, err := engine.New(engine.Options{Resolvers: rs, Timeout: 300 * time.Millisecond, CacheSize: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}

func world() *dnstest.World {
	w := dnstest.NewWorld()
	w.Add(&dnstest.Zone{Name: "com"})
	w.Add(&dnstest.Zone{Name: "arpa"},
		"1.1.1.1.in-addr.arpa. 60 IN PTR host.d.com.", "2.1.1.1.in-addr.arpa. 60 IN PTR liar.d.com.")
	w.Add(&dnstest.Zone{Name: "cymru.com"},
		`1.1.1.1.origin.asn.cymru.com. 60 IN TXT "100 | 1.0.0.0/8 | AU | apnic | 2011-08-11"`,
		`1.1.1.1.origin.asn.cymru.com. 60 IN TXT "13335 23456 | 1.1.1.0/24 | AU | apnic | 2011-08-11"`,
		`2.1.1.1.origin.asn.cymru.com. 60 IN TXT "13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"`,
		`AS13335.asn.cymru.com. 60 IN TXT "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"`)
	w.Add(&dnstest.Zone{Name: "d.com"}, "d.com. 60 IN A 1.1.1.1", "d.com. 60 IN A 1.1.1.2", "host.d.com. 60 IN A 1.1.1.1", "liar.d.com. 60 IN A 192.0.2.1",
		"d.com. 60 IN NS ns.d.com.", "ns.d.com. 60 IN A 127.0.0.1", "d.com. 60 IN MX 10 host.d.com.")
	return w
}

func TestEnrichment(t *testing.T) {
	e := newEngine(t, world().Handle)
	in := &Enricher{Q: e, Origins: &Cymru{Q: e}}
	a := in.IP(context.Background(), "1.1.1.1")
	if a.ASN != 13335 || a.Prefix != "1.1.1.0/24" || a.ASName != "CLOUDFLARENET, US" || !a.ForwardVerified || a.Provenance.Source == "" || a.Provenance.RetrievedAt.IsZero() {
		t.Errorf("%+v", a)
	}
	if b := in.IP(context.Background(), "1.1.1.2"); b.ForwardVerified || len(b.PTR) != 1 {
		t.Errorf("unconfirmed reverse name: %+v", b)
	}
	if p := in.IP(context.Background(), "10.1.1.1"); p.Special != "private" || p.ASN != 0 || p.Error != "" {
		t.Errorf("%+v", p)
	}
	if u := in.IP(context.Background(), "9.9.9.9"); u.Error == "" {
		t.Errorf("%+v", u)
	}
	if _, _, err := parseOrigin("garbage"); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := (&Cymru{Q: e}).Origin(context.Background(), netip.MustParseAddr("2001:db8::1")); err == nil {
		t.Error("unknown IPv6 address has an origin")
	}
}

func TestAnalyze(t *testing.T) {
	e := newEngine(t, world().Handle)
	r, _ := Analyze(context.Background(), e, "d.com", Options{Assets: []models.Asset{{Host: "app.d.com", IPv4: []string{"1.1.1.1"}}}}, nil)
	if len(r.IPs) != 3 || !strings.Contains(strings.Join(r.IPs[0].Hosts, " "), "app.d.com") {
		t.Errorf("%+v", r.IPs)
	}
	if f := r.Families; f[0].IPv4 != 2 || f[0].IPv6 != 0 || f[0].IPv4ASNs[0] != 13335 || f[2].IPv4 != 1 {
		t.Errorf("%+v", f)
	}
	if len(r.Nameservers) != 1 || r.Nameservers[0].Host != "ns.d.com" {
		t.Errorf("%+v", r.Nameservers)
	}
	if ip, _ := Analyze(context.Background(), e, "1.1.1.1", Options{}, nil); len(ip.IPs) != 1 || ip.IPs[0].ASN != 13335 {
		t.Errorf("%+v", ip)
	}
}

func TestCompare(t *testing.T) {
	ans := func(ips ...string) dnstest.Handler {
		return func(q *dns.Msg, _ bool) *dns.Msg {
			var rrs []dns.RR
			for _, ip := range ips {
				rrs = append(rrs, dnstest.RR(q.Question[0].Name+" 60 IN A "+ip))
			}
			return dnstest.Reply(q, 0, rrs...)
		}
	}
	silent := func(*dns.Msg, bool) *dns.Msg { return nil }
	e := newEngine(t, ans("192.0.2.1", "192.0.2.2"), ans("192.0.2.2", "192.0.2.1"), silent)
	if c := Compare(context.Background(), e, "d.com", dns.TypeA, e.Resolvers()); !c.Consistent || c.Answers[2].Error == "" {
		t.Errorf("rotated answers or a timeout count as a difference: %+v", c)
	}
	e = newEngine(t, ans("192.0.2.1"), ans("192.0.2.66"))
	if c := Compare(context.Background(), e, "d.com", dns.TypeA, e.Resolvers()); c.Consistent {
		t.Errorf("%+v", c)
	}
}

func TestRDAP(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/domain/d.com" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"handle":"H1","status":["active"],"events":[{"eventAction":"registration","eventDate":"2001-01-01"},{"eventAction":"expiration","eventDate":"2030-01-01"},
			{"eventAction":"last update of RDAP database","eventDate":"2026-01-01"}],"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example Registrar"]]]}],
			"nameservers":[{"ldhName":"NS2.D.COM."},{"ldhName":"ns1.d.com"}]}`))
	}))
	defer s.Close()
	r := &RDAP{BaseURL: s.URL + "/", Client: s.Client()}
	reg, err := r.Domain(context.Background(), "d.com")
	if err != nil || reg.Registrar != "Example Registrar" || reg.Created != "2001-01-01" || reg.Expires != "2030-01-01" || reg.Nameservers[1] != "ns2.d.com" || !strings.Contains(reg.Provenance.Note, "2026") {
		t.Errorf("%+v, %v", reg, err)
	}
	if _, err := r.Domain(context.Background(), "x.com"); err == nil {
		t.Error("missing domain has a registration")
	}
}

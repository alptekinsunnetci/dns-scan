package security

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/dnstest"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/engine"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/lookup"
)

func setup(t *testing.T, h dnstest.Handler) *engine.Engine {
	t.Helper()
	s := dnstest.Start(t, h)
	_, port, _ := net.SplitHostPort(s.Addr)
	old := lookup.Port
	lookup.Port, _ = strconv.Atoi(port) // nameservers resolve to 127.0.0.1
	t.Cleanup(func() { lookup.Port = old })
	e, err := engine.New(engine.Options{Resolvers: []models.Resolver{s.Resolver()}, Timeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}

func rules(a *models.Audit) map[string]models.Finding {
	m := map[string]models.Finding{}
	for _, f := range a.Findings {
		m[f.RuleID] = f
	}
	return m
}

func TestAuditOfWeakZone(t *testing.T) {
	w := dnstest.NewWorld()
	w.Add(&dnstest.Zone{Name: "com", Signed: true}, "com. 60 IN NS ns.com.", "ns.com. 60 IN A 127.0.0.1")
	w.Add(&dnstest.Zone{Name: "d.com", Signed: true, NoDS: true},
		"d.com. 60 IN NS ns.d.com.", "ns.d.com. 60 IN A 127.0.0.1",
		"d.com. 60 IN A 10.0.0.1", "*.d.com. 60 IN A 192.0.2.7",
		"d.com. 60 IN MX 10 alias.d.com.", "d.com. 60 IN MX 20 gone.com.", "alias.d.com. 60 IN CNAME ns.d.com.",
		`d.com. 60 IN CAA 128 mystery "x"`)
	w.AllowTransfer = true
	e := setup(t, w.Handle)
	a, errs := Audit(context.Background(), e, "d.com", Options{DNSSEC: true, AXFR: true, Anchors: w.Anchor()}, nil)
	got := rules(a)
	for _, id := range []string{"DNSSEC-004", "SPF-001", "DMARC-001", "CAA-002", "CAA-003", "NS-001", "NS-007", "AXFR-001", "MX-002", "MX-003", "ZONE-001", "ZONE-003", "MTASTS-001"} {
		if _, ok := got[id]; !ok {
			t.Errorf("missing %s", id)
		}
	}
	if len(errs) != 0 {
		t.Errorf("errors: %v", errs)
	}
	if f := got["AXFR-001"]; f.Severity != models.SeverityHigh || f.Kind != models.KindConfirmed || len(f.Evidence) == 0 || f.Remediation == "" {
		t.Errorf("incomplete finding: %+v", f)
	}
	if !slices.IsSortedFunc(a.Findings, func(x, y models.Finding) int { return y.Severity.Rank() - x.Severity.Rank() }) {
		t.Error("findings are not sorted by severity")
	}
}

func TestAXFRNeedsOptIn(t *testing.T) {
	w := dnstest.NewWorld()
	w.Add(&dnstest.Zone{Name: "com"})
	w.Add(&dnstest.Zone{Name: "d.com"}, "d.com. 60 IN NS ns.d.com.", "ns.d.com. 60 IN A 127.0.0.1")
	transfers := 0
	e := setup(t, func(q *dns.Msg, tcp bool) *dns.Msg {
		if q.Question[0].Qtype == dns.TypeAXFR {
			transfers++
		}
		return w.Handle(q, tcp)
	})
	a, _ := Audit(context.Background(), e, "d.com", Options{}, nil)
	if transfers != 0 || rules(a)["AXFR-001"].RuleID != "" || rules(a)["AXFR-002"].RuleID != "" {
		t.Errorf("%d transfers without opt-in", transfers)
	}
}

func TestLameOpenAndSilentServers(t *testing.T) {
	w := dnstest.NewWorld()
	w.Add(&dnstest.Zone{Name: "org"})
	w.Add(&dnstest.Zone{Name: "iana.org"}, "www.iana.org. 60 IN A 192.0.2.5")
	w.Add(&dnstest.Zone{Name: "com"})
	w.Add(&dnstest.Zone{Name: "d.com"}, "d.com. 60 IN NS ns1.d.com.", "ns1.d.com. 60 IN A 127.0.0.1", "d.com. 60 IN NS ns2.d.com.")
	lame := false
	e := setup(t, func(q *dns.Msg, tcp bool) *dns.Msg {
		r := w.Handle(q, tcp)
		if !q.RecursionDesired && lame {
			r.Authoritative = false
		}
		if q.Question[0].Name == "www.iana.org." {
			r.Authoritative = false
		}
		if tcp {
			return nil
		}
		return r
	})
	a, _ := Audit(context.Background(), e, "d.com", Options{}, nil)
	got := rules(a)
	if got["NS-006"].RuleID == "" || got["NS-009"].RuleID == "" || got["NS-004"].Asset != "ns2.d.com" {
		t.Errorf("findings: %v", a.Findings)
	}
	lame = true
	e2 := setup(t, func(q *dns.Msg, tcp bool) *dns.Msg {
		r := w.Handle(q, tcp)
		r.Authoritative = q.RecursionDesired
		return r
	})
	a, _ = Audit(context.Background(), e2, "d.com", Options{}, nil)
	if rules(a)["NS-003"].RuleID == "" {
		t.Errorf("lame delegation not found: %v", a.Findings)
	}
}

// If queries fail, the audit must say so instead of reporting missing records.
func TestFailuresAreErrorsNotFindings(t *testing.T) {
	e := setup(t, func(q *dns.Msg, _ bool) *dns.Msg { return dnstest.Reply(q, dns.RcodeServerFailure) })
	a, errs := Audit(context.Background(), e, "d.com", Options{}, nil)
	if len(a.Findings) != 0 || len(errs) < 5 {
		t.Errorf("findings %v, errors %v", a.Findings, errs)
	}
}

func TestSubdomainDoesNotTouchParentNameservers(t *testing.T) {
	w := dnstest.NewWorld()
	w.Add(&dnstest.Zone{Name: "com"})
	w.Add(&dnstest.Zone{Name: "d.com"}, "d.com. 60 IN NS ns.d.com.", "ns.d.com. 60 IN A 127.0.0.1", "app.d.com. 60 IN A 192.0.2.1")
	e := setup(t, func(q *dns.Msg, tcp bool) *dns.Msg {
		if !q.RecursionDesired {
			t.Errorf("direct query to a nameserver outside the scope: %v", q.Question)
		}
		return w.Handle(q, tcp)
	})
	Audit(context.Background(), e, "app.d.com", Options{AXFR: true, Fetch: func(context.Context, string) (string, error) { return "", errors.New("no") }}, nil)
}

func TestAssets(t *testing.T) {
	fs := Assets([]models.Asset{{Host: "a.d.com", Dangling: true, CNAMEs: []string{"x.net"}}, {Host: "b.d.com", IPv4: []string{"192.168.1.1"}}, {Host: "c.d.com", IPv4: []string{"8.8.8.8"}}})
	if len(fs) != 2 || fs[0].RuleID != "ZONE-002" || fs[1].RuleID != "ZONE-001" {
		t.Errorf("%+v", fs)
	}
}

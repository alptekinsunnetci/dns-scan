package dnssec

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/dnstest"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/engine"
)

func validate(t *testing.T, w *dnstest.World, name string, mod func(*Validator)) *models.DNSSECResult {
	t.Helper()
	s := dnstest.Start(t, w.Handle)
	e, err := engine.New(engine.Options{Resolvers: []models.Resolver{s.Resolver()}, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	v := &Validator{Querier: e, Anchors: w.Anchor()}
	if mod != nil {
		mod(v)
	}
	return v.Validate(context.Background(), name, dns.TypeSOA, dns.TypeA)
}

func world(z *dnstest.Zone) *dnstest.World {
	w := dnstest.NewWorld()
	w.Add(&dnstest.Zone{Name: "test", Signed: true})
	z.Name = "zone.test"
	w.Add(z, "zone.test. 300 IN A 192.0.2.1", "www.zone.test. 300 IN A 192.0.2.2", "deep.sub.zone.test. 300 IN A 192.0.2.3")
	return w
}

func TestChains(t *testing.T) {
	for _, c := range []struct {
		name, target string
		zone         *dnstest.Zone
		status       string
		reason       string
	}{
		{"valid", "zone.test", &dnstest.Zone{Signed: true}, models.DNSSECSecure, "complete"},
		{"valid host inside the zone", "www.zone.test", &dnstest.Zone{Signed: true}, models.DNSSECSecure, "complete"},
		{"valid below an empty non-terminal", "deep.sub.zone.test", &dnstest.Zone{Signed: true}, models.DNSSECSecure, "complete"},
		{"unsigned", "zone.test", &dnstest.Zone{}, models.DNSSECInsecure, "no DS record"},
		{"signed without DS", "zone.test", &dnstest.Zone{Signed: true, NoDS: true}, models.DNSSECInsecure, "no DS record"},
		{"DS for another key", "zone.test", &dnstest.Zone{Signed: true, BadDS: true}, models.DNSSECBogus, "no DNSKEY matches"},
		{"expired", "zone.test", &dnstest.Zone{Signed: true, Expired: true}, models.DNSSECBogus, "validity period"},
		{"tampered data", "zone.test", &dnstest.Zone{Signed: true, Tamper: true}, models.DNSSECBogus, "does not verify"},
		{"missing signatures", "zone.test", &dnstest.Zone{Signed: true, Strip: true}, models.DNSSECBogus, "signature is missing"},
		{"missing name", "nope.zone.test", &dnstest.Zone{Signed: true}, models.DNSSECIndeterminate, "does not exist"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := validate(t, world(c.zone), c.target, nil)
			if r.Status != c.status || !strings.Contains(r.Reason, c.reason) {
				t.Errorf("got %s (%s), want %s (%s)\nchain %+v", r.Status, r.Reason, c.status, c.reason, r.Chain)
			}
			if c.status == models.DNSSECSecure && (len(r.Chain) != 3 || c.target == "zone.test" && r.SignatureExpires == nil) {
				t.Errorf("chain %+v, expires %v", r.Chain, r.SignatureExpires)
			}
		})
	}
}

func TestUntrustedRootAndFutureClock(t *testing.T) {
	r := validate(t, world(&dnstest.Zone{Signed: true}), "zone.test", func(v *Validator) { v.Anchors = RootAnchors })
	if r.Status != models.DNSSECBogus {
		t.Errorf("a foreign root key was trusted: %+v", r)
	}
	r = validate(t, world(&dnstest.Zone{Signed: true}), "zone.test", func(v *Validator) {
		v.Now = func() time.Time { return time.Now().AddDate(1, 0, 0) }
	})
	if r.Status != models.DNSSECBogus {
		t.Errorf("expired signatures were accepted: %+v", r)
	}
}

func TestUnavailableDataIsNotBogus(t *testing.T) {
	w := world(&dnstest.Zone{Signed: true})
	w.Fail["zone.test."] = true
	if r := validate(t, w, "zone.test", nil); r.Status != models.DNSSECIndeterminate {
		t.Errorf("%+v", r)
	}
}

func TestCanonicalOrder(t *testing.T) {
	// RFC 4034 section 6.1.
	order := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.", "z.example."}
	for i := range order[1:] {
		if canonicalCompare(order[i], order[i+1]) >= 0 {
			t.Errorf("%s must sort before %s", order[i], order[i+1])
		}
	}
	if !nsecCovers("a.test.", "d.test.", "b.test.") || nsecCovers("a.test.", "d.test.", "e.test.") || !nsecCovers("x.test.", "test.", "z.test.") {
		t.Error("nsecCovers")
	}
}

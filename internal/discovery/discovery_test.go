package discovery

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/events"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/discovery/passive"
	"github.com/alptekinsunnetci/dns-scan/internal/discovery/wordlist"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/dnstest"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/engine"
)

func newEngine(t *testing.T, h dnstest.Handler) *engine.Engine {
	t.Helper()
	s := dnstest.Start(t, h)
	e, err := engine.New(engine.Options{Resolvers: []models.Resolver{s.Resolver()}, Timeout: time.Second, CacheSize: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}

func hosts(d *models.Discovery) string {
	var out []string
	for _, a := range d.Assets {
		out = append(out, a.Host)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func world(recs ...string) *dnstest.World {
	w := dnstest.NewWorld()
	w.Add(&dnstest.Zone{Name: "com"})
	w.Add(&dnstest.Zone{Name: "d.com"}, recs...)
	return w
}

type fake struct {
	names []string
	err   error
}

func (fake) Name() string                                           { return "fake" }
func (f fake) Subdomains(context.Context, string) ([]string, error) { return f.names, f.err }

func TestDiscovery(t *testing.T) {
	w := world("www.d.com. 60 IN A 192.0.2.1", "www.d.com. 60 IN AAAA 2001:db8::1", "app.d.com. 60 IN CNAME www.d.com.",
		"old.d.com. 60 IN CNAME gone.com.", "txt.d.com. 60 IN TXT x", "ct.d.com. 60 IN A 192.0.2.3", "db.www.d.com. 60 IN A 192.0.2.4")
	e := newEngine(t, w.Handle)
	var found atomic.Int32
	d, err := Run(context.Background(), e, "d.com", Options{Words: []string{"www", "app", "old", "txt", "db", "nope"}, WildcardDetection: true,
		Validate: true, Depth: 1, Concurrency: 8, Passive: []passive.Provider{fake{names: []string{"*.CT.d.com", "www.d.com", "d.com", "evil.org", "bad name"}}, fake{err: errors.New("down")}}},
		func(ev events.Event) {
			if ev.Kind == events.AssetFound {
				found.Add(1)
			}
		})
	if err != nil {
		t.Fatal(err)
	}
	if got := hosts(d); got != "app.d.com ct.d.com db.www.d.com old.d.com www.d.com" || int(found.Load()) != len(d.Assets) {
		t.Errorf("hosts %q, %d events", got, found.Load())
	}
	for _, a := range d.Assets {
		if !a.Validated {
			t.Errorf("%s was not validated", a.Host)
		}
		switch a.Host {
		case "app.d.com":
			if a.CNAMEs[0] != "www.d.com" || len(a.IPv4) != 1 || len(a.IPv6) != 1 || a.Dangling {
				t.Errorf("%+v", a)
			}
		case "old.d.com":
			if !a.Dangling {
				t.Errorf("dangling CNAME not detected: %+v", a)
			}
		case "www.d.com":
			if !slices.Equal(a.Sources, []string{"wordlist", "fake"}) {
				t.Errorf("sources %v", a.Sources)
			}
		}
	}
	if s := d.Sources; len(s) != 3 || s[1].Found != 2 || s[2].Error == "" {
		t.Errorf("sources %+v", s)
	}
}

func TestWildcardMatchesAreHidden(t *testing.T) {
	w := world("*.d.com. 60 IN A 192.0.2.7", "www.d.com. 60 IN A 192.0.2.1", "same.d.com. 60 IN A 192.0.2.7")
	d, err := Run(context.Background(), newEngine(t, w.Handle), "d.com",
		Options{Words: []string{"www", "same", "x1", "x2"}, WildcardDetection: true, Concurrency: 4, Passive: []passive.Provider{fake{names: []string{"ct.d.com"}}}}, nil)
	if err != nil || hosts(d) != "ct.d.com www.d.com" || d.Suppressed != 3 || len(d.Wildcards) != 1 || d.Wildcards[0].Values[0] != "192.0.2.7" {
		t.Errorf("%+v, %v", d, err)
	}
}

func TestTransientFailuresAreRetried(t *testing.T) {
	w := world("www.d.com. 60 IN A 192.0.2.1")
	var n atomic.Int32
	e := newEngine(t, func(q *dns.Msg, tcp bool) *dns.Msg {
		if q.Question[0].Name == "www.d.com." && n.Add(1) == 1 || q.Question[0].Name == "bad.d.com." {
			return dnstest.Reply(q, dns.RcodeServerFailure)
		}
		return w.Handle(q, tcp)
	})
	d, _ := Run(context.Background(), e, "d.com", Options{Words: []string{"www", "bad"}, Concurrency: 2, MaxRetries: 2}, nil)
	if hosts(d) != "www.d.com" || d.Failed != 1 {
		t.Errorf("hosts %q, failed %d", hosts(d), d.Failed)
	}
}

func TestCancelKeepsPartialResult(t *testing.T) {
	w := world("www.d.com. 60 IN A 192.0.2.1")
	ctx, cancel := context.WithCancel(context.Background())
	words := []string{"www"}
	for i := range 5000 {
		words = append(words, fmt.Sprintf("h%d", i))
	}
	d, err := Run(ctx, newEngine(t, w.Handle), "d.com", Options{Words: words, Concurrency: 1},
		func(ev events.Event) {
			if ev.Kind == events.AssetFound {
				cancel()
			}
		})
	if !errors.Is(err, context.Canceled) || hosts(d) != "www.d.com" {
		t.Errorf("%q, %v", hosts(d), err)
	}
}

// Blueprint scenario: validate 10,000 subdomain candidates.
func Test10kCandidates(t *testing.T) {
	if testing.Short() {
		t.Skip("load test")
	}
	var words, recs []string
	for i := range 10_000 {
		words = append(words, fmt.Sprintf("h%d", i))
		if i%100 == 0 {
			recs = append(recs, fmt.Sprintf("h%d.d.com. 60 IN A 192.0.2.1", i))
		}
	}
	d, err := Run(context.Background(), newEngine(t, world(recs...).Handle), "d.com", Options{Words: words, WildcardDetection: true, Validate: true, Concurrency: 64, MaxRetries: 3}, nil)
	if err != nil || len(d.Assets) != 100 || d.Failed != 0 || d.Candidates != 10_000 {
		t.Errorf("%d assets, %d failed, %v", len(d.Assets), d.Failed, err)
	}
}

func TestWordlist(t *testing.T) {
	got, err := wordlist.Parse(strings.NewReader("\ufeffWWW\n# comment\nmail # note\n\nwww\nbad word\n-x\na.b\n"))
	if err != nil || !slices.Equal(got, []string{"www", "mail", "a.b"}) {
		t.Errorf("%q, %v", got, err)
	}
	if words, err := wordlist.Load(""); err != nil || len(words) < 900 {
		t.Errorf("built-in list: %d, %v", len(words), err)
	}
	if _, err := wordlist.Load("no-such-file"); err == nil {
		t.Error("missing file accepted")
	}
}

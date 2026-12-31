package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/config"
	"github.com/alptekinsunnetci/dns-scan/internal/core/errs"
	"github.com/alptekinsunnetci/dns-scan/internal/core/events"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/dnstest"
	"github.com/alptekinsunnetci/dns-scan/internal/monitoring"
)

func service(t *testing.T, h dnstest.Handler, mod func(*config.Config)) *Service {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DNS.Resolvers = []config.Resolver{{Endpoint: dnstest.Start(t, h).Addr}}
	cfg.DNS.Timeout = config.Duration(500 * time.Millisecond)
	cfg.Scanner.RateLimit, cfg.Scanner.GlobalRateLimit = 0, 0
	cfg.Storage.Path = filepath.Join(dir, "t.db")
	cfg.Discovery.Wordlist = filepath.Join(dir, "words.txt")
	if err := os.WriteFile(cfg.Discovery.Wordlist, []byte("www\nold\nnope\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if mod != nil {
		mod(&cfg)
	}
	s, err := New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func world() *dnstest.World {
	w := dnstest.NewWorld()
	w.Add(&dnstest.Zone{Name: "com"})
	w.Add(&dnstest.Zone{Name: "d.com"}, "d.com. 60 IN A 192.0.2.1", "www.d.com. 60 IN A 192.0.2.1", "old.d.com. 60 IN CNAME gone.com.")
	return w
}

func TestFullScan(t *testing.T) {
	s := service(t, world().Handle, nil)
	var mu sync.Mutex
	stages := map[string]int{}
	job, err := s.Scan(context.Background(), Request{Kind: KindScan, Target: "https://D.com/", Authorized: true, Save: true,
		Options: models.ScanOptions{Records: true, Discovery: true, Audit: true, Intelligence: true}}, func(e events.Event) {
		mu.Lock()
		defer mu.Unlock()
		if e.Kind == events.StageStarted || e.Kind == events.StageFinished {
			stages[e.Stage]++
		}
	})
	if err != nil || job.Status != models.StatusCompleted || job.Domain != "d.com" || job.ID != "scan-001" {
		t.Fatalf("%+v, %v", job, err)
	}
	if len(job.Records) == 0 || len(job.Discovery.Assets) != 2 || job.Audit == nil || job.Intelligence == nil || job.Stats.Queries == 0 {
		t.Errorf("incomplete result: %+v", job)
	}
	if len(stages) != 4 || stages["audit"] != 2 {
		t.Errorf("stages %v", stages)
	}
	found := false
	for _, f := range job.Audit.Findings {
		found = found || f.RuleID == "ZONE-002" && f.Asset == "old.d.com"
	}
	if !found {
		t.Error("the dangling CNAME from discovery is missing in the audit")
	}
	st, _ := s.Store()
	if got, err := st.GetScan(context.Background(), job.ID); err != nil || len(got.Audit.Findings) != len(job.Audit.Findings) {
		t.Errorf("stored scan: %v", err)
	}
}

func TestAuthorization(t *testing.T) {
	var queries atomic.Int32
	w := world()
	s := service(t, func(q *dns.Msg, tcp bool) *dns.Msg { queries.Add(1); return w.Handle(q, tcp) },
		func(c *config.Config) { c.Scope.AuthorizedDomains = []string{"ok.com"} })
	for _, o := range []models.ScanOptions{{Discovery: true}, {Audit: true}} {
		if _, err := s.Scan(context.Background(), Request{Target: "d.com", Options: o}, nil); !errors.Is(err, errs.ErrNotAuthorized) {
			t.Errorf("%+v: %v", o, err)
		}
	}
	if queries.Load() != 0 {
		t.Errorf("%d queries were sent without authorization", queries.Load())
	}
	if _, err := s.AddMonitor(context.Background(), models.Monitor{Domain: "d.com", Interval: models.Millis(time.Hour), Discovery: true}, false); !errors.Is(err, errs.ErrNotAuthorized) {
		t.Error(err)
	}
	cfg := s.Config()
	if !Authorized(cfg, "a.ok.com") || Authorized(cfg, "notok.com") {
		t.Error("scope matching")
	}
	if job, err := s.Scan(context.Background(), Request{Target: "d.com", Options: models.ScanOptions{Records: true}}, nil); err != nil || job.Status != models.StatusCompleted {
		t.Error("plain lookups must not need authorization:", err)
	}
}

func TestFailures(t *testing.T) {
	s := service(t, world().Handle, nil)
	job, err := s.Scan(context.Background(), Request{Target: "nope.com", Authorized: true, Options: models.ScanOptions{Records: true, Audit: true}}, nil)
	if err != nil || job.Status != models.StatusFailed || len(job.Errors) != 1 || job.Audit != nil {
		t.Errorf("missing domain: %+v, %v", job, err)
	}
	for _, bad := range []Request{{Target: "localhost"}, {Target: "1.2.3.4", Kind: KindRecords}, {Target: "d.com", Options: models.ScanOptions{Records: true, Types: []string{"NOPE"}}},
		{Target: "d.com", Authorized: true, Options: models.ScanOptions{Discovery: true, Wordlist: "missing.txt"}}} {
		if _, err := s.Scan(context.Background(), bad, nil); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	dead := service(t, func(*dns.Msg, bool) *dns.Msg { return nil }, func(c *config.Config) { c.DNS.Timeout, c.DNS.Retries = config.Duration(50*time.Millisecond), 0 })
	if job, _ := dead.Scan(context.Background(), Request{Target: "d.com", Options: models.ScanOptions{Records: true}}, nil); job.Status != models.StatusFailed {
		t.Errorf("no resolver answers, status %s", job.Status)
	}
}

func TestCancelSavesPartialScan(t *testing.T) {
	s := service(t, world().Handle, nil)
	ctx, cancel := context.WithCancel(context.Background())
	job, err := s.Scan(ctx, Request{Kind: KindScan, Target: "d.com", Authorized: true, Save: true,
		Options: models.ScanOptions{Records: true, Audit: true}}, func(e events.Event) {
		if e.Kind == events.StageFinished && e.Stage == events.StageRecords {
			cancel()
		}
	})
	if err != nil || job.Status != models.StatusCancelled || len(job.Records) == 0 || job.Audit != nil || job.ID == "" || len(job.Errors) != 0 {
		t.Errorf("%+v, %v", job, err)
	}
}

func TestMonitorDetectsChange(t *testing.T) {
	w := world()
	s := service(t, w.Handle, func(c *config.Config) { c.DNS.CacheSize = 0 })
	ctx := context.Background()
	if _, err := s.AddMonitor(ctx, models.Monitor{Domain: "d.com", Interval: models.Millis(time.Second)}, false); err == nil {
		t.Error("an interval of one second was accepted")
	}
	m, err := s.AddMonitor(ctx, models.Monitor{Domain: "d.com", Interval: models.Millis(time.Hour), Discovery: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	sch, err := s.Scheduler()
	if err != nil {
		t.Fatal(err)
	}
	if n, err := sch.Tick(ctx); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	w.Set("www.d.com")
	w.Set("d.com", "d.com. 60 IN SOA ns1.d.com. h.d.com. 2 7200 3600 1209600 300", "d.com. 60 IN A 192.0.2.9")
	job, changes, err := sch.RunOne(ctx, m)
	if err != nil || job.Kind != monitoring.Kind || len(changes) != 3 {
		t.Errorf("%+v, %v", changes, err)
	}
}

// Blueprint scenarios: scan 1,000 domains and run jobs concurrently.
func Test1000DomainsConcurrently(t *testing.T) {
	if testing.Short() {
		t.Skip("load test")
	}
	s := service(t, func(q *dns.Msg, _ bool) *dns.Msg {
		return dnstest.Reply(q, 0, dnstest.RR(q.Question[0].Name+" 60 IN A 192.0.2.1"))
	}, func(c *config.Config) { c.DNS.Retries = 5 })
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	var ok atomic.Int32
	for i := range 1000 {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			job, err := s.Scan(context.Background(), Request{Kind: KindRecords, Target: fmt.Sprintf("d%d.com", i), Save: true, Options: models.ScanOptions{Records: true, Types: []string{"A", "MX"}}}, nil)
			// Every job has its own statistics: SOA, A and MX.
			if err == nil && job.Status == models.StatusCompleted && job.Stats.Queries >= 3 && job.Stats.Queries < 12 {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1000 {
		t.Errorf("%d of 1000 scans succeeded", ok.Load())
	}
}

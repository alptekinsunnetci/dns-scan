package storage

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/core/errs"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/security/rule"
)

var ctx = context.Background()

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func job(domain string, hosts ...string) *models.ScanJob {
	now := time.Now().UTC().Truncate(time.Millisecond)
	j := &models.ScanJob{Kind: "scan", Domain: domain, Status: models.StatusCompleted, StartedAt: now, FinishedAt: now.Add(time.Second),
		Records: []models.RecordSet{{Name: domain, Type: "A", Status: "NOERROR", Records: []models.DNSResult{{Value: "192.0.2.1", Duration: models.Millis(1500 * time.Microsecond)}}}},
		Audit:   &models.Audit{Findings: []models.Finding{rule.New("SPF-001", domain)}}}
	j.Discovery = &models.Discovery{Domain: domain}
	for _, h := range hosts {
		j.Discovery.Assets = append(j.Discovery.Assets, models.Asset{Host: h, Domain: domain, IPv4: []string{"192.0.2.1"}, DiscoveredAt: now})
	}
	return j
}

func TestScanRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "test.db")
	s := open(t, path)
	a, b := job("a.com", "www.a.com"), job("b.com")
	for _, j := range []*models.ScanJob{a, b} {
		if err := s.SaveScan(ctx, j); err != nil {
			t.Fatal(err)
		}
	}
	if a.ID != "scan-001" || b.ID != "scan-002" {
		t.Errorf("IDs %s, %s", a.ID, b.ID)
	}
	s.Close()
	s = open(t, path) // migrations must be idempotent
	for _, id := range []string{"scan-001", "SCAN-001", "1"} {
		got, err := s.GetScan(ctx, id)
		if err != nil || got.ID != "scan-001" || got.Records[0].Records[0].Duration != models.Millis(1500*time.Microsecond) {
			t.Errorf("%s: %+v, %v", id, got, err)
		}
	}
	list, err := s.ListScans(ctx, "", 10)
	if err != nil || len(list) != 2 || list[0].Domain != "b.com" || list[1].Assets != 1 || list[1].Records != 1 || list[1].Findings[models.SeverityMedium] != 1 {
		t.Errorf("%+v, %v", list, err)
	}
	if list, _ = s.ListScans(ctx, "a.com", 10); len(list) != 1 {
		t.Errorf("filtered list has %d entries", len(list))
	}
	if err := s.DeleteScan(ctx, "scan-001"); err != nil {
		t.Error(err)
	}
	for _, id := range []string{"scan-001", "scan-999", "nonsense"} {
		if _, err := s.GetScan(ctx, id); !errors.Is(err, errs.ErrNotFound) {
			t.Errorf("%s: %v", id, err)
		}
	}
	if j, err := s.LastScan(ctx, "none.com", "scan"); j != nil || err != nil {
		t.Error(j, err)
	}
}

func TestAssetHistory(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "t.db"))
	first := job("a.com", "www.a.com", "old.a.com")
	first.Discovery.Assets[0].DiscoveredAt = first.StartedAt.Add(-time.Hour)
	for _, j := range []*models.ScanJob{first, job("a.com", "www.a.com")} {
		if err := s.SaveScan(ctx, j); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SaveChanges(ctx, []models.Change{{Domain: "a.com", Action: models.ChangeRemoved, Type: "HOST", Name: "old.a.com"}}); err != nil {
		t.Fatal(err)
	}
	as, err := s.ListAssets(ctx, "a.com")
	if err != nil || len(as) != 2 || as[0].Active || !as[1].Active || !as[1].LastSeen.After(as[1].FirstSeen) {
		t.Errorf("%+v, %v", as, err)
	}
	if cs, err := s.ListChanges(ctx, "a.com", 10); err != nil || len(cs) != 1 || cs[0].Name != "old.a.com" {
		t.Errorf("%+v, %v", cs, err)
	}
}

// Two schedulers on the same file must not run a monitor twice.
func TestClaimDueIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	a, b := open(t, path), open(t, path)
	now := time.Now()
	for _, d := range []string{"a.com", "b.com", "c.com"} {
		if err := a.SaveMonitor(ctx, models.Monitor{Domain: d, Interval: models.Millis(time.Hour), Enabled: true, CreatedAt: now, NextRun: now}); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	claimed := map[string]int{}
	for _, s := range []*Store{a, b, a, b} {
		wg.Go(func() {
			ms, err := s.ClaimDue(ctx, now.Add(time.Second))
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, m := range ms {
				claimed[m.Domain]++
			}
		})
	}
	wg.Wait()
	if len(claimed) != 3 || claimed["a.com"]*claimed["b.com"]*claimed["c.com"] != 1 {
		t.Errorf("%v", claimed)
	}
	if err := a.FinishMonitor(ctx, "a.com", now, errors.New("boom")); err != nil {
		t.Fatal(err)
	}
	ms, _ := a.ListMonitors(ctx)
	if ms[0].LastError != "boom" || ms[0].LastRun == nil || !ms[0].NextRun.After(now) {
		t.Errorf("%+v", ms[0])
	}
	if err := a.DeleteMonitor(ctx, "zzz.com"); !errors.Is(err, errs.ErrNotFound) {
		t.Error(err)
	}
}

func TestNewerSchemaIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	s := open(t, path)
	if _, err := s.db.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(path); err == nil {
		t.Error("a database from a newer version was opened")
	}
}

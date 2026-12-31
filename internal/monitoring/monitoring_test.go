package monitoring

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/storage"
)

func set(typ, status string, values ...string) models.RecordSet {
	s := models.RecordSet{Name: "d.com", Type: typ, Status: status}
	for i, v := range values {
		s.Records = append(s.Records, models.DNSResult{Type: typ, Value: v, TTL: uint32(i)})
	}
	return s
}

func diff(cs []models.Change) string {
	var out []string
	for _, c := range cs {
		out = append(out, fmt.Sprintf("%s %s %s %s", c.Action, c.Type, c.Name, c.Value))
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}

func TestCompare(t *testing.T) {
	prev := &models.ScanJob{Domain: "d.com", Records: []models.RecordSet{
		set("A", "NOERROR", "192.0.2.1", "192.0.2.2"), set("MX", "NOERROR", "10 a"), set("TXT", "NOERROR", "x"), set("SOA", "NOERROR", "1"), set("NS", "ERROR"), set("AAAA", "NOERROR", "::1"),
	}, Discovery: &models.Discovery{Assets: []models.Asset{{Host: "www.d.com"}, {Host: "gone.d.com"}, {Host: "flaky.d.com"}}}}
	cur := &models.ScanJob{Domain: "d.com", Records: []models.RecordSet{
		set("A", "NOERROR", "192.0.2.2", "192.0.2.3"), set("MX", "SERVFAIL"), set("TXT", "NOERROR", "x"), set("SOA", "NOERROR", "2"), set("NS", "NOERROR", "ns1"), set("AAAA", "NXDOMAIN"),
	}, Discovery: &models.Discovery{Assets: []models.Asset{{Host: "www.d.com"}, {Host: "new.d.com", IPv4: []string{"192.0.2.9"}}}}}
	got := diff(Compare(prev, cur, func(h string) bool { return h == "gone.d.com" }))
	want := "added A d.com 192.0.2.3; added HOST new.d.com 192.0.2.9; removed A d.com 192.0.2.1; removed AAAA d.com ::1; removed HOST gone.d.com "
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if Compare(nil, cur, nil) != nil {
		t.Error("the first scan must not report changes")
	}
}

func TestSchedulerAndWebhook(t *testing.T) {
	ctx := context.Background()
	st, err := storage.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var posts []payload
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p payload
		if json.NewDecoder(r.Body).Decode(&p) == nil {
			posts = append(posts, p)
		}
	}))
	defer hook.Close()
	value, fail := "192.0.2.1", false
	s := &Scheduler{Store: st, Notifier: Webhook{}, Log: slog.New(slog.DiscardHandler), Gone: func(context.Context, string) bool { return true },
		Scan: func(context.Context, models.Monitor) (*models.ScanJob, error) {
			if fail {
				return nil, errors.New("offline")
			}
			return &models.ScanJob{Domain: "d.com", Status: models.StatusCompleted, Records: []models.RecordSet{set("A", "NOERROR", value)}, FinishedAt: time.Now()}, nil
		}}
	m := models.Monitor{Domain: "d.com", Interval: models.Millis(time.Hour), Webhook: hook.URL + "/secret", Enabled: true, CreatedAt: time.Now()}
	run := func() []models.Change {
		t.Helper()
		m.NextRun = time.Now().Add(-time.Second)
		if err := st.SaveMonitor(ctx, m); err != nil {
			t.Fatal(err)
		}
		if n, err := s.Tick(ctx); n != 1 || err != nil {
			t.Fatalf("ran %d, %v", n, err)
		}
		cs, _ := st.ListChanges(ctx, "d.com", 10)
		return cs
	}
	if cs := run(); len(cs) != 0 {
		t.Errorf("first run: %v", cs)
	}
	if n, _ := s.Tick(ctx); n != 0 {
		t.Error("a monitor ran before it was due")
	}
	value = "192.0.2.2"
	if cs := run(); len(cs) != 2 || len(posts) != 1 || len(posts[0].Changes) != 2 || posts[0].Event != "dns.changed" || posts[0].ScanID == "" {
		t.Errorf("second run: %v, posts %+v", cs, posts)
	}
	fail = true
	run()
	if ms, _ := st.ListMonitors(ctx); ms[0].LastError != "offline" {
		t.Errorf("%+v", ms[0])
	}
	fail = false
	if cs := run(); len(cs) != 2 {
		t.Errorf("a failed run in between produced changes: %v", cs)
	}
}

func TestWebhookErrorsHideTheURL(t *testing.T) {
	s := httptest.NewServer(nil)
	s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err := post(ctx, http.DefaultClient, s.URL+"/token-123", nil)
	if err == nil || strings.Contains(err.Error(), "token-123") {
		t.Errorf("%v", err)
	}
	if got := MaskWebhook("https://hooks.example/services/T0/secret?x=1"); got != "https://hooks.example/***" {
		t.Error(got)
	}
	for _, bad := range []string{"", "ftp://x/y", "hello", "https://"} {
		if ValidateWebhook(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

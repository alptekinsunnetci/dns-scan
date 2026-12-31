package desktop

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/config"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/dnstest"
)

type event struct {
	name string
	data any
}

type fakeShell struct {
	events chan event
	save   string
}

func (f *fakeShell) Emit(name string, data any)                 { f.events <- event{name, data} }
func (f *fakeShell) SaveFile(_, name, _ string) (string, error) { return f.save, nil }
func (f *fakeShell) OpenFile(string) (string, error)            { return "", nil }
func (f *fakeShell) wait(t *testing.T, name string) (any, []event) {
	t.Helper()
	var before []event
	timeout := time.After(20 * time.Second)
	for {
		select {
		case e := <-f.events:
			if e.name == name {
				return e.data, before
			}
			before = append(before, e)
		case <-timeout:
			t.Fatalf("no %s event", name)
		}
	}
}

func world() *dnstest.World {
	w := dnstest.NewWorld()
	w.Add(&dnstest.Zone{Name: "com"})
	w.Add(&dnstest.Zone{Name: "d.com"}, "d.com. 60 IN A 192.0.2.1", "www.d.com. 60 IN A 192.0.2.1")
	return w
}

func open(t *testing.T, h dnstest.Handler) (*App, *fakeShell) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DNS.Resolvers = []config.Resolver{{Endpoint: dnstest.Start(t, h).Addr}}
	cfg.DNS.Timeout = config.Duration(500 * time.Millisecond)
	cfg.Scanner.RateLimit, cfg.Scanner.GlobalRateLimit = 0, 0
	cfg.Storage.Path = filepath.Join(dir, "t.db")
	cfg.Discovery.Wordlist = filepath.Join(dir, "words.txt")
	if err := os.WriteFile(cfg.Discovery.Wordlist, []byte("www\nnope\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	sh := &fakeShell{events: make(chan event, 1000)}
	a, err := New(sh, path, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	Start(a)
	t.Cleanup(func() { Stop(a) })
	return a, sh
}

func TestScanFlow(t *testing.T) {
	a, sh := open(t, world().Handle)
	req := ScanRequest{Domain: "https://D.com/", Options: models.ScanOptions{Records: true, Discovery: true}}
	if _, err := a.StartScan(req); err == nil {
		t.Fatal("discovery started without authorization")
	}
	req.Authorized, req.Remember = true, true
	key, err := a.StartScan(req)
	if err != nil {
		t.Fatal(err)
	}
	data, before := sh.wait(t, EventScanDone)
	done := data.(ScanDone)
	if done.Key != key || done.Error != "" || done.Job.Status != models.StatusCompleted {
		t.Fatalf("%+v", done)
	}
	hosts, last := 0, ScanUpdate{}
	for _, e := range before {
		last = e.data.(ScanUpdate)
		hosts += len(last.Assets)
	}
	if hosts != 1 || len(last.Stages) != 2 || last.Stages[0].State != "done" || last.Stages[1].State != "done" {
		t.Errorf("%d hosts reported, last update %+v", hosts, last)
	}
	if got := a.Bootstrap().Config.Scope.AuthorizedDomains; len(got) != 1 || got[0] != "d.com" {
		t.Errorf("authorized domains %v", got)
	}

	id := done.Job.ID
	if list, err := a.ListScans(""); err != nil || len(list) != 1 || list[0].ID != id {
		t.Errorf("history %+v, %v", list, err)
	}
	if path, err := a.ExportScan(id, "html", ""); path != "" || err != nil {
		t.Errorf("cancelled export: %q, %v", path, err)
	}
	sh.save = filepath.Join(t.TempDir(), "report")
	path, err := a.ExportScan(id, "html", "")
	if b, _ := os.ReadFile(path); err != nil || !strings.HasSuffix(path, ".html") || !strings.Contains(string(b), "www.d.com") {
		t.Errorf("export to %q: %v", path, err)
	}
	if err := a.DeleteScan(id); err != nil {
		t.Error(err)
	}
	if _, err := a.GetScan(id); err == nil {
		t.Error("the deleted scan still exists")
	}
}

func TestCancelScan(t *testing.T) {
	w, started := world(), make(chan struct{}, 100)
	a, sh := open(t, func(q *dns.Msg, tcp bool) *dns.Msg {
		started <- struct{}{}
		time.Sleep(100 * time.Millisecond)
		return w.Handle(q, tcp)
	})
	key, err := a.StartScan(ScanRequest{Domain: "d.com", Options: models.ScanOptions{Records: true, Audit: true}, Authorized: true})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	a.CancelScan(key)
	a.CancelScan("unknown")
	data, _ := sh.wait(t, EventScanDone)
	if job := data.(ScanDone).Job; job == nil || job.Status != models.StatusCancelled {
		t.Errorf("%+v", data)
	}
}

func TestMonitors(t *testing.T) {
	w := world()
	a, sh := open(t, w.Handle)
	if err := a.AddMonitor(MonitorRequest{Domain: "d.com", Minutes: 60, Webhook: "https://hooks.example/secret-token"}); err != nil {
		t.Fatal(err)
	}
	sh.wait(t, EventMonitor)
	ms, err := a.ListMonitors()
	if err != nil || len(ms) != 1 || strings.Contains(ms[0].Webhook, "secret-token") || ms[0].Webhook == "" {
		t.Errorf("the webhook must be masked: %+v, %v", ms, err)
	}
	if err := a.DeleteMonitor("d.com"); err != nil {
		t.Error(err)
	}
	if err := a.RunMonitor("d.com"); err == nil {
		t.Error("a removed monitor ran")
	}
}

func TestInvalidConfigIsReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("dns:\n  retries: many\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	a, err := New(&fakeShell{events: make(chan event, 10)}, path, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer Stop(a)
	if a.Bootstrap().ConfigError == "" {
		t.Error("the problem is not shown")
	}
}

func TestLookupIsNotStored(t *testing.T) {
	a, _ := open(t, world().Handle)
	job, err := a.Lookup("d.com", []string{"A"})
	if err != nil || len(job.Records) != 1 || len(job.Records[0].Records) != 1 {
		t.Fatalf("%+v, %v", job, err)
	}
	if list, _ := a.ListScans(""); len(list) != 0 {
		t.Error("a lookup was stored")
	}
	if c, err := a.Compare("d.com", "A"); err != nil || !c.Consistent || len(c.Answers) != 1 {
		t.Errorf("%+v, %v", c, err)
	}
	if h := a.TestResolvers(); len(h) != 1 || !h[0].Healthy {
		t.Errorf("%+v", h)
	}
}

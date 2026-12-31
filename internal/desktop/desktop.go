// Package desktop is the backend of the desktop application. It is independent
// of the window toolkit, which provides events and dialogs through Shell.
package desktop

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/app"
	"github.com/alptekinsunnetci/dns-scan/internal/config"
	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
	"github.com/alptekinsunnetci/dns-scan/internal/core/events"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/records"
	"github.com/alptekinsunnetci/dns-scan/internal/intelligence"
	"github.com/alptekinsunnetci/dns-scan/internal/monitoring"
	"github.com/alptekinsunnetci/dns-scan/internal/reporting"
	"github.com/alptekinsunnetci/dns-scan/internal/security/rule"
)

// Event names sent to the user interface.
const (
	EventScanUpdate = "scan:update"
	EventScanDone   = "scan:done"
	EventMonitor    = "monitor:run"
)

// Shell is the window toolkit.
type Shell interface {
	Emit(event string, data any)
	// SaveFile and OpenFile return "" when the user cancels.
	SaveFile(title, name, ext string) (string, error)
	OpenFile(title string) (string, error)
}

// App is bound to the user interface: every exported method is callable there.
type App struct {
	shell     Shell
	svc       *app.Service
	log       *slog.Logger
	path      string
	configErr string

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu    sync.Mutex
	scans map[string]context.CancelFunc
	seq   int
}

// New loads the configuration. If it is invalid, the defaults are used and the
// problem is shown in the interface.
func New(shell Shell, configPath string, log *slog.Logger) (*App, error) {
	a := &App{shell: shell, log: log, path: configPath, scans: map[string]context.CancelFunc{}}
	a.ctx, a.cancel = context.WithCancel(context.Background())
	cfg, err := config.Load(configPath)
	if err != nil {
		a.configErr = err.Error()
		cfg = config.Default()
	}
	a.svc, err = app.New(cfg, log)
	return a, err
}

// Start begins background work. The interface does not call it.
func Start(a *App) {
	s, err := a.svc.Scheduler()
	if err != nil {
		a.log.Error("monitoring is not available", "error", err)
		return
	}
	s.OnRun = a.monitorRan
	a.wg.Go(func() { s.Run(a.ctx, 20*time.Second) })
}

// Stop cancels running work and waits briefly, so that partial scans are saved.
func Stop(a *App) {
	a.cancel()
	done := make(chan struct{})
	go func() { a.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	a.svc.Close()
}

// Bootstrap is everything the interface needs at start.
type Bootstrap struct {
	Version     string                          `json:"version"`
	Config      config.Config                   `json:"config"`
	ConfigPath  string                          `json:"config_path"`
	ConfigError string                          `json:"config_error"`
	StoreError  string                          `json:"store_error"`
	Types       []string                        `json:"types"`
	Default     []string                        `json:"default_types"`
	Rules       map[string]map[string]rule.Text `json:"rules"`
}

// Bootstrap returns static data and the configuration.
func (a *App) Bootstrap() Bootstrap {
	path := config.DefaultPath()
	if a.path != "" {
		path = config.ExpandPath(a.path)
	}
	b := Bootstrap{Version: app.Version, Config: a.svc.Config(), ConfigPath: path, ConfigError: a.configErr,
		Types: records.Supported, Default: records.Default,
		Rules: map[string]map[string]rule.Text{"en": rule.Texts("en"), "tr": rule.Texts("tr")}}
	if _, err := a.svc.Store(); err != nil {
		b.StoreError = err.Error()
	}
	return b
}

// SaveConfig validates, stores and applies the configuration.
func (a *App) SaveConfig(cfg config.Config) (config.Config, error) {
	if err := config.Save(a.path, cfg); err != nil {
		return a.svc.Config(), err
	}
	if err := a.svc.Configure(cfg); err != nil {
		return a.svc.Config(), err
	}
	a.configErr = ""
	return a.svc.Config(), nil
}

// ScanRequest starts a scan.
type ScanRequest struct {
	Domain     string             `json:"domain"`
	Options    models.ScanOptions `json:"options"`
	Authorized bool               `json:"authorized"`
	// Remember adds the domain to the authorized domains.
	Remember bool `json:"remember"`
}

// StageState is the progress of one stage.
type StageState struct {
	Stage string `json:"stage"`
	State string `json:"state"` // running, done
	Done  int    `json:"done"`
	Total int    `json:"total"`
}

// ScanUpdate is a batch of progress information.
type ScanUpdate struct {
	Key    string         `json:"key"`
	Stages []StageState   `json:"stages"`
	Assets []models.Asset `json:"assets"`
}

// ScanDone reports the end of a scan.
type ScanDone struct {
	Key   string          `json:"key"`
	Job   *models.ScanJob `json:"job"`
	Error string          `json:"error"`
}

// StartScan starts a scan in the background and returns its key. Progress and
// the result arrive as events.
func (a *App) StartScan(req ScanRequest) (string, error) {
	d, err := domain.NormalizeTarget(req.Domain)
	if err != nil {
		return "", err
	}
	cfg := a.svc.Config()
	if app.NeedsAuthorization(req.Options) && !req.Authorized && !app.Authorized(cfg, d) {
		return "", errors.New("confirm that you may assess this domain")
	}
	if req.Remember && req.Authorized && !app.Authorized(cfg, d) {
		cfg.Scope.AuthorizedDomains = append(append([]string{}, cfg.Scope.AuthorizedDomains...), d)
		if _, err := a.SaveConfig(cfg); err != nil {
			return "", err
		}
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.mu.Lock()
	a.seq++
	key := fmt.Sprintf("s%d", a.seq)
	a.scans[key] = cancel
	a.mu.Unlock()

	a.wg.Go(func() {
		defer cancel()
		b := newBatcher(key, a.shell)
		job, err := a.svc.Scan(ctx, app.Request{Kind: app.KindScan, Target: d, Options: req.Options, Authorized: true, Save: true}, b.add)
		b.close()
		a.mu.Lock()
		delete(a.scans, key)
		a.mu.Unlock()
		done := ScanDone{Key: key, Job: job}
		if err != nil {
			done.Error = err.Error()
		}
		a.shell.Emit(EventScanDone, done)
	})
	return key, nil
}

// CancelScan stops a running scan. Its partial result is kept.
func (a *App) CancelScan(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if cancel := a.scans[key]; cancel != nil {
		cancel()
	}
}

// batcher merges scan events, so that fast scans do not flood the interface.
type batcher struct {
	key   string
	shell Shell
	mu    sync.Mutex
	order []string
	state map[string]*StageState
	found []models.Asset
	dirty bool
	stop  chan struct{}
	ended chan struct{}
}

func newBatcher(key string, shell Shell) *batcher {
	b := &batcher{key: key, shell: shell, state: map[string]*StageState{}, stop: make(chan struct{}), ended: make(chan struct{})}
	go func() {
		defer close(b.ended)
		t := time.NewTicker(120 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				b.flush()
			case <-b.stop:
				b.flush()
				return
			}
		}
	}()
	return b
}

func (b *batcher) add(e events.Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.state[e.Stage]
	if s == nil {
		s = &StageState{Stage: e.Stage, State: "running"}
		b.state[e.Stage] = s
		b.order = append(b.order, e.Stage)
	}
	b.dirty = true
	switch e.Kind {
	case events.Progress:
		s.Done, s.Total = max(s.Done, e.Done), e.Total // events may arrive out of order
	case events.StageFinished:
		s.State = "done"
	case events.AssetFound:
		b.found = append(b.found, *e.Asset)
	}
}

func (b *batcher) flush() {
	b.mu.Lock()
	if !b.dirty {
		b.mu.Unlock()
		return
	}
	u := ScanUpdate{Key: b.key, Assets: b.found}
	for _, s := range b.order {
		u.Stages = append(u.Stages, *b.state[s])
	}
	if u.Assets == nil {
		u.Assets = []models.Asset{}
	}
	b.found, b.dirty = nil, false
	b.mu.Unlock()
	b.shell.Emit(EventScanUpdate, u)
}

func (b *batcher) close() {
	close(b.stop)
	<-b.ended
}

// Lookup queries records and does not store the result.
func (a *App) Lookup(name string, types []string) (*models.ScanJob, error) {
	return a.svc.Scan(a.ctx, app.Request{Kind: app.KindRecords, Target: name, Options: models.ScanOptions{Records: true, Types: types}}, nil)
}

// Compare asks all resolvers the same question.
func (a *App) Compare(name, qtype string) (models.ResolverComparison, error) {
	n, err := domain.Normalize(name)
	if err != nil {
		return models.ResolverComparison{}, err
	}
	t, err := records.ParseType(qtype)
	if err != nil {
		return models.ResolverComparison{}, err
	}
	e := a.svc.Engine()
	return intelligence.Compare(a.ctx, e, n, t, e.Resolvers()), nil
}

// Resolvers returns the resolvers in use.
func (a *App) Resolvers() []models.Resolver { return a.svc.Engine().Resolvers() }

// TestResolvers measures all resolvers.
func (a *App) TestResolvers() []models.ResolverHealth {
	e := a.svc.Engine()
	return e.Health(a.ctx, e.Resolvers())
}

// ListScans returns stored scans, newest first.
func (a *App) ListScans(domain string) ([]models.ScanSummary, error) {
	st, err := a.svc.Store()
	if err != nil {
		return nil, err
	}
	return st.ListScans(a.ctx, domain, 500)
}

// GetScan loads a stored scan.
func (a *App) GetScan(id string) (*models.ScanJob, error) {
	st, err := a.svc.Store()
	if err != nil {
		return nil, err
	}
	return st.GetScan(a.ctx, id)
}

// DeleteScan deletes a stored scan.
func (a *App) DeleteScan(id string) error {
	st, err := a.svc.Store()
	if err != nil {
		return err
	}
	return st.DeleteScan(a.ctx, id)
}

// ExportScan asks for a file and writes a stored scan to it. It returns the
// path, or "" if the user cancelled.
func (a *App) ExportScan(id, format, title string) (string, error) {
	job, err := a.GetScan(id)
	if err != nil {
		return "", err
	}
	path, err := a.shell.SaveFile(title, job.Domain+"-"+job.ID+"."+format, format)
	if err != nil || path == "" {
		return "", err
	}
	if !strings.HasSuffix(strings.ToLower(path), "."+format) {
		path += "." + format
	}
	return path, reporting.WriteFile(path, []*models.ScanJob{job}, reporting.Options{Format: format, Version: app.Version})
}

// PickWordlist asks for a wordlist file.
func (a *App) PickWordlist(title string) (string, error) { return a.shell.OpenFile(title) }

// ListMonitors returns all monitors with masked webhook URLs.
func (a *App) ListMonitors() ([]models.Monitor, error) {
	st, err := a.svc.Store()
	if err != nil {
		return nil, err
	}
	ms, err := st.ListMonitors(a.ctx)
	for i := range ms {
		ms[i].Webhook = monitoring.MaskWebhook(ms[i].Webhook)
	}
	return ms, err
}

// MonitorRequest creates a monitor.
type MonitorRequest struct {
	Domain     string `json:"domain"`
	Minutes    int    `json:"minutes"`
	Discovery  bool   `json:"discovery"`
	Webhook    string `json:"webhook"`
	Authorized bool   `json:"authorized"`
}

// AddMonitor creates a monitor and runs it for the first time.
func (a *App) AddMonitor(r MonitorRequest) error {
	m, err := a.svc.AddMonitor(a.ctx, models.Monitor{Domain: r.Domain, Interval: models.Millis(time.Duration(r.Minutes) * time.Minute),
		Discovery: r.Discovery, Webhook: r.Webhook}, r.Authorized)
	if err != nil {
		return err
	}
	return a.RunMonitor(m.Domain)
}

// RunMonitor runs a monitor now, in the background.
func (a *App) RunMonitor(domain string) error {
	st, err := a.svc.Store()
	if err != nil {
		return err
	}
	ms, err := st.ListMonitors(a.ctx)
	if err != nil {
		return err
	}
	for _, m := range ms {
		if m.Domain != domain {
			continue
		}
		// Move the next run, so that the scheduler does not start it as well.
		m.NextRun = time.Now().Add(m.Interval.Duration())
		if err := st.SaveMonitor(a.ctx, m); err != nil {
			return err
		}
		s, err := a.svc.Scheduler()
		if err != nil {
			return err
		}
		s.OnRun = a.monitorRan
		a.wg.Go(func() { _, _, _ = s.RunOne(a.ctx, m) })
		return nil
	}
	return fmt.Errorf("no monitor for %s", domain)
}

func (a *App) monitorRan(m models.Monitor, _ *models.ScanJob, changes []models.Change, err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	a.shell.Emit(EventMonitor, map[string]any{"domain": m.Domain, "changes": len(changes), "error": msg})
}

// DeleteMonitor removes a monitor and keeps its history.
func (a *App) DeleteMonitor(domain string) error {
	st, err := a.svc.Store()
	if err != nil {
		return err
	}
	return st.DeleteMonitor(a.ctx, domain)
}

// ListChanges returns detected changes, newest first.
func (a *App) ListChanges(domain string) ([]models.Change, error) {
	st, err := a.svc.Store()
	if err != nil {
		return nil, err
	}
	return st.ListChanges(a.ctx, domain, 500)
}

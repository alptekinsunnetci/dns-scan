// Package app is the application layer. It wires the modules together and
// runs scans for the command line and the desktop application.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/config"
	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
	"github.com/alptekinsunnetci/dns-scan/internal/core/errs"
	"github.com/alptekinsunnetci/dns-scan/internal/core/events"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/discovery"
	"github.com/alptekinsunnetci/dns-scan/internal/discovery/passive"
	"github.com/alptekinsunnetci/dns-scan/internal/discovery/wordlist"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/engine"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/lookup"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/records"
	"github.com/alptekinsunnetci/dns-scan/internal/intelligence"
	"github.com/alptekinsunnetci/dns-scan/internal/monitoring"
	"github.com/alptekinsunnetci/dns-scan/internal/security"
	"github.com/alptekinsunnetci/dns-scan/internal/security/rule"
	"github.com/alptekinsunnetci/dns-scan/internal/storage"
)

// Scan kinds.
const (
	KindScan         = "scan"
	KindRecords      = "records"
	KindDiscover     = "discover"
	KindAudit        = "audit"
	KindIntelligence = "intelligence"
)

// Service runs scans. It is safe for concurrent use.
type Service struct {
	log *slog.Logger

	mu    sync.Mutex
	cfg   config.Config
	eng   *engine.Engine
	store *storage.Store

	// Overridable for tests.
	passive  func() []passive.Provider
	security security.Options
	intel    intelligence.Options
}

// New creates a service.
func New(cfg config.Config, log *slog.Logger) (*Service, error) {
	s := &Service{log: log, passive: passive.Default}
	return s, s.Configure(cfg)
}

// Configure applies a new configuration. Running scans finish with the old one.
func (s *Service) Configure(cfg config.Config) error {
	rs, err := cfg.ResolverList()
	if err != nil {
		return err
	}
	eng, err := engine.New(engine.Options{
		Resolvers:   rs,
		Timeout:     time.Duration(cfg.DNS.Timeout),
		Retries:     cfg.DNS.Retries,
		Concurrency: cfg.Scanner.Concurrency,
		RateLimit:   cfg.Scanner.RateLimit,
		GlobalRate:  cfg.Scanner.GlobalRateLimit,
		CacheSize:   cfg.DNS.CacheSize,
		IPv4:        cfg.DNS.PreferIPv4,
		IPv6:        cfg.DNS.PreferIPv6,
		Logger:      s.log,
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.eng != nil {
		s.eng.Close()
	}
	if s.store != nil && s.cfg.Storage.Path != cfg.Storage.Path {
		s.store.Close()
		s.store = nil
	}
	s.cfg, s.eng = cfg, eng
	return nil
}

// Close releases all resources.
func (s *Service) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eng.Close()
	if s.store != nil {
		s.store.Close()
		s.store = nil
	}
}

// Config returns the active configuration.
func (s *Service) Config() config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

// Engine returns the DNS engine.
func (s *Service) Engine() *engine.Engine {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.eng
}

// Store opens the database on first use.
func (s *Service) Store() (*storage.Store, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		st, err := storage.Open(config.ExpandPath(s.cfg.Storage.Path))
		if err != nil {
			return nil, err
		}
		s.store = st
	}
	return s.store, nil
}

// Authorized reports whether the configuration lists d or a parent of it.
func Authorized(cfg config.Config, d string) bool {
	return slices.ContainsFunc(cfg.Scope.AuthorizedDomains, func(a string) bool { return domain.InScope(d, a) })
}

// NeedsAuthorization reports whether the options include active assessment.
func NeedsAuthorization(o models.ScanOptions) bool { return o.Discovery || o.Audit }

// Request describes one scan.
type Request struct {
	Kind    string
	Target  string // domain; for intelligence also an IP address
	Options models.ScanOptions
	// Authorized states that the user confirmed they may assess the target.
	Authorized bool
	Save       bool
}

// Scan runs a scan. On cancellation it returns the partial job, marked as
// cancelled, and no error. An error means that the scan could not start or
// that its result could not be saved; in the latter case the job is returned.
func (s *Service) Scan(ctx context.Context, req Request, sink events.Sink) (*models.ScanJob, error) {
	target := req.Target
	ip, ipErr := netip.ParseAddr(target)
	isIP := ipErr == nil
	if isIP {
		if req.Kind != KindIntelligence {
			return nil, fmt.Errorf("%w: %q is an IP address", errs.ErrInvalidDomain, target)
		}
		target = ip.Unmap().String()
	} else {
		var err error
		if target, err = domain.NormalizeTarget(target); err != nil {
			return nil, err
		}
	}
	cfg, eng, o := s.Config(), s.Engine(), req.Options
	if NeedsAuthorization(o) && !req.Authorized && !Authorized(cfg, target) {
		return nil, fmt.Errorf("%w: %s", errs.ErrNotAuthorized, target)
	}
	var types []uint16
	if o.Records {
		if len(o.Types) == 0 {
			o.Types = records.Default
		}
		for _, t := range o.Types {
			v, err := records.ParseType(t)
			if err != nil {
				return nil, err
			}
			types = append(types, v)
		}
	}
	var words []string
	if o.Discovery {
		path := o.Wordlist
		if path == "" {
			path = cfg.Discovery.Wordlist
		}
		var err error
		if words, err = wordlist.Load(config.ExpandPath(path)); err != nil {
			return nil, err
		}
	}

	ctx, counters := engine.Track(ctx)
	job := &models.ScanJob{Kind: req.Kind, Domain: target, Status: models.StatusRunning, Options: o,
		StartedAt: time.Now().UTC(), Errors: []models.ScanError{}}
	s.log.Info("scan started", "kind", req.Kind, "domain", target)

	stage := func(name string, f func()) {
		if ctx.Err() != nil {
			return
		}
		sink.Emit(events.Event{Kind: events.StageStarted, Stage: name, Domain: target})
		f()
		sink.Emit(events.Event{Kind: events.StageFinished, Stage: name, Domain: target})
	}
	fail := func(stage string, err error) {
		job.Errors = append(job.Errors, models.ScanError{Stage: stage, Target: target, Message: err.Error()})
		job.Status = models.StatusFailed
	}

	exists := isIP
	if !isIP {
		_, rcode, err := lookup.Answer(ctx, eng, target, dns.TypeSOA)
		switch {
		case ctx.Err() != nil:
		case err != nil && !o.Audit:
			exists = true // the individual queries report their own errors
		case err != nil:
			// A broken delegation is exactly what an audit should explain.
			exists = true
			job.Errors = append(job.Errors, models.ScanError{Stage: "preflight", Target: target, Message: err.Error()})
		case rcode == dns.RcodeNameError:
			fail("preflight", errors.New("the domain does not exist (NXDOMAIN)"))
		default:
			exists = true
		}
	}
	if exists {
		if o.Records {
			stage(events.StageRecords, func() { s.records(ctx, eng, job, types, sink) })
		}
		if o.Discovery {
			stage(events.StageDiscovery, func() {
				do := discovery.Options{Words: words, WildcardDetection: cfg.Discovery.WildcardDetection,
					Validate: cfg.Discovery.ValidateRecords, Depth: o.RecursiveDepth,
					Concurrency: cfg.Scanner.Concurrency, MaxRetries: cfg.Scanner.MaxRetries}
				if o.Passive {
					do.Passive = s.passive()
				}
				job.Discovery, _ = discovery.Run(ctx, eng, target, do, sink)
				if n := job.Discovery.Failed; n > 0 {
					job.Errors = append(job.Errors, models.ScanError{Stage: events.StageDiscovery, Target: target,
						Message: fmt.Sprintf("%d of %d names could not be checked", n, job.Discovery.Candidates)})
				}
			})
		}
		if o.Audit {
			stage(events.StageAudit, func() {
				so := s.security
				so.DNSSEC, so.AXFR = cfg.Security.DNSSECValidation, o.AXFR
				so.Selectors = append(slices.Clone(o.DKIMSelectors), cfg.Security.DKIMSelectors...)
				audit, es := security.Audit(ctx, eng, target, so, sink)
				if job.Discovery != nil {
					audit.Findings = append(audit.Findings, security.Assets(job.Discovery.Assets)...)
					rule.Sort(audit.Findings)
					audit.Counts = rule.Count(audit.Findings)
				}
				job.Audit = audit
				job.Errors = append(job.Errors, es...)
			})
		}
		if o.Intelligence {
			stage(events.StageIntelligence, func() {
				io := s.intel
				io.Concurrency = cfg.Scanner.Concurrency
				if o.RDAP && io.RDAP == nil {
					io.RDAP = intelligence.NewRDAP()
				}
				if job.Discovery != nil {
					io.Assets = job.Discovery.Assets
				}
				var es []models.ScanError
				job.Intelligence, es = intelligence.Analyze(ctx, eng, target, io, sink)
				job.Errors = append(job.Errors, es...)
			})
		}
	}

	job.FinishedAt = time.Now().UTC()
	job.Stats = counters.Snapshot()
	switch {
	case ctx.Err() != nil:
		// Errors caused by the cancellation itself carry no information.
		job.Status, job.Errors = models.StatusCancelled, []models.ScanError{}
	case job.Status == models.StatusRunning:
		job.Status = models.StatusCompleted
	}
	s.log.Info("scan finished", "domain", target, "status", job.Status, "queries", job.Stats.Queries,
		"duration", job.FinishedAt.Sub(job.StartedAt).Round(time.Millisecond))
	if req.Save {
		if err := s.save(context.WithoutCancel(ctx), job); err != nil {
			return job, fmt.Errorf("save scan: %w", err)
		}
	}
	return job, nil
}

func (s *Service) save(ctx context.Context, job *models.ScanJob) error {
	st, err := s.Store()
	if err != nil {
		return err
	}
	return st.SaveScan(ctx, job)
}

func (s *Service) records(ctx context.Context, eng *engine.Engine, job *models.ScanJob, types []uint16, sink events.Sink) {
	job.Records = make([]models.RecordSet, len(types))
	var wg sync.WaitGroup
	var mu sync.Mutex
	done, answered := 0, 0
	for i, t := range types {
		wg.Go(func() {
			set := eng.Lookup(ctx, job.Domain, t)
			mu.Lock()
			defer mu.Unlock()
			job.Records[i] = set
			done++
			if set.Answered() {
				answered++
			}
			sink.Emit(events.Event{Kind: events.Progress, Stage: events.StageRecords, Domain: job.Domain, Done: done, Total: len(types)})
		})
	}
	wg.Wait()
	for _, set := range job.Records {
		if !set.Answered() {
			msg := set.Error
			if msg == "" {
				msg = "server returned " + set.Status
			}
			job.Errors = append(job.Errors, models.ScanError{Stage: events.StageRecords, Target: set.Name + " " + set.Type, Message: msg})
		}
	}
	if answered == 0 {
		job.Status = models.StatusFailed
	}
}

// AddMonitor validates and stores a monitor.
func (s *Service) AddMonitor(ctx context.Context, m models.Monitor, authorized bool) (models.Monitor, error) {
	d, err := domain.NormalizeTarget(m.Domain)
	if err != nil {
		return m, err
	}
	m.Domain = d
	if m.Interval.Duration() < monitoring.MinInterval {
		return m, fmt.Errorf("the interval must be at least %s", monitoring.MinInterval)
	}
	if m.Discovery && !authorized && !Authorized(s.Config(), d) {
		return m, fmt.Errorf("%w: %s", errs.ErrNotAuthorized, d)
	}
	if m.Webhook != "" {
		if err := monitoring.ValidateWebhook(m.Webhook); err != nil {
			return m, err
		}
	}
	m.Enabled, m.CreatedAt, m.NextRun = true, time.Now().UTC(), time.Now().UTC()
	st, err := s.Store()
	if err != nil {
		return m, err
	}
	return m, st.SaveMonitor(ctx, m)
}

// Scheduler returns a scheduler that uses this service.
func (s *Service) Scheduler() (*monitoring.Scheduler, error) {
	st, err := s.Store()
	if err != nil {
		return nil, err
	}
	return &monitoring.Scheduler{
		Store: st, Notifier: monitoring.Webhook{}, Log: s.log,
		Scan: func(ctx context.Context, m models.Monitor) (*models.ScanJob, error) {
			// Permission was confirmed when the monitor was created.
			job, err := s.Scan(ctx, Request{Kind: monitoring.Kind, Target: m.Domain, Authorized: true,
				Options: models.ScanOptions{Records: true, Types: monitoring.Types, Discovery: m.Discovery}}, nil)
			switch {
			case err != nil:
				return nil, err
			case job.Status == models.StatusCancelled:
				return job, context.Canceled
			case job.Status != models.StatusCompleted:
				if len(job.Errors) > 0 {
					return job, job.Errors[0]
				}
				return job, errors.New("the scan failed")
			}
			return job, nil
		},
		Gone: func(ctx context.Context, host string) bool {
			h, err := lookup.Resolve(ctx, s.Engine(), host)
			return err == nil && !h.Dangling && len(h.IPs()) == 0
		},
	}, nil
}

// Package monitoring runs scheduled scans and reports DNS changes.
package monitoring

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

// Kind is the ScanJob kind of monitoring scans.
const Kind = "monitor"

// MinInterval is the shortest allowed interval.
const MinInterval = time.Minute

// Types are the record types compared between scans. SOA serials and HTTPS
// hints change without operational meaning and are left out.
var Types = []string{"A", "AAAA", "CNAME", "NS", "MX", "TXT", "CAA", "DS", "DNSKEY"}

// TypeHost is the change type for discovered hosts.
const TypeHost = "HOST"

// Compare lists the differences between two scans of a domain. Only questions
// answered in both scans are compared, so a failed query is never reported as
// a change. gone confirms that a host missing from cur really disappeared.
func Compare(prev, cur *models.ScanJob, gone func(host string) bool) []models.Change {
	if prev == nil || cur == nil {
		return nil
	}
	var out []models.Change
	add := func(action, typ, name, value string) {
		out = append(out, models.Change{Domain: cur.Domain, ScanID: cur.ID, Action: action, Type: typ,
			Name: name, Value: value, DetectedAt: cur.FinishedAt})
	}
	type key struct{ name, typ string }
	before := map[key]models.RecordSet{}
	for _, s := range prev.Records {
		before[key{s.Name, s.Type}] = s
	}
	for _, s := range cur.Records {
		old, ok := before[key{s.Name, s.Type}]
		if !ok || !old.Answered() || !s.Answered() || !slices.Contains(Types, s.Type) {
			continue
		}
		a, b := values(old), values(s)
		for _, v := range a {
			if !slices.Contains(b, v) {
				add(models.ChangeRemoved, s.Type, s.Name, v)
			}
		}
		for _, v := range b {
			if !slices.Contains(a, v) {
				add(models.ChangeAdded, s.Type, s.Name, v)
			}
		}
	}
	if prev.Discovery == nil || cur.Discovery == nil {
		return out
	}
	old, now := map[string]models.Asset{}, map[string]models.Asset{}
	for _, a := range prev.Discovery.Assets {
		old[a.Host] = a
	}
	for _, a := range cur.Discovery.Assets {
		now[a.Host] = a
		if _, ok := old[a.Host]; !ok {
			add(models.ChangeAdded, TypeHost, a.Host, describe(a))
		}
	}
	for _, a := range prev.Discovery.Assets {
		if _, ok := now[a.Host]; !ok && gone(a.Host) {
			add(models.ChangeRemoved, TypeHost, a.Host, describe(a))
		}
	}
	return out
}

func values(s models.RecordSet) []string {
	var out []string
	for _, r := range s.Records {
		if r.Type == s.Type && !slices.Contains(out, r.Value) {
			out = append(out, r.Value)
		}
	}
	slices.Sort(out)
	return out
}

func describe(a models.Asset) string {
	return strings.Join(append(slices.Clone(a.CNAMEs), a.IPs()...), ", ")
}

// Store is the persistence the scheduler needs.
type Store interface {
	ClaimDue(ctx context.Context, now time.Time) ([]models.Monitor, error)
	FinishMonitor(ctx context.Context, domain string, at time.Time, err error) error
	LastScan(ctx context.Context, domain, kind string) (*models.ScanJob, error)
	SaveScan(ctx context.Context, job *models.ScanJob) error
	SaveChanges(ctx context.Context, changes []models.Change) error
}

// Scheduler runs due monitors.
type Scheduler struct {
	Store Store
	// Scan performs the scan for a monitor without saving it.
	Scan func(ctx context.Context, m models.Monitor) (*models.ScanJob, error)
	// Gone reports whether a host no longer exists.
	Gone     func(ctx context.Context, host string) bool
	Notifier Notifier
	Log      *slog.Logger
	// OnRun, if set, is called after every run.
	OnRun func(m models.Monitor, job *models.ScanJob, changes []models.Change, err error)
}

// Run checks for due monitors until ctx is cancelled.
func (s *Scheduler) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := s.Tick(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("monitoring failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick runs every due monitor once and returns how many ran.
func (s *Scheduler) Tick(ctx context.Context) (int, error) {
	due, err := s.Store.ClaimDue(ctx, time.Now())
	if err != nil {
		return 0, err
	}
	for i, m := range due {
		if ctx.Err() != nil {
			return i, ctx.Err()
		}
		job, changes, err := s.RunOne(ctx, m)
		if err != nil {
			s.Log.Warn("monitor run failed", "domain", m.Domain, "error", err)
		} else {
			s.Log.Info("monitor run finished", "domain", m.Domain, "scan", job.ID, "changes", len(changes))
		}
	}
	return len(due), nil
}

// RunOne scans one monitored domain, stores the result and reports changes.
func (s *Scheduler) RunOne(ctx context.Context, m models.Monitor) (job *models.ScanJob, changes []models.Change, err error) {
	defer func() {
		// The outcome is recorded even if ctx was cancelled during the run.
		ferr := s.Store.FinishMonitor(context.WithoutCancel(ctx), m.Domain, time.Now(), err)
		err = errors.Join(err, ferr)
		if s.OnRun != nil {
			s.OnRun(m, job, changes, err)
		}
	}()
	prev, err := s.Store.LastScan(ctx, m.Domain, Kind)
	if err != nil {
		return nil, nil, err
	}
	job, err = s.Scan(ctx, m)
	if err != nil {
		return job, nil, err
	}
	job.Kind = Kind
	if err := s.Store.SaveScan(ctx, job); err != nil {
		return job, nil, err
	}
	changes = Compare(prev, job, func(h string) bool { return s.Gone(ctx, h) })
	if len(changes) == 0 {
		return job, nil, nil
	}
	if err := s.Store.SaveChanges(ctx, changes); err != nil {
		return job, changes, err
	}
	if m.Webhook != "" && s.Notifier != nil {
		if err := s.Notifier.Notify(ctx, m, changes); err != nil {
			return job, changes, fmt.Errorf("webhook: %w", err)
		}
	}
	return job, changes, nil
}

// Notifier delivers changes to the outside.
type Notifier interface {
	Notify(ctx context.Context, m models.Monitor, changes []models.Change) error
}

// Webhook posts changes as JSON to the URL of the monitor.
type Webhook struct{ Client *http.Client }

type payload struct {
	SchemaVersion string          `json:"schema_version"`
	Event         string          `json:"event"`
	Domain        string          `json:"domain"`
	ScanID        string          `json:"scan_id"`
	Changes       []models.Change `json:"changes"`
}

// Notify implements Notifier. Errors never contain the URL, because webhook
// URLs usually embed a secret.
func (w Webhook) Notify(ctx context.Context, m models.Monitor, changes []models.Change) error {
	b, err := json.Marshal(payload{models.SchemaVersion, "dns.changed", m.Domain, changes[0].ScanID, changes})
	if err != nil {
		return err
	}
	c := w.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-time.After(time.Duration(attempt) * time.Second):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if err = post(ctx, c, m.Webhook, b); err == nil {
			return nil
		}
	}
	return err
}

func post(ctx context.Context, c *http.Client, u string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "dns-scan/2")
	res, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("the server returned HTTP %d", res.StatusCode)
	}
	return nil
}

// ValidateWebhook checks a webhook URL.
func ValidateWebhook(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("the webhook must be an http(s) URL")
	}
	return nil
}

// MaskWebhook hides everything but the host of a webhook URL.
func MaskWebhook(s string) string {
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return "***"
	}
	return u.Scheme + "://" + u.Host + "/***"
}

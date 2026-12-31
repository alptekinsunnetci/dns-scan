// Package storage persists scans, assets, monitors and changes in SQLite.
package storage

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure Go driver, no cgo

	"github.com/alptekinsunnetci/dns-scan/internal/core/errs"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/security/rule"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Store is a SQLite database. Several processes may use the same file.
type Store struct{ db *sql.DB }

// Open opens or creates the database and applies pending migrations.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	// Create the file ourselves so that it is private from the start.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	f.Close()
	db, err := sql.Open("sqlite", path+"?_txlock=immediate&_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	s := &Store{db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open database %s: %w", path, err)
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	files, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		return err
	}
	slices.Sort(files)
	return s.tx(context.Background(), func(tx *sql.Tx) error {
		var have int
		if err := tx.QueryRow("PRAGMA user_version").Scan(&have); err != nil {
			return err
		}
		if have > len(files) {
			return fmt.Errorf("it was created by a newer version of dns-scan (schema %d, supported %d)", have, len(files))
		}
		for i, f := range files[have:] {
			b, err := migrationFS.ReadFile(f)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(string(b)); err != nil {
				return fmt.Errorf("migration %s: %w", f, err)
			}
			if _, err := tx.Exec("PRAGMA user_version = " + strconv.Itoa(have+i+1)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

func ms(t time.Time) int64     { return t.UnixMilli() }
func fromMS(v int64) time.Time { return time.UnixMilli(v).UTC() }

func formatID(id int64) string { return fmt.Sprintf("scan-%03d", id) }

func parseID(s string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(s), "scan-"), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %q is not a scan ID", errs.ErrNotFound, s)
	}
	return id, nil
}

// SaveScan stores a finished scan, sets job.ID and updates the asset history.
func (s *Store) SaveScan(ctx context.Context, job *models.ScanJob) error {
	records, assets := 0, 0
	for _, r := range job.Records {
		records += len(r.Records)
	}
	counts := map[models.Severity]int{}
	if job.Audit != nil {
		counts = rule.Count(job.Audit.Findings)
	}
	if job.Discovery != nil {
		assets = len(job.Discovery.Assets)
	}
	findings, err := json.Marshal(counts)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO scans
			(kind, domain, status, started_at, finished_at, schema_version, records, assets, findings, result)
			VALUES (?,?,?,?,?,?,?,?,?,'')`,
			job.Kind, job.Domain, job.Status, ms(job.StartedAt), ms(job.FinishedAt), models.SchemaVersion, records, assets, string(findings))
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		job.ID = formatID(id)
		b, err := json.Marshal(job)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE scans SET result=? WHERE id=?", string(b), id); err != nil {
			return err
		}
		if job.Discovery == nil {
			return nil
		}
		for _, a := range job.Discovery.Assets {
			ips, _ := json.Marshal(a.IPs())
			if _, err := tx.ExecContext(ctx, `INSERT INTO assets (host, domain, ips, first_seen, last_seen, active)
				VALUES (?,?,?,?,?,1) ON CONFLICT(host) DO UPDATE SET ips=excluded.ips, last_seen=excluded.last_seen, active=1`,
				a.Host, a.Domain, string(ips), ms(a.DiscoveredAt), ms(a.DiscoveredAt)); err != nil {
				return err
			}
		}
		return nil
	})
}

// GetScan loads a scan by ID ("scan-001" or "1").
func (s *Store) GetScan(ctx context.Context, id string) (*models.ScanJob, error) {
	n, err := parseID(id)
	if err != nil {
		return nil, err
	}
	return s.scanRow(s.db.QueryRowContext(ctx, "SELECT result FROM scans WHERE id=?", n), "scan "+id)
}

// LastScan returns the newest completed scan of a kind for a domain, or nil.
func (s *Store) LastScan(ctx context.Context, domain, kind string) (*models.ScanJob, error) {
	job, err := s.scanRow(s.db.QueryRowContext(ctx,
		"SELECT result FROM scans WHERE domain=? AND kind=? AND status=? ORDER BY id DESC LIMIT 1",
		domain, kind, models.StatusCompleted), "")
	if errors.Is(err, errs.ErrNotFound) {
		return nil, nil
	}
	return job, err
}

func (s *Store) scanRow(row *sql.Row, what string) (*models.ScanJob, error) {
	var b string
	if err := row.Scan(&b); errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%s: %w", what, errs.ErrNotFound)
	} else if err != nil {
		return nil, err
	}
	var job models.ScanJob
	if err := json.Unmarshal([]byte(b), &job); err != nil {
		return nil, err
	}
	return &job, nil
}

// ListScans returns the newest scans, optionally for one domain.
func (s *Store) ListScans(ctx context.Context, domain string, limit int) ([]models.ScanSummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, domain, status, started_at, finished_at, records, assets, findings
		FROM scans WHERE ?1='' OR domain=?1 ORDER BY id DESC LIMIT ?2`, domain, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.ScanSummary{}
	for rows.Next() {
		var v models.ScanSummary
		var id, start, end int64
		var findings string
		if err := rows.Scan(&id, &v.Kind, &v.Domain, &v.Status, &start, &end, &v.Records, &v.Assets, &findings); err != nil {
			return nil, err
		}
		v.ID, v.StartedAt, v.FinishedAt = formatID(id), fromMS(start), fromMS(end)
		if err := json.Unmarshal([]byte(findings), &v.Findings); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// DeleteScan removes a scan.
func (s *Store) DeleteScan(ctx context.Context, id string) error {
	n, err := parseID(id)
	if err != nil {
		return err
	}
	return s.mustAffect(ctx, "scan "+id, "DELETE FROM scans WHERE id=?", n)
}

func (s *Store) mustAffect(ctx context.Context, what, query string, args ...any) error {
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, fmt.Errorf("%s: %w", what, errs.ErrNotFound))
	}
	return nil
}

// ListAssets returns every host seen for a domain.
func (s *Store) ListAssets(ctx context.Context, domain string) ([]models.AssetHistory, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host, domain, ips, first_seen, last_seen, active
		FROM assets WHERE domain=? ORDER BY host`, domain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.AssetHistory{}
	for rows.Next() {
		var a models.AssetHistory
		var first, last int64
		var ips string
		if err := rows.Scan(&a.Host, &a.Domain, &ips, &first, &last, &a.Active); err != nil {
			return nil, err
		}
		a.FirstSeen, a.LastSeen = fromMS(first), fromMS(last)
		if err := json.Unmarshal([]byte(ips), &a.IPs); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SaveMonitor creates a monitor or replaces its settings.
func (s *Store) SaveMonitor(ctx context.Context, m models.Monitor) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO monitors (domain, interval_ms, discovery, webhook, enabled, created_at, next_run)
		VALUES (?,?,?,?,?,?,?) ON CONFLICT(domain) DO UPDATE SET interval_ms=excluded.interval_ms,
		discovery=excluded.discovery, webhook=excluded.webhook, enabled=excluded.enabled, next_run=excluded.next_run`,
		m.Domain, m.Interval.Duration().Milliseconds(), m.Discovery, m.Webhook, m.Enabled, ms(m.CreatedAt), ms(m.NextRun))
	return err
}

// DeleteMonitor removes a monitor. Its history is kept.
func (s *Store) DeleteMonitor(ctx context.Context, domain string) error {
	return s.mustAffect(ctx, "monitor "+domain, "DELETE FROM monitors WHERE domain=?", domain)
}

const monitorColumns = "SELECT domain, interval_ms, discovery, webhook, enabled, created_at, last_run, next_run, last_error FROM monitors "

// ListMonitors returns all monitors.
func (s *Store) ListMonitors(ctx context.Context) ([]models.Monitor, error) {
	return s.monitors(ctx, monitorColumns+"ORDER BY domain")
}

func (s *Store) monitors(ctx context.Context, query string, args ...any) ([]models.Monitor, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.Monitor{}
	for rows.Next() {
		var m models.Monitor
		var interval, created, next int64
		var last sql.NullInt64
		if err := rows.Scan(&m.Domain, &interval, &m.Discovery, &m.Webhook, &m.Enabled, &created, &last, &next, &m.LastError); err != nil {
			return nil, err
		}
		m.Interval = models.Millis(time.Duration(interval) * time.Millisecond)
		m.CreatedAt, m.NextRun = fromMS(created), fromMS(next)
		if last.Valid {
			t := fromMS(last.Int64)
			m.LastRun = &t
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ClaimDue returns the monitors due at now and moves their next run forward in
// one step, so that two schedulers never run the same monitor.
func (s *Store) ClaimDue(ctx context.Context, now time.Time) ([]models.Monitor, error) {
	due, err := s.monitors(ctx, monitorColumns+"WHERE enabled=1 AND next_run<=? ORDER BY next_run", ms(now))
	if err != nil {
		return nil, err
	}
	var out []models.Monitor
	for _, m := range due {
		res, err := s.db.ExecContext(ctx, "UPDATE monitors SET next_run=? WHERE domain=? AND next_run=? AND enabled=1",
			ms(now.Add(m.Interval.Duration())), m.Domain, ms(m.NextRun))
		if err != nil {
			return out, err
		}
		if n, err := res.RowsAffected(); err == nil && n == 1 {
			out = append(out, m)
		}
	}
	return out, nil
}

// FinishMonitor records the outcome of a run.
func (s *Store) FinishMonitor(ctx context.Context, domain string, at time.Time, runErr error) error {
	msg := ""
	if runErr != nil {
		msg = runErr.Error()
	}
	_, err := s.db.ExecContext(ctx, "UPDATE monitors SET last_run=?, last_error=? WHERE domain=?", ms(at), msg, domain)
	return err
}

// SaveChanges stores detected changes and deactivates removed hosts.
func (s *Store) SaveChanges(ctx context.Context, changes []models.Change) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, c := range changes {
			if _, err := tx.ExecContext(ctx, `INSERT INTO changes (domain, scan_id, action, type, name, value, detected_at)
				VALUES (?,?,?,?,?,?,?)`, c.Domain, c.ScanID, c.Action, c.Type, c.Name, c.Value, ms(c.DetectedAt)); err != nil {
				return err
			}
			if c.Type == "HOST" && c.Action == models.ChangeRemoved {
				if _, err := tx.ExecContext(ctx, "UPDATE assets SET active=0 WHERE host=?", c.Name); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// ListChanges returns the newest changes, optionally for one domain.
func (s *Store) ListChanges(ctx context.Context, domain string, limit int) ([]models.Change, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT domain, scan_id, action, type, name, value, detected_at
		FROM changes WHERE ?1='' OR domain=?1 ORDER BY id DESC LIMIT ?2`, domain, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.Change{}
	for rows.Next() {
		var c models.Change
		var at int64
		if err := rows.Scan(&c.Domain, &c.ScanID, &c.Action, &c.Type, &c.Name, &c.Value, &at); err != nil {
			return nil, err
		}
		c.DetectedAt = fromMS(at)
		out = append(out, c)
	}
	return out, rows.Err()
}

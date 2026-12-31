// Package reporting renders scans for people and programs.
package reporting

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

// Formats lists the supported output formats.
var Formats = []string{"terminal", "json", "csv", "html"}

// Options configures rendering.
type Options struct {
	Format  string
	Color   bool
	Version string
	Now     time.Time // default: current time
}

// Document is the top level of the JSON output.
type Document struct {
	SchemaVersion string            `json:"schema_version"`
	Generator     string            `json:"generator"`
	GeneratedAt   time.Time         `json:"generated_at"`
	Scans         []*models.ScanJob `json:"scans"`
}

// Write renders jobs to w.
func Write(w io.Writer, jobs []*models.ScanJob, o Options) error {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	doc := Document{models.SchemaVersion, "dns-scan " + o.Version, o.Now.UTC().Truncate(time.Second), jobs}
	switch o.Format {
	case "terminal", "":
		return writeTerminal(w, jobs, o.Color)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(doc)
	case "csv":
		return writeCSV(w, jobs)
	case "html":
		return writeHTML(w, doc)
	}
	return fmt.Errorf("unknown format %q (use %s)", o.Format, strings.Join(Formats, ", "))
}

// WriteFile renders to a file that only the owner can read. The file appears
// under its final name only when it is complete.
func WriteFile(path string, jobs []*models.ScanJob, o Options) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".dns-scan-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := Write(tmp, jobs, o); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// FormatFromPath guesses the format from a file extension.
func FormatFromPath(path string) (string, bool) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		return "json", true
	case ".csv":
		return "csv", true
	case ".html", ".htm":
		return "html", true
	case ".txt":
		return "terminal", true
	}
	return "", false
}

var csvHeader = []string{"scan_id", "domain", "section", "name", "type", "value", "ttl", "status", "severity", "detail", "source"}

// writeCSV writes one flat table. The section column tells record, host,
// finding, ip and nameserver rows apart.
func writeCSV(w io.Writer, jobs []*models.ScanJob) error {
	cw := csv.NewWriter(w)
	_ = cw.Write(csvHeader)
	for _, j := range jobs {
		row := func(section, name, typ, value, ttl, status, severity, detail, source string) {
			cells := []string{j.ID, j.Domain, section, name, typ, value, ttl, status, severity, detail, source}
			for i, c := range cells {
				cells[i] = safeCell(c)
			}
			_ = cw.Write(cells)
		}
		for _, s := range j.Records {
			if len(s.Records) == 0 {
				row("record", s.Name, s.Type, "", "", s.Status, "", s.Error, s.Resolver)
			}
			for _, r := range s.Records {
				row("record", r.Domain, r.Type, r.Value, strconv.FormatUint(uint64(r.TTL), 10), s.Status, "", "", r.Resolver)
			}
		}
		if j.Discovery != nil {
			for _, a := range j.Discovery.Assets {
				status := "active"
				if a.Dangling {
					status = "dangling"
				}
				row("host", a.Host, "", strings.Join(a.IPs(), " "), "", status, "", strings.Join(a.CNAMEs, " > "), strings.Join(a.Sources, " "))
			}
		}
		if j.Audit != nil {
			for _, f := range j.Audit.Findings {
				row("finding", f.Asset, f.RuleID, f.Title, "", f.Kind, string(f.Severity), strings.Join(f.Evidence, "; "), "")
			}
		}
		if j.Intelligence != nil {
			for _, ip := range j.Intelligence.IPs {
				asn := ""
				if ip.ASN != 0 {
					asn = "AS" + strconv.FormatUint(uint64(ip.ASN), 10)
				}
				detail := strings.TrimSpace(ip.ASName + " " + ip.Special)
				row("ip", strings.Join(ip.Hosts, " "), asn, ip.IP, "", ip.Prefix, "", detail, ip.Provenance.Source)
			}
			for _, n := range j.Intelligence.Nameservers {
				row("nameserver", n.Host, "NS", strings.Join(slices.Concat(n.IPv4, n.IPv6), " "), "", strconv.FormatUint(uint64(n.Serial), 10), "", n.Error, "")
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

// safeCell stops spreadsheets from running DNS data as a formula.
func safeCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

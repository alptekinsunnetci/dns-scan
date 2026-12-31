package reporting

import (
	_ "embed"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

//go:embed report.html
var reportHTML string

var reportTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"join":  strings.Join,
	"lower": func(s models.Severity) string { return strings.ToLower(string(s)) },
	"time":  func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") },
	"took": func(j *models.ScanJob) string {
		return j.FinishedAt.Sub(j.StartedAt).Round(10 * time.Millisecond).String()
	},
	"severities": func() []models.Severity {
		return models.Severities
	},
	"empty": func(sets []models.RecordSet) string {
		var out []string
		for _, s := range sets {
			if len(s.Records) == 0 && s.Answered() {
				out = append(out, s.Type)
			}
		}
		return strings.Join(out, ", ")
	},
}).Parse(reportHTML))

func writeHTML(w io.Writer, doc Document) error { return reportTemplate.Execute(w, doc) }

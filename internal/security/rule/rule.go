// Package rule is the catalogue of audit rules. IDs are stable: never reuse
// one, and raise Version when the meaning or severity of a rule changes.
package rule

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

// Text is the human-readable part of a rule.
type Text struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Remediation string `json:"remediation"`
}

// Rule defines one check outcome.
type Rule struct {
	ID       string
	Version  int
	Severity models.Severity
	Kind     string
	Category string
	EN, TR   Text
}

// Categories, in display order.
var Categories = []string{"DNSSEC", "Email", "Certificates", "Nameservers", "Zone"}

var byID = func() map[string]Rule {
	m := make(map[string]Rule, len(catalogue))
	for _, r := range catalogue {
		if _, dup := m[r.ID]; dup {
			panic("duplicate rule " + r.ID)
		}
		if r.Version == 0 {
			r.Version = 1
		}
		if r.Kind == "" {
			r.Kind = models.KindObservation
		}
		m[r.ID] = r
	}
	return m
}()

// New creates a finding from a rule. Unknown IDs are programming errors.
func New(id, asset string, evidence ...string) models.Finding {
	r, ok := byID[id]
	if !ok {
		panic("unknown rule " + id)
	}
	if evidence == nil {
		evidence = []string{}
	}
	return models.Finding{
		RuleID: r.ID, RuleVersion: r.Version, Severity: r.Severity, Kind: r.Kind, Category: r.Category,
		Title: r.EN.Title, Description: r.EN.Description, Remediation: r.EN.Remediation,
		Asset: asset, Evidence: evidence, Timestamp: time.Now().UTC(),
	}
}

// All returns every rule.
func All() []Rule {
	out := make([]Rule, 0, len(byID))
	for _, r := range byID {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b Rule) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// Texts returns the rule texts in a language, keyed by rule ID.
func Texts(lang string) map[string]Text {
	out := make(map[string]Text, len(byID))
	for id, r := range byID {
		out[id] = r.EN
		if lang == "tr" {
			out[id] = r.TR
		}
	}
	return out
}

// Sort orders findings by severity, then rule and asset.
func Sort(fs []models.Finding) {
	slices.SortStableFunc(fs, func(a, b models.Finding) int {
		if d := b.Severity.Rank() - a.Severity.Rank(); d != 0 {
			return d
		}
		if c := strings.Compare(a.RuleID, b.RuleID); c != 0 {
			return c
		}
		return strings.Compare(a.Asset, b.Asset)
	})
}

// Count tallies findings by severity.
func Count(fs []models.Finding) map[models.Severity]int {
	m := make(map[models.Severity]int, len(models.Severities))
	for _, s := range models.Severities {
		m[s] = 0
	}
	for _, f := range fs {
		m[f.Severity]++
	}
	return m
}

// ParseSeverity converts user input.
func ParseSeverity(s string) (models.Severity, error) {
	v := models.Severity(strings.ToUpper(s))
	if v.Rank() == 0 {
		return "", fmt.Errorf("unknown severity %q (use info, low, medium, high or critical)", s)
	}
	return v, nil
}

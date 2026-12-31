package rule

import (
	"regexp"
	"slices"
	"testing"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

func TestCatalogue(t *testing.T) {
	id := regexp.MustCompile(`^[A-Z]+-\d{3}$`)
	for _, r := range All() {
		if !id.MatchString(r.ID) || r.Version < 1 || r.Severity.Rank() == 0 || !slices.Contains(Categories, r.Category) {
			t.Errorf("%s: incomplete rule %+v", r.ID, r)
		}
		for lang, x := range map[string]Text{"en": r.EN, "tr": r.TR} {
			if x.Title == "" || x.Description == "" {
				t.Errorf("%s: missing %s text", r.ID, lang)
			}
			if r.Severity != models.SeverityInfo && x.Remediation == "" {
				t.Errorf("%s: missing %s remediation", r.ID, lang)
			}
		}
	}
}

func TestSortAndCount(t *testing.T) {
	fs := []models.Finding{New("SPF-008", "b"), New("SPF-001", "a"), New("NS-003", "a"), New("DMARC-001", "a")}
	Sort(fs)
	if fs[0].RuleID != "NS-003" || fs[1].RuleID != "DMARC-001" || fs[3].RuleID != "SPF-008" {
		t.Errorf("%+v", fs)
	}
	if c := Count(fs); c[models.SeverityMedium] != 2 || c[models.SeverityCritical] != 0 || len(c) != 5 {
		t.Errorf("%v", c)
	}
}

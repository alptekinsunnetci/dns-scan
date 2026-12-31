package reporting

import (
	"bytes"
	"encoding/csv"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/security/rule"
)

var update = flag.Bool("update", false, "rewrite golden files")

const evil = `<script>alert(1)</script>`

// sample fills every part of the schema.
func sample() []*models.ScanJob {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	f := rule.New("AXFR-001", "ns1.d.com", evil)
	f.Timestamp = at
	prov := models.Provenance{Source: "test", RetrievedAt: at, Note: "n"}
	return []*models.ScanJob{{
		ID: "scan-001", Kind: "scan", Domain: "d.com", Status: "completed", StartedAt: at, FinishedAt: at.Add(1500 * time.Millisecond),
		Options: models.ScanOptions{Records: true, Types: []string{"A", "TXT"}},
		Records: []models.RecordSet{
			{Name: "d.com", Type: "TXT", Status: "NOERROR", Resolver: "r", Duration: models.Millis(12345 * time.Microsecond), Authenticated: true, Records: []models.DNSResult{
				{Domain: "d.com", Type: "TXT", Class: "IN", TTL: 60, Value: "=HYPERLINK(\"x\")", Resolver: "r", Transport: "udp", Duration: models.Millis(time.Millisecond), Timestamp: at},
				{Domain: "d.com", Type: "TXT", Class: "IN", TTL: 60, Value: evil + "\x1b[2J", Resolver: "r", Transport: "udp", Timestamp: at}}},
			{Name: "d.com", Type: "AAAA", Status: "NOERROR", Records: []models.DNSResult{}},
		},
		Discovery: &models.Discovery{Domain: "d.com", Candidates: 10, Suppressed: 1, Wildcards: []models.Wildcard{{Base: "x.d.com", Values: []string{"192.0.2.1"}}},
			Sources: []models.SourceStatus{{Name: "wordlist", Found: 1}, {Name: "crt.sh", Error: "HTTP 502"}},
			Assets: []models.Asset{{Host: "www.d.com", Domain: "d.com", IPv4: []string{"192.0.2.1"}, IPv6: []string{}, CNAMEs: []string{}, Sources: []string{"wordlist"}, Validated: true, DiscoveredAt: at},
				{Host: "old.d.com", Domain: "d.com", IPv4: []string{}, IPv6: []string{}, CNAMEs: []string{"gone.net"}, Dangling: true, Sources: []string{"wordlist"}, DiscoveredAt: at}}},
		Audit: &models.Audit{Domain: "d.com", Findings: []models.Finding{f}, Counts: rule.Count([]models.Finding{f}),
			DNSSEC: &models.DNSSECResult{Name: "d.com", Status: "bogus", Reason: "r", SignatureExpires: &at, Chain: []models.DNSSECStep{{Zone: ".", Status: "secure", KeyTags: []uint16{1}, Algorithms: []string{"RSASHA256"}, DSTags: []uint16{1}, Detail: "ok"}}}},
		Intelligence: &models.Intelligence{Target: "d.com",
			IPs:          []models.IPInfo{{IP: "192.0.2.1", Hosts: []string{"www.d.com"}, ASN: 64500, ASName: "TEST", Prefix: "192.0.2.0/24", Country: "ZZ", Registry: "x", Allocated: "2020-01-01", PTR: []string{"p.d.com"}, Provenance: prov}},
			Nameservers:  []models.NameserverInfo{{Host: "ns1.d.com", IPv4: []string{"192.0.2.3"}, IPv6: []string{}, ASNs: []uint32{64500}, Prefixes: []string{"192.0.2.0/24"}, Authoritative: true, Serial: 7, Latency: models.Millis(time.Millisecond)}},
			Families:     []models.FamilyComparison{{Role: "web", IPv4: 1, IPv4ASNs: []uint32{64500}, IPv6ASNs: []uint32{}}},
			Resolvers:    []models.ResolverComparison{{Name: "d.com", Type: "A", Answers: []models.ResolverAnswer{{Resolver: "r", Status: "NOERROR", Values: []string{"192.0.2.1"}}}}},
			Registration: &models.Registration{Handle: "h", Registrar: "Reg", Created: "2020", Updated: "2021", Expires: "2030", Status: []string{"active"}, Nameservers: []string{"ns1.d.com"}, Provenance: prov}},
		Stats:  models.Stats{Queries: 5, CacheHits: 1},
		Errors: []models.ScanError{{Stage: "audit", Target: "CAA", Message: "timeout"}},
	}}
}

func render(t *testing.T, format string, color bool) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, sample(), Options{Format: format, Color: color, Version: "test", Now: time.Date(2026, 1, 2, 3, 4, 6, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// The golden file is the public schema. If this test fails, the output format
// changed: decide whether models.SchemaVersion must change, then run
// go test ./internal/reporting -update
func TestJSONSchemaIsStable(t *testing.T) {
	got := render(t, "json", false)
	path := filepath.Join("testdata", "schema-"+models.SchemaVersion+".json")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Error("the JSON output differs from the golden file")
	}
}

func TestCSV(t *testing.T) {
	rows, err := csv.NewReader(strings.NewReader(render(t, "csv", false))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	sections := map[string]int{}
	for _, r := range rows[1:] {
		sections[r[2]]++
		for _, c := range r {
			if strings.HasPrefix(c, "=") {
				t.Errorf("formula in cell %q", c)
			}
		}
	}
	if sections["record"] != 3 || sections["host"] != 2 || sections["finding"] != 1 || sections["ip"] != 1 || sections["nameserver"] != 1 {
		t.Errorf("%v", sections)
	}
}

func TestHTMLEscapesData(t *testing.T) {
	out := render(t, "html", false)
	if strings.Contains(out, evil) || !strings.Contains(out, "&lt;script&gt;") {
		t.Error("DNS data was not escaped")
	}
	for _, want := range []string{"d.com", "AXFR-001", "AS64500", "old.d.com", "Reg", "</html>"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestTerminal(t *testing.T) {
	plain := render(t, "terminal", false)
	if strings.Contains(plain, "\x1b") {
		t.Error("escape sequence from DNS data or without colour")
	}
	for _, want := range []string{"HIGH", "AXFR-001", "AS64500", "no records: AAAA", "target does not exist", "HTTP 502", "saved as scan-001"} {
		if !strings.Contains(plain, want) {
			t.Errorf("missing %q in\n%s", want, plain)
		}
	}
	if colored := render(t, "terminal", true); !strings.Contains(colored, "\x1b[") || strings.Contains(colored, "\x1b[2J") {
		t.Error("colour output is wrong")
	}
}

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "r.json")
	if err := WriteFile(p, sample(), Options{Format: "json"}); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(p, sample(), Options{Format: "nope"}); err == nil {
		t.Error("unknown format accepted")
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Errorf("temporary files left behind: %v", es)
	}
}

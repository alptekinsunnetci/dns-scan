package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The configuration from the project blueprint must load unchanged.
const blueprint = `
app:
  name: dns-scan
  log_level: info
dns:
  resolvers:
    - 1.1.1.1
    - 8.8.8.8
    - endpoint: tls://9.9.9.9#dns.quad9.net
      timeout: 5s
      retries: 0
  transport: udp
  timeout: 3s
  retries: 2
  prefer_ipv4: true
  prefer_ipv6: true
scanner:
  concurrency: 100
  rate_limit: 50
  max_retries: 2
discovery:
  wildcard_detection: true
  validate_records: true
security:
  dnssec_validation: true
storage:
  driver: sqlite
  path: ~/.dns-scan/dns-scan.db
output:
  format: terminal
  color: auto
`

func TestBlueprintConfig(t *testing.T) {
	cfg := Default()
	if err := Parse([]byte(blueprint), &cfg); err != nil {
		t.Fatal(err)
	}
	rs, err := cfg.ResolverList()
	if err != nil || len(rs) != 3 {
		t.Fatal(rs, err)
	}
	if r := rs[2]; r.Transport != "dot" || r.TLSName != "dns.quad9.net" || r.Timeout.Duration() != 5*time.Second || *r.Retries != 0 {
		t.Errorf("%+v", r)
	}
}

func TestValidationReportsEveryProblem(t *testing.T) {
	cfg := Default()
	err := Parse([]byte(`
dns: {transport: carrier-pigeon, timeout: 0s, resolvers: ["1.1.1"]}
scanner: {rate_limit: -1, concurrency: 0}
scope: {authorized_domains: ["not a domain"]}
`), &cfg)
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{"dns.transport", "dns.timeout", "dns.resolvers[0]", "scanner.rate_limit", "scanner.concurrency", "scope.authorized_domains[0]"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %s in: %v", want, err)
		}
	}
	for _, bad := range []string{"dns: {timeout: fast}", "dns: {tiemout: 3s}", "nonsense"} {
		cfg := Default()
		if Parse([]byte(bad), &cfg) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSaveLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "config.yaml")
	cfg := Default()
	cfg.Scope.AuthorizedDomains = []string{"Example.com"}
	if err := Save(p, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil || got.Scope.AuthorizedDomains[0] != "example.com" || len(got.DNS.Resolvers) != 3 {
		t.Errorf("%+v, %v", got, err)
	}
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), "- 1.1.1.1\n") {
		t.Errorf("resolvers are not in short form:\n%s", b)
	}
	if _, err := Load(p + ".missing"); err == nil {
		t.Error("an explicit missing file must be an error")
	}
}

func TestExampleFileMatchesDefaults(t *testing.T) {
	cfg := Default()
	b, err := os.ReadFile("../../configs/config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := Parse(b, &cfg); err != nil {
		t.Fatal(err)
	}
	x, _ := Marshal(cfg)
	y, _ := Marshal(Default())
	if string(x) != string(y) {
		t.Errorf("example differs from the defaults:\n%s", x)
	}
}

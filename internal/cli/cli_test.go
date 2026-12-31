package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/dns/dnstest"
	"github.com/alptekinsunnetci/dns-scan/internal/reporting"
)

type env struct {
	t   *testing.T
	cfg string
	dir string
}

func newEnv(t *testing.T) env {
	t.Helper()
	w := dnstest.NewWorld()
	w.Add(&dnstest.Zone{Name: "com"})
	w.Add(&dnstest.Zone{Name: "d.com"}, "d.com. 60 IN A 192.0.2.1", "www.d.com. 60 IN A 192.0.2.1")
	addr := dnstest.Start(t, func(q *dns.Msg, tcp bool) *dns.Msg { return w.Handle(q, tcp) }).Addr
	dir := t.TempDir()
	e := env{t, filepath.Join(dir, "config.yaml"), dir}
	body := fmt.Sprintf("dns: {resolvers: [%q], timeout: 500ms}\nscanner: {rate_limit: 0, global_rate_limit: 0}\nstorage: {path: %q}\n", addr, filepath.ToSlash(filepath.Join(dir, "t.db")))
	if err := os.WriteFile(e.cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e env) run(stdin string, args ...string) (code int, out, errOut string) {
	var o, er bytes.Buffer
	code = Main(append([]string{"--config", e.cfg}, args...), strings.NewReader(stdin), &o, &er)
	return code, o.String(), er.String()
}

func (e env) ok(args ...string) string {
	e.t.Helper()
	code, out, errOut := e.run("", args...)
	if code != ExitOK {
		e.t.Fatalf("%v: exit %d\n%s%s", args, code, out, errOut)
	}
	return out
}

func TestCommands(t *testing.T) {
	e := newEnv(t)
	if out := e.ok("--help"); !strings.Contains(out, "discover") || !strings.Contains(out, "--rate-limit") {
		t.Error(out)
	}
	if out := e.ok("version"); !strings.Contains(out, "output schema") {
		t.Error(out)
	}
	if out := e.ok("records", "d.com", "--type", "A,MX"); !strings.Contains(out, "192.0.2.1") || !strings.Contains(out, "no records: MX") || strings.Contains(out, "\x1b") {
		t.Error(out)
	}
	var doc reporting.Document
	if err := json.Unmarshal([]byte(e.ok("records", "d.com", "www.d.com", "-f", "json")), &doc); err != nil || len(doc.Scans) != 2 || doc.SchemaVersion != "1.0" || doc.Scans[1].Domain != "www.d.com" {
		t.Errorf("%v %+v", err, doc)
	}
	words := filepath.Join(e.dir, "w.txt")
	_ = os.WriteFile(words, []byte("www\nnope\n"), 0o600)
	if out := e.ok("discover", "d.com", "--authorized", "-w", words); !strings.Contains(out, "www.d.com") || !strings.Contains(out, "scan-001") {
		t.Error(out)
	}
	if out := e.ok("history"); !strings.Contains(out, "scan-001") {
		t.Error(out)
	}
	report := filepath.Join(e.dir, "r.html")
	e.ok("report", "scan-001", "-o", report)
	if b, err := os.ReadFile(report); err != nil || !strings.Contains(string(b), "<!doctype html>") {
		t.Error("the extension did not select HTML", err)
	}
	e.ok("monitor", "add", "d.com", "--every", "1h", "--webhook", "https://hooks.example/secret-token")
	if out := e.ok("monitor", "list"); !strings.Contains(out, "d.com") || strings.Contains(out, "secret-token") {
		t.Error(out)
	}
	e.ok("monitor", "run", "--once")
	e.ok("monitor", "history", "d.com")
	if out := e.ok("monitor", "assets", "d.com"); !strings.Contains(out, "www.d.com") {
		t.Error(out)
	}
	e.ok("monitor", "remove", "d.com")
	e.ok("resolver", "list", "-f", "json")
	e.ok("resolver", "test")
	e.ok("resolver", "compare", "d.com")
	if out := e.ok("config", "show", "--timeout", "1s"); !strings.Contains(out, "timeout: 1s") {
		t.Error("flags are not reflected in the effective configuration:", out)
	}
	if out := e.ok("rules"); !strings.Contains(out, "DNSSEC-002") {
		t.Error(out)
	}
	e.ok("history", "delete", "scan-001")
}

func TestInputFromStdin(t *testing.T) {
	e := newEnv(t)
	code, out, errOut := e.run("d.com # apex\n\nwww.d.com\nd.com\n", "records", "-i", "-", "-f", "csv", "--type", "A")
	if code != 0 || strings.Count(out, "192.0.2.1") != 2 {
		t.Error(code, out, errOut)
	}
}

func TestExitCodes(t *testing.T) {
	e := newEnv(t)
	for _, c := range []struct {
		want int
		args []string
	}{
		{ExitUsage, []string{"records"}},
		{ExitUsage, []string{"records", "not a domain"}},
		{ExitUsage, []string{"records", "d.com", "--nope"}},
		{ExitUsage, []string{"records", "d.com", "--transport", "pigeon"}},
		{ExitUsage, []string{"records", "d.com", "-r", "1.1.1"}},
		{ExitUsage, []string{"records", "d.com", "-4", "-6"}},
		{ExitUsage, []string{"records", "d.com", "-f", "xml"}},
		{ExitUsage, []string{"history", "-f", "html"}},
		{ExitUsage, []string{"audit", "d.com"}}, // not authorized, no terminal to ask
		{ExitUsage, []string{"scan", "d.com"}},
		{ExitUsage, []string{"audit", "d.com", "--authorized", "--fail-on", "terrible"}},
		{ExitFindings, []string{"audit", "d.com", "--authorized", "--fail-on", "medium"}},
		{ExitOK, []string{"audit", "d.com", "--authorized", "--fail-on", "critical"}},
		{ExitError, []string{"records", "missing.com"}},
		{ExitError, []string{"report", "scan-999"}},
		{ExitUsage, []string{"config", "init"}}, // exists
	} {
		if code, out, errOut := e.run("", c.args...); code != c.want {
			t.Errorf("%v: exit %d, want %d\n%s%s", c.args, code, c.want, out, errOut)
		}
	}
}

func TestInvalidConfigIsReported(t *testing.T) {
	e := newEnv(t)
	_ = os.WriteFile(e.cfg, []byte("dns: {timeout: soon}"), 0o600)
	if code, _, errOut := e.run("", "records", "d.com"); code != ExitUsage || !strings.Contains(errOut, "invalid duration") {
		t.Error(code, errOut)
	}
	e.ok("config", "init", "--force")
	if _, out, _ := e.run("", "config", "path"); strings.TrimSpace(out) != e.cfg {
		t.Error(out)
	}
}

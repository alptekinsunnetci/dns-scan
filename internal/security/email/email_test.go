package email

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/core/interfaces"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/dnstest"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/engine"
)

// querier serves TXT records; "FAIL" as value makes a name return SERVFAIL.
func querier(t *testing.T, txt map[string][]string) interfaces.Querier {
	t.Helper()
	w := dnstest.NewWorld()
	w.Add(&dnstest.Zone{Name: "com"})
	for n, vs := range txt {
		var rrs []string
		for _, v := range vs {
			if v == "FAIL" {
				w.Fail[n+"."] = true
				continue
			}
			var parts []string
			for chunk := range slices.Chunk([]byte(v), 200) {
				parts = append(parts, fmt.Sprintf("%q", chunk))
			}
			rrs = append(rrs, n+". 60 IN TXT "+strings.Join(parts, " "))
		}
		w.Set(n, rrs...)
	}
	s := dnstest.Start(t, w.Handle)
	e, err := engine.New(engine.Options{Resolvers: []models.Resolver{s.Resolver()}, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}

func ids(fs []models.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func TestSPF(t *testing.T) {
	many := func(n int) string {
		var b strings.Builder
		b.WriteString("v=spf1")
		for i := range n {
			fmt.Fprintf(&b, " a:h%d.com", i)
		}
		return b.String() + " -all"
	}
	for name, c := range map[string]struct {
		txt  map[string][]string
		want string
		text string
	}{
		"missing":           {map[string][]string{"d.com": {"hello"}}, "SPF-001", ""},
		"similar prefix":    {map[string][]string{"d.com": {"v=spf10 -all"}}, "SPF-001", ""},
		"multiple":          {map[string][]string{"d.com": {"v=spf1 -all", "v=spf1 ~all"}}, "SPF-002", ""},
		"pass all":          {map[string][]string{"d.com": {"v=spf1 +all"}}, "SPF-003", ""},
		"implicit pass all": {map[string][]string{"d.com": {"v=spf1 all"}}, "SPF-003", ""},
		"neutral":           {map[string][]string{"d.com": {"v=spf1 mx ?all"}}, "SPF-004", ""},
		"no all":            {map[string][]string{"d.com": {"v=spf1 mx"}}, "SPF-004", ""},
		"good":              {map[string][]string{"d.com": {"v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a mx/24 -all"}}, "SPF-008", "2 of 10"},
		"upper case":        {map[string][]string{"d.com": {"V=SPF1 MX -ALL"}}, "SPF-008", ""},
		"unknown modifier":  {map[string][]string{"d.com": {"v=spf1 foo=bar:x -all"}}, "SPF-008", ""},
		"redirect":          {map[string][]string{"d.com": {"v=spf1 redirect=e.com"}, "e.com": {"v=spf1 ~all"}}, "SPF-008", "1 of 10"},
		"exactly 10":        {map[string][]string{"d.com": {many(10)}}, "SPF-008", "10 of 10"},
		"11 lookups":        {map[string][]string{"d.com": {many(11)}}, "SPF-005", "11 DNS lookups"},
		"nested lookups":    {map[string][]string{"d.com": {"v=spf1 include:e.com include:f.com -all"}, "e.com": {many(5)}, "f.com": {many(4)}}, "SPF-005", "11 DNS lookups"},
		"loop":              {map[string][]string{"d.com": {"v=spf1 include:e.com -all"}, "e.com": {"v=spf1 include:d.com -all"}}, "SPF-006", "loop"},
		"include missing":   {map[string][]string{"d.com": {"v=spf1 include:e.com -all"}}, "SPF-006", "no SPF record"},
		"bad address":       {map[string][]string{"d.com": {"v=spf1 ip4:300.1.1.1 -all"}}, "SPF-006", "ip4:300.1.1.1"},
		"ipv6 in ip4":       {map[string][]string{"d.com": {"v=spf1 ip4:2001:db8::1 -all"}}, "SPF-006", ""},
		"typo":              {map[string][]string{"d.com": {"v=spf1 inlcude:e.com -all"}}, "SPF-006", "not a known mechanism"},
		"ptr":               {map[string][]string{"d.com": {"v=spf1 ptr -all"}}, "SPF-007", ""},
		"macro":             {map[string][]string{"d.com": {"v=spf1 include:%{i}.e.com -all"}}, "SPF-008", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fs, err := SPF(context.Background(), querier(t, c.txt), "d.com")
			if err != nil || ids(fs) != c.want {
				t.Fatalf("got %q, %v; want %q\n%+v", ids(fs), err, c.want, fs)
			}
			if ev := strings.Join(fs[0].Evidence, "\n"); !strings.Contains(ev, c.text) {
				t.Errorf("evidence %q does not mention %q", ev, c.text)
			}
		})
	}
}

func TestFailedQueriesAreNotFindings(t *testing.T) {
	q := querier(t, map[string][]string{"d.com": {"FAIL"}, "_dmarc.d.com": {"FAIL"}, "_smtp._tls.d.com": {"FAIL"}, "i.com": {"v=spf1 include:d.com -all"}})
	for name, f := range map[string]func() ([]models.Finding, error){
		"spf":     func() ([]models.Finding, error) { return SPF(context.Background(), q, "d.com") },
		"include": func() ([]models.Finding, error) { return SPF(context.Background(), q, "i.com") },
		"dmarc":   func() ([]models.Finding, error) { return DMARC(context.Background(), q, "d.com") },
		"tlsrpt":  func() ([]models.Finding, error) { return TLSRPT(context.Background(), q, "d.com") },
	} {
		if fs, err := f(); err == nil || len(fs) != 0 {
			t.Errorf("%s: findings %q, error %v", name, ids(fs), err)
		}
	}
}

func TestDMARC(t *testing.T) {
	const rua = "; rua=mailto:x@d.com"
	for name, c := range map[string]struct {
		domain string
		txt    map[string][]string
		want   string
	}{
		"missing":          {"d.com", nil, "DMARC-001"},
		"multiple":         {"d.com", map[string][]string{"_dmarc.d.com": {"v=DMARC1; p=none", "v=DMARC1; p=reject"}}, "DMARC-002"},
		"none":             {"d.com", map[string][]string{"_dmarc.d.com": {"v=DMARC1; p=none" + rua}}, "DMARC-003"},
		"reject":           {"d.com", map[string][]string{"_dmarc.d.com": {"v=DMARC1; p=reject" + rua}}, "DMARC-008"},
		"spaces":           {"d.com", map[string][]string{"_dmarc.d.com": {"v = DMARC1 ;p = Reject ; rua = mailto:x@d.com!10m;"}}, "DMARC-008"},
		"no reports":       {"d.com", map[string][]string{"_dmarc.d.com": {"v=DMARC1; p=reject"}}, "DMARC-005 DMARC-008"},
		"no policy":        {"d.com", map[string][]string{"_dmarc.d.com": {"v=DMARC1" + rua}}, "DMARC-004"},
		"bad policy":       {"d.com", map[string][]string{"_dmarc.d.com": {"v=DMARC1; p=block" + rua}}, "DMARC-004"},
		"partial":          {"d.com", map[string][]string{"_dmarc.d.com": {"v=DMARC1; p=reject; pct=20" + rua}}, "DMARC-006 DMARC-008"},
		"weak subdomains":  {"d.com", map[string][]string{"_dmarc.d.com": {"v=DMARC1; p=reject; sp=none" + rua}}, "DMARC-007 DMARC-008"},
		"inherited":        {"a.d.com", map[string][]string{"_dmarc.d.com": {"v=DMARC1; p=reject" + rua}}, "DMARC-008"},
		"inherited sp":     {"a.d.com", map[string][]string{"_dmarc.d.com": {"v=DMARC1; p=reject; sp=none" + rua}}, "DMARC-003"},
		"foreign reports":  {"d.com", map[string][]string{"_dmarc.d.com": {"v=DMARC1; p=reject; rua=mailto:x@r.com"}}, "DMARC-008 DMARC-009"},
		"accepted reports": {"d.com", map[string][]string{"_dmarc.d.com": {"v=DMARC1; p=reject; rua=mailto:x@r.com"}, "d.com._report._dmarc.r.com": {"v=DMARC1"}}, "DMARC-008"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fs, err := DMARC(context.Background(), querier(t, c.txt), c.domain)
			if err != nil || ids(fs) != c.want {
				t.Errorf("got %q, %v; want %q\n%+v", ids(fs), err, c.want, fs)
			}
		})
	}
}

func rsaKey(t *testing.T, bits int) string {
	t.Helper()
	// Go refuses to generate keys below 1024 bits, so build a modulus.
	b := make([]byte, bits/8)
	_, _ = rand.Read(b)
	b[0] |= 0x80
	b[len(b)-1] |= 1
	k := &rsa.PublicKey{E: 65537}
	k.N = new(big.Int).SetBytes(b)
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestDKIM(t *testing.T) {
	ed := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for name, c := range map[string]struct{ rec, want string }{
		"2048":     {"v=DKIM1; k=rsa; p=" + rsaKey(t, 2048), "DKIM-001"},
		"1024":     {"p=" + rsaKey(t, 1024), "DKIM-003"},
		"512":      {"v=DKIM1; p=" + rsaKey(t, 512), "DKIM-002"},
		"ed25519":  {"v=DKIM1; k=ed25519; p=" + ed, "DKIM-001"},
		"revoked":  {"v=DKIM1; p=", "DKIM-004"},
		"testing":  {"v=DKIM1; t=y:s; k=ed25519; p=" + ed, "DKIM-001 DKIM-005"},
		"garbage":  {"v=DKIM1; p=!!!", "DKIM-006"},
		"no key":   {"v=DKIM1; p=aGVsbG8=", "DKIM-006"},
		"not dkim": {"hello", "DKIM-007"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			q := querier(t, map[string][]string{"s1._domainkey.d.com": {c.rec}})
			fs, err := DKIM(context.Background(), q, "d.com", []string{"s0", "s1"})
			if err != nil || ids(fs) != c.want {
				t.Errorf("got %q, %v; want %q", ids(fs), err, c.want)
			}
		})
	}
	q := querier(t, map[string][]string{"*._domainkey.d.com": {"v=DKIM1; p="}})
	if fs, _ := DKIM(context.Background(), q, "d.com", []string{"a", "b"}); ids(fs) != "DKIM-007" {
		t.Errorf("wildcard TXT records were reported as keys: %q", ids(fs))
	}
}

func TestMTASTS(t *testing.T) {
	const body = "version: STSv1\r\nmode: %s\r\nmx: *.mx.d.com\r\nmx: mail.d.com\r\nmax_age: 86400\r\n"
	rec := map[string][]string{"_mta-sts.d.com": {"v=STSv1; id=1;"}}
	for name, c := range map[string]struct {
		txt      map[string][]string
		body     string
		err      error
		mx, want string
	}{
		"missing":       {nil, "", nil, "mail.d.com", "MTASTS-001"},
		"unreachable":   {rec, "", errors.New("boom"), "mail.d.com", "MTASTS-002"},
		"invalid":       {rec, "hello", nil, "mail.d.com", "MTASTS-002"},
		"testing":       {rec, fmt.Sprintf(body, "testing"), nil, "mail.d.com", "MTASTS-004"},
		"covered":       {rec, fmt.Sprintf(body, "enforce"), nil, "mail.d.com a.mx.d.com", "MTASTS-005"},
		"one label":     {rec, fmt.Sprintf(body, "enforce"), nil, "a.b.mx.d.com", "MTASTS-003"},
		"not in policy": {rec, fmt.Sprintf(body, "enforce"), nil, "other.com", "MTASTS-003"},
	} {
		t.Run(name, func(t *testing.T) {
			fetch := func(context.Context, string) (string, error) { return c.body, c.err }
			fs, err := MTASTS(context.Background(), querier(t, c.txt), "d.com", strings.Fields(c.mx), fetch)
			if err != nil || ids(fs) != c.want {
				t.Errorf("got %q, %v; want %q", ids(fs), err, c.want)
			}
		})
	}
}

func TestTLSRPT(t *testing.T) {
	for rec, want := range map[string]string{
		"":                                "TLSRPT-001",
		"v=TLSRPTv1; rua=mailto:a@d.com":  "TLSRPT-003",
		"v=TLSRPTv1; rua=https://d.com/r": "TLSRPT-003",
		"v=TLSRPTv1; rua=http://d.com/r":  "TLSRPT-002",
		"v=TLSRPTv1":                      "TLSRPT-002",
	} {
		txt := map[string][]string{}
		if rec != "" {
			txt["_smtp._tls.d.com"] = []string{rec}
		}
		if fs, err := TLSRPT(context.Background(), querier(t, txt), "d.com"); err != nil || ids(fs) != want {
			t.Errorf("%q: got %q, %v; want %q", rec, ids(fs), err, want)
		}
	}
}

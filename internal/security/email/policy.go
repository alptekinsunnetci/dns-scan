package email

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
	"github.com/alptekinsunnetci/dns-scan/internal/core/interfaces"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/lookup"
	"github.com/alptekinsunnetci/dns-scan/internal/security/rule"
)

// tag is one name=value pair of a tag list.
type tag struct{ name, value string }

func parseTags(s string) (tags []tag, malformed []string) {
	for _, p := range strings.Split(s, ";") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			malformed = append(malformed, p)
			continue
		}
		tags = append(tags, tag{strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)})
	}
	return tags, malformed
}

func get(tags []tag, name string) (string, bool) {
	for _, t := range tags {
		if t.name == name {
			return t.value, true
		}
	}
	return "", false
}

// withVersion returns the TXT values whose first tag is v=version.
func withVersion(txt []string, version string) []string {
	var out []string
	for _, s := range txt {
		first, _, _ := strings.Cut(s, ";")
		k, v, ok := strings.Cut(first, "=")
		if ok && strings.TrimSpace(k) == "v" && strings.TrimSpace(v) == version {
			out = append(out, s)
		}
	}
	return out
}

var strength = map[string]int{"none": 0, "quarantine": 1, "reject": 2}

// DMARC analyses the DMARC policy that applies to a domain.
func DMARC(ctx context.Context, q interfaces.Querier, d string) ([]models.Finding, error) {
	at := "_dmarc." + d
	txt, err := lookup.TXT(ctx, q, at)
	if err != nil {
		return nil, err
	}
	recs := withVersion(txt, "DMARC1")
	inherited := false
	if org := domain.Organizational(d); len(recs) == 0 && org != d {
		at = "_dmarc." + org
		if txt, err = lookup.TXT(ctx, q, at); err != nil {
			return nil, err
		}
		recs, inherited = withVersion(txt, "DMARC1"), true
	}
	switch len(recs) {
	case 0:
		return []models.Finding{rule.New("DMARC-001", d)}, nil
	case 1:
	default:
		return []models.Finding{rule.New("DMARC-002", at, recs...)}, nil
	}

	rec := recs[0]
	tags, problems := parseTags(rec)
	for i, p := range problems {
		problems[i] = fmt.Sprintf("%q is not a name=value pair", p)
	}
	policy, ok := get(tags, "p")
	policy = strings.ToLower(policy)
	level, known := strength[policy]
	if !ok {
		problems = append(problems, "the required p tag is missing")
	} else if !known {
		problems = append(problems, fmt.Sprintf("p=%s is not a valid policy", policy))
	}
	sp, hasSP := get(tags, "sp")
	sp = strings.ToLower(sp)
	spLevel, spKnown := strength[sp]
	if hasSP && !spKnown {
		problems = append(problems, fmt.Sprintf("sp=%s is not a valid policy", sp))
	}
	pct := 100
	if v, ok := get(tags, "pct"); ok {
		if pct, err = strconv.Atoi(v); err != nil || pct < 0 || pct > 100 {
			problems, pct = append(problems, fmt.Sprintf("pct=%s is not a number from 0 to 100", v)), 100
		}
	}
	rua, hasRUA := get(tags, "rua")
	var dests []string
	for _, u := range strings.Split(rua, ",") {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		addr, isMail := strings.CutPrefix(strings.ToLower(u), "mailto:")
		_, host, hasAt := strings.Cut(addr, "@")
		host, _, _ = strings.Cut(host, "!") // optional size limit
		if !isMail || !hasAt || host == "" {
			problems = append(problems, fmt.Sprintf("rua destination %q is not a mailto: address", u))
			continue
		}
		dests = append(dests, host)
	}

	var out []models.Finding
	if len(problems) > 0 {
		out = append(out, rule.New("DMARC-004", at, append([]string{rec}, problems...)...))
	}
	effective := level
	if inherited && hasSP && spKnown {
		effective = spLevel
	}
	if ok && known {
		if effective == 0 {
			out = append(out, rule.New("DMARC-003", at, rec))
		} else if len(problems) == 0 {
			out = append(out, rule.New("DMARC-008", at, rec))
		}
	}
	if hasSP && spKnown && known && spLevel < level && !inherited {
		out = append(out, rule.New("DMARC-007", at, rec))
	}
	if pct < 100 {
		out = append(out, rule.New("DMARC-006", at, rec))
	}
	if !hasRUA {
		out = append(out, rule.New("DMARC-005", at, rec))
	}
	owner := strings.TrimPrefix(at, "_dmarc.")
	slices.Sort(dests)
	for _, h := range slices.Compact(dests) {
		if domain.Organizational(h) == domain.Organizational(owner) {
			continue
		}
		name := owner + "._report._dmarc." + h
		t, err := lookup.TXT(ctx, q, name)
		if err != nil {
			return out, err
		}
		if len(withVersion(t, "DMARC1")) == 0 {
			out = append(out, rule.New("DMARC-009", at, rec, "no DMARC1 record at "+name))
		}
	}
	return out, nil
}

// DefaultSelectors are DKIM selectors used by common mail systems.
var DefaultSelectors = []string{
	"default", "google", "selector1", "selector2", "s1", "s2", "k1", "k2", "k3", "dkim", "mail", "smtp",
	"mx", "email", "key1", "key2", "zoho", "zmail", "mandrill", "mailjet", "sendgrid", "smtpapi", "pm", "20230601",
	"fm1", "fm2", "fm3", "protonmail", "protonmail2", "protonmail3", "everlytickey1", "cm", "yandex", "turbo-smtp",
}

// DKIM looks for keys at the given selectors.
func DKIM(ctx context.Context, q interfaces.Querier, d string, selectors []string) ([]models.Finding, error) {
	var out []models.Finding
	var firstErr error
	// Wildcard TXT records would make every selector appear to exist.
	wild, err := lookup.TXT(ctx, q, "xq7-no-such-selector._domainkey."+d)
	if err != nil {
		return nil, err
	}
	for _, sel := range selectors {
		at := sel + "._domainkey." + d
		txt, err := lookup.TXT(ctx, q, at)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, rec := range txt {
			tags, _ := parseTags(rec)
			_, hasP := get(tags, "p")
			if v, ok := get(tags, "v"); !hasP || ok && v != "DKIM1" || slices.Contains(wild, rec) {
				continue
			}
			out = append(out, dkimKey(at, tags)...)
			break
		}
	}
	if len(out) == 0 && firstErr == nil {
		out = append(out, rule.New("DKIM-007", d, "checked: "+strings.Join(selectors, ", ")))
	}
	return out, firstErr
}

func dkimKey(at string, tags []tag) []models.Finding {
	p, _ := get(tags, "p")
	p = strings.Join(strings.Fields(p), "")
	if p == "" {
		return []models.Finding{rule.New("DKIM-004", at)}
	}
	desc, bits, err := keyInfo(tags, p)
	if err != nil {
		return []models.Finding{rule.New("DKIM-006", at, err.Error())}
	}
	var out []models.Finding
	switch {
	case bits > 0 && bits < 1024:
		out = append(out, rule.New("DKIM-002", at, desc))
	case bits > 0 && bits < 2048:
		out = append(out, rule.New("DKIM-003", at, desc))
	default:
		out = append(out, rule.New("DKIM-001", at, desc))
	}
	if t, _ := get(tags, "t"); slices.Contains(strings.Split(strings.ReplaceAll(t, " ", ""), ":"), "y") {
		out = append(out, rule.New("DKIM-005", at, "t="+t))
	}
	return out
}

func keyInfo(tags []tag, p string) (string, int, error) {
	raw, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return "", 0, errors.New("the key is not valid base64")
	}
	if k, _ := get(tags, "k"); strings.EqualFold(k, "ed25519") {
		if len(raw) != ed25519.PublicKeySize {
			return "", 0, fmt.Errorf("the Ed25519 key has %d bytes instead of %d", len(raw), ed25519.PublicKeySize)
		}
		return "Ed25519 key", 0, nil
	}
	if k, err := x509.ParsePKIXPublicKey(raw); err == nil {
		if r, ok := k.(*rsa.PublicKey); ok {
			return fmt.Sprintf("RSA key with %d bits", r.N.BitLen()), r.N.BitLen(), nil
		}
		return "", 0, errors.New("the key is not an RSA key")
	}
	if r, err := x509.ParsePKCS1PublicKey(raw); err == nil {
		return fmt.Sprintf("RSA key with %d bits", r.N.BitLen()), r.N.BitLen(), nil
	}
	return "", 0, errors.New("the key is not a readable RSA public key")
}

// PolicyFetcher downloads an MTA-STS policy file.
type PolicyFetcher func(ctx context.Context, domain string) (string, error)

// FetchPolicy downloads the policy over HTTPS as RFC 8461 requires: valid
// certificate and no redirects. The host is chosen by the audited domain, so
// connections to non-public addresses are refused.
func FetchPolicy(ctx context.Context, d string) (string, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if s := lookup.Special(host); s != "" {
			return fmt.Errorf("refusing to connect to %s address %s", s, host)
		}
		return nil
	}}
	tr := &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	c := &http.Client{Timeout: 15 * time.Second, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects are not allowed") }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://mta-sts."+d+"/.well-known/mta-sts.txt", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "dns-scan/2")
	res, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the server returned HTTP %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	return string(b), err
}

// MTASTS analyses the MTA-STS policy of a domain that receives mail.
func MTASTS(ctx context.Context, q interfaces.Querier, d string, mx []string, fetch PolicyFetcher) ([]models.Finding, error) {
	at := "_mta-sts." + d
	txt, err := lookup.TXT(ctx, q, at)
	if err != nil {
		return nil, err
	}
	recs := withVersion(txt, "STSv1")
	if len(recs) == 0 {
		return []models.Finding{rule.New("MTASTS-001", d)}, nil
	}
	if len(recs) > 1 {
		return []models.Finding{rule.New("MTASTS-002", at, append([]string{"multiple records"}, recs...)...)}, nil
	}
	body, err := fetch(ctx, d)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return []models.Finding{rule.New("MTASTS-002", d, recs[0], err.Error())}, nil
	}
	p, err := parsePolicy(body)
	if err != nil {
		return []models.Finding{rule.New("MTASTS-002", d, recs[0], err.Error())}, nil
	}
	evidence := []string{"mode: " + p.mode, "mx: " + strings.Join(p.mx, ", ")}
	if p.mode != "enforce" {
		return []models.Finding{rule.New("MTASTS-004", d, evidence...)}, nil
	}
	var missing []string
	for _, h := range mx {
		if !slices.ContainsFunc(p.mx, func(pat string) bool { return matchMX(pat, h) }) {
			missing = append(missing, "not covered: "+h)
		}
	}
	if len(missing) > 0 {
		return []models.Finding{rule.New("MTASTS-003", d, append(evidence, missing...)...)}, nil
	}
	return []models.Finding{rule.New("MTASTS-005", d, evidence...)}, nil
}

type policy struct {
	mode string
	mx   []string
}

func parsePolicy(body string) (policy, error) {
	var p policy
	version, maxAge := "", ""
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "version":
			version = v
		case "mode":
			p.mode = v
		case "max_age":
			maxAge = v
		case "mx":
			p.mx = append(p.mx, strings.ToLower(strings.TrimSuffix(v, ".")))
		}
	}
	if version != "STSv1" {
		return p, errors.New("the policy file has no version: STSv1 line")
	}
	if p.mode != "enforce" && p.mode != "testing" && p.mode != "none" {
		return p, fmt.Errorf("the policy file has an invalid mode %q", p.mode)
	}
	if n, err := strconv.Atoi(maxAge); err != nil || n < 0 || n > 31557600 {
		return p, fmt.Errorf("the policy file has an invalid max_age %q", maxAge)
	}
	if p.mode != "none" && len(p.mx) == 0 {
		return p, errors.New("the policy file lists no mx")
	}
	return p, nil
}

// matchMX applies the wildcard rule of RFC 8461: "*." matches one label.
func matchMX(pattern, host string) bool {
	if base, ok := strings.CutPrefix(pattern, "*."); ok {
		_, rest, found := strings.Cut(host, ".")
		return found && rest == base
	}
	return pattern == host
}

// TLSRPT analyses the TLS reporting record of a domain that receives mail.
func TLSRPT(ctx context.Context, q interfaces.Querier, d string) ([]models.Finding, error) {
	at := "_smtp._tls." + d
	txt, err := lookup.TXT(ctx, q, at)
	if err != nil {
		return nil, err
	}
	recs := withVersion(txt, "TLSRPTv1")
	if len(recs) == 0 {
		return []models.Finding{rule.New("TLSRPT-001", d)}, nil
	}
	tags, _ := parseTags(recs[0])
	rua, _ := get(tags, "rua")
	valid := rua != ""
	for _, u := range strings.Split(rua, ",") {
		u = strings.ToLower(strings.TrimSpace(u))
		valid = valid && (strings.HasPrefix(u, "mailto:") || strings.HasPrefix(u, "https://"))
	}
	if len(recs) > 1 || !valid {
		return []models.Finding{rule.New("TLSRPT-002", at, recs...)}, nil
	}
	return []models.Finding{rule.New("TLSRPT-003", at, recs[0])}, nil
}

// Package email analyses the DNS records that protect e-mail: SPF, DKIM,
// DMARC, MTA-STS and TLS-RPT.
package email

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
	"github.com/alptekinsunnetci/dns-scan/internal/core/interfaces"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/lookup"
	"github.com/alptekinsunnetci/dns-scan/internal/security/rule"
)

const (
	spfLookupLimit = 10
	// spfWorkLimit stops the analysis of records that are far over the limit.
	spfWorkLimit = 40
)

type spfEval struct {
	ctx     context.Context
	q       interfaces.Querier
	lookups int
	trail   []string // what each lookup was for
	errors  []string
	ptr     bool
	failure error // a query failed: the result is incomplete
}

func isSPF(s string) bool {
	return strings.EqualFold(s, "v=spf1") || len(s) > 7 && strings.EqualFold(s[:7], "v=spf1 ")
}

// SPF analyses the SPF policy of a domain.
func SPF(ctx context.Context, q interfaces.Querier, d string) ([]models.Finding, error) {
	txt, err := lookup.TXT(ctx, q, d)
	if err != nil {
		return nil, err
	}
	var recs []string
	for _, t := range txt {
		if isSPF(t) {
			recs = append(recs, t)
		}
	}
	switch len(recs) {
	case 0:
		return []models.Finding{rule.New("SPF-001", d)}, nil
	case 1:
	default:
		return []models.Finding{rule.New("SPF-002", d, recs...)}, nil
	}

	e := &spfEval{ctx: ctx, q: q}
	all := e.record(d, recs[0], []string{d})
	var out []models.Finding
	if len(e.errors) > 0 {
		out = append(out, rule.New("SPF-006", d, append([]string{recs[0]}, e.errors...)...))
	}
	if e.lookups > spfLookupLimit {
		n := strconv.Itoa(e.lookups)
		if e.lookups >= spfWorkLimit {
			n = "at least " + n
		}
		out = append(out, rule.New("SPF-005", d, append([]string{n + " DNS lookups"}, e.trail...)...))
	}
	if e.ptr {
		out = append(out, rule.New("SPF-007", d, recs[0]))
	}
	switch all {
	case "+":
		out = append(out, rule.New("SPF-003", d, recs[0]))
	case "", "?":
		out = append(out, rule.New("SPF-004", d, recs[0]))
	}
	if len(out) == 0 && e.failure == nil {
		out = append(out, rule.New("SPF-008", d, recs[0], fmt.Sprintf("%d of %d DNS lookups used", e.lookups, spfLookupLimit)))
	}
	return out, e.failure
}

// count registers one DNS-querying term and reports whether to continue.
func (e *spfEval) count(what string) bool {
	if e.lookups >= spfWorkLimit {
		return false
	}
	e.lookups++
	e.trail = append(e.trail, what)
	return true
}

// record evaluates one record and returns the qualifier of its "all"
// mechanism, following redirect. An empty string means there is none.
func (e *spfEval) record(d, rec string, stack []string) string {
	bad := func(term, why string) { e.errors = append(e.errors, fmt.Sprintf("%s: %q %s", d, term, why)) }
	redirect := ""
	for _, term := range strings.Fields(rec)[1:] {
		body, qual := term, "+"
		if strings.ContainsRune("+-~?", rune(term[0])) {
			qual, body = term[:1], term[1:]
		}
		// A modifier is name=value; a mechanism has ":" or "/" first, if any.
		if i := strings.IndexAny(body, "=:/"); i > 0 && body[i] == '=' {
			if strings.EqualFold(body[:i], "redirect") {
				if redirect = body[i+1:]; redirect == "" {
					bad(term, "has no domain")
				}
			}
			continue
		}
		name, arg, hasArg := strings.Cut(body, ":")
		name, cidr, _ := strings.Cut(name, "/")
		switch strings.ToLower(name) {
		case "all":
			if hasArg || cidr != "" {
				bad(term, "must not have a value")
			}
			return qual // later terms are never evaluated
		case "ip4", "ip6":
			if !validIP(arg, strings.EqualFold(name, "ip4")) {
				bad(term, "is not a valid address or network")
			}
		case "include":
			if arg == "" {
				bad(term, "has no domain")
				continue
			}
			if e.count(term) {
				e.follow(d, term, arg, stack)
			}
		case "a", "mx":
			if hasArg && arg == "" {
				bad(term, "has no domain")
			}
			e.count(term)
		case "ptr":
			e.ptr = true
			e.count(term)
		case "exists":
			if arg == "" {
				bad(term, "has no domain")
			}
			e.count(term)
		default:
			bad(term, "is not a known mechanism")
		}
	}
	if redirect != "" && e.count("redirect="+redirect) {
		return e.follow(d, "redirect="+redirect, redirect, stack)
	}
	return ""
}

func (e *spfEval) follow(from, term, target string, stack []string) string {
	if strings.Contains(target, "%") {
		return "-" // macros depend on the message and cannot be evaluated here
	}
	bad := func(why string) string {
		e.errors = append(e.errors, fmt.Sprintf("%s: %q %s", from, term, why))
		return "-"
	}
	t, err := domain.Normalize(target)
	if err != nil {
		return bad("is not a valid domain")
	}
	if slices.Contains(stack, t) {
		return bad("creates a loop")
	}
	txt, err := lookup.TXT(e.ctx, e.q, t)
	if err != nil {
		e.failure = err
		return "-"
	}
	var recs []string
	for _, s := range txt {
		if isSPF(s) {
			recs = append(recs, s)
		}
	}
	switch len(recs) {
	case 0:
		return bad("has no SPF record")
	case 1:
		return e.record(t, recs[0], append(slices.Clone(stack), t))
	}
	return bad("has multiple SPF records")
}

func validIP(s string, v4 bool) bool {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Is4() == v4
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4() == v4
}

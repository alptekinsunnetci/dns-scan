package reporting

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

// Style colours terminal output.
type Style struct{ Enabled bool }

func (s Style) wrap(code, t string) string {
	if !s.Enabled || t == "" {
		return t
	}
	return "\x1b[" + code + "m" + t + "\x1b[0m"
}

// Text styles.
func (s Style) Bold(t string) string   { return s.wrap("1", t) }
func (s Style) Dim(t string) string    { return s.wrap("2", t) }
func (s Style) Red(t string) string    { return s.wrap("31", t) }
func (s Style) Green(t string) string  { return s.wrap("32", t) }
func (s Style) Yellow(t string) string { return s.wrap("33", t) }
func (s Style) Cyan(t string) string   { return s.wrap("36", t) }

// Severity colours a severity label.
func (s Style) Severity(v models.Severity, t string) string {
	switch v {
	case models.SeverityCritical, models.SeverityHigh:
		return s.wrap("1;31", t)
	case models.SeverityMedium:
		return s.wrap("33", t)
	case models.SeverityLow:
		return s.wrap("36", t)
	}
	return s.wrap("2", t)
}

// Clean removes control characters, so that data from the network cannot send
// escape sequences to the terminal.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// Table prints aligned columns. Cells are cleaned; paint may colour a padded
// cell and may be nil.
func Table(w io.Writer, st Style, header []string, rows [][]string, paint func(row, col int, cell string) string) {
	width := make([]int, len(header))
	for i, h := range header {
		width[i] = utf8.RuneCountInString(h)
	}
	for _, r := range rows {
		for i := range r {
			r[i] = Clean(r[i])
			width[i] = max(width[i], min(utf8.RuneCountInString(r[i]), 60))
		}
	}
	line := func(cells []string, f func(col int, cell string) string) {
		var b strings.Builder
		b.WriteString("  ")
		for i, c := range cells {
			if i < len(cells)-1 {
				c += strings.Repeat(" ", max(0, width[i]-utf8.RuneCountInString(c))+2)
			}
			b.WriteString(f(i, c))
		}
		fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
	}
	line(header, func(_ int, c string) string { return st.Dim(c) })
	for n, r := range rows {
		line(r, func(i int, c string) string {
			if paint != nil {
				return paint(n, i, c)
			}
			return c
		})
	}
}

func writeTerminal(out io.Writer, jobs []*models.ScanJob, color bool) error {
	w := bufio.NewWriter(out)
	st := Style{color}
	for i, j := range jobs {
		if i > 0 {
			fmt.Fprintln(w)
		}
		writeJob(w, st, j)
	}
	return w.Flush()
}

func section(w io.Writer, st Style, title, note string) {
	fmt.Fprintf(w, "\n%s", st.Bold(title))
	if note != "" {
		fmt.Fprintf(w, "  %s", st.Dim(note))
	}
	fmt.Fprintln(w)
}

func writeJob(w io.Writer, st Style, j *models.ScanJob) {
	fmt.Fprintf(w, "%s  %s\n", st.Bold(st.Cyan(j.Domain)), st.Dim(j.StartedAt.Local().Format("2006-01-02 15:04:05")))
	if j.Status == models.StatusCancelled {
		fmt.Fprintln(w, st.Yellow("The scan was cancelled. Results are incomplete."))
	}
	if j.Records != nil {
		writeRecords(w, st, j.Records)
	}
	if j.Discovery != nil {
		writeDiscovery(w, st, j.Discovery)
	}
	if j.Audit != nil {
		writeAudit(w, st, j.Audit)
	}
	if j.Intelligence != nil {
		writeIntelligence(w, st, j.Intelligence)
	}
	if len(j.Errors) > 0 {
		section(w, st, "Not completed", "")
		for _, e := range j.Errors {
			fmt.Fprintf(w, "  %s %s\n", st.Yellow("!"), Clean(e.Error()))
		}
	}
	fmt.Fprintln(w)
	line := fmt.Sprintf("%s in %s, %d queries, %d cached", j.Status, j.FinishedAt.Sub(j.StartedAt).Round(10*time.Millisecond), j.Stats.Queries, j.Stats.CacheHits)
	if j.ID != "" {
		line += ", saved as " + j.ID
	}
	fmt.Fprintln(w, st.Dim(line))
}

func writeRecords(w io.Writer, st Style, sets []models.RecordSet) {
	var rows [][]string
	var empty []string
	for _, s := range sets {
		if len(s.Records) == 0 && s.Answered() {
			empty = append(empty, s.Type)
		}
		for _, r := range s.Records {
			rows = append(rows, []string{r.Domain, r.Type, strconv.FormatUint(uint64(r.TTL), 10), r.Value})
		}
	}
	section(w, st, "Records", "")
	if len(rows) > 0 {
		Table(w, st, []string{"NAME", "TYPE", "TTL", "VALUE"}, rows, func(_, col int, c string) string {
			switch col {
			case 1:
				return st.Cyan(c)
			case 2:
				return st.Dim(c)
			}
			return c
		})
	}
	if len(empty) > 0 {
		fmt.Fprintf(w, "  %s\n", st.Dim("no records: "+strings.Join(empty, ", ")))
	}
}

func writeDiscovery(w io.Writer, st Style, d *models.Discovery) {
	section(w, st, "Hosts", fmt.Sprintf("%d found, %d names checked in %s", len(d.Assets), d.Candidates, d.Duration))
	var rows [][]string
	for _, a := range d.Assets {
		target := strings.Join(a.IPs(), ", ")
		if len(a.CNAMEs) > 0 {
			target = strings.TrimSuffix("→ "+a.CNAMEs[len(a.CNAMEs)-1]+"  "+target, "  ")
		}
		if a.Dangling {
			target += "  (target does not exist)"
		}
		rows = append(rows, []string{a.Host, strings.Join(a.Sources, ","), target})
	}
	if len(rows) > 0 {
		Table(w, st, []string{"HOST", "SOURCE", "ADDRESS"}, rows, func(row, col int, c string) string {
			switch {
			case d.Assets[row].Dangling:
				return st.Yellow(c)
			case col == 1:
				return st.Dim(c)
			}
			return c
		})
	}
	for _, wc := range d.Wildcards {
		fmt.Fprintf(w, "  %s wildcard DNS at *.%s → %s (%d matching names hidden)\n", st.Yellow("!"), wc.Base,
			Clean(strings.Join(wc.Values, ", ")), d.Suppressed)
	}
	for _, s := range d.Sources {
		if s.Error != "" {
			fmt.Fprintf(w, "  %s source %s: %s\n", st.Yellow("!"), s.Name, Clean(s.Error))
		}
	}
}

func writeAudit(w io.Writer, st Style, a *models.Audit) {
	var parts []string
	for _, s := range models.Severities {
		if n := a.Counts[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(string(s))))
		}
	}
	section(w, st, "Findings", strings.Join(parts, ", "))
	for _, f := range a.Findings {
		fmt.Fprintf(w, "  %s %s  %s\n", st.Severity(f.Severity, fmt.Sprintf("%-8s", f.Severity)), st.Bold(f.Title), st.Dim(f.RuleID+" · "+Clean(f.Asset)))
		if f.Severity != models.SeverityInfo {
			fmt.Fprintf(w, "           %s\n", f.Description)
		}
		for _, e := range f.Evidence {
			fmt.Fprintf(w, "           %s\n", st.Dim("› "+Clean(e)))
		}
		if f.Remediation != "" && f.Severity != models.SeverityInfo {
			fmt.Fprintf(w, "           %s\n", st.Green("Fix: ")+f.Remediation)
		}
	}
	if d := a.DNSSEC; d != nil && len(d.Chain) > 0 {
		section(w, st, "DNSSEC chain", d.Status)
		for i, s := range d.Chain {
			mark := st.Green("✓")
			if s.Status == models.DNSSECBogus {
				mark = st.Red("✗")
			} else if s.Status != models.DNSSECSecure {
				mark = st.Yellow("–")
			}
			fmt.Fprintf(w, "  %s%s %s  %s\n", strings.Repeat("  ", i), mark, s.Zone, st.Dim(Clean(s.Detail)))
		}
	}
}

func writeIntelligence(w io.Writer, st Style, in *models.Intelligence) {
	if len(in.IPs) > 0 {
		section(w, st, "Addresses", "source: "+in.IPs[0].Provenance.Source)
		var rows [][]string
		for _, ip := range in.IPs {
			asn, name := "", ip.ASName
			if ip.ASN != 0 {
				asn = "AS" + strconv.FormatUint(uint64(ip.ASN), 10)
			}
			if ip.Special != "" {
				name = ip.Special
			} else if ip.Error != "" {
				name = ip.Error
			}
			ptr := strings.Join(ip.PTR, ", ")
			if ptr != "" && !ip.ForwardVerified {
				ptr += " (not confirmed)"
			}
			rows = append(rows, []string{ip.IP, asn, ip.Prefix, name, ptr})
		}
		Table(w, st, []string{"IP", "ASN", "PREFIX", "NETWORK", "REVERSE DNS"}, rows, func(_, col int, c string) string {
			if col == 1 {
				return st.Cyan(c)
			}
			return c
		})
	}
	if len(in.Nameservers) > 0 {
		section(w, st, "Nameservers", "")
		var rows [][]string
		for _, n := range in.Nameservers {
			state := n.Latency.String()
			if n.Error != "" {
				state = n.Error
			} else if !n.Authoritative {
				state += " (not authoritative)"
			}
			rows = append(rows, []string{n.Host, strconv.Itoa(len(n.IPv4)), strconv.Itoa(len(n.IPv6)), strconv.FormatUint(uint64(n.Serial), 10), state})
		}
		Table(w, st, []string{"HOST", "IPV4", "IPV6", "SERIAL", "LATENCY"}, rows, nil)
	}
	if len(in.Families) > 0 {
		section(w, st, "IPv4 and IPv6", "")
		var rows [][]string
		for _, f := range in.Families {
			rows = append(rows, []string{f.Role, strconv.Itoa(f.IPv4), strconv.Itoa(f.IPv6)})
		}
		Table(w, st, []string{"ROLE", "IPV4", "IPV6"}, rows, nil)
	}
	if len(in.Resolvers) > 0 {
		section(w, st, "Resolver comparison", "")
		for _, c := range in.Resolvers {
			WriteComparison(w, st, c)
		}
	}
	if r := in.Registration; r != nil {
		section(w, st, "Registration", "source: "+r.Provenance.Source)
		for _, kv := range [][2]string{{"registrar", r.Registrar}, {"created", r.Created}, {"updated", r.Updated},
			{"expires", r.Expires}, {"status", strings.Join(r.Status, ", ")}} {
			if kv[1] != "" {
				fmt.Fprintf(w, "  %s %s\n", st.Dim(fmt.Sprintf("%-10s", kv[0])), Clean(kv[1]))
			}
		}
	}
}

// WriteComparison prints one resolver comparison.
func WriteComparison(w io.Writer, st Style, c models.ResolverComparison) {
	verdict := st.Green("same answer")
	if !c.Consistent {
		verdict = st.Yellow("answers differ")
	}
	fmt.Fprintf(w, "  %s %s\n", st.Cyan(fmt.Sprintf("%-5s", c.Type)), verdict)
	for _, a := range c.Answers {
		v := strings.Join(a.Values, ", ")
		switch {
		case a.Error != "":
			v = a.Error
		case v == "":
			v = "no records"
			if a.Status != "NOERROR" {
				v = a.Status
			}
		}
		fmt.Fprintf(w, "        %-24s %8s  %s\n", Clean(a.Resolver), a.Latency, st.Dim(Clean(v)))
	}
}

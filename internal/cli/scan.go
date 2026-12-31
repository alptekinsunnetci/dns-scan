package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/alptekinsunnetci/dns-scan/internal/app"
	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
	"github.com/alptekinsunnetci/dns-scan/internal/core/events"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/records"
	"github.com/alptekinsunnetci/dns-scan/internal/security/rule"
)

type scanFlags struct {
	opt        models.ScanOptions
	input      string
	parallel   int
	authorized bool
	noSave     bool
	noRDAP     bool
	noDiscover bool
	failOn     string
}

func (c *cli) scanCommands() []*cobra.Command {
	build := func(kind, use, short, long string, base models.ScanOptions, save bool, flags func(*cobra.Command, *scanFlags)) *cobra.Command {
		f := &scanFlags{opt: base}
		cmd := &cobra.Command{Use: use, Short: short, Long: long,
			RunE: func(cmd *cobra.Command, args []string) error { return c.runScan(cmd.Context(), kind, args, f, save) }}
		cmd.Flags().SortFlags = false
		cmd.Flags().StringVarP(&f.input, "input", "i", "", "read more domains from a file, one per line (- for standard input)")
		cmd.Flags().IntVar(&f.parallel, "parallel", 4, "domains to scan at the same time")
		flags(cmd, f)
		if save {
			cmd.Flags().BoolVar(&f.noSave, "no-save", false, "do not store the result in the history")
		}
		return cmd
	}
	auth := func(cmd *cobra.Command, f *scanFlags) {
		cmd.Flags().BoolVar(&f.authorized, "authorized", false, "confirm that you may assess the domains")
	}
	disc := func(cmd *cobra.Command, f *scanFlags) {
		cmd.Flags().StringVarP(&f.opt.Wordlist, "wordlist", "w", "", "wordlist file (default: built-in list)")
		cmd.Flags().BoolVar(&f.opt.Passive, "passive", false, "also query certificate transparency services (crt.sh, Cert Spotter)")
		cmd.Flags().IntVar(&f.opt.RecursiveDepth, "depth", 0, "also search below discovered hosts, up to 3 levels")
	}
	audit := func(cmd *cobra.Command, f *scanFlags) {
		cmd.Flags().BoolVar(&f.opt.AXFR, "axfr", false, "test whether nameservers allow zone transfers")
		cmd.Flags().StringSliceVar(&f.opt.DKIMSelectors, "dkim-selector", nil, "additional DKIM selector (repeatable)")
		cmd.Flags().StringVar(&f.failOn, "fail-on", "", "exit with code 3 if a finding has at least this severity: info, low, medium, high, critical")
	}
	rdap := func(cmd *cobra.Command, f *scanFlags) {
		cmd.Flags().BoolVar(&f.noRDAP, "no-rdap", false, "do not query registration data")
	}
	types := func(cmd *cobra.Command, f *scanFlags) {
		cmd.Flags().StringSliceVar(&f.opt.Types, "type", nil, "record types (default "+strings.Join(records.Default, ",")+")")
	}
	return []*cobra.Command{
		build(app.KindScan, "scan <domain>...", "Run a complete scan", "Runs records, discover, audit and intelligence for each domain.",
			models.ScanOptions{Records: true, Discovery: true, Audit: true, Intelligence: true, RDAP: true}, true,
			func(cmd *cobra.Command, f *scanFlags) {
				auth(cmd, f)
				cmd.Flags().BoolVar(&f.noDiscover, "no-discovery", false, "skip subdomain discovery")
				disc(cmd, f)
				audit(cmd, f)
				rdap(cmd, f)
				types(cmd, f)
			}),
		build(app.KindRecords, "records <domain>...", "Look up DNS records", "Queries DNS records through the configured resolvers.",
			models.ScanOptions{Records: true}, false, types),
		build(app.KindDiscover, "discover <domain>...", "Find subdomains", "Finds hosts below a domain with a wordlist and, optionally, passive sources.",
			models.ScanOptions{Discovery: true}, true, func(cmd *cobra.Command, f *scanFlags) { auth(cmd, f); disc(cmd, f) }),
		build(app.KindAudit, "audit <domain>...", "Audit DNS and e-mail security", "Checks DNSSEC, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, CAA and nameservers.",
			models.ScanOptions{Audit: true}, true, func(cmd *cobra.Command, f *scanFlags) { auth(cmd, f); audit(cmd, f) }),
		build(app.KindIntelligence, "intelligence <domain|ip>...", "Map addresses, networks and nameservers", "Shows ASN, prefix, reverse DNS, nameserver, resolver and registration data.",
			models.ScanOptions{Intelligence: true, RDAP: true}, true, rdap),
	}
}

func (c *cli) runScan(ctx context.Context, kind string, args []string, f *scanFlags, save bool) error {
	if f.input != "" {
		more, err := readLines(f.input, c.in)
		if err != nil {
			return usage(err)
		}
		args = append(args, more...)
	}
	if len(args) == 0 {
		return usage(errors.New("no domain given"))
	}
	var targets []string
	for _, a := range args {
		t := a
		if _, err := netip.ParseAddr(a); err != nil || kind != app.KindIntelligence {
			if t, err = domain.NormalizeTarget(a); err != nil {
				return usage(err)
			}
		}
		if !slices.Contains(targets, t) {
			targets = append(targets, t)
		}
	}
	var failOn models.Severity
	if f.failOn != "" {
		var err error
		if failOn, err = rule.ParseSeverity(f.failOn); err != nil {
			return usage(err)
		}
	}
	o := f.opt
	o.Discovery = o.Discovery && !f.noDiscover
	o.RDAP = o.RDAP && !f.noRDAP
	if app.NeedsAuthorization(o) {
		if err := c.authorize(targets, f.authorized); err != nil {
			return err
		}
	}
	svc, err := c.service()
	if err != nil {
		return err
	}

	p := newProgress(c, len(targets))
	jobs := make([]*models.ScanJob, len(targets))
	failures := make([]error, len(targets))
	sem := make(chan struct{}, max(1, f.parallel))
	var wg sync.WaitGroup
	for i, t := range targets {
		sem <- struct{}{}
		if ctx.Err() != nil {
			<-sem
			break
		}
		wg.Go(func() {
			defer func() { <-sem }()
			jobs[i], failures[i] = svc.Scan(ctx, app.Request{Kind: kind, Target: t, Options: o, Authorized: true, Save: save && !f.noSave}, p.sink)
			p.finished()
		})
	}
	wg.Wait()
	p.stop()

	jobs = slices.DeleteFunc(jobs, func(j *models.ScanJob) bool { return j == nil })
	if len(jobs) > 0 {
		if err := c.write(jobs); err != nil {
			return err
		}
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return context.Canceled
	}
	failed := 0
	for _, j := range jobs {
		if j.Status == models.StatusFailed {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d scans failed", failed, len(targets))
	}
	if failOn != "" {
		n := 0
		for _, j := range jobs {
			if j.Audit != nil {
				for _, fd := range j.Audit.Findings {
					if fd.Severity.Rank() >= failOn.Rank() {
						n++
					}
				}
			}
		}
		if n > 0 {
			return exitError{ExitFindings, fmt.Errorf("%d findings with severity %s or higher", n, failOn)}
		}
	}
	return nil
}

// progress draws one status line on an interactive standard error.
type progress struct {
	c       *cli
	active  bool
	mu      sync.Mutex
	last    time.Time
	found   int
	done    int
	targets int
}

func newProgress(c *cli, targets int) *progress {
	return &progress{c: c, targets: targets, active: !c.quiet && !c.verbose && isTerminal(c.err) && enableANSI(c.err)}
}

func (p *progress) sink(e events.Event) {
	if !p.active {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if e.Kind == events.AssetFound {
		p.found++
	}
	if time.Since(p.last) < 80*time.Millisecond && e.Kind != events.StageStarted {
		return
	}
	p.last = time.Now()
	line := e.Domain + ": " + e.Stage
	if e.Kind == events.Progress && e.Total > 0 {
		line += fmt.Sprintf(" %d/%d", e.Done, e.Total)
	}
	if p.found > 0 {
		line += fmt.Sprintf(", %d hosts found", p.found)
	}
	if p.targets > 1 {
		line = fmt.Sprintf("[%d/%d] %s", p.done, p.targets, line)
	}
	fmt.Fprintf(p.c.err, "\r\x1b[K%s", line)
}

func (p *progress) finished() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.done++
}

func (p *progress) stop() {
	if p.active {
		fmt.Fprint(p.c.err, "\r\x1b[K")
	}
}

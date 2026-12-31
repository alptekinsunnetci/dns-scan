// Package cli implements the command-line interface.
package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/alptekinsunnetci/dns-scan/internal/app"
	"github.com/alptekinsunnetci/dns-scan/internal/config"
	"github.com/alptekinsunnetci/dns-scan/internal/core/errs"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/reporting"
)

// Exit codes.
const (
	ExitOK          = 0
	ExitError       = 1 // the command failed
	ExitUsage       = 2 // invalid arguments or configuration
	ExitFindings    = 3 // --fail-on matched
	ExitInterrupted = 130
)

// exitError carries an exit code.
type exitError struct {
	code int
	err  error
}

func (e exitError) Error() string { return e.err.Error() }
func (e exitError) Unwrap() error { return e.err }

func usage(err error) error { return exitError{ExitUsage, err} }

type cli struct {
	in       io.Reader
	out, err io.Writer

	cfg   config.Config
	style reporting.Style // for the terminal
	log   *slog.Logger
	svc   *app.Service

	configPath     string
	resolvers      []string
	transport      string
	timeout        time.Duration
	retries        int
	concurrency    int
	rateLimit      int
	ipv4, ipv6     bool
	format, output string
	quiet, verbose bool
	noColor        bool
}

// Main runs the CLI and returns the exit code.
func Main(args []string, in io.Reader, out, errw io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// After the first interrupt, restore the default so a second one kills.
	context.AfterFunc(ctx, stop)

	c := &cli{in: in, out: out, err: errw}
	root := c.root()
	root.SetArgs(args)
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errw)
	err := root.ExecuteContext(ctx)
	if c.svc != nil {
		c.svc.Close()
	}
	if err == nil {
		if ctx.Err() != nil {
			return ExitInterrupted
		}
		return ExitOK
	}
	var ee exitError
	code := ExitError
	if errors.As(err, &ee) {
		code = ee.code
	}
	if errors.Is(err, context.Canceled) {
		code = ExitInterrupted
	}
	fmt.Fprintln(errw, "Error:", err)
	return code
}

func (c *cli) root() *cobra.Command {
	root := &cobra.Command{
		Use:   "dns-scan",
		Short: "Discover. Analyze. Understand.",
		Long: "DNS-SCAN discovers the DNS infrastructure of a domain, audits its security,\n" +
			"maps addresses to networks and tracks changes over time.",
		SilenceErrors: true, SilenceUsage: true,
		Version: app.Version,
	}
	root.SetVersionTemplate("dns-scan {{.Version}}\n")
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usage(err) })
	f := root.PersistentFlags()
	f.SortFlags = false
	f.StringVar(&c.configPath, "config", "", "configuration file (default ~/.dns-scan/config.yaml)")
	f.StringSliceVarP(&c.resolvers, "resolver", "r", nil, "resolver to use instead of the configured ones: IP, host, tls:// or https:// (repeatable)")
	f.StringVarP(&c.transport, "transport", "t", "", "transport for resolvers without a scheme: udp, tcp, dot, doh")
	f.DurationVar(&c.timeout, "timeout", 0, "timeout of one query attempt, for example 3s")
	f.IntVar(&c.retries, "retries", 0, "additional attempts after a failed query")
	f.IntVarP(&c.concurrency, "concurrency", "c", 0, "maximum number of queries in flight")
	f.IntVar(&c.rateLimit, "rate-limit", 0, "maximum queries per second to one server (0 = unlimited)")
	f.BoolVarP(&c.ipv4, "ipv4", "4", false, "reach resolvers over IPv4 only")
	f.BoolVarP(&c.ipv6, "ipv6", "6", false, "reach resolvers over IPv6 only")
	f.StringVarP(&c.format, "format", "f", "", "output format: terminal, json, csv, html")
	f.StringVarP(&c.output, "output", "o", "", "write the result to a file; the extension selects the format")
	f.BoolVarP(&c.quiet, "quiet", "q", false, "no progress and no notices")
	f.BoolVarP(&c.verbose, "verbose", "v", false, "log debug details to standard error")
	f.BoolVar(&c.noColor, "no-color", false, "disable colours")
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error { return c.setup(cmd) }
	root.AddCommand(c.scanCommands()...)
	root.AddCommand(c.historyCmd(), c.reportCmd(), c.monitorCmd(), c.resolverCmd(), c.configCmd(), c.rulesCmd(), c.desktopCmd(), c.versionCmd())
	return root
}

// setup loads the configuration and applies the global flags to it.
func (c *cli) setup(cmd *cobra.Command) error {
	if c.ipv4 && c.ipv6 {
		return usage(errors.New("--ipv4 and --ipv6 cannot be used together"))
	}
	cfg, err := config.Load(c.configPath)
	if err != nil && cmd.Name() != "version" && cmd.Name() != "init" {
		return usage(fmt.Errorf("configuration: %w", err))
	}
	set := cmd.Flags().Changed
	if set("resolver") {
		cfg.DNS.Resolvers, cfg.DNS.UseSystem = nil, false
		for _, r := range c.resolvers {
			if r == "system" {
				cfg.DNS.UseSystem = true
				continue
			}
			cfg.DNS.Resolvers = append(cfg.DNS.Resolvers, config.Resolver{Endpoint: r})
		}
	}
	if set("transport") {
		cfg.DNS.Transport = strings.ToLower(c.transport)
	}
	if set("timeout") {
		cfg.DNS.Timeout = config.Duration(c.timeout)
	}
	if set("retries") {
		cfg.DNS.Retries = c.retries
	}
	if set("concurrency") {
		cfg.Scanner.Concurrency = c.concurrency
	}
	if set("rate-limit") {
		// An explicit limit applies to each resolver; scale the total with it.
		cfg.Scanner.RateLimit = c.rateLimit
		cfg.Scanner.GlobalRateLimit = c.rateLimit * max(1, len(cfg.DNS.Resolvers))
	}
	if c.ipv4 || c.ipv6 {
		cfg.DNS.PreferIPv4, cfg.DNS.PreferIPv6 = c.ipv4, c.ipv6
	}
	switch {
	case set("format"):
		cfg.Output.Format = strings.ToLower(c.format)
	case c.output != "":
		if f, ok := reporting.FormatFromPath(c.output); ok {
			cfg.Output.Format = f
		}
	}
	if err := cfg.Validate(); err != nil {
		return usage(err)
	}
	c.cfg = cfg
	c.style.Enabled = c.color(c.out)

	level := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}[cfg.App.LogLevel]
	switch {
	case c.verbose:
		level = slog.LevelDebug
	case c.quiet:
		level = slog.LevelError
	case level < slog.LevelWarn && cmd.Name() != "run":
		level = slog.LevelWarn // interactive commands print results, not logs
	}
	c.log = slog.New(slog.NewTextHandler(c.err, &slog.HandlerOptions{Level: level}))
	return nil
}

func (c *cli) color(w io.Writer) bool {
	switch {
	case c.noColor || c.cfg.Output.Color == "never":
		return false
	case c.cfg.Output.Color == "always":
		return true
	}
	return os.Getenv("NO_COLOR") == "" && isTerminal(w) && enableANSI(w)
}

func isTerminal(v any) bool {
	f, ok := v.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

func (c *cli) service() (*app.Service, error) {
	if c.svc == nil {
		s, err := app.New(c.cfg, c.log)
		if err != nil {
			return nil, usage(err)
		}
		c.svc = s
	}
	return c.svc, nil
}

func (c *cli) notice(format string, a ...any) {
	if !c.quiet {
		fmt.Fprintf(c.err, format+"\n", a...)
	}
}

// authorize makes sure that the user may assess the domains. It asks when
// possible and otherwise fails.
func (c *cli) authorize(domains []string, flag bool) error {
	if flag {
		return nil
	}
	var open []string
	for _, d := range domains {
		if !app.Authorized(c.cfg, d) {
			open = append(open, d)
		}
	}
	if len(open) == 0 {
		return nil
	}
	if !isTerminal(c.in) {
		return usage(fmt.Errorf("%w: %s\nScan only domains you own or may assess. Confirm with --authorized, or list the domain under scope.authorized_domains in the configuration",
			errs.ErrNotAuthorized, strings.Join(open, ", ")))
	}
	names := strings.Join(open[:min(5, len(open))], ", ")
	if len(open) > 5 {
		names += fmt.Sprintf(" and %d more", len(open)-5)
	}
	fmt.Fprintf(c.err, "This sends active probes to the infrastructure of %s.\nDo you own it, or are you authorized to assess it? [y/N] ", names)
	line, _ := bufio.NewReader(c.in).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		return usage(errs.ErrNotAuthorized)
	}
	return nil
}

// write renders jobs to the file or stream selected by the flags.
func (c *cli) write(jobs []*models.ScanJob) error {
	o := reporting.Options{Format: c.cfg.Output.Format, Version: app.Version}
	if c.output != "" && c.output != "-" {
		if err := reporting.WriteFile(c.output, jobs, o); err != nil {
			return err
		}
		c.notice("Wrote %s", c.output)
		return nil
	}
	o.Color = c.style.Enabled
	return reporting.Write(c.out, jobs, o)
}

// structured reports whether standard output must stay machine-readable, and
// writes v as JSON if so.
func (c *cli) structured() (bool, error) {
	switch c.cfg.Output.Format {
	case "json":
		return true, nil
	case "terminal":
		return false, nil
	}
	return false, usage(fmt.Errorf("this command supports the formats terminal and json, not %s", c.cfg.Output.Format))
}

func readLines(path string, stdin io.Reader) ([]string, error) {
	r := stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		l, _, _ := strings.Cut(sc.Text(), "#")
		if l = strings.TrimSpace(l); l != "" && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out, sc.Err()
}

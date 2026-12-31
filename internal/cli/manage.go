package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/alptekinsunnetci/dns-scan/internal/app"
	"github.com/alptekinsunnetci/dns-scan/internal/config"
	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/records"
	"github.com/alptekinsunnetci/dns-scan/internal/intelligence"
	"github.com/alptekinsunnetci/dns-scan/internal/monitoring"
	"github.com/alptekinsunnetci/dns-scan/internal/reporting"
	"github.com/alptekinsunnetci/dns-scan/internal/security/rule"
	"github.com/alptekinsunnetci/dns-scan/internal/storage"
)

func (c *cli) json(v any) error {
	enc := json.NewEncoder(c.out)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func (c *cli) store() (*storage.Store, error) {
	svc, err := c.service()
	if err != nil {
		return nil, err
	}
	return svc.Store()
}

// list prints v as JSON or as a table.
func (c *cli) list(v any, empty string, header []string, rows [][]string) error {
	structured, err := c.structured()
	if err != nil {
		return err
	}
	if structured {
		return c.json(v)
	}
	if len(rows) == 0 {
		fmt.Fprintln(c.out, empty)
		return nil
	}
	reporting.Table(c.out, c.style, header, rows, nil)
	return nil
}

func local(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }

func optionalDomain(args []string) (string, error) {
	if len(args) == 0 {
		return "", nil
	}
	d, err := domain.NormalizeTarget(args[0])
	if err != nil {
		return "", usage(err)
	}
	return d, nil
}

func (c *cli) historyCmd() *cobra.Command {
	limit := 20
	cmd := &cobra.Command{Use: "history [domain]", Short: "List stored scans", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := optionalDomain(args)
			if err != nil {
				return err
			}
			st, err := c.store()
			if err != nil {
				return err
			}
			scans, err := st.ListScans(cmd.Context(), d, limit)
			if err != nil {
				return err
			}
			var rows [][]string
			for _, s := range scans {
				var fs []string
				for _, sev := range models.Severities[:4] {
					if n := s.Findings[sev]; n > 0 {
						fs = append(fs, fmt.Sprintf("%d %s", n, strings.ToLower(string(sev))))
					}
				}
				rows = append(rows, []string{s.ID, local(s.StartedAt), s.Kind, s.Domain, s.Status, strconv.Itoa(s.Records), strconv.Itoa(s.Assets), strings.Join(fs, ", ")})
			}
			return c.list(scans, "No scans stored yet.", []string{"ID", "STARTED", "KIND", "DOMAIN", "STATUS", "RECORDS", "HOSTS", "FINDINGS"}, rows)
		}}
	cmd.Flags().IntVarP(&limit, "limit", "n", limit, "number of scans")
	cmd.AddCommand(&cobra.Command{Use: "delete <scan-id>...", Short: "Delete stored scans", Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := c.store()
			if err != nil {
				return err
			}
			for _, id := range args {
				if err := st.DeleteScan(cmd.Context(), id); err != nil {
					return err
				}
				c.notice("Deleted %s", id)
			}
			return nil
		}})
	return cmd
}

func (c *cli) reportCmd() *cobra.Command {
	return &cobra.Command{Use: "report <scan-id>...", Short: "Show or export stored scans", Args: cobra.MinimumNArgs(1),
		Example: "  dns-scan report scan-001\n  dns-scan report scan-001 --output report.html",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := c.store()
			if err != nil {
				return err
			}
			var jobs []*models.ScanJob
			for _, id := range args {
				j, err := st.GetScan(cmd.Context(), id)
				if err != nil {
					return err
				}
				jobs = append(jobs, j)
			}
			return c.write(jobs)
		}}
}

func (c *cli) monitorCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "monitor", Short: "Track DNS changes over time",
		Long: "Monitors are scans that repeat at an interval. They run while \"dns-scan monitor run\"\nor the desktop application is running."}

	var every time.Duration
	var discover, authorized bool
	var webhook string
	add := &cobra.Command{Use: "add <domain>", Short: "Add a monitor or change its settings", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := domain.NormalizeTarget(args[0])
			if err != nil {
				return usage(err)
			}
			if discover {
				if err := c.authorize([]string{d}, authorized); err != nil {
					return err
				}
			}
			svc, err := c.service()
			if err != nil {
				return err
			}
			m, err := svc.AddMonitor(cmd.Context(), models.Monitor{Domain: d, Interval: models.Millis(every), Discovery: discover, Webhook: webhook}, true)
			if err != nil {
				return usage(err)
			}
			c.notice("Monitoring %s every %s. Start the scheduler with: dns-scan monitor run", m.Domain, every)
			return nil
		}}
	add.Flags().DurationVar(&every, "every", 6*time.Hour, "interval between scans, for example 30m or 24h")
	add.Flags().BoolVar(&discover, "discover", false, "also track subdomains")
	add.Flags().StringVar(&webhook, "webhook", "", "URL that receives changes as JSON")
	add.Flags().BoolVar(&authorized, "authorized", false, "confirm that you may assess the domain (for --discover)")

	list := &cobra.Command{Use: "list", Short: "List monitors", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := c.store()
			if err != nil {
				return err
			}
			ms, err := st.ListMonitors(cmd.Context())
			if err != nil {
				return err
			}
			var rows [][]string
			for i, m := range ms {
				ms[i].Webhook = monitoring.MaskWebhook(m.Webhook)
				last := "never"
				if m.LastRun != nil {
					last = local(*m.LastRun)
				}
				scope := "records"
				if m.Discovery {
					scope = "records, hosts"
				}
				rows = append(rows, []string{m.Domain, m.Interval.Duration().String(), scope, last, local(m.NextRun), ms[i].Webhook, m.LastError})
			}
			return c.list(ms, "No monitors. Add one with: dns-scan monitor add <domain>", []string{"DOMAIN", "EVERY", "SCOPE", "LAST RUN", "NEXT RUN", "WEBHOOK", "LAST ERROR"}, rows)
		}}

	remove := &cobra.Command{Use: "remove <domain>", Short: "Remove a monitor and keep its history", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := optionalDomain(args)
			if err != nil {
				return err
			}
			st, err := c.store()
			if err != nil {
				return err
			}
			if err := st.DeleteMonitor(cmd.Context(), d); err != nil {
				return err
			}
			c.notice("Removed the monitor for %s", d)
			return nil
		}}

	limit := 50
	history := &cobra.Command{Use: "history [domain]", Short: "Show detected changes", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := optionalDomain(args)
			if err != nil {
				return err
			}
			st, err := c.store()
			if err != nil {
				return err
			}
			cs, err := st.ListChanges(cmd.Context(), d, limit)
			if err != nil {
				return err
			}
			var rows [][]string
			for _, ch := range cs {
				rows = append(rows, []string{local(ch.DetectedAt), ch.Action, ch.Type, ch.Name, ch.Value, ch.ScanID})
			}
			return c.list(cs, "No changes recorded.", []string{"DETECTED", "ACTION", "TYPE", "NAME", "VALUE", "SCAN"}, rows)
		}}
	history.Flags().IntVarP(&limit, "limit", "n", limit, "number of changes")

	assets := &cobra.Command{Use: "assets <domain>", Short: "Show every host seen for a domain", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := optionalDomain(args)
			if err != nil {
				return err
			}
			st, err := c.store()
			if err != nil {
				return err
			}
			as, err := st.ListAssets(cmd.Context(), d)
			if err != nil {
				return err
			}
			var rows [][]string
			for _, a := range as {
				state := "active"
				if !a.Active {
					state = "removed"
				}
				rows = append(rows, []string{a.Host, state, local(a.FirstSeen), local(a.LastSeen), strings.Join(a.IPs, ", ")})
			}
			return c.list(as, "No hosts recorded for "+d+".", []string{"HOST", "STATE", "FIRST SEEN", "LAST SEEN", "ADDRESSES"}, rows)
		}}

	var once bool
	run := &cobra.Command{Use: "run", Short: "Run the scheduler", Args: cobra.NoArgs,
		Long: "Runs due monitors until interrupted. With --once, it runs the due monitors and exits,\nwhich suits cron and the Windows Task Scheduler.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := c.service()
			if err != nil {
				return err
			}
			s, err := svc.Scheduler()
			if err != nil {
				return err
			}
			if once {
				n, err := s.Tick(cmd.Context())
				c.notice("Ran %d monitors", n)
				return err
			}
			c.notice("The scheduler is running. Press Ctrl+C to stop.")
			s.Run(cmd.Context(), 20*time.Second)
			return nil
		}}
	run.Flags().BoolVar(&once, "once", false, "run due monitors once and exit")

	cmd.AddCommand(add, list, remove, history, assets, run)
	return cmd
}

func (c *cli) resolverCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "resolver", Short: "Inspect DNS resolvers"}
	list := &cobra.Command{Use: "list", Short: "List the resolvers in use", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			svc, err := c.service()
			if err != nil {
				return err
			}
			rs := svc.Engine().Resolvers()
			var rows [][]string
			for _, r := range rs {
				rows = append(rows, []string{r.Name, r.Transport, r.Address, r.Source})
			}
			return c.list(rs, "", []string{"NAME", "TRANSPORT", "ADDRESS", "SOURCE"}, rows)
		}}
	test := &cobra.Command{Use: "test", Short: "Measure latency and DNSSEC support", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := c.service()
			if err != nil {
				return err
			}
			hs := svc.Engine().Health(cmd.Context(), svc.Engine().Resolvers())
			var rows [][]string
			for _, h := range hs {
				state, sec := "ok", "no"
				if !h.Healthy {
					state = "failing"
				}
				if h.DNSSEC {
					sec = "yes"
				}
				rows = append(rows, []string{h.Resolver.Name, h.Resolver.Transport, state, fmt.Sprintf("%d/%d", h.Probes-h.Failures, h.Probes),
					h.Min.String(), h.Avg.String(), h.Max.String(), h.Jitter.String(), sec, h.Error})
			}
			return c.list(hs, "", []string{"NAME", "TRANSPORT", "STATE", "ANSWERED", "MIN", "AVG", "MAX", "JITTER", "DNSSEC", "ERROR"}, rows)
		}}
	var typ string
	compare := &cobra.Command{Use: "compare <name>", Short: "Compare the answers of all resolvers", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := domain.Normalize(args[0])
			if err != nil {
				return usage(err)
			}
			t, err := records.ParseType(typ)
			if err != nil {
				return usage(err)
			}
			structured, err := c.structured()
			if err != nil {
				return err
			}
			svc, err := c.service()
			if err != nil {
				return err
			}
			r := intelligence.Compare(cmd.Context(), svc.Engine(), name, t, svc.Engine().Resolvers())
			if structured {
				return c.json(r)
			}
			reporting.WriteComparison(c.out, c.style, r)
			return nil
		}}
	compare.Flags().StringVar(&typ, "type", "A", "record type")
	cmd.AddCommand(list, test, compare)
	return cmd
}

func (c *cli) configCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "config", Short: "Show or create the configuration"}
	path := func() string {
		if c.configPath != "" {
			return config.ExpandPath(c.configPath)
		}
		return config.DefaultPath()
	}
	var force bool
	initCmd := &cobra.Command{Use: "init", Short: "Write a configuration file with the defaults", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			p := path()
			if _, err := os.Stat(p); err == nil && !force {
				return usage(fmt.Errorf("%s already exists; use --force to replace it", p))
			}
			if err := config.Save(p, config.Default()); err != nil {
				return err
			}
			c.notice("Wrote %s", p)
			return nil
		}}
	initCmd.Flags().BoolVar(&force, "force", false, "replace an existing file")
	cmd.AddCommand(
		&cobra.Command{Use: "show", Short: "Print the effective configuration", Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error {
				if c.cfg.Output.Format == "json" {
					return c.json(c.cfg)
				}
				b, err := config.Marshal(c.cfg)
				if err != nil {
					return err
				}
				_, err = c.out.Write(b)
				return err
			}},
		&cobra.Command{Use: "path", Short: "Print the location of the configuration file", Args: cobra.NoArgs,
			Run: func(*cobra.Command, []string) { fmt.Fprintln(c.out, path()) }},
		initCmd)
	return cmd
}

func (c *cli) rulesCmd() *cobra.Command {
	return &cobra.Command{Use: "rules", Short: "List the audit rules", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			type entry struct {
				ID       string          `json:"rule_id"`
				Version  int             `json:"rule_version"`
				Severity models.Severity `json:"severity"`
				Kind     string          `json:"kind"`
				Category string          `json:"category"`
				rule.Text
			}
			var es []entry
			var rows [][]string
			for _, r := range rule.All() {
				es = append(es, entry{r.ID, r.Version, r.Severity, r.Kind, r.Category, r.EN})
				rows = append(rows, []string{r.ID, string(r.Severity), r.Category, r.EN.Title})
			}
			return c.list(es, "", []string{"RULE", "SEVERITY", "CATEGORY", "TITLE"}, rows)
		}}
}

func (c *cli) desktopCmd() *cobra.Command {
	return &cobra.Command{Use: "desktop", Aliases: []string{"gui"}, Short: "Open the desktop application", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			p, err := findDesktop()
			if err != nil {
				return err
			}
			cmd := exec.Command(p)
			if err := cmd.Start(); err != nil {
				return err
			}
			return cmd.Process.Release()
		}}
}

// findDesktop looks for the desktop application next to this program and in
// the usual install locations.
func findDesktop() (string, error) {
	var candidates []string
	if self, err := os.Executable(); err == nil {
		if r, err := filepath.EvalSymlinks(self); err == nil {
			self = r
		}
		dir := filepath.Dir(self)
		switch runtime.GOOS {
		case "windows":
			candidates = append(candidates, filepath.Join(dir, "dns-scan-desktop.exe"))
		case "darwin":
			candidates = append(candidates, filepath.Join(dir, "DNS-SCAN.app/Contents/MacOS/dns-scan-desktop"))
		default:
			candidates = append(candidates, filepath.Join(dir, "dns-scan-desktop"))
		}
	}
	if runtime.GOOS == "darwin" {
		candidates = append(candidates, "/Applications/DNS-SCAN.app/Contents/MacOS/dns-scan-desktop")
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	if p, err := exec.LookPath("dns-scan-desktop"); err == nil {
		return p, nil
	}
	return "", errors.New("the desktop application was not found; put dns-scan-desktop next to this program")
}

func (c *cli) versionCmd() *cobra.Command {
	return &cobra.Command{Use: "version", Short: "Print version information", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			v := struct {
				Version string `json:"version"`
				Commit  string `json:"commit,omitempty"`
				Go      string `json:"go"`
				OS      string `json:"os"`
				Arch    string `json:"arch"`
				Schema  string `json:"schema_version"`
			}{app.Version, app.Commit(), runtime.Version(), runtime.GOOS, runtime.GOARCH, models.SchemaVersion}
			if c.cfg.Output.Format == "json" {
				return c.json(v)
			}
			fmt.Fprintf(c.out, "dns-scan %s\n%s %s/%s, output schema %s\n", v.Version, v.Go, v.OS, v.Arch, v.Schema)
			if v.Commit != "" {
				fmt.Fprintf(c.out, "commit %s\n", v.Commit)
			}
			return nil
		}}
}

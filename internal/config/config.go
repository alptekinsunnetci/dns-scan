// Package config loads, validates and saves the YAML configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/resolver"
)

// Config is the complete application configuration.
type Config struct {
	App       App       `yaml:"app" json:"app"`
	DNS       DNS       `yaml:"dns" json:"dns"`
	Scanner   Scanner   `yaml:"scanner" json:"scanner"`
	Discovery Discovery `yaml:"discovery" json:"discovery"`
	Security  Security  `yaml:"security" json:"security"`
	Scope     Scope     `yaml:"scope" json:"scope"`
	Storage   Storage   `yaml:"storage" json:"storage"`
	Output    Output    `yaml:"output" json:"output"`
	Desktop   Desktop   `yaml:"desktop" json:"desktop"`
}

// App holds general settings.
type App struct {
	Name     string `yaml:"name" json:"name"`
	LogLevel string `yaml:"log_level" json:"log_level"`
}

// DNS configures resolvers and query policy.
type DNS struct {
	Resolvers  []Resolver `yaml:"resolvers" json:"resolvers"`
	UseSystem  bool       `yaml:"use_system_resolvers" json:"use_system_resolvers"`
	Transport  string     `yaml:"transport" json:"transport"`
	Timeout    Duration   `yaml:"timeout" json:"timeout"`
	Retries    int        `yaml:"retries" json:"retries"`
	PreferIPv4 bool       `yaml:"prefer_ipv4" json:"prefer_ipv4"`
	PreferIPv6 bool       `yaml:"prefer_ipv6" json:"prefer_ipv6"`
	CacheSize  int        `yaml:"cache_size" json:"cache_size"`
}

// Scanner bounds the load DNS-SCAN generates.
type Scanner struct {
	Concurrency int `yaml:"concurrency" json:"concurrency"`
	// RateLimit is the maximum number of queries per second sent to any single
	// server. GlobalRateLimit caps the sum over all servers. Zero disables.
	RateLimit       int `yaml:"rate_limit" json:"rate_limit"`
	GlobalRateLimit int `yaml:"global_rate_limit" json:"global_rate_limit"`
	// MaxRetries is the number of extra passes discovery makes over candidates
	// that failed with a transient error.
	MaxRetries int `yaml:"max_retries" json:"max_retries"`
}

// Discovery configures subdomain discovery.
type Discovery struct {
	WildcardDetection bool   `yaml:"wildcard_detection" json:"wildcard_detection"`
	ValidateRecords   bool   `yaml:"validate_records" json:"validate_records"`
	Wordlist          string `yaml:"wordlist" json:"wordlist"`
}

// Security configures the audit.
type Security struct {
	DNSSECValidation bool     `yaml:"dnssec_validation" json:"dnssec_validation"`
	DKIMSelectors    []string `yaml:"dkim_selectors" json:"dkim_selectors"`
}

// Scope lists the domains the user has confirmed they may assess.
type Scope struct {
	AuthorizedDomains []string `yaml:"authorized_domains" json:"authorized_domains"`
}

// Storage configures persistence.
type Storage struct {
	Driver string `yaml:"driver" json:"driver"`
	Path   string `yaml:"path" json:"path"`
}

// Output configures CLI output.
type Output struct {
	Format string `yaml:"format" json:"format"`
	Color  string `yaml:"color" json:"color"`
}

// Desktop configures the desktop application.
type Desktop struct {
	Language string `yaml:"language" json:"language"`
	Theme    string `yaml:"theme" json:"theme"`
}

// Resolver is a resolver entry. In YAML it is either an endpoint string or a
// mapping with per-resolver policy.
type Resolver struct {
	Endpoint string   `yaml:"endpoint" json:"endpoint"`
	Name     string   `yaml:"name,omitempty" json:"name,omitempty"`
	Timeout  Duration `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Retries  *int     `yaml:"retries,omitempty" json:"retries,omitempty"`
}

// UnmarshalYAML accepts "1.1.1.1" as well as {endpoint: 1.1.1.1, ...}.
func (r *Resolver) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&r.Endpoint)
	}
	type plain Resolver
	return n.Decode((*plain)(r))
}

// MarshalYAML writes the short form when no policy is set.
func (r Resolver) MarshalYAML() (any, error) {
	if r.Name == "" && r.Timeout == 0 && r.Retries == nil {
		return r.Endpoint, nil
	}
	type plain Resolver
	return plain(r), nil
}

// Duration is a time.Duration written as "3s" in YAML and JSON.
type Duration time.Duration

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		*d = 0
		return nil
	}
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return fmt.Errorf("invalid duration %q (use a value such as 3s or 500ms)", b)
	}
	*d = Duration(v)
	return nil
}

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

// Default returns the built-in configuration.
func Default() Config {
	return Config{
		App: App{Name: "dns-scan", LogLevel: "info"},
		DNS: DNS{
			Resolvers:  []Resolver{{Endpoint: "1.1.1.1"}, {Endpoint: "8.8.8.8"}, {Endpoint: "9.9.9.9"}},
			Transport:  "udp",
			Timeout:    Duration(3 * time.Second),
			Retries:    2,
			PreferIPv4: true,
			PreferIPv6: true,
			CacheSize:  20000,
		},
		Scanner:   Scanner{Concurrency: 100, RateLimit: 50, GlobalRateLimit: 150, MaxRetries: 2},
		Discovery: Discovery{WildcardDetection: true, ValidateRecords: true},
		Security:  Security{DNSSECValidation: true, DKIMSelectors: []string{}},
		Scope:     Scope{AuthorizedDomains: []string{}},
		Storage:   Storage{Driver: "sqlite", Path: "~/.dns-scan/dns-scan.db"},
		Output:    Output{Format: "terminal", Color: "auto"},
		Desktop:   Desktop{Language: "auto", Theme: "system"},
	}
}

// DefaultPath returns ~/.dns-scan/config.yaml.
func DefaultPath() string { return ExpandPath("~/.dns-scan/config.yaml") }

// ExpandPath resolves a leading "~".
func ExpandPath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[1:])
		}
	}
	return p
}

// Load reads the configuration. An empty path means the default location, where
// a missing file is not an error.
func Load(path string) (Config, error) {
	cfg := Default()
	optional := path == ""
	if optional {
		path = DefaultPath()
	}
	b, err := os.ReadFile(ExpandPath(path))
	if optional && errors.Is(err, fs.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, fmt.Errorf("read config: %w", err)
	}
	if err := Parse(b, &cfg); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes YAML over cfg and validates the result. Unknown keys are errors.
func Parse(b []byte, cfg *Config) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return cfg.Validate()
}

// Save writes the configuration with owner-only permissions. The file is
// replaced atomically, so a crash cannot leave it half written.
func Save(path string, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if path == "" {
		path = DefaultPath()
	}
	path = ExpandPath(path)
	b, err := Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.yaml") // created 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Marshal renders the configuration as YAML.
func Marshal(cfg Config) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return nil, err
	}
	return buf.Bytes(), enc.Close()
}

// Validate reports every problem in the configuration.
func (c *Config) Validate() error {
	var problems []error
	bad := func(format string, a ...any) { problems = append(problems, fmt.Errorf(format, a...)) }
	oneOf := func(key, v string, allowed ...string) {
		for _, a := range allowed {
			if v == a {
				return
			}
		}
		bad("%s: %q is not one of %s", key, v, strings.Join(allowed, ", "))
	}

	oneOf("app.log_level", c.App.LogLevel, "debug", "info", "warn", "error")
	oneOf("dns.transport", c.DNS.Transport, "udp", "tcp", "dot", "doh")
	oneOf("storage.driver", c.Storage.Driver, "sqlite")
	oneOf("output.format", c.Output.Format, "terminal", "json", "csv", "html")
	oneOf("output.color", c.Output.Color, "auto", "always", "never")
	oneOf("desktop.language", c.Desktop.Language, "auto", "en", "tr")
	oneOf("desktop.theme", c.Desktop.Theme, "system", "light", "dark")

	if len(c.DNS.Resolvers) == 0 && !c.DNS.UseSystem {
		bad("dns.resolvers: at least one resolver is required")
	}
	for i, r := range c.DNS.Resolvers {
		if _, err := resolver.Parse(r.Endpoint, c.DNS.Transport); err != nil {
			bad("dns.resolvers[%d]: %w", i, err)
		}
		if r.Timeout < 0 {
			bad("dns.resolvers[%d].timeout: must not be negative", i)
		}
		if r.Retries != nil && *r.Retries < 0 {
			bad("dns.resolvers[%d].retries: must not be negative", i)
		}
	}
	if t := time.Duration(c.DNS.Timeout); t < 50*time.Millisecond || t > time.Minute {
		bad("dns.timeout: %s is outside 50ms-1m", t)
	}
	if c.DNS.Retries < 0 || c.DNS.Retries > 10 {
		bad("dns.retries: %d is outside 0-10", c.DNS.Retries)
	}
	if !c.DNS.PreferIPv4 && !c.DNS.PreferIPv6 {
		bad("dns: prefer_ipv4 and prefer_ipv6 cannot both be false")
	}
	if c.DNS.CacheSize < 0 {
		bad("dns.cache_size: must not be negative")
	}
	if c.Scanner.Concurrency < 1 || c.Scanner.Concurrency > 5000 {
		bad("scanner.concurrency: %d is outside 1-5000", c.Scanner.Concurrency)
	}
	if c.Scanner.RateLimit < 0 {
		bad("scanner.rate_limit: must not be negative")
	}
	if c.Scanner.GlobalRateLimit < 0 {
		bad("scanner.global_rate_limit: must not be negative")
	}
	if c.Scanner.MaxRetries < 0 || c.Scanner.MaxRetries > 10 {
		bad("scanner.max_retries: %d is outside 0-10", c.Scanner.MaxRetries)
	}
	if c.Storage.Path == "" {
		bad("storage.path: must not be empty")
	}
	for i, d := range c.Scope.AuthorizedDomains {
		n, err := domain.NormalizeTarget(d)
		if err != nil {
			bad("scope.authorized_domains[%d]: %w", i, err)
			continue
		}
		c.Scope.AuthorizedDomains[i] = n
	}
	return errors.Join(problems...)
}

// ResolverList converts the configured resolvers, adding system resolvers when
// enabled.
func (c Config) ResolverList() ([]models.Resolver, error) {
	var out []models.Resolver
	for _, r := range c.DNS.Resolvers {
		m, err := resolver.Parse(r.Endpoint, c.DNS.Transport)
		if err != nil {
			return nil, err
		}
		if r.Name != "" {
			m.Name = r.Name
		}
		m.Timeout = models.Millis(r.Timeout)
		m.Retries = r.Retries
		m.Source = "config"
		out = append(out, m)
	}
	if c.DNS.UseSystem {
		sys, err := resolver.System()
		if err != nil && len(out) == 0 {
			return nil, fmt.Errorf("system resolvers: %w", err)
		}
		out = append(out, sys...)
	}
	return resolver.Dedup(out), nil
}

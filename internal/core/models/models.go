// Package models holds the data types shared by every DNS-SCAN module.
//
// The JSON representation of these types is the public, versioned output
// format (see SchemaVersion). Changing a json tag, or removing a field, is a
// breaking change: bump SchemaVersion and update docs/json-schema.md.
package models

import (
	"encoding/json"
	"math"
	"strconv"
	"time"
)

// SchemaVersion identifies the JSON output format.
const SchemaVersion = "1.0"

// Millis is a duration that is serialised as fractional milliseconds.
type Millis time.Duration

// MarshalJSON implements json.Marshaler.
func (m Millis) MarshalJSON() ([]byte, error) {
	ms := math.Round(float64(m)/float64(time.Millisecond)*100) / 100
	return []byte(strconv.FormatFloat(ms, 'f', -1, 64)), nil
}

// UnmarshalJSON implements json.Unmarshaler.
func (m *Millis) UnmarshalJSON(b []byte) error {
	var ms float64
	if err := json.Unmarshal(b, &ms); err != nil {
		return err
	}
	*m = Millis(ms * float64(time.Millisecond))
	return nil
}

// Duration returns the value as a time.Duration.
func (m Millis) Duration() time.Duration { return time.Duration(m) }

// String renders the duration rounded for display.
func (m Millis) String() string {
	d := time.Duration(m)
	switch {
	case d < time.Millisecond:
		return d.Round(10 * time.Microsecond).String()
	case d < time.Second:
		return d.Round(time.Millisecond).String()
	default:
		return d.Round(10 * time.Millisecond).String()
	}
}

// DNSResult is one normalised resource record.
type DNSResult struct {
	Domain    string    `json:"domain"`
	Type      string    `json:"type"`
	Class     string    `json:"class"`
	TTL       uint32    `json:"ttl"`
	Value     string    `json:"value"`
	Resolver  string    `json:"resolver"`
	Transport string    `json:"transport"`
	RCode     int       `json:"rcode"`
	Duration  Millis    `json:"duration_ms"`
	Cached    bool      `json:"cached"`
	Timestamp time.Time `json:"timestamp"`
}

// RecordSet is the outcome of one question: a name and a type.
// An empty Records slice with Status NOERROR means the name exists but has no
// data of that type.
type RecordSet struct {
	Name     string      `json:"name"`
	Type     string      `json:"type"`
	Status   string      `json:"status"` // NOERROR, NXDOMAIN, SERVFAIL, ... or ERROR
	Records  []DNSResult `json:"records"`
	Resolver string      `json:"resolver,omitempty"`
	Duration Millis      `json:"duration_ms"`
	// Authenticated reports the AD bit set by the resolver. It is a claim made
	// by the resolver, not a validation performed by DNS-SCAN.
	Authenticated bool   `json:"authenticated"`
	Error         string `json:"error,omitempty"`
}

// Answered reports whether the question received a definitive answer, positive
// or negative.
func (r RecordSet) Answered() bool { return r.Status == "NOERROR" || r.Status == "NXDOMAIN" }

// Resolver describes a DNS resolver endpoint.
type Resolver struct {
	Name      string `json:"name"`
	Address   string `json:"address"`              // host:port, or a URL for DoH
	Transport string `json:"transport"`            // udp, tcp, dot, doh
	TLSName   string `json:"tls_name,omitempty"`   // certificate name for DoT
	Timeout   Millis `json:"timeout_ms,omitempty"` // zero: engine default
	Retries   *int   `json:"retries,omitempty"`    // nil: engine default
	Source    string `json:"source,omitempty"`     // config, system, flag
}

// ID uniquely identifies the resolver and its transport.
func (r Resolver) ID() string { return r.Transport + "://" + r.Address }

// ResolverHealth is the result of probing a resolver.
type ResolverHealth struct {
	Resolver Resolver  `json:"resolver"`
	Healthy  bool      `json:"healthy"`
	Probes   int       `json:"probes"`
	Failures int       `json:"failures"`
	Min      Millis    `json:"min_ms"`
	Avg      Millis    `json:"avg_ms"`
	Max      Millis    `json:"max_ms"`
	Jitter   Millis    `json:"jitter_ms"`
	DNSSEC   bool      `json:"validates_dnssec"`
	Error    string    `json:"error,omitempty"`
	Checked  time.Time `json:"checked_at"`
}

// Asset is a discovered hostname and what it points to.
type Asset struct {
	Host         string    `json:"host"`
	Domain       string    `json:"domain"`
	IPv4         []string  `json:"ipv4"`
	IPv6         []string  `json:"ipv6"`
	CNAMEs       []string  `json:"cname_chain"`
	Dangling     bool      `json:"dangling_cname"`
	Sources      []string  `json:"sources"`
	Validated    bool      `json:"validated"`
	DiscoveredAt time.Time `json:"discovered_at"`
}

// IPs returns all addresses of the asset.
func (a Asset) IPs() []string {
	out := make([]string, 0, len(a.IPv4)+len(a.IPv6))
	return append(append(out, a.IPv4...), a.IPv6...)
}

// Wildcard describes wildcard DNS below a name.
type Wildcard struct {
	Base   string   `json:"base"`
	Values []string `json:"values"`
}

// SourceStatus reports how a discovery source performed.
type SourceStatus struct {
	Name  string `json:"name"`
	Found int    `json:"found"`
	Error string `json:"error,omitempty"`
}

// Discovery is the outcome of subdomain discovery for one domain.
type Discovery struct {
	Domain     string         `json:"domain"`
	Assets     []Asset        `json:"assets"`
	Wildcards  []Wildcard     `json:"wildcards"`
	Sources    []SourceStatus `json:"sources"`
	Candidates int            `json:"candidates"`
	Suppressed int            `json:"suppressed_by_wildcard"`
	Failed     int            `json:"failed"`
	Duration   Millis         `json:"duration_ms"`
}

// Severity ranks a finding.
type Severity string

// Severities, lowest first.
const (
	SeverityInfo     Severity = "INFO"
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// Severities lists all severities, highest first.
var Severities = []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}

// Rank returns a sortable weight; unknown severities rank lowest.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	}
	return 0
}

// Finding kinds. An observation states a fact about the configuration; a
// confirmed finding is an issue DNS-SCAN demonstrated directly.
const (
	KindObservation = "observation"
	KindConfirmed   = "confirmed"
)

// Finding is one security or configuration result.
type Finding struct {
	RuleID      string    `json:"rule_id"`
	RuleVersion int       `json:"rule_version"`
	Severity    Severity  `json:"severity"`
	Kind        string    `json:"kind"`
	Category    string    `json:"category"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Asset       string    `json:"asset"`
	Evidence    []string  `json:"evidence"`
	Remediation string    `json:"remediation,omitempty"`
	Timestamp   time.Time `json:"timestamp"`
}

// DNSSEC validation states (RFC 4035 section 4.3).
const (
	DNSSECSecure        = "secure"
	DNSSECInsecure      = "insecure"
	DNSSECBogus         = "bogus"
	DNSSECIndeterminate = "indeterminate"
)

// DNSSECStep is one link of the chain of trust.
type DNSSECStep struct {
	Zone       string   `json:"zone"`
	Status     string   `json:"status"`
	KeyTags    []uint16 `json:"key_tags"`
	Algorithms []string `json:"algorithms"`
	DSTags     []uint16 `json:"ds_tags"`
	Detail     string   `json:"detail"`
}

// DNSSECResult is the outcome of validating a name from the root down.
type DNSSECResult struct {
	Name   string       `json:"name"`
	Status string       `json:"status"`
	Reason string       `json:"reason"`
	Chain  []DNSSECStep `json:"chain"`
	// SignatureExpires is the earliest expiry among the zone's checked RRSIGs.
	SignatureExpires *time.Time `json:"signature_expires,omitempty"`
}

// Audit is the outcome of the security engine for one domain.
type Audit struct {
	Domain   string           `json:"domain"`
	Findings []Finding        `json:"findings"`
	Counts   map[Severity]int `json:"counts"`
	DNSSEC   *DNSSECResult    `json:"dnssec,omitempty"`
	Duration Millis           `json:"duration_ms"`
}

// Provenance records where enrichment data came from and when.
type Provenance struct {
	Source      string    `json:"source"`
	RetrievedAt time.Time `json:"retrieved_at"`
	Note        string    `json:"note,omitempty"`
}

// IPInfo is routing and reverse DNS information about an address.
type IPInfo struct {
	IP              string     `json:"ip"`
	Hosts           []string   `json:"hosts"`
	ASN             uint32     `json:"asn,omitempty"`
	ASName          string     `json:"as_name,omitempty"`
	Prefix          string     `json:"prefix,omitempty"`
	Country         string     `json:"country,omitempty"`
	Registry        string     `json:"registry,omitempty"`
	Allocated       string     `json:"allocated,omitempty"`
	Special         string     `json:"special,omitempty"` // private, loopback, ...
	PTR             []string   `json:"ptr"`
	ForwardVerified bool       `json:"forward_verified"`
	Provenance      Provenance `json:"provenance"`
	Error           string     `json:"error,omitempty"`
}

// NameserverInfo describes one authoritative nameserver.
type NameserverInfo struct {
	Host          string   `json:"host"`
	IPv4          []string `json:"ipv4"`
	IPv6          []string `json:"ipv6"`
	ASNs          []uint32 `json:"asns"`
	Prefixes      []string `json:"prefixes"`
	Authoritative bool     `json:"authoritative"`
	Serial        uint32   `json:"soa_serial,omitempty"`
	Latency       Millis   `json:"latency_ms"`
	Error         string   `json:"error,omitempty"`
}

// ResolverAnswer is what one resolver returned in a comparison.
type ResolverAnswer struct {
	Resolver string   `json:"resolver"`
	Status   string   `json:"status"`
	Values   []string `json:"values"`
	Latency  Millis   `json:"latency_ms"`
	Error    string   `json:"error,omitempty"`
}

// ResolverComparison compares the answers of several resolvers.
type ResolverComparison struct {
	Name       string           `json:"name"`
	Type       string           `json:"type"`
	Consistent bool             `json:"consistent"`
	Answers    []ResolverAnswer `json:"answers"`
}

// FamilyComparison compares IPv4 and IPv6 deployment for one role.
type FamilyComparison struct {
	Role     string   `json:"role"` // web, nameservers, mail
	IPv4     int      `json:"ipv4"`
	IPv6     int      `json:"ipv6"`
	IPv4ASNs []uint32 `json:"ipv4_asns"`
	IPv6ASNs []uint32 `json:"ipv6_asns"`
}

// Registration is RDAP registration data for a domain.
type Registration struct {
	Handle      string     `json:"handle,omitempty"`
	Registrar   string     `json:"registrar,omitempty"`
	Created     string     `json:"created,omitempty"`
	Updated     string     `json:"updated,omitempty"`
	Expires     string     `json:"expires,omitempty"`
	Status      []string   `json:"status"`
	Nameservers []string   `json:"nameservers"`
	Provenance  Provenance `json:"provenance"`
}

// Intelligence is the outcome of network analysis for one domain or IP.
type Intelligence struct {
	Target       string               `json:"target"`
	IPs          []IPInfo             `json:"ips"`
	Nameservers  []NameserverInfo     `json:"nameservers"`
	Families     []FamilyComparison   `json:"address_families"`
	Resolvers    []ResolverComparison `json:"resolver_comparison"`
	Registration *Registration        `json:"registration,omitempty"`
	Duration     Millis               `json:"duration_ms"`
}

// ScanError is a structured, non-fatal error raised during a scan.
type ScanError struct {
	Stage   string `json:"stage"`
	Target  string `json:"target,omitempty"`
	Message string `json:"message"`
}

func (e ScanError) Error() string {
	if e.Target == "" {
		return e.Stage + ": " + e.Message
	}
	return e.Stage + " " + e.Target + ": " + e.Message
}

// Scan statuses.
const (
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusCancelled = "cancelled"
	StatusFailed    = "failed"
)

// ScanOptions selects what a scan does.
type ScanOptions struct {
	Records      bool     `json:"records"`
	Discovery    bool     `json:"discovery"`
	Audit        bool     `json:"audit"`
	Intelligence bool     `json:"intelligence"`
	Types        []string `json:"types,omitempty"`

	Wordlist       string `json:"wordlist,omitempty"` // empty: built-in list
	Passive        bool   `json:"passive,omitempty"`
	RecursiveDepth int    `json:"recursive_depth,omitempty"`

	AXFR          bool     `json:"axfr,omitempty"`
	DKIMSelectors []string `json:"dkim_selectors,omitempty"`

	RDAP bool `json:"rdap,omitempty"`
}

// Stats summarises DNS engine activity.
type Stats struct {
	Queries   uint64 `json:"queries"`
	CacheHits uint64 `json:"cache_hits"`
	Coalesced uint64 `json:"coalesced"`
	Retries   uint64 `json:"retries"`
	Failures  uint64 `json:"failures"`
}

// ScanJob is one scan of one domain, including its results.
type ScanJob struct {
	ID           string        `json:"id,omitempty"`
	Kind         string        `json:"kind"` // scan, records, discover, audit, intelligence, monitor
	Domain       string        `json:"domain"`
	Status       string        `json:"status"`
	Options      ScanOptions   `json:"options"`
	StartedAt    time.Time     `json:"started_at"`
	FinishedAt   time.Time     `json:"finished_at"`
	Records      []RecordSet   `json:"records,omitempty"`
	Discovery    *Discovery    `json:"discovery,omitempty"`
	Audit        *Audit        `json:"audit,omitempty"`
	Intelligence *Intelligence `json:"intelligence,omitempty"`
	Stats        Stats         `json:"stats"`
	Errors       []ScanError   `json:"errors"`
}

// ScanSummary is a history list entry.
type ScanSummary struct {
	ID         string           `json:"id"`
	Kind       string           `json:"kind"`
	Domain     string           `json:"domain"`
	Status     string           `json:"status"`
	StartedAt  time.Time        `json:"started_at"`
	FinishedAt time.Time        `json:"finished_at"`
	Records    int              `json:"records"`
	Assets     int              `json:"assets"`
	Findings   map[Severity]int `json:"findings"`
}

// Monitor is a scheduled scan.
type Monitor struct {
	Domain    string     `json:"domain"`
	Interval  Millis     `json:"interval_ms"`
	Discovery bool       `json:"discovery"`
	Webhook   string     `json:"webhook,omitempty"`
	Enabled   bool       `json:"enabled"`
	CreatedAt time.Time  `json:"created_at"`
	LastRun   *time.Time `json:"last_run,omitempty"`
	NextRun   time.Time  `json:"next_run"`
	LastError string     `json:"last_error,omitempty"`
}

// Change actions.
const (
	ChangeAdded   = "added"
	ChangeRemoved = "removed"
)

// Change is one difference between two consecutive observations.
type Change struct {
	Domain     string    `json:"domain"`
	ScanID     string    `json:"scan_id"`
	Action     string    `json:"action"` // added, removed
	Type       string    `json:"type"`   // record type, or HOST
	Name       string    `json:"name"`
	Value      string    `json:"value"`
	DetectedAt time.Time `json:"detected_at"`
}

// AssetHistory is the lifetime of a host as seen by DNS-SCAN.
type AssetHistory struct {
	Host      string    `json:"host"`
	Domain    string    `json:"domain"`
	IPs       []string  `json:"ips"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Active    bool      `json:"active"`
}

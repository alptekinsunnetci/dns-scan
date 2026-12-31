// Package engine executes DNS queries for every other module. It owns resolver
// selection, retries, rate limits, concurrency, caching and coalescing.
package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/time/rate"

	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
	"github.com/alptekinsunnetci/dns-scan/internal/core/errs"
	"github.com/alptekinsunnetci/dns-scan/internal/core/interfaces"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/cache"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/records"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/resolver"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/transport"
)

// Options configures an Engine.
type Options struct {
	Resolvers   []models.Resolver
	Timeout     time.Duration // per attempt
	Retries     int           // additional attempts after the first
	Concurrency int           // queries in flight
	RateLimit   int           // queries per second per server, 0: unlimited
	GlobalRate  int           // queries per second overall, 0: unlimited
	CacheSize   int
	IPv4, IPv6  bool // families used to reach servers
	TLS         *tls.Config
	Logger      *slog.Logger
}

// Engine implements interfaces.Querier.
type Engine struct {
	opt     Options
	mgr     *resolver.Manager
	client  *transport.Client
	cache   *cache.Cache
	slots   chan struct{}
	global  *rate.Limiter
	log     *slog.Logger
	flights flightGroup

	limMu    sync.Mutex
	limiters map[string]*rate.Limiter

	total Counters
}

var _ interfaces.Querier = (*Engine)(nil)

// New returns an engine. Resolvers whose literal address belongs to a disabled
// family are dropped.
func New(o Options) (*Engine, error) {
	if !o.IPv4 && !o.IPv6 {
		o.IPv4, o.IPv6 = true, true
	}
	if o.Timeout <= 0 {
		o.Timeout = 3 * time.Second
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 100
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	var usable []models.Resolver
	for _, r := range o.Resolvers {
		if f := resolver.Family(r); f == 4 && !o.IPv4 || f == 6 && !o.IPv6 {
			continue
		}
		usable = append(usable, r)
	}
	if len(usable) == 0 {
		return nil, errs.ErrNoResolvers
	}
	return &Engine{
		opt:      o,
		mgr:      resolver.NewManager(usable),
		client:   transport.New(o.IPv4, o.IPv6, o.TLS),
		cache:    cache.New(o.CacheSize),
		slots:    make(chan struct{}, o.Concurrency),
		global:   newLimiter(o.GlobalRate),
		log:      o.Logger,
		limiters: make(map[string]*rate.Limiter),
		flights:  flightGroup{m: make(map[flightKey]*flight)},
	}, nil
}

// newLimiter allows short bursts of a fifth of a second worth of queries.
func newLimiter(qps int) *rate.Limiter {
	if qps <= 0 {
		return rate.NewLimiter(rate.Inf, 0)
	}
	return rate.NewLimiter(rate.Limit(qps), max(1, qps/5))
}

// Close releases network resources.
func (e *Engine) Close() { e.client.Close() }

// Resolvers returns the resolvers in use.
func (e *Engine) Resolvers() []models.Resolver { return e.mgr.All() }

func (e *Engine) limiter(server string) *rate.Limiter {
	e.limMu.Lock()
	defer e.limMu.Unlock()
	l := e.limiters[server]
	if l == nil {
		// Audits touch many authoritative servers; do not keep them forever.
		if len(e.limiters) > 4096 {
			clear(e.limiters)
		}
		l = newLimiter(e.opt.RateLimit)
		e.limiters[server] = l
	}
	return l
}

// Exchange implements interfaces.Querier.
func (e *Engine) Exchange(ctx context.Context, q interfaces.Query) (*interfaces.Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	q.Name = strings.ToLower(dns.Fqdn(q.Name))
	var candidates []models.Resolver
	switch {
	case q.Server != "":
		t := resolver.UDP
		if q.ServerTCP {
			t = resolver.TCP
		}
		candidates = []models.Resolver{{Name: q.Server, Address: q.Server, Transport: t}}
	case q.Resolver != nil:
		candidates = []models.Resolver{*q.Resolver}
	default:
		candidates = e.mgr.Order()
	}

	// Any configured resolver may answer an unpinned query, so a cached answer
	// from any of them is acceptable.
	if !q.NoCache {
		for _, r := range candidates {
			if m, ok := e.cache.Get(cacheKey(q, r)); ok {
				e.count(ctx, hits)
				return &interfaces.Response{Msg: m, Resolver: r, Cached: true, Timestamp: time.Now()}, nil
			}
		}
	}
	pin := ""
	if q.Server != "" || q.Resolver != nil {
		pin = candidates[0].ID()
	}
	resp, shared, err := e.flights.do(ctx, flightKey{q.Name, q.Type, pin, q.DNSSEC, q.CheckingDisabled, q.Recurse, q.NoCache},
		func(ctx context.Context) (*interfaces.Response, error) { return e.run(ctx, q, candidates) })
	if shared {
		e.count(ctx, coalesced)
	}
	return resp, err
}

func cacheKey(q interfaces.Query, r models.Resolver) cache.Key {
	id := r.ID()
	if q.Recurse {
		id += "+rd"
	}
	return cache.Key{Name: q.Name, Type: q.Type, Class: dns.ClassINET, Resolver: id, DO: q.DNSSEC, CD: q.CheckingDisabled}
}

// run performs the attempts of one query, moving to the next candidate after
// every failure.
func (e *Engine) run(ctx context.Context, q interfaces.Query, candidates []models.Resolver) (*interfaces.Response, error) {
	var lastErr error
	var lastResp *interfaces.Response
	tried := make(map[string]int, len(candidates))
	for attempt, i := 0, 0; attempt <= e.opt.Retries && i < len(candidates)*(e.opt.Retries+1); i++ {
		r := candidates[i%len(candidates)]
		if r.Retries != nil && tried[r.ID()] > *r.Retries {
			continue
		}
		if attempt > 0 {
			e.count(ctx, retries)
			// Back off only when asking the same server again.
			if tried[r.ID()] > 0 {
				select {
				case <-time.After(time.Duration(100<<min(attempt, 4)) * time.Millisecond):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
		}
		attempt++
		tried[r.ID()]++
		resp, err := e.attempt(ctx, q, r)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			e.mgr.Report(r, false)
			e.log.Debug("query failed", "name", q.Name, "type", dns.TypeToString[q.Type], "resolver", r.ID(), "error", err)
			lastErr = err
			continue
		}
		e.mgr.Report(r, true)
		lastResp = resp
		if rc := resp.Msg.Rcode; rc == dns.RcodeSuccess || rc == dns.RcodeNameError || q.Server != "" {
			break
		}
	}
	if lastResp == nil {
		e.count(ctx, failures)
		if lastErr == nil {
			lastErr = errs.ErrNoResolvers
		}
		return nil, fmt.Errorf("query %s %s: %w", domain.Clean(q.Name), dns.TypeToString[q.Type], lastErr)
	}
	if !q.NoCache {
		e.cache.Put(cacheKey(q, lastResp.Resolver), lastResp.Msg)
	}
	return lastResp, nil
}

func (e *Engine) attempt(ctx context.Context, q interfaces.Query, r models.Resolver) (*interfaces.Response, error) {
	release, err := e.acquire(ctx, r.Address)
	if err != nil {
		return nil, err
	}
	defer release()

	m := new(dns.Msg)
	m.SetQuestion(q.Name, q.Type)
	m.RecursionDesired = q.Server == "" || q.Recurse
	m.CheckingDisabled = q.CheckingDisabled
	m.SetEdns0(transport.UDPSize, q.DNSSEC)
	if q.Server == "" {
		m.AuthenticatedData = true // ask the resolver to report the AD bit
	}
	timeout := e.opt.Timeout
	if r.Timeout > 0 {
		timeout = r.Timeout.Duration()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	resp, err := e.client.Exchange(ctx, m, r)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("%s: no response within %s", r.Name, timeout)
		}
		return nil, err
	}
	return &interfaces.Response{Msg: resp, Resolver: r, Duration: time.Since(start), Timestamp: start}, nil
}

// acquire waits for the rate limiters and then for a concurrency slot, so that
// waiting for permission does not occupy a slot.
func (e *Engine) acquire(ctx context.Context, server string) (func(), error) {
	if err := e.limiter(server).Wait(ctx); err != nil {
		return nil, waitErr(ctx, err)
	}
	if err := e.global.Wait(ctx); err != nil {
		return nil, waitErr(ctx, err)
	}
	select {
	case e.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	e.count(ctx, queries)
	return func() { <-e.slots }, nil
}

func waitErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("%w: rate limit wait exceeds the deadline (%v)", context.DeadlineExceeded, err)
}

// Lookup implements interfaces.Querier.
func (e *Engine) Lookup(ctx context.Context, name string, qtype uint16) models.RecordSet {
	resp, err := e.Exchange(ctx, interfaces.Query{Name: name, Type: qtype})
	return ToRecordSet(name, qtype, resp, err)
}

// ToRecordSet normalises a response. CNAMEs that lead to the answer are kept so
// that the chain stays visible.
func ToRecordSet(name string, qtype uint16, resp *interfaces.Response, err error) models.RecordSet {
	set := models.RecordSet{Name: domain.Clean(name), Type: dns.TypeToString[qtype], Records: []models.DNSResult{}}
	if err != nil {
		set.Status, set.Error = "ERROR", err.Error()
		return set
	}
	set.Status = dns.RcodeToString[resp.Msg.Rcode]
	set.Resolver = resp.Resolver.Name
	set.Duration = models.Millis(resp.Duration)
	set.Authenticated = resp.Msg.AuthenticatedData
	for _, rr := range resp.Msg.Answer {
		h := rr.Header()
		if h.Rrtype != qtype && h.Rrtype != dns.TypeCNAME {
			continue
		}
		set.Records = append(set.Records, models.DNSResult{
			Domain: domain.Clean(h.Name), Type: dns.TypeToString[h.Rrtype], Class: dns.ClassToString[h.Class],
			TTL: h.Ttl, Value: records.Value(rr), Resolver: resp.Resolver.Name, Transport: resp.Resolver.Transport,
			RCode: resp.Msg.Rcode, Duration: models.Millis(resp.Duration), Cached: resp.Cached, Timestamp: resp.Timestamp.UTC(),
		})
	}
	// Round-robin answers rotate; sort equal types for deterministic output.
	sort.SliceStable(set.Records, func(i, j int) bool {
		a, b := set.Records[i], set.Records[j]
		if a.Type == "CNAME" || b.Type == "CNAME" {
			return a.Type == "CNAME" && b.Type != "CNAME"
		}
		return a.Value < b.Value
	})
	return set
}

// Transfer implements interfaces.Querier.
func (e *Engine) Transfer(ctx context.Context, zone, server string, limit int) ([]dns.RR, error) {
	release, err := e.acquire(ctx, server)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, 4*e.opt.Timeout)
	defer cancel()
	return e.client.Transfer(ctx, zone, server, limit)
}

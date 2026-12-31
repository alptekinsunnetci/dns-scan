// Package discovery finds the hosts of a domain by resolving a wordlist and,
// optionally, names known to passive sources.
package discovery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
	"github.com/alptekinsunnetci/dns-scan/internal/core/events"
	"github.com/alptekinsunnetci/dns-scan/internal/core/interfaces"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/core/pool"
	"github.com/alptekinsunnetci/dns-scan/internal/discovery/passive"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/lookup"
)

// SourceWordlist marks hosts found by the wordlist.
const SourceWordlist = "wordlist"

// MaxDepth limits recursive discovery.
const MaxDepth = 3

// Options configures a run.
type Options struct {
	Words             []string
	Passive           []passive.Provider
	WildcardDetection bool
	Validate          bool // confirm each host with a second query
	Depth             int  // 0: only direct children of the domain
	Concurrency       int
	MaxRetries        int // extra passes over candidates that failed
}

type candidate struct {
	name    string
	sources []string
}

type run struct {
	q     interfaces.Querier
	o     Options
	sink  events.Sink
	base  string
	start time.Time

	mu     sync.Mutex
	res    *models.Discovery
	seen   map[string]bool
	failed []candidate

	done  atomic.Int64
	total atomic.Int64
}

// Run discovers hosts below d. On cancellation it returns the hosts found so
// far together with the context error.
func Run(ctx context.Context, q interfaces.Querier, d string, o Options, sink events.Sink) (*models.Discovery, error) {
	r := &run{q: q, o: o, sink: sink, base: d, start: time.Now(), seen: map[string]bool{d: true},
		res: &models.Discovery{Domain: d, Assets: []models.Asset{}, Wildcards: []models.Wildcard{}, Sources: []models.SourceStatus{}}}

	passiveNames := r.passive(ctx)
	level := []string{d}
	for depth := 0; depth <= min(o.Depth, MaxDepth) && len(level) > 0 && ctx.Err() == nil; depth++ {
		var next []string
		for _, base := range level {
			cands := make([]candidate, 0, len(o.Words))
			if depth == 0 {
				for _, n := range passiveNames {
					cands = append(cands, n)
					r.seen[n.name] = true
				}
			}
			for _, w := range o.Words {
				n := w + "." + base
				if len(n) > 253 || r.seen[n] {
					continue
				}
				r.seen[n] = true
				cands = append(cands, candidate{n, []string{SourceWordlist}})
			}
			next = append(next, r.scan(ctx, base, cands)...)
		}
		level = next
	}

	slices.SortFunc(r.res.Assets, func(a, b models.Asset) int { return compareHosts(a.Host, b.Host) })
	words := 0
	for _, a := range r.res.Assets {
		if slices.Contains(a.Sources, SourceWordlist) {
			words++
		}
	}
	if len(o.Words) > 0 {
		r.res.Sources = slices.Insert(r.res.Sources, 0, models.SourceStatus{Name: SourceWordlist, Found: words})
	}
	r.res.Candidates = int(r.total.Load())
	r.res.Duration = models.Millis(time.Since(r.start))
	return r.res, ctx.Err()
}

// compareHosts orders names by label from the right, which groups subdomains.
func compareHosts(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	slices.Reverse(x)
	slices.Reverse(y)
	return slices.Compare(x, y)
}

func (r *run) passive(ctx context.Context) []candidate {
	if len(r.o.Passive) == 0 {
		return nil
	}
	type result struct {
		names []string
		err   error
	}
	results := make([]result, len(r.o.Passive))
	var wg sync.WaitGroup
	for i, p := range r.o.Passive {
		wg.Go(func() { results[i].names, results[i].err = p.Subdomains(ctx, r.base) })
	}
	wg.Wait()

	bySource := map[string][]string{}
	for i, p := range r.o.Passive {
		st := models.SourceStatus{Name: p.Name()}
		if results[i].err != nil {
			st.Error = results[i].err.Error()
		}
		for _, raw := range results[i].names {
			n, err := domain.Normalize(strings.TrimPrefix(raw, "*."))
			if err != nil || n == r.base || !domain.InScope(n, r.base) || slices.Contains(bySource[n], p.Name()) {
				continue
			}
			bySource[n] = append(bySource[n], p.Name())
			st.Found++
		}
		r.res.Sources = append(r.res.Sources, st)
	}
	words := make(map[string]bool, len(r.o.Words))
	for _, w := range r.o.Words {
		words[w] = true
	}
	out := make([]candidate, 0, len(bySource))
	for n, s := range bySource {
		if words[strings.TrimSuffix(n, "."+r.base)] {
			s = append([]string{SourceWordlist}, s...)
		}
		out = append(out, candidate{n, s})
	}
	slices.SortFunc(out, func(a, b candidate) int { return strings.Compare(a.name, b.name) })
	return out
}

// scan resolves candidates below base and returns the hosts found.
func (r *run) scan(ctx context.Context, base string, cands []candidate) []string {
	wild := map[string]bool{}
	if r.o.WildcardDetection {
		wild = r.detectWildcard(ctx, base)
	}
	total := r.total.Add(int64(len(cands)))
	step := max(1, total/200)
	r.progress()

	var found []string
	check := func(final bool) func(context.Context, candidate) {
		return func(ctx context.Context, c candidate) {
			h, err := lookup.Resolve(ctx, r.q, c.name)
			switch {
			case ctx.Err() != nil:
				return
			case err != nil:
				r.mu.Lock()
				r.failed = append(r.failed, c)
				r.mu.Unlock()
				if !final {
					return // counted when a later pass settles it
				}
			case h.Exists && (len(h.IPv4)+len(h.IPv6) > 0 || h.Dangling):
				if r.accept(ctx, c, h, wild) {
					r.mu.Lock()
					found = append(found, c.name)
					r.mu.Unlock()
				}
			}
			if r.done.Add(1)%step == 0 {
				r.progress()
			}
		}
	}
	pool.Each(ctx, r.o.Concurrency, cands, check(r.o.MaxRetries == 0))
	for pass := 1; pass <= r.o.MaxRetries && len(r.failed) > 0 && ctx.Err() == nil; pass++ {
		again := r.failed
		r.failed = nil
		pool.Each(ctx, max(1, r.o.Concurrency/4), again, check(pass == r.o.MaxRetries))
	}
	r.res.Failed += len(r.failed)
	r.failed = nil
	r.progress()
	slices.Sort(found)
	return found
}

func (r *run) progress() {
	r.sink.Emit(events.Event{Kind: events.Progress, Stage: events.StageDiscovery, Domain: r.base,
		Done: int(r.done.Load()), Total: int(r.total.Load())})
}

// accept records a resolved host unless wildcard DNS explains it. Hosts known
// from a passive source are kept: there is independent evidence for them.
func (r *run) accept(ctx context.Context, c candidate, h lookup.Host, wild map[string]bool) bool {
	onlyWordlist := len(c.sources) == 1 && c.sources[0] == SourceWordlist
	if onlyWordlist && len(wild) > 0 && matchesWildcard(h, wild) {
		r.mu.Lock()
		r.res.Suppressed++
		r.mu.Unlock()
		return false
	}
	a := models.Asset{Host: c.name, Domain: r.base, IPv4: orEmpty(h.IPv4), IPv6: orEmpty(h.IPv6),
		CNAMEs: orEmpty(h.CNAMEs), Dangling: h.Dangling, Sources: c.sources, DiscoveredAt: time.Now().UTC()}
	if r.o.Validate {
		a.Validated = r.validate(ctx, c.name, h)
	}
	r.mu.Lock()
	r.res.Assets = append(r.res.Assets, a)
	r.mu.Unlock()
	r.sink.Emit(events.Event{Kind: events.AssetFound, Stage: events.StageDiscovery, Domain: r.base, Asset: &a})
	return true
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// validate repeats the lookup without cache through a randomly chosen resolver
// and checks that the outcome is the same kind of answer. Addresses are not
// compared, because CDNs legitimately vary them.
func (r *run) validate(ctx context.Context, name string, first lookup.Host) bool {
	rs := r.q.Resolvers()
	pick := rs[len(name)%len(rs)]
	h, err := lookup.ResolveWith(ctx, r.q, interfaces.Query{Name: name, Resolver: &pick, NoCache: true})
	return err == nil && h.Exists && h.Dangling == first.Dangling && (len(h.IPs()) > 0) == (len(first.IPs()) > 0)
}

// matchesWildcard reports whether every value of h was also returned for
// random names.
func matchesWildcard(h lookup.Host, wild map[string]bool) bool {
	if len(h.CNAMEs) > 0 && !wild[h.CNAMEs[0]] {
		return false
	}
	if len(h.CNAMEs) > 0 && wild[h.CNAMEs[0]] {
		return true
	}
	for _, ip := range h.IPs() {
		if !wild[ip] {
			return false
		}
	}
	return true
}

// detectWildcard resolves random names below base. If they exist, it keeps
// probing until a probe adds no new values, to cover rotating answers.
func (r *run) detectWildcard(ctx context.Context, base string) map[string]bool {
	values := map[string]bool{}
	for probe := range 10 {
		h, err := lookup.Resolve(ctx, r.q, randomLabel()+"."+base)
		if err != nil {
			continue
		}
		if !h.Exists && probe >= 1 && len(values) == 0 {
			break
		}
		added := false
		for _, v := range append(h.IPs(), h.CNAMEs[:min(1, len(h.CNAMEs))]...) {
			if !values[v] {
				values[v], added = true, true
			}
		}
		if probe >= 2 && !added {
			break
		}
	}
	if len(values) > 0 {
		w := models.Wildcard{Base: base}
		for v := range values {
			w.Values = append(w.Values, v)
		}
		slices.Sort(w.Values)
		r.res.Wildcards = append(r.res.Wildcards, w)
	}
	return values
}

func randomLabel() string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	return "x" + hex.EncodeToString(b)
}

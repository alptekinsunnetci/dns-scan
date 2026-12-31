package engine

import (
	"context"
	"sync/atomic"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

// Counters tallies engine activity.
type Counters struct {
	queries, hits, coalesced, retries, failures atomic.Uint64
}

// Snapshot returns the current values.
func (c *Counters) Snapshot() models.Stats {
	return models.Stats{
		Queries: c.queries.Load(), CacheHits: c.hits.Load(), Coalesced: c.coalesced.Load(),
		Retries: c.retries.Load(), Failures: c.failures.Load(),
	}
}

type countersKey struct{}

// Track returns a context whose queries are also tallied in the returned
// counters. It separates concurrent scans that share an engine.
func Track(ctx context.Context) (context.Context, *Counters) {
	c := new(Counters)
	return context.WithValue(ctx, countersKey{}, c), c
}

func (e *Engine) count(ctx context.Context, field func(*Counters) *atomic.Uint64) {
	field(&e.total).Add(1)
	if c, ok := ctx.Value(countersKey{}).(*Counters); ok {
		field(c).Add(1)
	}
}

func queries(c *Counters) *atomic.Uint64   { return &c.queries }
func hits(c *Counters) *atomic.Uint64      { return &c.hits }
func coalesced(c *Counters) *atomic.Uint64 { return &c.coalesced }
func retries(c *Counters) *atomic.Uint64   { return &c.retries }
func failures(c *Counters) *atomic.Uint64  { return &c.failures }

// Stats returns the totals since the engine was created.
func (e *Engine) Stats() models.Stats { return e.total.Snapshot() }

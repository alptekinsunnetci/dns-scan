package engine

import (
	"context"
	"sync"

	"github.com/alptekinsunnetci/dns-scan/internal/core/interfaces"
)

type flightKey struct {
	name          string
	qtype         uint16
	pin           string
	do, cd, rd, n bool
}

type flight struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	resp    *interfaces.Response
	err     error
}

// flightGroup coalesces identical concurrent queries. Unlike singleflight, a
// caller that gives up does not affect the others: the query is cancelled only
// when nobody is waiting for it any more.
type flightGroup struct {
	mu sync.Mutex
	m  map[flightKey]*flight
}

func (g *flightGroup) do(ctx context.Context, k flightKey, fn func(context.Context) (*interfaces.Response, error)) (*interfaces.Response, bool, error) {
	g.mu.Lock()
	f, shared := g.m[k]
	if !shared {
		fctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		f = &flight{done: make(chan struct{}), cancel: cancel}
		g.m[k] = f
		go func() {
			f.resp, f.err = fn(fctx)
			g.mu.Lock()
			if g.m[k] == f {
				delete(g.m, k)
			}
			g.mu.Unlock()
			cancel()
			close(f.done)
		}()
	}
	f.waiters++
	g.mu.Unlock()

	select {
	case <-f.done:
		return f.resp, shared, f.err
	case <-ctx.Done():
		g.mu.Lock()
		if f.waiters--; f.waiters == 0 {
			f.cancel()
			if g.m[k] == f {
				delete(g.m, k) // later callers must not join a cancelled query
			}
		}
		g.mu.Unlock()
		return nil, shared, ctx.Err()
	}
}

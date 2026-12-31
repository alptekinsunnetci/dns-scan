// Package pool runs work on a bounded number of goroutines.
package pool

import (
	"context"
	"sync"
)

// Each calls fn for every item using at most workers goroutines. It stops
// handing out items when ctx is cancelled and returns after all running calls
// have finished.
func Each[T any](ctx context.Context, workers int, items []T, fn func(context.Context, T)) {
	workers = min(max(workers, 1), len(items))
	work := make(chan T) // unbuffered: slow workers hold back the producer
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for it := range work {
				fn(ctx, it)
			}
		})
	}
feed:
	for _, it := range items {
		select {
		case work <- it:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
}

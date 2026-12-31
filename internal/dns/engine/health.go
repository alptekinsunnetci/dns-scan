package engine

import (
	"context"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/interfaces"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

// HealthProbes is the number of latency probes per resolver.
const HealthProbes = 5

// Health measures latency and DNSSEC validation support of each resolver.
func (e *Engine) Health(ctx context.Context, rs []models.Resolver) []models.ResolverHealth {
	out := make([]models.ResolverHealth, len(rs))
	var wg sync.WaitGroup
	for i, r := range rs {
		wg.Go(func() { out[i] = e.probe(ctx, r) })
	}
	wg.Wait()
	return out
}

func (e *Engine) probe(ctx context.Context, r models.Resolver) models.ResolverHealth {
	h := models.ResolverHealth{Resolver: r, Checked: time.Now().UTC()}
	none := 0
	r.Retries = &none // a retry would hide a lost probe
	var sum, prev, jitter time.Duration
	ok := 0
	for range HealthProbes {
		if ctx.Err() != nil {
			break
		}
		h.Probes++
		resp, err := e.Exchange(ctx, interfaces.Query{Name: ".", Type: dns.TypeNS, Resolver: &r, NoCache: true})
		if err != nil {
			h.Failures++
			h.Error = err.Error()
			continue
		}
		d := resp.Duration
		if ok == 0 || d < h.Min.Duration() {
			h.Min = models.Millis(d)
		}
		h.Max = max(h.Max, models.Millis(d))
		if ok > 0 {
			jitter += (d - prev).Abs()
		}
		sum, prev = sum+d, d
		ok++
	}
	h.Healthy = ok*2 > h.Probes
	if ok > 0 {
		h.Avg = models.Millis(sum / time.Duration(ok))
		if ok > 1 {
			h.Jitter = models.Millis(jitter / time.Duration(ok-1))
		}
		resp, err := e.Exchange(ctx, interfaces.Query{Name: ".", Type: dns.TypeSOA, Resolver: &r, NoCache: true, DNSSEC: true})
		h.DNSSEC = err == nil && resp.Msg.AuthenticatedData
	}
	return h
}

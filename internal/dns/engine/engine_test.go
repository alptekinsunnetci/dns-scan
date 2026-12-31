package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/interfaces"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/dnstest"
)

func newEngine(t testing.TB, o Options) *Engine {
	t.Helper()
	if o.Timeout == 0 {
		o.Timeout = 2 * time.Second
	}
	if o.CacheSize == 0 {
		o.CacheSize = 1000
	}
	e, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}

func answerA(q *dns.Msg, _ bool) *dns.Msg {
	return dnstest.Reply(q, 0, dnstest.RR(q.Question[0].Name+" 300 IN A 192.0.2.1"))
}

func one(rs ...models.Resolver) []models.Resolver { return rs }

func TestLookupNormalises(t *testing.T) {
	s := dnstest.Start(t, func(q *dns.Msg, _ bool) *dns.Msg {
		return dnstest.Reply(q, 0, dnstest.RR("WWW.test. 60 IN CNAME Host.Test."),
			dnstest.RR("host.test. 30 IN A 192.0.2.9"), dnstest.RR("host.test. 30 IN A 192.0.2.1"))
	})
	set := newEngine(t, Options{Resolvers: one(s.Resolver())}).Lookup(context.Background(), "www.Test", dns.TypeA)
	var got []string
	for _, r := range set.Records {
		got = append(got, r.Domain+" "+r.Type+" "+r.Value)
	}
	want := []string{"www.test CNAME host.test", "host.test A 192.0.2.1", "host.test A 192.0.2.9"}
	if !slices.Equal(got, want) || set.Status != "NOERROR" || set.Records[0].Transport != "udp" || set.Records[0].Class != "IN" {
		t.Errorf("got %q, set %+v", got, set)
	}
}

func TestResponseCodes(t *testing.T) {
	s := dnstest.Start(t, func(q *dns.Msg, _ bool) *dns.Msg {
		return dnstest.Reply(q, map[string]int{"nx.": 3, "fail.": 2, "ref.": 5}[q.Question[0].Name])
	})
	e := newEngine(t, Options{Resolvers: one(s.Resolver())})
	for name, want := range map[string]string{"nx": "NXDOMAIN", "fail": "SERVFAIL", "ref": "REFUSED", "ok": "NOERROR"} {
		if set := e.Lookup(context.Background(), name, dns.TypeA); set.Status != want || set.Error != "" || len(set.Records) != 0 {
			t.Errorf("%s: %+v", name, set)
		}
	}
}

func TestTruncatedAnswerFallsBackToTCP(t *testing.T) {
	var tcpSeen atomic.Bool
	s := dnstest.Start(t, func(q *dns.Msg, tcp bool) *dns.Msg {
		if !tcp {
			r := dnstest.Reply(q, 0)
			r.Truncated = true
			return r
		}
		tcpSeen.Store(true)
		return answerA(q, tcp)
	})
	set := newEngine(t, Options{Resolvers: one(s.Resolver())}).Lookup(context.Background(), "a.test", dns.TypeA)
	if len(set.Records) != 1 || !tcpSeen.Load() {
		t.Errorf("%+v", set)
	}
}

func TestTCPAndIPv6(t *testing.T) {
	s := dnstest.StartOn(t, "[::1]:0", func(q *dns.Msg, tcp bool) *dns.Msg {
		if !tcp {
			return nil
		}
		return answerA(q, tcp)
	})
	r := s.Resolver()
	r.Transport = "tcp"
	if set := newEngine(t, Options{Resolvers: one(r), IPv6: true}).Lookup(context.Background(), "a.test", dns.TypeA); len(set.Records) != 1 {
		t.Errorf("%+v", set)
	}
	if _, err := New(Options{Resolvers: one(r), IPv4: true}); err == nil {
		t.Error("an IPv6 resolver was accepted with IPv4 only")
	}
}

func TestRetryMovesToNextResolver(t *testing.T) {
	dead := dnstest.Start(t, func(*dns.Msg, bool) *dns.Msg { return nil })
	broken := dnstest.Start(t, func(q *dns.Msg, _ bool) *dns.Msg { return dnstest.Reply(q, dns.RcodeServerFailure) })
	good := dnstest.Start(t, answerA)
	e := newEngine(t, Options{Resolvers: one(dead.Resolver(), broken.Resolver(), good.Resolver()), Retries: 2, Timeout: 100 * time.Millisecond})
	set := e.Lookup(context.Background(), "a.test", dns.TypeA)
	if len(set.Records) != 1 || set.Resolver != good.Addr || e.Stats().Retries != 2 {
		t.Errorf("%+v, stats %+v", set, e.Stats())
	}
}

func TestTimeoutReportsError(t *testing.T) {
	s := dnstest.Start(t, func(*dns.Msg, bool) *dns.Msg { return nil })
	e := newEngine(t, Options{Resolvers: one(s.Resolver()), Retries: 1, Timeout: 50 * time.Millisecond})
	set := e.Lookup(context.Background(), "a.test", dns.TypeA)
	if set.Status != "ERROR" || set.Error == "" || set.Answered() || s.Queries.Load() != 2 || e.Stats().Failures != 1 {
		t.Errorf("%+v, %d queries", set, s.Queries.Load())
	}
}

func TestPerResolverPolicy(t *testing.T) {
	s := dnstest.Start(t, func(*dns.Msg, bool) *dns.Msg { return nil })
	r := s.Resolver()
	zero := 0
	r.Retries, r.Timeout = &zero, models.Millis(30*time.Millisecond)
	start := time.Now()
	newEngine(t, Options{Resolvers: one(r), Retries: 5}).Lookup(context.Background(), "a.test", dns.TypeA)
	if s.Queries.Load() != 1 || time.Since(start) > time.Second {
		t.Errorf("%d queries in %s", s.Queries.Load(), time.Since(start))
	}
}

// A server that sends garbage and mismatched replies before the real one.
func TestMalformedAndSpoofedDatagramsAreIgnored(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := new(dns.Msg)
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			_, _ = pc.WriteTo([]byte{1, 2, 3}, from)
			bad := dnstest.Reply(q, 0, dnstest.RR("a.test. 300 IN A 203.0.113.66"))
			bad.Id++
			b, _ := bad.Pack()
			_, _ = pc.WriteTo(b, from)
			other := dnstest.Reply(q, 0, dnstest.RR("a.test. 300 IN A 203.0.113.67"))
			other.Question[0].Name = "b.test."
			b, _ = other.Pack()
			_, _ = pc.WriteTo(b, from)
			b, _ = answerA(q, false).Pack()
			_, _ = pc.WriteTo(b, from)
		}
	}()
	r := models.Resolver{Name: "x", Address: pc.LocalAddr().String(), Transport: "udp"}
	set := newEngine(t, Options{Resolvers: one(r)}).Lookup(context.Background(), "a.test", dns.TypeA)
	if len(set.Records) != 1 || set.Records[0].Value != "192.0.2.1" {
		t.Errorf("%+v", set)
	}
}

func TestCacheAndNegativeCache(t *testing.T) {
	s := dnstest.Start(t, func(q *dns.Msg, tcp bool) *dns.Msg {
		if q.Question[0].Name == "nx.test." {
			r := dnstest.Reply(q, 3)
			r.Ns = []dns.RR{dnstest.RR("test. 60 IN SOA ns. h. 1 1 1 1 60")}
			return r
		}
		return answerA(q, tcp)
	})
	e := newEngine(t, Options{Resolvers: one(s.Resolver())})
	ctx, counters := Track(context.Background())
	for range 3 {
		e.Lookup(ctx, "a.test", dns.TypeA)
		e.Lookup(ctx, "nx.test", dns.TypeA)
	}
	if n := s.Queries.Load(); n != 2 {
		t.Errorf("%d queries reached the server, want 2", n)
	}
	if st := counters.Snapshot(); st.CacheHits != 4 || st.Queries != 2 {
		t.Errorf("counters %+v", st)
	}
	if _, err := e.Exchange(ctx, interfaces.Query{Name: "a.test", Type: dns.TypeA, NoCache: true}); err != nil || s.Queries.Load() != 3 {
		t.Error("NoCache was served from the cache")
	}
}

func TestIdenticalQueriesAreCoalesced(t *testing.T) {
	release := make(chan struct{})
	s := dnstest.Start(t, func(q *dns.Msg, tcp bool) *dns.Msg { <-release; return answerA(q, tcp) })
	e := newEngine(t, Options{Resolvers: one(s.Resolver()), Timeout: 5 * time.Second})
	// The first caller gives up; the others must still get the answer.
	first, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		if _, err := e.Exchange(first, interfaces.Query{Name: "a.test", Type: dns.TypeA}); !errors.Is(err, context.Canceled) {
			t.Errorf("first caller: %v", err)
		}
	})
	waitFor(t, func() bool { return s.Queries.Load() == 1 })
	var ok atomic.Int32
	for range 20 {
		wg.Go(func() {
			if r, err := e.Exchange(context.Background(), interfaces.Query{Name: "a.test", Type: dns.TypeA}); err == nil && len(r.Msg.Answer) == 1 {
				ok.Add(1)
			}
		})
	}
	waitFor(t, func() bool {
		e.flights.mu.Lock()
		defer e.flights.mu.Unlock()
		for _, f := range e.flights.m {
			return f.waiters == 21
		}
		return false
	})
	cancel()
	close(release)
	wg.Wait()
	if ok.Load() != 20 || s.Queries.Load() != 1 {
		t.Errorf("%d answers from %d queries", ok.Load(), s.Queries.Load())
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for range 500 {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

func TestCancellationIsPrompt(t *testing.T) {
	s := dnstest.Start(t, func(*dns.Msg, bool) *dns.Msg { return nil })
	for _, transport := range []string{"udp", "tcp"} {
		r := s.Resolver()
		r.Transport = transport
		e := newEngine(t, Options{Resolvers: one(r), Timeout: 30 * time.Second})
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		start := time.Now()
		_, err := e.Exchange(ctx, interfaces.Query{Name: "a.test", Type: dns.TypeA})
		if !errors.Is(err, context.Canceled) || time.Since(start) > 2*time.Second {
			t.Errorf("%s: %v after %s", transport, err, time.Since(start))
		}
		waitFor(t, func() bool { return len(e.slots) == 0 }) // the slot is released
	}
}

func TestConcurrencyLimit(t *testing.T) {
	var cur, peak atomic.Int32
	s := dnstest.Start(t, func(q *dns.Msg, tcp bool) *dns.Msg {
		n := cur.Add(1)
		defer cur.Add(-1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(10 * time.Millisecond)
		return answerA(q, tcp)
	})
	e := newEngine(t, Options{Resolvers: one(s.Resolver()), Concurrency: 4})
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() { e.Lookup(context.Background(), fmt.Sprintf("h%d.test", i), dns.TypeA) })
	}
	wg.Wait()
	if p := peak.Load(); p > 4 || p < 2 {
		t.Errorf("peak concurrency %d, limit 4", p)
	}
}

func TestRateLimits(t *testing.T) {
	a, b := dnstest.Start(t, answerA), dnstest.Start(t, answerA)
	for name, c := range map[string]struct {
		o   Options
		min time.Duration
	}{
		// 40 queries at 50/s after a burst of 10.
		"global":     {Options{Resolvers: one(a.Resolver(), b.Resolver()), GlobalRate: 50}, 550 * time.Millisecond},
		"per server": {Options{Resolvers: one(a.Resolver()), RateLimit: 50}, 550 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEngine(t, c.o)
			start := time.Now()
			var wg sync.WaitGroup
			for i := range 40 {
				wg.Go(func() { e.Lookup(context.Background(), fmt.Sprintf("h%d.test", i), dns.TypeA) })
			}
			wg.Wait()
			if d := time.Since(start); d < c.min || d > 3*time.Second {
				t.Errorf("took %s, want at least %s", d, c.min)
			}
		})
	}
}

func testCert(t *testing.T) (*httptest.Server, *tls.Config) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(b) != nil || q.Id != 0 || r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		out, _ := answerA(q, true).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return s, &tls.Config{RootCAs: pool}
}

func TestDoH(t *testing.T) {
	s, cfg := testCert(t)
	r := models.Resolver{Name: "doh", Address: s.URL + "/dns-query", Transport: "doh"}
	if set := newEngine(t, Options{Resolvers: one(r), TLS: cfg}).Lookup(context.Background(), "a.test", dns.TypeA); len(set.Records) != 1 {
		t.Errorf("%+v", set)
	}
	if set := newEngine(t, Options{Resolvers: one(r)}).Lookup(context.Background(), "a.test", dns.TypeA); set.Status != "ERROR" {
		t.Error("an untrusted certificate was accepted")
	}
}

func TestDoTReusesConnectionsAndChecksName(t *testing.T) {
	hs, cfg := testCert(t)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: hs.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	srv := &dns.Server{Listener: countingListener{l, &conns}, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(answerA(q, true)) })}
	go func() { _ = srv.ActivateAndServe() }()
	defer l.Close()
	r := models.Resolver{Name: "dot", Address: l.Addr().String(), Transport: "dot", TLSName: "example.com"} // name in the httptest certificate
	e := newEngine(t, Options{Resolvers: one(r), TLS: cfg})
	for i := range 5 {
		if set := e.Lookup(context.Background(), fmt.Sprintf("h%d.test", i), dns.TypeA); len(set.Records) != 1 {
			t.Fatalf("%+v", set)
		}
	}
	if conns.Load() != 1 {
		t.Errorf("%d connections for 5 sequential queries", conns.Load())
	}
	r.TLSName = "wrong.test"
	if set := newEngine(t, Options{Resolvers: one(r), TLS: cfg}).Lookup(context.Background(), "a.test", dns.TypeA); set.Status != "ERROR" {
		t.Error("a certificate for another name was accepted")
	}
}

type countingListener struct {
	net.Listener
	n *atomic.Int32
}

func (l countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

func TestTransfer(t *testing.T) {
	w := dnstest.NewWorld()
	w.Add(&dnstest.Zone{Name: "test"}, "a.test. 60 IN A 192.0.2.1", "b.test. 60 IN A 192.0.2.2")
	s := dnstest.Start(t, w.Handle)
	e := newEngine(t, Options{Resolvers: one(s.Resolver())})
	if rrs, err := e.Transfer(context.Background(), "test", s.Addr, 100); err == nil {
		t.Errorf("refused transfer returned %d records", len(rrs))
	}
	w.AllowTransfer = true
	if rrs, err := e.Transfer(context.Background(), "test", s.Addr, 100); err != nil || len(rrs) != 4 {
		t.Errorf("%d records, %v", len(rrs), err)
	}
}

func TestHealth(t *testing.T) {
	good := dnstest.Start(t, func(q *dns.Msg, _ bool) *dns.Msg {
		r := dnstest.Reply(q, 0)
		r.AuthenticatedData = true
		return r
	})
	bad := dnstest.Start(t, func(*dns.Msg, bool) *dns.Msg { return nil })
	e := newEngine(t, Options{Resolvers: one(good.Resolver(), bad.Resolver()), Timeout: 50 * time.Millisecond})
	h := e.Health(context.Background(), e.Resolvers())
	if !h[0].Healthy || !h[0].DNSSEC || h[0].Avg <= 0 || h[1].Healthy || h[1].Failures != HealthProbes {
		t.Errorf("%+v", h)
	}
}

// Blueprint scenario: process 100,000 queries.
func TestLoad100kQueries(t *testing.T) {
	if testing.Short() {
		t.Skip("load test")
	}
	s := dnstest.Start(t, answerA)
	e := newEngine(t, Options{Resolvers: one(s.Resolver()), Concurrency: 64, Retries: 5, CacheSize: 1000})
	var wg sync.WaitGroup
	var bad atomic.Int32
	const workers, each = 64, 100_000/64 + 1
	for w := range workers {
		wg.Go(func() {
			for i := range each {
				if set := e.Lookup(context.Background(), fmt.Sprintf("h%d-%d.test", w, i), dns.TypeA); len(set.Records) != 1 {
					bad.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if bad.Load() > 0 || e.Stats().Queries < 100_000 || e.cache.Len() > 1000 {
		t.Errorf("%d failures, stats %+v, cache %d", bad.Load(), e.Stats(), e.cache.Len())
	}
}

func BenchmarkExchange(b *testing.B) {
	s := dnstest.Start(b, answerA)
	for name, noCache := range map[string]bool{"network": true, "cached": false} {
		b.Run(name, func(b *testing.B) {
			e := newEngine(b, Options{Resolvers: one(s.Resolver()), Concurrency: 64, Retries: 3})
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if _, err := e.Exchange(context.Background(), interfaces.Query{Name: "a.test", Type: dns.TypeA, NoCache: noCache}); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}

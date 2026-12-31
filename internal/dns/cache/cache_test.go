package cache

import (
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/dns/dnstest"
)

func msg(qtype uint16, rcode int, answer, ns []dns.RR) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("a.test.", qtype)
	m.Rcode, m.Answer, m.Ns = rcode, answer, ns
	return m
}

func TestTTL(t *testing.T) {
	a := dnstest.RR("a.test. 60 IN A 192.0.2.1")
	cname := dnstest.RR("a.test. 20 IN CNAME b.test.")
	soa := dnstest.RR("test. 900 IN SOA ns. h. 1 1 1 1 300")
	for name, c := range map[string]struct {
		m    *dns.Msg
		want time.Duration
	}{
		"positive":            {msg(dns.TypeA, 0, []dns.RR{a}, nil), time.Minute},
		"lowest of the chain": {msg(dns.TypeA, 0, []dns.RR{cname, a}, nil), 20 * time.Second},
		"nxdomain":            {msg(dns.TypeA, dns.RcodeNameError, nil, []dns.RR{soa}), 300 * time.Second},
		"nodata":              {msg(dns.TypeA, 0, nil, []dns.RR{soa}), 300 * time.Second},
		"negative, no soa":    {msg(dns.TypeA, dns.RcodeNameError, nil, nil), 0},
		"servfail":            {msg(dns.TypeA, dns.RcodeServerFailure, nil, []dns.RR{soa}), 0},
	} {
		if got := TTL(c.m); got != c.want {
			t.Errorf("%s: got %s, want %s", name, got, c.want)
		}
	}
}

func TestExpiryAndAging(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(10)
	c.SetClock(func() time.Time { return now })
	k := Key{Name: "a.test.", Type: dns.TypeA}
	c.Put(k, msg(dns.TypeA, 0, []dns.RR{dnstest.RR("a.test. 60 IN A 192.0.2.1")}, nil))
	now = now.Add(45 * time.Second)
	m, ok := c.Get(k)
	if !ok || m.Answer[0].Header().Ttl != 15 {
		t.Fatalf("after 45s: ok=%t, msg=%v", ok, m)
	}
	m.Answer[0].Header().Ttl = 9999 // callers get a copy
	now = now.Add(15 * time.Second)
	if _, ok := c.Get(k); ok {
		t.Fatal("entry outlived its TTL")
	}
}

func TestKeySeparatesConditionsAndEviction(t *testing.T) {
	c := New(2)
	m := msg(dns.TypeA, 0, []dns.RR{dnstest.RR("a.test. 60 IN A 192.0.2.1")}, nil)
	k := Key{Name: "a.test.", Type: dns.TypeA, Resolver: "udp://1"}
	c.Put(k, m)
	for _, other := range []Key{
		{Name: "a.test.", Type: dns.TypeA, Resolver: "tcp://1"},
		{Name: "a.test.", Type: dns.TypeA, Resolver: "udp://1", DO: true},
		{Name: "a.test.", Type: dns.TypeA, Resolver: "udp://1", CD: true},
	} {
		if _, ok := c.Get(other); ok {
			t.Errorf("%+v must not hit", other)
		}
	}
	c.Put(Key{Name: "b."}, m)
	c.Get(k) // k is now the most recently used
	c.Put(Key{Name: "c."}, m)
	if _, ok := c.Get(Key{Name: "b."}); ok || c.Len() != 2 {
		t.Error("the least recently used entry was not evicted")
	}
	if _, ok := c.Get(k); !ok {
		t.Error("a recently used entry was evicted")
	}
}

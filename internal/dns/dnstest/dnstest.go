// Package dnstest provides DNS servers for tests: a scriptable server and a
// small signed DNS hierarchy.
package dnstest

import (
	"crypto"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

// Handler answers a query. Returning nil drops it.
type Handler func(q *dns.Msg, tcp bool) *dns.Msg

// Server listens on UDP and TCP on the same loopback port.
type Server struct {
	Addr    string
	Queries atomic.Int64
}

// Start runs a server until the test ends.
func Start(t testing.TB, h Handler) *Server { return StartOn(t, "127.0.0.1:0", h) }

// StartOn is Start with an explicit listen address.
func StartOn(t testing.TB, addr string, h Handler) *Server {
	t.Helper()
	var l net.Listener
	var pc net.PacketConn
	var err error
	for range 20 { // the port chosen for TCP may be taken for UDP
		if l, err = net.Listen("tcp", addr); err != nil {
			t.Skipf("cannot listen on %s: %v", addr, err)
		}
		if pc, err = net.ListenPacket("udp", l.Addr().String()); err == nil {
			break
		}
		l.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: l.Addr().String()}
	handle := func(tcp bool) dns.HandlerFunc {
		return func(w dns.ResponseWriter, q *dns.Msg) {
			s.Queries.Add(1)
			if r := h(q, tcp); r != nil {
				_ = w.WriteMsg(r)
			}
		}
	}
	for _, srv := range []*dns.Server{
		{Listener: l, Handler: handle(true)},
		{PacketConn: pc, Handler: handle(false)},
	} {
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		go func() { _ = srv.ActivateAndServe() }()
		<-ready
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	return s
}

// Resolver returns the server as a UDP resolver.
func (s *Server) Resolver() models.Resolver {
	return models.Resolver{Name: s.Addr, Address: s.Addr, Transport: "udp"}
}

// Reply starts a response to q.
func Reply(q *dns.Msg, rcode int, answer ...dns.RR) *dns.Msg {
	r := new(dns.Msg).SetReply(q)
	r.Rcode = rcode
	r.RecursionAvailable = true
	r.Answer = answer
	return r
}

// RR parses a record and panics on errors.
func RR(s string) dns.RR {
	rr, err := dns.NewRR(s)
	if err != nil || rr == nil {
		panic("bad record: " + s)
	}
	return rr
}

// Zone is one zone of a World.
type Zone struct {
	Name    string
	Records map[string][]dns.RR // owner -> records
	Signed  bool
	NoDS    bool // the parent has no DS record (island of security)
	BadDS   bool // the parent publishes a DS for another key
	Expired bool // signatures are expired
	Tamper  bool // data changes after signing
	Strip   bool // signatures are missing

	key    *dns.DNSKEY
	signer crypto.Signer
}

// World is a DNS hierarchy served by one recursive-looking server that is also
// authoritative for everything.
type World struct {
	mu    sync.Mutex
	zones map[string]*Zone
	// Fail lists names answered with SERVFAIL.
	Fail map[string]bool
	// AllowTransfer enables AXFR.
	AllowTransfer bool
}

// NewWorld creates a hierarchy that contains a signed root zone.
func NewWorld() *World {
	w := &World{zones: map[string]*Zone{}, Fail: map[string]bool{}}
	w.Add(&Zone{Name: ".", Signed: true})
	return w
}

// Add creates a zone. Records are in zone file format with absolute names.
func (w *World) Add(z *Zone, recs ...string) *Zone {
	z.Name = dns.Fqdn(z.Name)
	z.Records = map[string][]dns.RR{}
	if z.Signed {
		z.key = &dns.DNSKEY{Hdr: dns.RR_Header{Name: z.Name, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
			Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
		k, err := z.key.Generate(256)
		if err != nil {
			panic(err)
		}
		z.signer = k.(crypto.Signer)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.zones[z.Name] = z
	soa := z.Name + " 300 IN SOA ns1." + strings.TrimPrefix(z.Name, ".") + " hostmaster." + strings.TrimPrefix(z.Name, ".") + " 1 7200 3600 1209600 300"
	for _, s := range append([]string{soa}, recs...) {
		rr := RR(s)
		n := strings.ToLower(rr.Header().Name)
		z.Records[n] = append(z.Records[n], rr)
	}
	return z
}

// Set replaces the records of an owner name.
func (w *World) Set(owner string, recs ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	owner = dns.Fqdn(owner)
	z := w.find(owner, false)
	delete(z.Records, owner)
	for _, s := range recs {
		z.Records[owner] = append(z.Records[owner], RR(s))
	}
}

// Anchor returns the trust anchor of the root zone.
func (w *World) Anchor() []*dns.DS { return []*dns.DS{w.zones["."].key.ToDS(dns.SHA256)} }

func (w *World) find(name string, parent bool) *Zone {
	if parent {
		i, end := dns.NextLabel(name, 0)
		if name == "." {
			return nil
		}
		if end {
			return w.zones["."]
		}
		name = name[i:]
	}
	for {
		if z := w.zones[name]; z != nil {
			return z
		}
		i, end := dns.NextLabel(name, 0)
		if end {
			return w.zones["."]
		}
		name = name[i:]
	}
}

// Handle implements Handler.
func (w *World) Handle(q *dns.Msg, tcp bool) *dns.Msg {
	w.mu.Lock()
	defer w.mu.Unlock()
	qu := q.Question[0]
	name := strings.ToLower(qu.Name)
	r := Reply(q, dns.RcodeSuccess)
	r.Authoritative = true
	if w.Fail[name] {
		r.Rcode = dns.RcodeServerFailure
		return r
	}
	if qu.Qtype == dns.TypeAXFR {
		return w.transfer(r, name)
	}
	do := q.IsEdns0() != nil && q.IsEdns0().Do()
	for range 10 {
		z := w.find(name, qu.Qtype == dns.TypeDS)
		set, exists := w.lookup(z, name, qu.Qtype)
		if len(set) > 0 {
			r.Answer = append(r.Answer, z.answer(set, do)...)
			return r
		}
		if c, _ := w.lookup(z, name, dns.TypeCNAME); len(c) > 0 {
			r.Answer = append(r.Answer, z.answer(c, do)...)
			name = strings.ToLower(c[0].(*dns.CNAME).Target)
			continue
		}
		if !exists {
			r.Rcode = dns.RcodeNameError
		}
		r.Ns = append(r.Ns, z.answer(ofType(z.Records[z.Name], dns.TypeSOA), do)...)
		if do && z.Signed {
			types := []uint16{dns.TypeRRSIG, dns.TypeNSEC}
			if w.zones[name] != nil && w.zones[name] != z {
				types = append([]uint16{dns.TypeNS}, types...)
			}
			nsec := &dns.NSEC{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
				NextDomain: "\\000." + strings.TrimPrefix(name, "."), TypeBitMap: types}
			r.Ns = append(r.Ns, z.answer([]dns.RR{nsec}, do)...)
		}
		return r
	}
	r.Rcode = dns.RcodeServerFailure
	return r
}

func (w *World) lookup(z *Zone, name string, t uint16) (set []dns.RR, exists bool) {
	child := w.zones[name]
	if t == dns.TypeDS {
		if child == nil || !child.Signed || child.NoDS {
			return nil, child != nil || z.has(name)
		}
		ds := child.key.ToDS(dns.SHA256)
		ds.Hdr.Ttl = 300
		if child.BadDS {
			ds.Digest = strings.Repeat("ab", 32)
		}
		return []dns.RR{ds}, true
	}
	if t == dns.TypeDNSKEY && child != nil && child.Signed {
		return []dns.RR{child.key}, true
	}
	recs, ok := z.Records[name]
	if !ok && child == nil {
		if z.has(name) {
			return nil, true
		}
		if i, end := dns.NextLabel(name, 0); !end {
			for _, rr := range ofType(z.Records["*."+name[i:]], t) {
				c := dns.Copy(rr)
				c.Header().Name = name
				set = append(set, c)
			}
			if len(z.Records["*."+name[i:]]) > 0 {
				return set, true
			}
		}
		return nil, false
	}
	return ofType(recs, t), true
}

// has reports whether name exists, which includes empty non-terminals.
func (z *Zone) has(name string) bool {
	for n := range z.Records {
		if n == name || strings.HasSuffix(n, "."+name) && !strings.HasPrefix(n, "*.") {
			return true
		}
	}
	return false
}

func ofType(rrs []dns.RR, t uint16) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if rr.Header().Rrtype == t {
			out = append(out, rr)
		}
	}
	return out
}

func (z *Zone) answer(set []dns.RR, do bool) []dns.RR {
	if len(set) == 0 || !do || !z.Signed || z.Strip {
		return set
	}
	inc, exp := time.Now().Add(-time.Hour), time.Now().Add(14*24*time.Hour)
	if z.Expired {
		inc, exp = inc.Add(-60*24*time.Hour), inc.Add(-24*time.Hour)
	}
	h := set[0].Header()
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: h.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: h.Ttl},
		Algorithm: z.key.Algorithm, KeyTag: z.key.KeyTag(), SignerName: z.Name,
		Inception: uint32(inc.Unix()), Expiration: uint32(exp.Unix())}
	if err := sig.Sign(z.signer, set); err != nil {
		panic(err)
	}
	if z.Tamper && h.Rrtype == dns.TypeA {
		bad := dns.Copy(set[0]).(*dns.A)
		bad.A = net.IPv4(203, 0, 113, 66)
		set = []dns.RR{bad}
	}
	return append(append([]dns.RR{}, set...), sig)
}

func (w *World) transfer(r *dns.Msg, name string) *dns.Msg {
	z := w.zones[name]
	if z == nil || !w.AllowTransfer {
		r.Rcode = dns.RcodeRefused
		return r
	}
	soa := ofType(z.Records[name], dns.TypeSOA)
	r.Answer = append(r.Answer, soa...)
	for _, rrs := range z.Records {
		for _, rr := range rrs {
			if rr.Header().Rrtype != dns.TypeSOA {
				r.Answer = append(r.Answer, rr)
			}
		}
	}
	r.Answer = append(r.Answer, soa...)
	return r
}

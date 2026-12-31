// Package resolver parses resolver endpoints, selects resolvers and discovers
// the ones configured in the operating system.
package resolver

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

// Transports.
const (
	UDP = "udp"
	TCP = "tcp"
	DoT = "dot"
	DoH = "doh"
)

var defaultPort = map[string]string{UDP: "53", TCP: "53", DoT: "853"}

// Parse reads a resolver endpoint. Accepted forms:
//
//	1.1.1.1, 1.1.1.1:5353, 2606:4700::1111, [2606:4700::1111]:53, dns.google
//	udp://..., tcp://..., tls://1.1.1.1#one.one.one.one, https://dns.google/dns-query
//
// Endpoints without a scheme use defaultTransport.
func Parse(s, defaultTransport string) (models.Resolver, error) {
	s = strings.TrimSpace(s)
	fail := func(why string) (models.Resolver, error) {
		return models.Resolver{}, fmt.Errorf("malformed resolver %q: %s", s, why)
	}
	if s == "" {
		return fail("empty endpoint")
	}
	transport, rest := defaultTransport, s
	if scheme, after, ok := strings.Cut(s, "://"); ok {
		rest = after
		switch strings.ToLower(scheme) {
		case "udp":
			transport = UDP
		case "tcp":
			transport = TCP
		case "tls", "dot":
			transport = DoT
		case "https", "doh":
			transport = DoH
			if after == "" {
				return fail("missing host")
			}
			return parseDoH(s, "https://"+after)
		default:
			return fail("unsupported scheme " + strconv.Quote(scheme))
		}
	}
	if transport == DoH {
		host, port, err := splitHostPort(rest, "443")
		if err != nil {
			return fail(err.Error())
		}
		h := host
		if strings.Contains(h, ":") {
			h = "[" + h + "]"
		}
		if port != "443" {
			h += ":" + port
		}
		return parseDoH(s, "https://"+h+"/dns-query")
	}
	if _, ok := defaultPort[transport]; !ok {
		return fail("unsupported transport " + strconv.Quote(transport))
	}
	rest, tlsName, hasName := strings.Cut(rest, "#")
	if hasName && transport != DoT {
		return fail("a #name is only valid for tls:// endpoints")
	}
	host, port, err := splitHostPort(rest, defaultPort[transport])
	if err != nil {
		return fail(err.Error())
	}
	r := models.Resolver{Address: net.JoinHostPort(host, port), Transport: transport, Name: host}
	if transport == DoT {
		if r.TLSName = tlsName; tlsName == "" {
			r.TLSName = host
		} else if r.TLSName, err = domain.Normalize(tlsName); err != nil {
			return fail("invalid TLS name")
		}
	}
	return r, nil
}

func parseDoH(orig, raw string) (models.Resolver, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return models.Resolver{}, fmt.Errorf("malformed resolver %q: invalid DoH URL", orig)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/dns-query"
	}
	u.Fragment = ""
	return models.Resolver{Address: u.String(), Transport: DoH, Name: u.Hostname()}, nil
}

func splitHostPort(s, port string) (string, string, error) {
	host := s
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return a.String(), port, nil
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", "", fmt.Errorf("invalid port %q", p)
		}
		host, port = h, p
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.String(), port, nil
	}
	h, err := domain.Normalize(host)
	if err != nil || looksNumeric(h) {
		return "", "", fmt.Errorf("invalid host %q", host)
	}
	return h, port, nil
}

// looksNumeric catches mistyped addresses such as 1.1.1 or 300.1.1.1.
func looksNumeric(h string) bool {
	last := h[strings.LastIndexByte(h, '.')+1:]
	_, err := strconv.Atoi(last)
	return err == nil
}

// Dedup removes resolvers with the same identity, keeping the first.
func Dedup(in []models.Resolver) []models.Resolver {
	seen := make(map[string]bool, len(in))
	out := in[:0:0]
	for _, r := range in {
		if !seen[r.ID()] {
			seen[r.ID()] = true
			out = append(out, r)
		}
	}
	return out
}

// Family reports the literal address family of an endpoint: 4, 6, or 0 when it
// is a hostname.
func Family(r models.Resolver) int {
	host := r.Address
	if r.Transport == DoH {
		if u, err := url.Parse(r.Address); err == nil {
			host = u.Hostname()
		}
	} else if h, _, err := net.SplitHostPort(r.Address); err == nil {
		host = h
	}
	a, err := netip.ParseAddr(host)
	switch {
	case err != nil:
		return 0
	case a.Unmap().Is4():
		return 4
	default:
		return 6
	}
}

// Manager spreads queries over resolvers and avoids ones that keep failing.
type Manager struct {
	mu    sync.Mutex
	all   []models.Resolver
	state map[string]*state
	next  int
	now   func() time.Time
}

type state struct {
	failures int
	until    time.Time
}

// Failure thresholds: after tripAfter consecutive failures a resolver is
// skipped for a period that doubles up to maxPenalty.
const (
	tripAfter  = 5
	basePause  = 2 * time.Second
	maxPenalty = time.Minute
)

// NewManager returns a manager for the given resolvers.
func NewManager(rs []models.Resolver) *Manager {
	m := &Manager{all: rs, state: make(map[string]*state, len(rs)), now: time.Now}
	for _, r := range rs {
		m.state[r.ID()] = &state{}
	}
	return m
}

// All returns the configured resolvers.
func (m *Manager) All() []models.Resolver { return append([]models.Resolver(nil), m.all...) }

// Order returns every resolver in the order they should be tried: rotated for
// load distribution, with paused resolvers last.
func (m *Manager) Order() []models.Resolver {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := len(m.all)
	out := make([]models.Resolver, 0, n)
	var paused []models.Resolver
	now := m.now()
	for i := range n {
		r := m.all[(m.next+i)%n]
		if m.state[r.ID()].until.After(now) {
			paused = append(paused, r)
		} else {
			out = append(out, r)
		}
	}
	if n > 0 {
		m.next = (m.next + 1) % n
	}
	return append(out, paused...)
}

// Report records whether a resolver answered.
func (m *Manager) Report(r models.Resolver, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.state[r.ID()]
	if s == nil {
		return
	}
	if ok {
		*s = state{}
		return
	}
	s.failures++
	if s.failures >= tripAfter {
		pause := basePause << min(s.failures-tripAfter, 5)
		s.until = m.now().Add(min(pause, maxPenalty))
	}
}

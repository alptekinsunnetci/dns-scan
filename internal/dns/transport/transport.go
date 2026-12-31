// Package transport moves DNS messages over UDP, TCP, TLS and HTTPS.
package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/errs"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/resolver"
)

// UDPSize is the advertised EDNS0 buffer size (DNS flag day 2020).
const UDPSize = 1232

const (
	maxIdlePerServer = 4
	idleTimeout      = 8 * time.Second
	userAgent        = "dns-scan/2"
)

// Client sends DNS messages. It is safe for concurrent use.
type Client struct {
	suffix string // "", "4" or "6": address family used to reach servers
	dialer net.Dialer
	tls    *tls.Config
	http   *http.Client

	mu   sync.Mutex
	idle map[string][]idleConn // DoT connections by resolver ID
}

type idleConn struct {
	conn  *dns.Conn
	since time.Time
}

// New returns a client. At least one family must be enabled. tlsConfig may be
// nil; it exists so that tests can trust their own certificate.
func New(ipv4, ipv6 bool, tlsConfig *tls.Config) *Client {
	c := &Client{idle: make(map[string][]idleConn)}
	switch {
	case ipv4 && !ipv6:
		c.suffix = "4"
	case ipv6 && !ipv4:
		c.suffix = "6"
	}
	if tlsConfig == nil {
		tlsConfig = &tls.Config{}
	}
	c.tls = tlsConfig.Clone()
	c.tls.MinVersion = tls.VersionTLS12
	c.http = &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return c.dialer.DialContext(ctx, "tcp"+c.suffix, addr)
			},
			TLSClientConfig:     c.tls.Clone(),
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     30 * time.Second,
		},
		// A resolver must answer itself; following redirects could send
		// queries to a server the user did not choose.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

// Close releases idle connections.
func (c *Client) Close() {
	c.http.CloseIdleConnections()
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, l := range c.idle {
		for _, ic := range l {
			ic.conn.Close()
		}
		delete(c.idle, id)
	}
}

// Exchange sends m and returns the response. Truncated UDP answers are retried
// over TCP. The context bounds the whole exchange.
func (c *Client) Exchange(ctx context.Context, m *dns.Msg, r models.Resolver) (*dns.Msg, error) {
	switch r.Transport {
	case resolver.UDP:
		resp, err := c.dialAndExchange(ctx, "udp", r.Address, m)
		if err == nil && resp.Truncated {
			return c.dialAndExchange(ctx, "tcp", r.Address, m)
		}
		return resp, err
	case resolver.TCP:
		return c.dialAndExchange(ctx, "tcp", r.Address, m)
	case resolver.DoT:
		return c.exchangeTLS(ctx, m, r)
	case resolver.DoH:
		return c.exchangeHTTPS(ctx, m, r)
	}
	return nil, fmt.Errorf("unsupported transport %q", r.Transport)
}

func (c *Client) dialAndExchange(ctx context.Context, network, addr string, m *dns.Msg) (*dns.Msg, error) {
	nc, err := c.dialer.DialContext(ctx, network+c.suffix, addr)
	if err != nil {
		return nil, err
	}
	conn := &dns.Conn{Conn: nc, UDPSize: UDPSize}
	defer conn.Close()
	return roundTrip(ctx, conn, m, network == "udp")
}

// roundTrip writes m and reads the matching response. On UDP, datagrams that do
// not match the question are ignored: they may be late or spoofed.
func roundTrip(ctx context.Context, conn *dns.Conn, m *dns.Msg, datagram bool) (*dns.Msg, error) {
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	wrap := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if err := conn.WriteMsg(m); err != nil {
		return nil, wrap(err)
	}
	for {
		resp, err := conn.ReadMsg()
		if err != nil {
			if _, isNet := err.(net.Error); isNet || err == io.EOF || ctx.Err() != nil {
				return nil, wrap(err)
			}
			if datagram && (resp == nil || resp.Id != m.Id) {
				continue
			}
			return nil, fmt.Errorf("%w: %v", errs.ErrBadResponse, err)
		}
		if matches(m, resp) {
			return resp, nil
		}
		if !datagram {
			return nil, fmt.Errorf("%w: response does not match the question", errs.ErrBadResponse)
		}
	}
}

func matches(q, r *dns.Msg) bool {
	if !r.Response || r.Id != q.Id {
		return false
	}
	if len(r.Question) == 0 {
		// Some servers omit the question in error responses.
		return r.Rcode != dns.RcodeSuccess
	}
	a, b := q.Question[0], r.Question[0]
	return a.Qtype == b.Qtype && a.Qclass == b.Qclass && strings.EqualFold(a.Name, b.Name)
}

func (c *Client) exchangeTLS(ctx context.Context, m *dns.Msg, r models.Resolver) (*dns.Msg, error) {
	if conn := c.takeIdle(r.ID()); conn != nil {
		if resp, err := roundTrip(ctx, conn, m, false); err == nil {
			c.putIdle(r.ID(), conn)
			return resp, nil
		}
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// The server closed the idle connection; use a fresh one.
	}
	cfg := c.tls.Clone()
	cfg.ServerName = r.TLSName
	d := tls.Dialer{NetDialer: &c.dialer, Config: cfg}
	nc, err := d.DialContext(ctx, "tcp"+c.suffix, r.Address)
	if err != nil {
		return nil, err
	}
	conn := &dns.Conn{Conn: nc}
	resp, err := roundTrip(ctx, conn, m, false)
	if err != nil {
		conn.Close()
		return nil, err
	}
	c.putIdle(r.ID(), conn)
	return resp, nil
}

func (c *Client) takeIdle(id string) *dns.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.idle[id]
	for len(l) > 0 {
		ic := l[len(l)-1]
		l = l[:len(l)-1]
		c.idle[id] = l
		if time.Since(ic.since) < idleTimeout {
			return ic.conn
		}
		ic.conn.Close()
	}
	return nil
}

func (c *Client) putIdle(id string, conn *dns.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.idle[id]) >= maxIdlePerServer {
		conn.Close()
		return
	}
	c.idle[id] = append(c.idle[id], idleConn{conn, time.Now()})
}

func (c *Client) exchangeHTTPS(ctx context.Context, m *dns.Msg, r models.Resolver) (*dns.Msg, error) {
	q := m.Copy()
	q.Id = 0 // RFC 8484 section 4.1
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.Address, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", userAgent)
	res, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: DoH server returned HTTP %d", errs.ErrBadResponse, res.StatusCode)
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(body); err != nil {
		return nil, fmt.Errorf("%w: %v", errs.ErrBadResponse, err)
	}
	if !matches(q, resp) {
		return nil, fmt.Errorf("%w: response does not match the question", errs.ErrBadResponse)
	}
	resp.Id = m.Id
	return resp, nil
}

// Transfer performs a zone transfer and returns at most limit records.
func (c *Client) Transfer(ctx context.Context, zone, addr string, limit int) ([]dns.RR, error) {
	nc, err := c.dialer.DialContext(ctx, "tcp"+c.suffix, addr)
	if err != nil {
		return nil, err
	}
	conn := &dns.Conn{Conn: nc}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	m := new(dns.Msg).SetAxfr(dns.Fqdn(zone))
	timeout := 10 * time.Second
	if d, ok := ctx.Deadline(); ok {
		timeout = time.Until(d)
	}
	t := &dns.Transfer{Conn: conn, ReadTimeout: timeout, WriteTimeout: timeout}
	ch, err := t.In(m, addr)
	if err != nil {
		return nil, err
	}
	var out []dns.RR
	var firstErr error
	for env := range ch { // drain, so that the reader goroutine ends
		if env.Error != nil {
			if firstErr == nil {
				firstErr = env.Error
			}
			continue
		}
		if len(out) < limit {
			out = append(out, env.RR...)
			if len(out) >= limit {
				conn.Close()
			}
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(out) == 0 {
		return nil, firstErr
	}
	return out[:min(len(out), limit)], nil
}

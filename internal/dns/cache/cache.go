// Package cache is a size-bounded, TTL-aware store for DNS responses.
package cache

import (
	"container/list"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// MaxTTL caps how long any response is kept.
const MaxTTL = time.Hour

// Key holds everything that can change the answer to a question.
type Key struct {
	Name     string // lower case FQDN
	Type     uint16
	Class    uint16
	Resolver string // resolver identity, which includes the transport
	DO, CD   bool
}

type entry struct {
	key     Key
	msg     *dns.Msg
	stored  time.Time
	expires time.Time
}

// Cache is a least-recently-used cache. It is safe for concurrent use.
type Cache struct {
	mu    sync.Mutex
	max   int
	order *list.List
	items map[Key]*list.Element
	now   func() time.Time
}

// New returns a cache for up to max responses. Zero disables caching.
func New(maxEntries int) *Cache {
	return &Cache{max: maxEntries, order: list.New(), items: make(map[Key]*list.Element), now: time.Now}
}

// SetClock replaces the time source. For tests.
func (c *Cache) SetClock(now func() time.Time) { c.now = now }

// Get returns a copy of the cached response with TTLs reduced by its age.
func (c *Cache) Get(k Key) (*dns.Msg, bool) {
	c.mu.Lock()
	el, ok := c.items[k]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	e := el.Value.(*entry)
	now := c.now()
	if !now.Before(e.expires) {
		c.remove(el)
		c.mu.Unlock()
		return nil, false
	}
	c.order.MoveToFront(el)
	c.mu.Unlock()

	age := uint32(now.Sub(e.stored) / time.Second)
	m := e.msg.Copy()
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			if h := rr.Header(); h.Rrtype != dns.TypeOPT {
				h.Ttl -= min(age, h.Ttl)
			}
		}
	}
	return m, true
}

// Put stores a response if it is cacheable.
func (c *Cache) Put(k Key, m *dns.Msg) {
	ttl := TTL(m)
	if c.max <= 0 || ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		c.remove(el)
	}
	now := c.now()
	c.items[k] = c.order.PushFront(&entry{key: k, msg: m.Copy(), stored: now, expires: now.Add(ttl)})
	for len(c.items) > c.max {
		c.remove(c.order.Back())
	}
}

// Len returns the number of stored responses.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

func (c *Cache) remove(el *list.Element) {
	c.order.Remove(el)
	delete(c.items, el.Value.(*entry).key)
}

// TTL returns how long a response may be cached: the lowest answer TTL for
// positive responses, the SOA-derived value of RFC 2308 for negative ones, and
// zero for failures.
func TTL(m *dns.Msg) time.Duration {
	if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError || m.Truncated {
		return 0
	}
	lowest, found := uint32(MaxTTL/time.Second), false
	negative := m.Rcode == dns.RcodeNameError
	if len(m.Question) == 1 && !negative {
		negative = true
		for _, rr := range m.Answer {
			if t := rr.Header().Rrtype; t == m.Question[0].Qtype {
				negative = false
			}
		}
	}
	for _, rr := range m.Answer {
		lowest, found = min(lowest, rr.Header().Ttl), true
	}
	if negative {
		soa := false
		for _, rr := range m.Ns {
			if s, ok := rr.(*dns.SOA); ok {
				lowest, soa = min(lowest, s.Hdr.Ttl, s.Minttl), true
			}
		}
		if !soa {
			return 0
		}
		found = true
	}
	if !found {
		return 0
	}
	return time.Duration(lowest) * time.Second
}

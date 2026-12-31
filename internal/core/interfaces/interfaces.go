// Package interfaces defines the contracts between modules, so that discovery,
// security and intelligence depend on DNS behaviour rather than on the engine.
package interfaces

import (
	"context"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

// Query is a single DNS question plus the options that influence its answer.
type Query struct {
	Name string
	Type uint16

	// Resolver pins the query to one resolver instead of the configured pool.
	Resolver *models.Resolver
	// Server sends the query directly to an authoritative server (host:port)
	// with recursion disabled, bypassing resolvers.
	Server string
	// ServerTCP uses TCP for Server queries.
	ServerTCP bool
	// Recurse sets the RD bit on Server queries, to test for open recursion.
	Recurse bool

	DNSSEC           bool // set the DO bit
	CheckingDisabled bool // set the CD bit
	NoCache          bool
}

// Response is a DNS response and how it was obtained. Msg may be shared
// between callers and must be treated as read-only.
type Response struct {
	Msg       *dns.Msg
	Resolver  models.Resolver
	Duration  time.Duration
	Cached    bool
	Timestamp time.Time
}

// Querier executes DNS queries. The DNS engine is the only implementation.
//
// Exchange returns an error only when no DNS response was obtained. NXDOMAIN,
// SERVFAIL and similar outcomes are responses, reported in Msg.Rcode.
type Querier interface {
	Exchange(ctx context.Context, q Query) (*Response, error)
	Lookup(ctx context.Context, name string, qtype uint16) models.RecordSet
	Transfer(ctx context.Context, zone, server string, limit int) ([]dns.RR, error)
	Resolvers() []models.Resolver
}

# Architecture

Two programs share one core:

```
cmd/dns-scan ──────────► internal/cli ─────┐
                                           ├─► internal/app ─► engines ─► internal/dns
cmd/dns-scan-desktop ──► internal/desktop ─┘
```

They are separate programs because the desktop application needs CGO and the
system's web view on macOS and Linux. The command line tool needs neither, so it
runs on a minimal server.

| Package | Purpose |
|---|---|
| `core` | Data types, errors, events, domain name handling, worker pool. Depends on nothing else here. |
| `config` | Loads, checks and saves the YAML configuration. |
| `dns/engine` | The only way to send a query. Selects resolvers, retries, limits rate and concurrency, caches, and merges identical queries. |
| `dns/transport`, `dns/resolver`, `dns/cache`, `dns/records` | Parts of the engine: UDP, TCP, DoT and DoH; resolver list and health; TTL cache; record types. |
| `dns/lookup` | Common questions, such as the addresses, nameservers and zone of a name. |
| `dns/dnstest` | A DNS server with signed zones for tests. |
| `discovery` | Wordlist and passive sources, wildcard filtering, validation. |
| `security` | The audit. `security/rule` holds the rule catalogue in English and Turkish, `security/dnssec` validates the chain of trust, `security/email` parses mail policies. |
| `intelligence` | Origin AS, registration, nameserver and resolver comparison. |
| `monitoring` | Compares observations, runs the schedule and sends webhooks. |
| `storage` | SQLite history with numbered migrations. |
| `reporting` | Terminal, JSON, CSV and HTML output. |
| `app` | Runs the stages of a scan, checks authorization and stores the result. Both programs use only this. |

## Rules the code follows

- **A failed query is not a missing record.** It becomes a `ScanError`. Findings
  need a definitive answer.
- **DNSSEC is validated here.** The AD bit of a resolver is reported, but never
  used as proof. The audit sets the CD bit, so that zones with broken DNSSEC can
  still be examined.
- **Active work needs authorization.** `app` enforces it, not the interfaces.
- **A cancelled scan keeps its partial result.**

## Adding an audit rule

1. Add the rule with its English and Turkish text to `security/rule/catalogue.go`.
2. Report it in `security/audit.go`.
3. Add a test zone in `security/audit_test.go`.

Increase the version of a rule when its meaning changes. Do not reuse an ID.

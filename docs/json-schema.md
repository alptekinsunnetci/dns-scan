# JSON output, version 1.0

`-f json`, `--output file.json` and the JSON export of the desktop application
write the same document:

```json
{
  "schema_version": "1.0",
  "generator": "dns-scan 2.0.0",
  "generated_at": "2026-01-02T03:04:06Z",
  "scans": [ … ]
}
```

New fields may appear within version 1. Ignore fields you do not know. A field
that is removed, renamed or changes its meaning increases the major version.

Conventions: times are RFC 3339 in UTC, fields ending in `_ms` are milliseconds
and may have decimals, names have no trailing dot. "Optional" fields are left
out when they are empty.

## Scan

| Field | Type | Description |
|---|---|---|
| `id` | string, optional | Present if the scan is stored |
| `kind` | string | `scan`, `records`, `discover`, `audit`, `intelligence`, `monitor` |
| `domain` | string | Scanned domain or address |
| `status` | string | `completed`, `cancelled` (partial results) or `failed` |
| `options` | object | What the scan was asked to do |
| `started_at`, `finished_at` | time | |
| `records` | RecordSet[], optional | |
| `discovery`, `audit`, `intelligence` | object, optional | Present if that stage ran |
| `stats` | object | `queries`, `cache_hits`, `coalesced`, `retries`, `failures` |
| `errors` | object[] | Checks that could not be completed: `stage`, `target`, `message` |

Always read `errors`: a check listed there has no result, which is different
from a check without findings.

## RecordSet

One question and its answer: `name`, `type`, `status`, `records`, `resolver`,
`duration_ms`, `authenticated`, `error`.

`status` is the DNS response code, such as `NOERROR` or `NXDOMAIN`, or `ERROR` if
there was no answer. `NOERROR` with empty `records` means that the name has no
data of this type. `authenticated` repeats the AD bit of the resolver; it is not
a validation by DNS-SCAN.

Each record has `domain`, `type`, `class`, `ttl`, `value`, `resolver`,
`transport`, `rcode`, `duration_ms`, `cached` and `timestamp`.

## discovery

| Field | Description |
|---|---|
| `assets` | Found hosts: `host`, `domain`, `ipv4`, `ipv6`, `cname_chain`, `dangling_cname`, `sources`, `validated`, `discovered_at` |
| `wildcards` | Names with wildcard DNS: `base`, `values` |
| `sources` | `name`, `found` and, if the source failed, `error` |
| `candidates` | Number of names checked |
| `suppressed_by_wildcard` | Names hidden because they only match a wildcard |
| `failed` | Names without a definitive answer |

## audit

`findings`, `counts` (number per severity), `dnssec` and `duration_ms`.

| Finding field | Description |
|---|---|
| `rule_id`, `rule_version` | Stable identifier; `dns-scan rules` lists all |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` |
| `kind` | `observation`, or `confirmed` if DNS-SCAN demonstrated the problem |
| `category` | `DNSSEC`, `Email`, `Certificates`, `Nameservers`, `Zone` |
| `asset` | The affected name |
| `evidence` | What the finding is based on |
| `title`, `description`, `remediation` | English text; it may change between versions |

`dnssec` has `name`, `status` (`secure`, `insecure`, `bogus`, `indeterminate`),
`reason`, `signature_expires` and `chain`, the zones from the root down with
`zone`, `status`, `key_tags`, `algorithms`, `ds_tags` and `detail`.

## intelligence

| Field | Description |
|---|---|
| `ips` | `ip`, `hosts`, `asn`, `as_name`, `prefix`, `country`, `registry`, `allocated`, `special`, `ptr`, `forward_verified`, `provenance`, `error` |
| `nameservers` | `host`, `ipv4`, `ipv6`, `asns`, `prefixes`, `authoritative`, `soa_serial`, `latency_ms`, `error` |
| `address_families` | For `web`, `nameservers` and `mail`: number of addresses and ASNs per IP version |
| `resolver_comparison` | `name`, `type`, `consistent` and the `answers` of each resolver |
| `registration` | RDAP data: `registrar`, `created`, `updated`, `expires`, `status`, `nameservers`, `provenance` |

`country` is the country of the address registration, not the location of the
server. `provenance` tells where the data came from and when: `source`,
`retrieved_at`, `note`.

## Webhook

Monitors send this document with `POST` when something changed:

```json
{
  "schema_version": "1.0",
  "event": "dns.changed",
  "domain": "example.com",
  "scan_id": "scan-012",
  "changes": [
    { "domain": "example.com", "scan_id": "scan-012", "action": "added", "type": "A",
      "name": "example.com", "value": "192.0.2.1", "detected_at": "2026-01-02T03:04:06Z" }
  ]
}
```

`action` is `added` or `removed`; a changed value appears as one of each. `type`
is a record type, or `HOST` for a subdomain.

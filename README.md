# DNS-SCAN

[![CI](https://github.com/alptekinsunnetci/dns-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/alptekinsunnetci/dns-scan/actions/workflows/ci.yml)

Discover. Analyze. Understand.

[Türkçe](README.tr.md)

DNS-SCAN finds the DNS infrastructure of a domain, audits its security, maps its
addresses to networks and tracks changes over time. It runs on Windows, macOS
and Linux as a desktop application and as a command line tool. Both use the same
engine, configuration and history.

![Summary of a scan in the desktop application](docs/images/summary-en.png)

| | |
|---|---|
| **Records** | 11 common record types by default, more on request, over UDP, TCP, DNS over TLS or DNS over HTTPS |
| **Discovery** | Subdomains from a wordlist and, optionally, certificate transparency logs, with wildcard detection |
| **Audit** | 61 rules for DNSSEC, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, CAA, MX, nameservers and dangling CNAMEs |
| **Network** | ASN, prefix, reverse DNS, nameserver latency, IPv4/IPv6 coverage, resolver comparison, registration data |
| **Monitoring** | Repeated scans, change history and webhooks |
| **Reports** | Terminal, JSON, CSV and HTML |

## Use it only where you may

Discovery and audits send many queries to infrastructure that belongs to
someone. Scan only domains you own or have permission to assess. DNS-SCAN asks
for confirmation, unless you pass `--authorized` or list the domain under
`scope.authorized_domains`. Zone transfers are never tried unless you ask for
them.

You use DNS-SCAN at your own risk and are responsible for how you use it.

## Install

Download a package from the
[latest release](https://github.com/alptekinsunnetci/dns-scan/releases/latest) and
unpack it:

| Package | Content | Systems |
|---|---|---|
| `dns-scan-desktop_…` | Desktop application and command line tool | Windows and Linux (x64), macOS (Intel and Apple silicon) |
| `dns-scan-cli_…` | Command line tool only | Windows, Linux and macOS (x64 and ARM64) |

`SHA256SUMS` lists the checksums. The programs are not signed, so Windows and
macOS warn when you open them for the first time. On macOS, allow the
application under System Settings → Privacy & Security.

The desktop application uses the web view of the system. macOS includes it, as
does Windows 11. On Windows Server you may have to install the
[WebView2 runtime](https://developer.microsoft.com/microsoft-edge/webview2/). On
Linux you need GTK 3 and WebKitGTK 4.1, for example the packages `libgtk-3-0`
and `libwebkit2gtk-4.1-0`.

### Build from source

You need Go 1.26 or newer:

```sh
git clone https://github.com/alptekinsunnetci/dns-scan
cd dns-scan
go build -o dist/ ./cmd/dns-scan
```

The command line tool is a single file without dependencies.

The desktop application also needs Node.js 20.19 or newer:

```sh
cd cmd/dns-scan-desktop
go run github.com/wailsapp/wails/v2/cmd/wails@v2.17.8 build
```

The result is in `cmd/dns-scan-desktop/build/bin`. Some systems
need more to build it:

- **macOS:** the Xcode command line tools.
- **Linux:** the development packages of GTK 3 and WebKitGTK, for example
  `libgtk-3-dev libwebkit2gtk-4.1-dev`. With WebKitGTK 4.1, add `-tags webkit2_41` to the build command.

The desktop application must be built on the system it is for. The command line
tool can be built for any system, for example with `make cross`.

`dns-scan desktop` opens the desktop application if both files are in the same
directory.

## Command line

```sh
dns-scan scan example.com                       # everything
dns-scan records example.com --type A,MX,TXT    # look up records
dns-scan discover example.com --passive         # find subdomains
dns-scan audit example.com --axfr               # audit, including zone transfers
dns-scan intelligence example.com               # networks and nameservers
dns-scan resolver test                          # measure resolvers
```

Results are stored locally, except those of `records`:

```sh
dns-scan history
dns-scan report scan-001 --output report.html   # or .json, .csv
```

`-f json` writes JSON to standard output, while notices go to standard error.
The format is versioned and described in [docs/json-schema.md](docs/json-schema.md).

### In scripts and pipelines

```sh
dns-scan audit example.com --authorized --fail-on high -f json > audit.json
```

| Exit code | Meaning |
|---|---|
| 0 | Success |
| 1 | The scan failed |
| 2 | Wrong usage |
| 3 | A finding reached the `--fail-on` severity |
| 130 | Interrupted |

### Monitoring

```sh
dns-scan monitor add example.com --every 6h --webhook https://hooks.example/dns
dns-scan monitor run            # keeps running
dns-scan monitor run --once     # for cron or the Windows Task Scheduler
dns-scan monitor history example.com
```

Monitors also run while the desktop application is open.

## Upgrading from v0.0.1

Version 2 is a complete rewrite with new commands:

| v0.0.1 | v2 |
|---|---|
| `dns-scan.exe --domain=example.com` | `dns-scan discover example.com` for subdomains, or `dns-scan scan example.com` for everything |

The old program is still available as
[release v0.0.1](https://github.com/alptekinsunnetci/dns-scan/releases/tag/v0.0.1).

## Configuration

`dns-scan config init` writes `~/.dns-scan/config.yaml` with the defaults.
[configs/config.example.yaml](configs/config.example.yaml) explains every value.
The history is in `~/.dns-scan/dns-scan.db`.

DNS-SCAN sends at most 50 queries per second to one server and 150 in total by
default. Public resolvers may stop answering clients that send much more.

## What it contacts

| Service | When | What it learns |
|---|---|---|
| The configured resolvers (default: 1.1.1.1, 8.8.8.8, 9.9.9.9) | always | the queried names |
| Nameservers of the domain | audit, network | queries for the domain |
| `mta-sts.<domain>` over HTTPS | audit | a policy download |
| Team Cymru, over DNS | network | the IP addresses, through your resolver |
| rdap.org and the registry | network, unless `--no-rdap` | the domain |
| crt.sh and Cert Spotter | only with `--passive` | the domain |

There is no telemetry.

## Limits

- Wordlist discovery finds only names that are in the wordlist or in public logs.
  An empty result does not mean that there are no other hosts.
- DKIM selectors cannot be listed. DNS-SCAN tries common ones; add yours with
  `--dkim-selector`.
- A check that could not be completed is reported as an error, not as a problem
  of the domain.

## Development

```sh
go test ./internal/...
go test ./internal/reporting -update    # accept a changed JSON format
```

To work on the interface in a normal browser, build the frontend with
`npm run build` in `cmd/dns-scan-desktop/frontend` and start
`go run ./cmd/dns-scan-desktop/uidev`.

[docs/architecture.md](docs/architecture.md) describes the packages.

## License

[MIT](LICENSE)

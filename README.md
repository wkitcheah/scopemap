# scopemap

> **scopemap performs passive OSINT aggregation only.** It sends **zero active probes** to target hosts: no port scans, no banner grabs, no direct HTTP/TCP/UDP connections to target domains or IPs, and no DNS resolution of discovered names. It only queries fixed, public third-party record sources (currently the [crt.sh](https://crt.sh) Certificate Transparency search API, SSLMate's Cert Spotter CT API, a public DNS-over-HTTPS JSON resolver, and public RDAP registration records).
>
> **Authorization required.** scopemap is for authorized, defensive use only. Only map domains and networks you own or are explicitly authorized to assess. Passive does not mean consequence-free: the results are sensitive, and you are responsible for how you use them.

`scopemap` discovers an organization's external attack surface (subdomains seen in public records) and refuses to work outside an explicit scope policy.

## Install / build

New to the command line? See the [step-by-step quick start](docs/USER_GUIDE.md#quick-start-your-first-scan-step-by-step) in the User Guide.

```sh
go build ./cmd/scopemap
```

Requires Go 1.22+. No third-party dependencies.

## Usage

```sh
./scopemap --scope scope.example.json --target example.com          # table
./scopemap --scope scope.example.json --target example.com --json   # JSON
```

| Flag | Description |
|------|-------------|
| `--scope` | Path to the scope policy JSON (required). |
| `--target` | Domain to map (required). URLs, uppercase, ports and trailing dots are canonicalized. |
| `--dedupe` | Merge records for the same name and type found by several sources into one row. `source` becomes a comma-separated list (`certspotter,crt.sh,doh`), `first_seen` the earliest and `last_seen` the latest date. Off by default, so each source's findings stay visible. |
| `--timeout` | Overall time limit for the whole run (default `5m`, max `30m`), e.g. `90s` or `10m`. Each upstream request keeps its own 10s limit. |
| `--json` | Emit JSON assets (`domain`, `subdomain`, `source`, `first_seen`, `last_seen`, plus optional `type`, `cidr`, `asn`, `handle`, `registrar`, `status` for RDAP results). |

Exit codes: `0` clean run, `1` partial failure (a collector errored; results from the others, and any partial results, are still printed), `2` usage, policy or scope error (nothing is queried).

## Documentation

See the [User Guide](docs/USER_GUIDE.md) for installation, writing a scope policy, reading output, exit codes, automation recipes and troubleshooting.

## Scope policy

See [`scope.example.json`](scope.example.json):

```json
{
  "allowlist": ["example.com", "*.example.com", "203.0.113.0/24"],
  "denylist":  ["admin.example.com", "*.internal.example.com", "203.0.113.128/25"]
}
```

- Entries: exact domain, `*.domain.tld` (subdomains only, **not** the apex; bare-TLD wildcards like `*.com` are rejected), single IP, or CIDR block.
- The **denylist always wins** over the allowlist.
- **Fails closed:** a missing, empty, malformed, or allowlist-less policy is an error, as is any unknown field.
- Targets are canonicalized (trim, lowercase, strip scheme/userinfo/path/port/trailing dot). Unicode IDNs must be supplied as punycode (`xn--…`).
- Discovered names outside the policy are dropped from results.

## Collectors

| Name | Source | What it reads |
|------|--------|---------------|
| `crt.sh` | Certificate Transparency search (JSON) | Hostnames in certificates for `%.target`, including expired ones (the historical archive). |
| `certspotter` | SSLMate Cert Spotter CT Search API v1 (`https://api.certspotter.com`) | Hostnames in the target's unexpired public certificate issuances (`/v1/issuances`, subdomains included). Complements `crt.sh`'s archive; works unauthenticated, at most 3 requests per run. |
| `doh` | Public DoH JSON resolver (default `https://cloudflare-dns.com/dns-query`, `application/dns-json`) | `NS`, `MX`, `CNAME` and `TXT` records of the target: owner/target hostnames, plus `include:`/`redirect=`/`a:`/`mx:` hosts of SPF records. |
| `rdap` | Public RDAP (RFC 9083) via the `https://rdap.org` bootstrap | Domain target: the domain (registrar, status, handle) and its in-scope nameservers. IP target: the in-scope netblock(s) containing it, with handle and origin ASN where provided. |

All collectors re-filter everything they receive: names must be plain hostnames at or below the target, allowlisted, and not denylisted, or they are dropped. `doh` timestamps are the query time (DNS has no history), so `first_seen` equals `last_seen`.

`rdap` keeps a netblock only if an allowlisted range fully contains it and no denylisted range overlaps it, so an ISP allocation larger than your allowlisted range yields nothing. Dates come from the `registration` and `last changed` events. Only the registrar organization is read from entities, never registrant or contact data. A `404` means "no record" (no error); RDAP covers registered domains, so a subdomain target usually returns nothing. `rdap.org` redirects to the authoritative registry; this is the only collector that follows redirects, under strict limits (https:443, at most 3 hops, public hostnames, never in-scope hosts).

Cert Spotter is unauthenticated by default and its free tier is rate-limited per hour, so a run makes at most 3 requests; if more issuances may remain it reports `results truncated` (exit `1`) and keeps what it found. To raise limits set `SCOPEMAP_CERTSPOTTER_TOKEN` (or `CERTSPOTTER_API_TOKEN`); it is sent only as a bearer token to the Cert Spotter API and is never printed or logged.

Domain-only collectors (`crt.sh`, `certspotter`, `doh`) are skipped with a note, not failed, when the target is an IP. In `--json` output, netblock and RDAP assets add optional `type`, `cidr`, `asn`, `handle`, `registrar` and `status` fields; hostname-only assets keep the original five fields.

scopemap only connects to the upstream APIs above (crt.sh, Cert Spotter, the DoH resolver and the RDAP service), never to names found in their data. The DoH resolver itself recurses and may query the target's authoritative nameservers; that traffic comes from the resolver operator, not from scopemap. Collectors run independently: if one fails, the others' results are still printed and the exit code is `1`.

## Safety design

- `scope.ValidatedTarget` has unexported fields and can only be built by `scope.NewValidatedTarget`; every collector accepts only that type, never a raw string.
- Upstream requests: 10s hard timeout, `User-Agent: scopemap/<version> (+https://github.com/wkitcheah/scopemap)` (the version comes from the build info: the release version for `go install ...@vX.Y.Z`, `dev` for a local build), per-provider rate limiting, exponential backoff (honouring `Retry-After`), no redirect following.
- A test (`internal/collectors/passive_test.go`) fails the build if raw-socket or DNS-resolution APIs appear in non-test code.

## Layout

```
cmd/scopemap/          CLI entrypoint
internal/scope/        policy loader, canonicalizer, ValidatedTarget
internal/collectors/   Collector interface, shared passive HTTP client
internal/collectors/ctlogs/  crt.sh collector
internal/collectors/certspotter/  Cert Spotter CT collector
internal/collectors/doh/     DNS-over-HTTPS JSON collector
internal/collectors/rdap/    RDAP collector
internal/model/        normalized Asset
testdata/              offline fixtures
```

## Testing

`go test ./...` runs fully offline (fixtures in `testdata/`, local `httptest` servers).

See [`CLAUDE.md`](CLAUDE.md) for the project's non-negotiable rules and [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution requirements.

## Security

See [`SECURITY.md`](SECURITY.md) for the security posture and how to privately report a scope bypass or passive-boundary violation.

## License

Apache License 2.0; see [`LICENSE`](LICENSE).

## Policy hardening notes

Rejected as malformed (fail closed): allowlist prefixes of `/0` (any spelling, incl. `::ffff:0.0.0.0/96`), IPv4-mapped prefixes shorter than `/96`, zoned IPv6 (`fe80::1%eth0`), and hostnames whose last label is all digits (`3405803781`, `010.0.0.1`), which are ambiguous with IP spellings.
An exact denylist entry (`internal.example.com`) blocks only that name; use `*.internal.example.com` to block its subtree (list both to block both).
Use one policy file per engagement or client (for example `scope.acme-2026q4.json`, git-ignored via `scope.*.json`), and keep real target names out of version control; see [One policy file per engagement](docs/USER_GUIDE.md#one-policy-file-per-engagement) in the User Guide.

# scopemap User Guide

`scopemap` maps an organization's external attack surface using **passive public records only**: Certificate Transparency logs (`crt.sh`) and DNS-over-HTTPS JSON lookups (`doh`). It sends no probes to the target or to anything it discovers. Use it only on assets you own or are explicitly authorized to assess.

All examples use fictional names: `example.com`, `example.org`, and the RFC 5737 documentation block `203.0.113.0/24`.

- [1. Installation](#1-installation)
- [2. Designing a scope policy](#2-designing-a-scope-policy)
- [3. Running scans and reading output](#3-running-scans-and-reading-output)
- [4. Exit codes and partial failures](#4-exit-codes-and-partial-failures)
- [5. Automation and inventory diffing](#5-automation-and-inventory-diffing)
- [6. Troubleshooting](#6-troubleshooting)

## 1. Installation

Requires **Go 1.22+**. `scopemap` has **zero third-party dependencies** (standard library only).

```sh
go install github.com/wkitcheah/scopemap/cmd/scopemap@v0.1.0
```

The binary lands in `$(go env GOPATH)/bin` (or `$GOBIN`). If the repository is still private, Go needs to bypass the public module proxy and use your git credentials:

```sh
export GOPRIVATE=github.com/wkitcheah/scopemap
```

Or build from a checkout:

```sh
git clone https://github.com/wkitcheah/scopemap.git
cd scopemap
go build -o scopemap ./cmd/scopemap
```

Usage:

```
scopemap --scope <policy.json> --target <domain> [--json]
```

| Flag | Meaning |
|------|---------|
| `--scope` | Scope policy file (required). |
| `--target` | Domain to map (required). |
| `--json` | Print JSON instead of a table. |

Results go to **stdout**; warnings and errors go to **stderr**, so `--json > out.json` always yields clean JSON.

## 2. Designing a scope policy

The policy is the guardrail: `scopemap` will not query a target, and will not report a discovered name, unless the policy allows it. A minimal policy (`scope.json`):

```json
{
  "allowlist": ["example.com", "*.example.com"],
  "denylist":  ["admin.example.com", "*.internal.example.com"]
}
```

The repository's `scope.example.json` also shows an IP range:

```json
{
  "allowlist": ["example.com", "*.example.com", "203.0.113.0/24"],
  "denylist":  ["admin.example.com", "*.internal.example.com", "203.0.113.128/25"]
}
```

### Rules

- **Fail closed.** A missing file, an empty file, malformed JSON, an empty or absent `allowlist`, or an unknown JSON key is an error (exit `2`). Only `allowlist` and `denylist` are accepted; `denylist` is optional.
- **Entry types** (case-insensitive, whitespace trimmed):
  - exact domain: `example.com` matches only that name;
  - wildcard: `*.example.com` matches `a.example.com` and `a.b.example.com`, but **not the apex** `example.com` and not `notexample.com`. List the apex separately if you want it;
  - IP or CIDR: `203.0.113.5`, `203.0.113.0/24`, `2001:db8::/32` (host bits are masked).
- **Denylist always wins.** A name matching both lists is out of scope. An exact deny entry blocks only that name; to block a subtree list both `internal.example.com` and `*.internal.example.com`.
- **Targets are canonicalized** before matching: whitespace trimmed, lowercased, and scheme, credentials, path, query, port and trailing dot removed. `HTTPS://ADMIN.Example.COM./login` becomes `admin.example.com`. Non-ASCII (Unicode IDN) names are rejected; supply punycode (`xn--...`).
- **Discovered names are filtered by the same policy.** Anything outside the allowlist, in the denylist, not at or below the target, or not a plain hostname is dropped before output.

### Rejected on purpose

| Pattern | Why |
|---------|-----|
| `*.com`, `*` | A bare-TLD or global wildcard would put a whole namespace in scope. |
| `0.0.0.0/0`, `::/0` | A `/0` allow entry matches every address. (A `/0` in the denylist is harmless and allowed.) |
| `https://example.com`, `example.com/path`, `example.com:443` | Entries are domains, IPs or CIDRs, not URLs. |
| `a.*.example.com`, `ex*.example.com` | `*` is allowed only as the leading `*.` label. |
| `bücher.example` | Use punycode: `xn--bcher-kva.example`. |
| `3405803781`, `010.0.0.1` | Numeric-looking hostnames are ambiguous with IP spellings. |
| `fe80::1%eth0` | Zoned IPv6 addresses are not supported. |
| `{"allow_list": [...]}` | Unknown keys (typos) are errors, never silently ignored. |

### Common patterns

| Goal | `allowlist` | `denylist` |
|------|-------------|------------|
| Apex only | `example.com` | |
| Apex and every subdomain | `example.com`, `*.example.com` | |
| Subdomains only, not the apex | `*.example.com` | |
| One host | `www.example.com` | |
| Everything except one host | `example.com`, `*.example.com` | `admin.example.com` |
| Everything except a subtree | `example.com`, `*.example.com` | `internal.example.com`, `*.internal.example.com` |
| Two organizations | `example.com`, `*.example.com`, `example.org`, `*.example.org` | |
| A test network | `203.0.113.0/24` | |
| A network minus its upper half | `203.0.113.0/24` | `203.0.113.128/25` |

> The current collectors query **domains**. IP and CIDR entries are validated and enforced, but an IP `--target` is reported as unsupported by each collector (exit `1`), so use a domain target.

## 3. Running scans and reading output

```sh
scopemap --scope scope.json --target example.com
```

```
SUBDOMAIN         SOURCE  FIRST SEEN  LAST SEEN
api.example.com   crt.sh  2022-01-05  2025-11-02
example.com       crt.sh  2023-03-01  2026-08-25
example.com       doh     2026-12-11  2026-12-11
mail.example.com  crt.sh  2021-11-11  2021-11-11
mail.example.com  doh     2026-12-11  2026-12-11
ns1.example.com   doh     2026-12-11  2026-12-11
www.example.com   crt.sh  2023-03-01  2024-06-15
```

(Illustrative values.) Rows are sorted by name, then source.

| Column | Meaning |
|--------|---------|
| `SUBDOMAIN` | The observed hostname, lowercase, no wildcard prefix. Can be the apex. |
| `SOURCE` | Which passive source saw it. `crt.sh`: a name in a publicly logged certificate. `doh`: a name in the target's `NS`, `MX`, `CNAME` or SPF `TXT` records (or the target itself). |
| `FIRST SEEN` / `LAST SEEN` | `crt.sh`: earliest and latest certificate-log timestamps for that name. `doh`: the time of the query (DNS has no history), so both dates are equal. |

A name seen by both sources appears twice, once per source; see [section 5](#5-automation-and-inventory-diffing) for deduplicating. A wildcard certificate (`*.example.com`) is reported as its base name (`example.com`); the individual hosts behind it are not visible.

### JSON output

```sh
scopemap --scope scope.json --target example.com --json
```

```json
[
  {
    "domain": "example.com",
    "subdomain": "www.example.com",
    "source": "crt.sh",
    "first_seen": "2023-03-01T10:00:00Z",
    "last_seen": "2024-06-15T12:30:00Z"
  }
]
```

| Field | Meaning |
|-------|---------|
| `domain` | The validated target the asset was found under. |
| `subdomain` | The observed hostname. |
| `source` | `crt.sh` or `doh`. |
| `first_seen`, `last_seen` | RFC 3339 timestamps in UTC. |

No results is `[]` (JSON) or just the header row (table). A run takes seconds to tens of seconds because requests are deliberately rate-limited (about 5 s between `crt.sh` requests, 1 s between DoH requests) and the whole run is capped at 2 minutes.

## 4. Exit codes and partial failures

| Code | Meaning |
|------|---------|
| `0` | Clean run (including a run that finds nothing), or `-h`. |
| `1` | At least one collector failed. Results from collectors that worked (and any partial results) are **still printed**; the failure is a `warning:` on stderr. |
| `2` | Usage, policy or scope error: bad flags, a missing `--scope` or `--target`, an invalid policy, an invalid target, or a target outside the policy. **Nothing was queried.** |

Keep partial results on `1`, abort on `2`:

```sh
#!/bin/sh
scopemap --scope scope.json --target example.com --json > out.json 2> err.log
rc=$?

case $rc in
  0) ;;                                    # clean run
  1) echo "partial results (some collectors failed):" >&2
     cat err.log >&2 ;;                    # keep out.json: it holds what succeeded
  *) echo "aborting: scopemap exited $rc" >&2
     cat err.log >&2
     rm -f out.json
     exit "$rc" ;;
esac

jq -r '.[].subdomain' out.json | sort -u > current.txt
```

On exit `1`, treat the result as **incomplete**: a missing name may just mean its collector failed. Do not use it to declare assets gone, and do not overwrite your baseline with it (see below).

## 5. Automation and inventory diffing

These recipes use [`jq`](https://jqlang.github.io/jq/) and `comm` (which needs sorted input).

Sorted, unique subdomains from a JSON run:

```sh
scopemap --scope scope.json --target example.com --json > out.json
jq -r '.[].subdomain' out.json | sort -u > current.txt
```

Diff against a saved baseline:

```sh
comm -13 baseline.txt current.txt    # new names (in current, not in baseline)
comm -23 baseline.txt current.txt    # names no longer seen
```

Filter by source:

```sh
jq -r '.[] | select(.source == "doh") | .subdomain' out.json | sort -u       # DoH only
jq -r '.[] | select(.source == "crt.sh" and .last_seen >= "2024-01-01") | .subdomain' out.json | sort -u

# names DoH saw that CT logs did not
comm -13 <(jq -r '.[] | select(.source == "crt.sh") | .subdomain' out.json | sort -u) \
         <(jq -r '.[] | select(.source == "doh")    | .subdomain' out.json | sort -u)
```

Count per source:

```sh
jq -r 'group_by(.source)[] | "\(.[0].source) \(length)"' out.json
```

Only a clean run may replace the baseline (the `<(...)` process substitution above needs bash or zsh):

```sh
scopemap --scope scope.json --target example.com --json > out.json 2> err.log; rc=$?
if [ "$rc" -eq 0 ]; then
  jq -r '.[].subdomain' out.json | sort -u > baseline.txt
else
  echo "exit $rc: keeping previous baseline" >&2
fi
```

## 6. Troubleshooting

**`error: ...` and exit `2` ("scope error").** Nothing was queried; fix the policy or target. The message says which:

| Message | Meaning and fix |
|---------|-----------------|
| `target out of scope: "example.org" is not in the allowlist` | Add it to the allowlist. Remember `*.example.com` does not cover `example.com` itself. |
| `target out of scope: "admin.example.com" is denylisted` | A denylist entry matched (the name shown is the canonicalized target). Remove it or pick another target. |
| `invalid scope policy: policy is empty` / `unexpected EOF` / `allowlist is empty` | Fix the policy file. |
| `invalid scope policy: json: unknown field "allow_list"` | Typo in a key; only `allowlist` and `denylist` exist. |
| `invalid scope policy: allowlist entry "*.com": ...` | See [Rejected on purpose](#rejected-on-purpose). |
| `invalid target: non-ASCII input; supply IDN names in punycode (xn--) form` | Convert the name to punycode. |
| `--scope and --target are both required` | Pass both flags. |

**`warning: collector crt.sh failed: ctlogs: upstream status 502` (or `429`), exit `1`.** `crt.sh` is a shared public service that is often overloaded or rate-limiting. `scopemap` already retries up to 3 times with exponential backoff (1 s, 2 s, 4 s, longer if the server sends `Retry-After`, capped at 30 s) and gives up after a 10-second request timeout. The `doh` results are still printed. Wait a few minutes and run again; do not loop on it. A `doh` failure looks like `warning: collector doh failed: doh NS: upstream status 429` (one line per failed record type).

**A host I know exists is missing.** Results are limited to what public records show, and by your policy:

- `crt.sh` only lists names in **publicly trusted certificates that were logged to Certificate Transparency**. Hosts on internal or private CAs, self-signed certificates, or with no TLS certificate at all (for example an HTTP-only or mail-only host) never appear. Hosts behind a wildcard certificate show only as the wildcard's base name.
- `doh` only reads the target's own `NS`, `MX`, `CNAME` and SPF `TXT` records; it does not enumerate subdomains.
- Names outside the allowlist, in the denylist, or on third-party domains (such as a mail provider's MX host) are **dropped by design**. Internal hostnames in the denylist stay hidden even when a public record mentions them.
- Names that are not plain hostnames (for example containing `_`) are dropped.

**Zero results with exit `0`.** The domain may be new or have no logged certificates; the policy may filter everything out; or DNS answered `NXDOMAIN` (which `doh` treats as "no records", not an error). Check the policy first.

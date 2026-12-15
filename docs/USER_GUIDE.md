# scopemap User Guide

`scopemap` maps an organization's external attack surface using **passive public records only**: Certificate Transparency logs (`crt.sh` and `certspotter`), DNS-over-HTTPS JSON lookups (`doh`) and public registration records (`rdap`). It sends no probes to the target or to anything it discovers. Use it only on assets you own or are explicitly authorized to assess.

All examples use fictional names: `example.com`, `example.org`, and the RFC 5737 documentation block `203.0.113.0/24`.

- [Quick start: your first scan, step by step](#quick-start-your-first-scan-step-by-step)
- [1. Installation](#1-installation)
- [2. Designing a scope policy](#2-designing-a-scope-policy)
- [3. Running scans and reading output](#3-running-scans-and-reading-output)
- [4. Exit codes and partial failures](#4-exit-codes-and-partial-failures)
- [5. Automation and inventory diffing](#5-automation-and-inventory-diffing)
- [6. Troubleshooting](#6-troubleshooting)

## Quick start: your first scan, step by step

This walkthrough is for people who have never used a command line tool. It takes about 15 minutes. You do not need to know how to program. It uses the fictional domain **`example.com`** (reserved for documentation, so no real organization owns it). When you scan for real, replace it with a domain you own or are authorized to assess.

> **Before you start: permission.** `scopemap` only reads public records and never contacts the target, but you must still only assess domains you own or have written permission to assess, for example a request or scope statement from the owner. The scope file you create in step 5 records *what* you chose to scan; it does not prove you are allowed to.

### Step 1. Open a terminal

A terminal is a window where you type commands.

- **macOS:** press `Cmd + Space`, type `Terminal`, press Enter.
- **Windows:** open the Start menu, type `PowerShell`, press Enter.
- **Linux:** open your distribution's Terminal application.

Everything in a grey box below is typed into this window, then Enter. Do not type the `$` or `>` that some tools show at the start of a line.

### Step 2. Install Go

`scopemap` is written in Go. You install Go once.

1. Go to <https://go.dev/dl/> and download the installer for your system.
2. Run the installer and accept the defaults.
3. **Close the terminal and open a new one** (this lets it find Go).
4. Check it worked:

```sh
go version
```

You should see something like `go version go1.23.4 darwin/arm64`. The number after `go` must be **1.22 or higher**. If you see "command not found" or "not recognized", close and reopen the terminal, then try again; if it still fails, rerun the installer.

### Step 3. Install scopemap

```sh
go install github.com/wkitcheah/scopemap/cmd/scopemap@v0.3.2
```

The first run downloads the program and builds it, which can take a minute. Nothing is printed when it succeeds. (There is no ready-made download yet; Go builds it for you from the public source code.)

### Step 4. Check that your computer can find it

```sh
scopemap -h
```

You should see a short help text starting with `scopemap: passive-only attack surface discovery`. If instead you see **"command not found"** (macOS/Linux) or **"not recognized"** (Windows), the program was installed but your terminal does not look in that folder yet. Fix it for the current window:

- **macOS / Linux:**

```sh
export PATH="$PATH:$(go env GOPATH)/bin"
```

- **Windows (PowerShell):**

```sh
$env:Path += ";$env:USERPROFILE\go\bin"
```

Then run `scopemap -h` again. To make this permanent, add the folder to your PATH: on macOS and Linux add the `export` line to `~/.zshrc` (or `~/.bashrc`); on Windows search for "Edit the system environment variables" and add `%USERPROFILE%\go\bin` to your user `Path`. You can also skip this by running the program by its full path, `$(go env GOPATH)/bin/scopemap` (macOS/Linux) or `$env:USERPROFILE\go\bin\scopemap` (Windows).

### Step 5. Create a folder and a scope file

The scope file is the safety fence. `scopemap` will only look at names this file allows.

1. Make a working folder and move into it:

```sh
mkdir scopemap-demo
cd scopemap-demo
```

2. Create a plain text file named `scope.demo.json` in that folder, with exactly this content. Use a plain text editor: **Notepad** on Windows, **TextEdit** on macOS (choose *Format > Make Plain Text* first), or any code editor. Make sure the file name does not end in `.txt`.

```json
{
  "allowlist": ["example.com", "*.example.com"],
  "denylist": []
}
```

What it says, in plain words:

| Line | Meaning |
|------|---------|
| `"example.com"` | The main domain itself may be scanned. |
| `"*.example.com"` | Any name under it (`www.example.com`, `shop.example.com`, ...) may be reported. The `*.` entry does **not** include the main domain, which is why both lines are needed. |
| `"denylist": []` | Nothing is excluded. To exclude something, put it here, for example `"admin.example.com"`. The denylist always wins over the allowlist. |

For a real client, use their domain in both lines and name the file after the engagement (see [One policy file per engagement](#one-policy-file-per-engagement)).

### Step 6. Run your first scan

```sh
scopemap --scope scope.demo.json --target example.com --dedupe
```

Be patient: it takes **one to a few minutes**, because `scopemap` deliberately waits between requests to be polite to the free public services it uses. Nothing is sent to `example.com` itself. When it finishes you get a table like this (illustrative values):

```
ASSET             TYPE    SOURCE                  FIRST SEEN  LAST SEEN
example.com       domain  rdap                    1995-08-14  2026-08-14
example.com       host    certspotter,crt.sh,doh  2023-03-01  2026-12-11
mail.example.com  host    doh                     2026-12-11  2026-12-11
shop.example.com  host    certspotter,crt.sh      2024-02-10  2026-06-01
www.example.com   host    certspotter,crt.sh      2023-03-01  2026-06-01
```

How to read it:

- **ASSET** is a name found in public records.
- **TYPE** is `host` (a name seen in certificates or DNS records) or `domain` (the registration record).
- **SOURCE** says which public record sources saw it. `--dedupe` lists all of them on one line, so a name seen by several sources appears once.
- **FIRST SEEN / LAST SEEN** are dates from those records. A `-` means no date was available.

A name in this list was found in a public record. It does not mean the system is reachable or vulnerable, and `scopemap` does not check.

If you see lines starting with `warning:`, one of the public services was busy or refused the request. The rest of the results are still shown, and the run ends with exit code `1`, which means "incomplete". Wait a few minutes and run it again; do not repeat it in a loop. See [Troubleshooting](#6-troubleshooting).

### Step 7. Save the results

```sh
scopemap --scope scope.demo.json --target example.com --dedupe > results.txt
```

This writes the table to `results.txt` (warnings still appear on screen). For a file you can open in Excel or process with other tools, use JSON:

```sh
scopemap --scope scope.demo.json --target example.com --dedupe --json > results.json
```

### Step 8. See the safety fence work

Try a domain that is **not** in your scope file:

```sh
scopemap --scope scope.demo.json --target example.org
```

You will see:

```
error: target out of scope: "example.org" is not in the allowlist
```

Nothing was looked up. This is exactly what protects you from scanning the wrong client by accident: if the domain is not in the file, `scopemap` stops.

### Step 9. Clean up

When an engagement ends, delete the scope file and handle the results as sensitive client data (they list a client's systems). For this demo:

```sh
cd ..
rm -r scopemap-demo
```

On Windows PowerShell use `Remove-Item -Recurse scopemap-demo` instead of `rm -r`.

Next: [1. Installation](#1-installation) has the flags and other install options, [2. Designing a scope policy](#2-designing-a-scope-policy) explains how to write real scope files, and [6. Troubleshooting](#6-troubleshooting) covers common problems.

## 1. Installation

New to the command line? Follow the [step-by-step quick start](#quick-start-your-first-scan-step-by-step) first. This section is the short reference.

Requires **Go 1.22+**. `scopemap` has **zero third-party dependencies** (standard library only).

```sh
go install github.com/wkitcheah/scopemap/cmd/scopemap@v0.3.2
```

`v0.3.2` has all four sources described in this guide (`crt.sh`, `certspotter`, `doh`, `rdap`), the `--timeout` flag and the `--dedupe` option. Earlier releases have less: `v0.3.1` lacks `--dedupe`, `v0.3.0` also lacks `--timeout` (its overall limit is fixed at 2 minutes), `v0.2.0` lacks `certspotter`, and `v0.1.0` has only `crt.sh` and `doh` and no IP-target support.

The binary lands in `$(go env GOPATH)/bin` (or `$GOBIN`).

Or build from a checkout:

```sh
git clone https://github.com/wkitcheah/scopemap.git
cd scopemap
go build -o scopemap ./cmd/scopemap
```

Usage:

```
scopemap --scope <policy.json> --target <domain> [--json] [--dedupe] [--timeout 5m]
```

| Flag | Meaning |
|------|---------|
| `--scope` | Scope policy file (required). |
| `--target` | Domain (or IP address) to map (required). |
| `--json` | Print JSON instead of a table. |
| `--dedupe` | Merge records for the same name and type from different sources into one row (see [section 3](#merging-sources-with---dedupe)). Off by default. |
| `--timeout` | Overall time limit for the whole run (default `5m`, maximum `30m`), for example `90s` or `10m`. Each upstream request still has its own 10-second limit. A value of `0`, a negative value or one above `30m` is a usage error (exit `2`). |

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
| Two domains of one organization | `example.com`, `*.example.com`, `example.org`, `*.example.org` | |
| A test network | `203.0.113.0/24` | |
| A network minus its upper half | `203.0.113.0/24` | `203.0.113.128/25` |

> **IP targets and netblocks.** With an IP `--target`, only `rdap` runs (`crt.sh`, `certspotter` and `doh` are skipped). It reports a registered netblock only if an allowlisted range **fully contains** it and **no denylisted range overlaps** it at all. A registry allocation larger than your allowlisted range, or one that overlaps a denied range, is dropped. For example, with `scope.example.json` the registered `203.0.113.0/24` is dropped because it overlaps the denied `203.0.113.128/25`; with an allowlist of just `203.0.113.0/24` it is reported.

### One policy file per engagement

Write one policy file per engagement or client, and allow only that client's domains in it. Do not collect every client in one shared file: `scopemap` accepts any target the file allows, so a later run could include a client you did not mean to scan, and one file would also leak the other names if you shared it.

- **Name files after the engagement,** with a `scope.` prefix, for example `scope.acme-2026q4.json`, so they are easy to spot and to ignore in git.
- **List each domain twice:** `example.com` for the apex and `*.example.com` for its subdomains. Add a `denylist` for anything out of bounds, such as a vendor-run subdomain.
- **Keep these files out of version control.** They name real targets. Store them outside any repository, or in a clone use the `scope.*.json` pattern (already git-ignored there; only `scope.example.json` is tracked).
- **For a one-off scan,** create the file, run `scopemap` once per target with `--scope <file>`, then delete it or archive it with the results. A target that is not in the file is refused with exit `2` before anything is queried, so a file you have retired can no longer be used by accident.
- **Check the file before every run.** The policy decides what `scopemap` may query and report; it cannot tell whether you are authorized to assess those domains. That is your decision, and you should have it in writing (for example, a request or scope statement from the asset owner).

```sh
scopemap --scope scope.acme-2026q4.json --target acme.example --json --dedupe > acme-2026q4.json
```

## 3. Running scans and reading output

```sh
scopemap --scope scope.json --target example.com
```

```
ASSET             TYPE        SOURCE       FIRST SEEN  LAST SEEN
api.example.com   host        certspotter  2025-03-05  2025-03-05
api.example.com   host        crt.sh       2022-01-05  2025-11-02
example.com       domain      rdap         1995-08-14  2026-01-16
example.com       host        crt.sh       2023-03-01  2026-08-25
example.com       host        doh          2026-12-11  2026-12-11
mail.example.com  host        doh          2026-12-11  2026-12-11
ns1.example.com   nameserver  rdap         1995-08-14  2026-01-16
shop.example.com  host        certspotter  2025-06-01  2025-06-01
www.example.com   host        certspotter  2025-01-10  2025-06-01
www.example.com   host        crt.sh       2023-03-01  2024-06-15
```

(Illustrative values.) Rows are sorted by name, then type, then source.

| Column | Meaning |
|--------|---------|
| `ASSET` | The observed hostname (lowercase, no wildcard prefix, can be the apex), or the CIDR of a netblock. |
| `TYPE` | `host`: a plain hostname from `crt.sh`, `certspotter` or `doh`. `domain`: the registered domain (`rdap`). `nameserver`: a nameserver listed in the domain's registration (`rdap`). `netblock`: an IP allocation (`rdap`, IP targets). |
| `SOURCE` | Which passive source saw it. `crt.sh`: a name in a publicly logged certificate (including expired ones). `certspotter`: a name in an unexpired public certificate issuance, from SSLMate's Cert Spotter. `doh`: a name in the target's `NS`, `MX`, `CNAME` or SPF `TXT` records (or the target itself). `rdap`: the registry's record for the domain or IP. |
| `FIRST SEEN` / `LAST SEEN` | `crt.sh`: earliest and latest certificate-log timestamps for that name. `certspotter`: the earliest and latest issuance (`not_before`) dates of the certificates naming it; expiry dates are not reported. `doh`: the time of the query (DNS has no history), so both dates are equal. `rdap`: the registry's `registration` and `last changed` dates (a missing date falls back to the other, then to the query time). A missing date prints as `-`. |

By default a name seen by several sources appears once per source and type; use `--dedupe` ([below](#merging-sources-with---dedupe)) to merge them, or see [section 5](#5-automation-and-inventory-diffing) for deduplicating with `jq`. A wildcard certificate (`*.example.com`) is reported as its base name (`example.com`); the individual hosts behind it are not visible.

### Merging sources with `--dedupe`

`--dedupe` merges rows that describe the same asset (same `ASSET` and `TYPE`) into one:

```sh
scopemap --scope scope.json --target example.com --dedupe
```

```
ASSET            TYPE    SOURCE                  FIRST SEEN  LAST SEEN
api.example.com  host    certspotter,crt.sh      2022-01-05  2025-11-02
example.com      domain  rdap                    1995-08-14  2026-01-16
example.com      host    certspotter,crt.sh,doh  2023-03-01  2026-12-11
www.example.com  host    certspotter,crt.sh      2023-03-01  2025-06-01
```

(Illustrative values.) In a merged row:

- `SOURCE` (`source` in JSON) is the sorted, comma-separated list of every source that saw it, so you can still tell that a name came from only one source.
- `FIRST SEEN` is the earliest and `LAST SEEN` the latest date across those sources. Remember that the sources mean different things by these dates (for example `doh` dates are the query time), so treat a merged range as "somewhere in this window", not as an exact history.
- Optional fields (`asn`, `status`, `handle`, `registrar`, `cidr`) are combined.

Because `source` can now hold several names, an exact filter such as `.source == "doh"` no longer matches merged rows. Use `.source | split(",") | index("doh")` to test for one source. Without `--dedupe` nothing changes: one row per source, and every recipe in this guide works as written.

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
| `domain` | The validated target (domain or IP) the asset was found under. |
| `subdomain` | The observed hostname. Omitted for netblocks. |
| `source` | `crt.sh`, `certspotter`, `doh` or `rdap`. |
| `first_seen`, `last_seen` | RFC 3339 timestamps in UTC. |

`rdap` results add optional fields that are omitted when empty, so hostname records from `crt.sh`, `certspotter` and `doh` keep exactly the five fields above:

| Optional field | Meaning |
|----------------|---------|
| `type` | `domain`, `nameserver` or `netblock` (absent means a plain host). |
| `cidr` | The netblock prefix, e.g. `203.0.113.0/24`. |
| `asn` | Origin AS numbers, when the registry provides them (an array of numbers). |
| `handle` | The registry object handle. |
| `registrar` | The registrar's organization name. Registrant and other contact details are never read. |
| `status` | Registry status values, e.g. `client transfer prohibited`. |

An IP target looks like this:

```sh
scopemap --scope scope.json --target 203.0.113.5
```

```
ASSET           TYPE      SOURCE  FIRST SEEN  LAST SEEN
203.0.113.0/24  netblock  rdap    2010-05-01  2024-03-04
```

with `crt.sh`, `certspotter` and `doh` skipped on stderr (for example `note: collector crt.sh skipped: ctlogs: IP targets are not supported by CT log search: unsupported target type`). That is not a failure and does not change the exit code. Its JSON is:

```json
[
  {
    "domain": "203.0.113.5",
    "source": "rdap",
    "first_seen": "2010-05-01T00:00:00Z",
    "last_seen": "2024-03-04T05:06:07Z",
    "type": "netblock",
    "cidr": "203.0.113.0/24",
    "asn": [64496],
    "handle": "NET-203-0-113-0-1",
    "status": ["active"]
  }
]
```

No results is `[]` (JSON) or just the header row (table). A run takes seconds to tens of seconds because requests are deliberately rate-limited (about 5 s between `crt.sh` requests, 3 s between Cert Spotter requests, 2 s between RDAP requests, 1 s between DoH requests) and the whole run is capped at 5 minutes by default (change it with `--timeout`). If the cap is reached, collectors that had not finished report a warning, the exit code is `1`, and whatever was found is still printed.

### Optional: Cert Spotter API token

`certspotter` works with no account. Unauthenticated queries are limited per hour (SSLMate does not publish the number), and each run makes at most 3 requests (the last one confirms there are no more pages). If you have a Cert Spotter API key, export it to raise the limits:

```sh
export SCOPEMAP_CERTSPOTTER_TOKEN='your-api-key'     # or CERTSPOTTER_API_TOKEN
```

The first of the two variables that is set wins. The token is sent only as `Authorization: Bearer ...` to `api.certspotter.com`; it is never printed, logged, or included in warnings. A token containing spaces or control characters is rejected, and that collector then fails (exit `1`) with a message naming the variable, not its value.

## 4. Exit codes and partial failures

| Code | Meaning |
|------|---------|
| `0` | Clean run (including a run that finds nothing), or `-h`. |
| `1` | At least one collector failed. Results from collectors that worked (and any partial results) are **still printed**; the failure is a `warning:` on stderr. A collector that merely does not support the target (a `note: ... skipped` on stderr) is not a failure. |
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

Sorted, unique subdomains from a JSON run. Netblocks have no `subdomain`, so `// empty` skips them (a bare `.[].subdomain` would print `null`):

```sh
scopemap --scope scope.json --target example.com --json > out.json
jq -r '.[].subdomain // empty' out.json | sort -u > current.txt
```

For an IP target, list netblocks (and their origin ASNs) instead:

```sh
jq -r '.[] | select(.type == "netblock") | "\(.cidr) \(.asn // [] | join(","))"' out.json
```

Diff against a saved baseline:

```sh
comm -13 baseline.txt current.txt    # new names (in current, not in baseline)
comm -23 baseline.txt current.txt    # names no longer seen
```

Filter by source:

```sh
jq -r '.[] | select(.source == "doh") | .subdomain' out.json | sort -u       # DoH only
jq -r '.[] | select(.type == "nameserver") | .subdomain' out.json | sort -u  # registered nameservers
jq -r '.[] | select(.type == "domain") | .registrar' out.json                # registrar
jq -r '.[] | select(.source == "crt.sh" and .last_seen >= "2024-01-01") | .subdomain' out.json | sort -u

# names DoH saw that CT logs did not
comm -13 <(jq -r '.[] | select(.source == "crt.sh") | .subdomain' out.json | sort -u) \
         <(jq -r '.[] | select(.source == "doh")    | .subdomain' out.json | sort -u)
```

Count per source:

```sh
jq -r 'group_by(.source)[] | "\(.[0].source) \(length)"' out.json
```

Only a clean run may replace the baseline (the `<(...)` process substitution in the recipes above needs bash or zsh):

```sh
scopemap --scope scope.json --target example.com --json > out.json 2> err.log; rc=$?
if [ "$rc" -eq 0 ]; then
  jq -r '.[].subdomain // empty' out.json | sort -u > baseline.txt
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

**`warning: collector crt.sh failed: ctlogs: upstream status 502` (or `429`), exit `1`.** `crt.sh` is a shared public service that is often overloaded or rate-limiting. `scopemap` already retries up to 3 times with exponential backoff (1 s, 2 s, 4 s, longer if the server sends `Retry-After`, capped at 30 s) and gives up after a 10-second request timeout. The `doh` results are still printed. Wait a few minutes and run again; do not loop on it. `certspotter` fails the same way: `warning: collector certspotter failed: certspotter: page 1: upstream status 429` means the hourly quota is used up (wait, or set a token as above). If a domain has more issuances than three pages hold you get `certspotter: results truncated after 3 pages (more issuances may exist; query limit protection)`: the names found so far are printed and the exit code is `1`; use `crt.sh` for the full history or a token for higher limits. A `doh` failure looks like `warning: collector doh failed: doh NS: upstream status 429` (one line per failed record type) and an `rdap` failure like `warning: collector rdap failed: rdap: https://rdap.org: upstream status 503`. A refused or invalid RDAP redirect appears as `redirect refused: ...`; `rdap` follows its bootstrap service's redirects only to public https hosts that are not in scope (at most 3 hops) and never retries a refused one. RDAP answering `404` means "no record" and is not an error. While `crt.sh` is down, `certspotter` is your fallback: it is a separate service, so its results (unexpired certificates, the most useful ones for current inventory) still arrive, and you can compare the two in the output. Only expired-certificate history is missing until `crt.sh` recovers, and the exit code stays `1` so automation knows the run was incomplete.

**A host I know exists is missing.** Results are limited to what public records show, and by your policy:

- `certspotter` lists only **unexpired** issuances and is capped at three pages, so it will miss names whose certificates have expired (`crt.sh` keeps those).
- `crt.sh` only lists names in **publicly trusted certificates that were logged to Certificate Transparency**. Hosts on internal or private CAs, self-signed certificates, or with no TLS certificate at all (for example an HTTP-only or mail-only host) never appear. Hosts behind a wildcard certificate show only as the wildcard's base name.
- `doh` only reads the target's own `NS`, `MX`, `CNAME` and SPF `TXT` records; it does not enumerate subdomains.
- `rdap` only knows **registered domains** and IP allocations, so a subdomain target such as `www.example.com` usually yields nothing from it, and nameservers on a third-party DNS provider are dropped by the policy.
- Names outside the allowlist, in the denylist, or on third-party domains (such as a mail provider's MX host) are **dropped by design**. Internal hostnames in the denylist stay hidden even when a public record mentions them.
- Names that are not plain hostnames (for example containing `_`) are dropped.

**Zero results with exit `0`.** The domain may be new or have no logged certificates; the policy may filter everything out; or DNS answered `NXDOMAIN` and the registry had no record (both treated as "no records", not errors). For an IP target, remember a netblock larger than your allowlisted range is dropped. Check the policy first.

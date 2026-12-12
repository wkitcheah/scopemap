# CLAUDE.md — scopemap

`scopemap` (`github.com/wkitcheah/scopemap`) is a **passive-only** external attack surface discovery CLI in Go.
The rules below are non-negotiable. Do not weaken them, work around them, or add features that contradict them.

## 1. Strict passive-only constraint
- scopemap is a passive public-record aggregator. NEVER write active network probing, port scanning, banner grabbing, or any direct HTTP/TCP/UDP connection to discovered target domains or IP addresses (no `net.Dial`, `net.Lookup*`, `http.Get` against targets, etc.).
- All discovery goes through passive third-party public records: Certificate Transparency search APIs (starting with `crt.sh`) plus an extensible passive collector interface (public DNS datasets / RDAP).
- The only hosts the program may contact are the fixed upstream OSINT API endpoints of each collector (the DoH, RDAP and Cert Spotter base URLs are operator-configured, https-only, never derived from discovered data).
- Redirects are never followed, with ONE narrow exception: the RDAP collector follows its bootstrap service's redirects to the authoritative registry/RIR, opted in via `Client.AllowRedirects` with: https on port 443 only, at most 3 hops, public-looking DNS hostnames only (no IP literals, single-label/internal TLDs), and never an in-scope host or the target itself. `ctlogs` and `doh` must keep redirects blocked.
- Never print, log, or put API tokens/secrets in errors, warnings, or output. Credentials come only from the environment, are sent only to the collector's own https API, and are never forwarded on redirects.
- Every upstream call must have: a timeout <= 10s, the header `User-Agent: scopemap/<version> (+https://github.com/wkitcheah/scopemap)` (`<version>` is read from the build info, `dev` when unavailable; never hard-code it), per-provider rate limiting, and exponential backoff on retries (honour `Retry-After`).

## 2. Compile-time scope guardrail (`internal/scope`)
- `scope.ValidatedTarget` has unexported fields; it cannot be constructed outside `internal/scope`.
- The only constructor is `scope.NewValidatedTarget(raw string, policy Policy) (ValidatedTarget, error)`. It must:
  1. Fail closed if the policy is missing, empty, or malformed.
  2. Canonicalize input (trim, lowercase, strip scheme/path/port/userinfo/trailing dot, safe punycode/IDN handling).
  3. Enforce an explicit allowlist (exact domains, `*.domain.tld` suffix rules, CIDR blocks via `net/netip`) AND an explicit denylist. Denylist always wins.
- Every collector in `internal/collectors/` accepts ONLY `scope.ValidatedTarget`, never a raw `string`.
- Discovered assets that fall outside the policy must be dropped, not reported.

## 3. Layout and dependencies
- Prefer the standard library; keep third-party dependencies at zero unless clearly justified.
- `cmd/scopemap/` CLI (`--scope`, `--target`, `--json`); `internal/scope/`; `internal/collectors/` (+ `ctlogs/`, `certspotter/`, `doh/`, `rdap/`); `internal/model/`; `testdata/`; `scope.example.json`; `README.md`.

## 4. Testing rules
- `go test ./...` must run fully offline using `testdata/` fixtures. No live network calls in tests (use `httptest` servers or injected `http.RoundTripper`s).
- `internal/scope/scope_test.go` is table-driven and must cover bypass attempts: trailing dots, uppercase, URLs with paths, `evil-allowed.com` suffix tricks, wildcard edge cases, denylist overrides, empty/missing/malformed policies.
- Before finishing any change run `gofmt -l .`, `go vet ./...`, `go test ./...`, `go build ./cmd/scopemap`.

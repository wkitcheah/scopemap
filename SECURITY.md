# Security Policy

## Security posture

`scopemap` is a **passive public-record aggregator**. Its safety rests on a few invariants. Breaking any of them is treated as a security vulnerability, not a feature request.

### 1. Passive-only
- Discovery uses only third-party public records: Certificate Transparency search (`crt.sh` and SSLMate's Cert Spotter API), a public DNS-over-HTTPS JSON resolver, and public RDAP records.
- `scopemap` performs **no active scanning, port probing, banner grabbing, or direct connections** to target hosts or to any hostname or IP found in collected data. The only hosts it contacts are the fixed upstream provider endpoints (the DoH endpoint is operator-configured, https-only, and never derived from data).
- Upstream calls use a hard timeout of at most 10s, an explicit `User-Agent`, per-provider rate limiting, exponential backoff, and bounded response reads. Redirects are blocked, except that the RDAP collector follows its bootstrap service's redirects to the authoritative registry (https:443 only, at most 3 hops, public hostnames only, never an in-scope host or the target).
- Secrets: the optional Cert Spotter token (`SCOPEMAP_CERTSPOTTER_TOKEN` / `CERTSPOTTER_API_TOKEN`) is read only from the environment, sent only as `Authorization: Bearer` to the configured https API, never forwarded on redirects (redirects are blocked for that collector), and never written to output, warnings or errors. A malformed token makes that collector fail closed without echoing it. Unauthenticated use is the default.
- Caveat: redirect validation is hostname-level. scopemap never resolves DNS itself, so it cannot detect a public-looking RDAP redirect host that resolves to a private address. Redirect responses are only parsed as strictly typed JSON, never reflected or followed further.
- Caveat: a public DoH resolver recurses on your behalf and may query the target's authoritative nameservers. That traffic comes from the resolver operator, not from `scopemap`. Use only the `crt.sh` collector if that is unacceptable.

### 2. Fail-closed scope enforcement
- `scope.ValidatedTarget` has unexported fields, so code outside `internal/scope` cannot construct one. Every collector accepts only that type, never a raw string. (The compiler enforces *construction*; the policy check itself runs at runtime inside `scope.NewValidatedTarget`.)
- A missing, empty, malformed or allowlist-less policy is an error. Targets are canonicalized, then must match the allowlist and must not match the denylist. **The denylist always wins.**
- Collectors re-filter everything they discover through the same policy and drop out-of-scope, denylisted or malformed names.

### 3. Automated guards
- `internal/scope` has table-driven tests for canonicalization and bypass attempts.
- `internal/collectors/passive_test.go` is a **source-text tripwire**: it fails the build if non-test code mentions raw-socket or DNS-resolution APIs (`net.Dial`, `net.Lookup*`, `net.Resolver`, `net.Listen`, `DialContext`, ...). It is a simple substring check, not an AST analysis and not a proof of passivity; it will not catch every way to open a connection, so code review remains the main defense.
- All tests run offline against `testdata/` fixtures and local `httptest` servers.

## Reporting a vulnerability

Please report privately **before** any public disclosure. In scope:
- a **scope bypass**: any input (target, policy entry, or upstream data) that gets a collector to run on, or emit, something outside the policy or past the denylist;
- a **passive-boundary violation**: any code path that causes `scopemap` itself to contact a target, discovered host, or unlisted endpoint;
- a way to construct a `ValidatedTarget` without the policy check.

**How:** use GitHub private vulnerability reporting: <https://github.com/wkitcheah/scopemap/security/advisories/new> (repository **Security** tab, **Report a vulnerability**). Do not open a public issue or pull request containing exploit details. Include the `scopemap` version or commit, the policy and input that trigger it, and the observed versus expected behaviour.

Maintainers will acknowledge reports on a best-effort basis, work on a fix in a private advisory, and credit reporters who want it. Only the latest commit on `main` is supported at this stage.

## Responsible use

`scopemap` is for authorized, defensive assessment of assets you own or have explicit permission to assess. Passive does not mean harmless: results are sensitive.

# Contributing to scopemap

Thanks for helping. The rules below mirror [`CLAUDE.md`](CLAUDE.md) and are non-negotiable; they protect the project's passive-only, scope-guarded design.

## Will be rejected
A pull request will be rejected if it:
- adds **active network behaviour**: `net.Dial`, `net.Listen`, `net.Lookup*`, `net.Resolver`, raw sockets, or any HTTP/TCP/UDP connection to a target or to a host or IP found in collected data. Collectors may only call their fixed, public upstream API;
- **bypasses `scope.ValidatedTarget`**: a collector must accept only `scope.ValidatedTarget` (never a raw `string`), and nothing outside `internal/scope` may build one;
- **weakens scope enforcement**: canonicalization, fail-closed policy loading, or denylist-over-allowlist precedence;
- skips the shared safeguards: timeout of at most 10s, the explicit `User-Agent`, per-provider rate limiting, backoff, bounded reads, and no redirect following;
- **adds an external dependency** without strong written justification (the project is standard-library only);
- lets out-of-scope or denylisted names reach output (collectors must re-filter with the policy, e.g. `collectors.NormalizeHost`).

## Tests
- Tests must run **fully offline**: use fixtures in `testdata/` and local `httptest` servers or injected `http.RoundTripper`s. **No live external network calls in tests.**
- Add table-driven tests for new behaviour, especially bypass and malformed-input cases.
- Before opening a PR, run all of these and make sure they are clean:

```sh
gofmt -l .
go vet ./...
go test -race ./...
go build ./cmd/scopemap
```

`internal/collectors/passive_test.go` must keep passing; do not edit it to make a change fit.

## Adding a collector
Implement `collectors.Collector`, take only a `scope.ValidatedTarget` plus the `scope.Policy`, reuse `collectors.Client`, run every observed hostname through `collectors.NormalizeHost`, ship offline fixtures, and document it in the README.

## Security issues
Do not file scope bypasses or passive-boundary violations as public issues; see [`SECURITY.md`](SECURITY.md).

## License
By contributing you agree your work is licensed under the [Apache License 2.0](LICENSE).

# drivers-dynamo-rs

Rust port of tbls `drivers/dynamo` (`dynamo.go`) together with the client set-up of
`datasource/aws.go` (`config.LoadDefaultConfig(ctx, config.WithRegion(region))`,
`cfg.BaseEndpoint = AWS_ENDPOINT_URL`, `dynamodb.NewFromConfig`) and the parts of
aws-sdk-go-v2 that set-up runs: reads every table of a DynamoDB endpoint into a
`schema_rs::Schema` exactly as the Go driver does (`ListTables` pages, then `DescribeTable`
per name), against DynamoDB Local or production DynamoDB over HTTPS, with Go's credential
chain, endpoint rules, retries and error texts.

```rust
// Analysis::Dynamodb { region, schema_name, env } from datasource-rs
let s = drivers_dynamo_rs::analyze_dynamodb(&region, &schema_name, &env)?;
```

## Public API

- `analyze_dynamodb(region, schema_name, env) -> Result<Schema>`: what
  `datasource.AnalyzeDynamodb` does after its URL handling (in datasource-rs); `env` is the
  `aws_*` DSN parameters Go `os.Setenv`s, applied over the process environment.
- `analyze_dynamodb_with(region, schema_name, &Env, Runtime)`: the same with an explicit
  environment and runtime (`Runtime::system()`, or `Runtime::fixed(unix_secs, sleep)` for
  the deterministic clock / random source the differential tests use).
- `Dynamodb::new(region, &Env)`, `Dynamodb::with_runtime(region, &Env, Runtime)`,
  `Dynamodb::with_config(&ClientCfg, Runtime)`, `Dynamodb::analyze(&self, &mut Schema)` (Go
  `Analyze`), `Dynamodb::info()` / `info()` (Go `Info`).
- `awscfg::load_default_config(region, &Env, &Runtime) -> Result<ClientCfg>`
  (`config.LoadDefaultConfig`), `credchain`, `creds`, `client`, `endpoints`, `retry`,
  `sigv4`, `ini`: the SDK pieces, public for tests and reuse.
- `format_key_schema`, `format_projection` (Go's helpers).
- Re-exports `schema_rs::{Error, Result}`: `Error::Go(msg)` is exactly Go's `err.Error()`
  (`operation error DynamoDB: ListTables, exceeded maximum number of attempts, 4, https
  response error StatusCode: 500, RequestID: ..., api error ...` included),
  `Error::Unsupported(..)` only carries a Go crash recorded with `godiag` (the front door
  prints Go's `panic:` line and exits 2, D7); nothing falls back to the Go original.

## What is ported (module map)

The SDK modules below live in `crates/awscore` (extracted 2026-12-10, shared with
`drivers-mongodb-rs`) and are re-exported here under their old paths
(`drivers_dynamo_rs::awscfg`, ...); `src/dynamo.rs` is the driver itself.

- `awscfg`: `config.LoadDefaultConfig`: `NewEnvConfig` (every variable it reads, with Go's
  parse errors), shared config / credentials files (port of the SDK's INI parser, profile
  renaming, section merging, `source_profile` chains and cycle errors, `sso-session`,
  `services` sections), region, `endpoint_url` / `AWS_ENDPOINT_URL[_DYNAMODB]` /
  `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS`, retry mode / max attempts, defaults mode (`auto`
  asks IMDS for the region like Go), app id, account id endpoint mode, auth scheme
  preference, custom CA bundle (`AWS_CA_BUNDLE` / `ca_bundle`), tbls' `AWS_ENDPOINT_URL`.
- `credchain` + `creds`: `resolveCredentialChain`: environment, shared static credentials,
  `role_arn` + `source_profile` / `credential_source` (AssumeRole through STS, chained),
  web identity (env and profile), SSO (legacy and `sso-session`, token cache, OIDC
  `CreateToken` refresh with the cache rewrite), login sessions (cached token, not refresh),
  container credentials (`AWS_CONTAINER_CREDENTIALS_FULL_URI` / `_RELATIVE_URI`, token and
  token file, host checks), IMDSv2 (token, v1 fallback, roles, expiry extension), and
  `aws.CredentialsCache` (expiry window, jitter).
- `endpoints`: the partition table and the BDD rule sets of DynamoDB (FIPS, dual-stack,
  account id endpoints, China, GovCloud, custom endpoints), STS, SSO and SSO OIDC.
- `client`, `retry`, `goerr`: the smithy middleware stack: invocation id, User-Agent
  (ADR-019: without aws-sdk-go-v2's `os/`, `lang/`, `md/`, `exec-env/` and `m/` feature-id
  tokens; table in `crates/awscore/README.md`), Standard / adaptive retryer (backoff, retry quota, throttling,
  `X-Amz-Retry-After`, max attempts), clock-skew correction, SigV4 (`sigv4`), CRC32
  warnings, the error wrapper chain and its `Error()` text.
- `proto`, `sjson`, `schema` (+ `src/data/schemas.json`, dumped from the Go service
  packages), `xml`, `sts`, `sso`, `imds`, `endpointcreds`: awsJson1.0, restJson1 and
  awsQuery serialization / deserialization and error parsing as the generated Go code does.
- `http`: `awshttp.BuildableClient` on `crates/gohttp` (TLS 1.2 minimum, the CA bundle as
  the only roots, `HTTP(S)_PROXY` / `NO_PROXY` incl. CONNECT, defaults-mode timeouts).

## Formerly declined: what happens now (wave 11, 2026-12-13)

No path of this crate declines to Go. What used to:

- `credential_process` runs (ADR-020, `crates/awscore/src/process.rs`).
- Endpoint discovery enabled (`AWS_ENABLE_ENDPOINT_DISCOVERY=true` /
  `endpoint_discovery_enabled = true`) is implemented (T3, ADR-026): `DescribeEndpoints` with
  Go's request shape through the client's own pipeline, the reply's addresses cached for
  `CachePeriodInMinutes`, later requests routed to the first unexpired address whose host is in
  the region's partition (as Go's `DiscoverEndpoint` middleware), the regular endpoint kept when
  the discovery fails or returns nothing usable, a new discovery on the next cache miss. Go
  runs the discovery in a goroutine; awscore runs it synchronously right after the attempt that
  started it, which is the request sequence Go produces when the discovery finishes before the
  next request. `tests/aws.rs`: 10 `endpoint_discovery_*` cases compared byte for byte.
- A `DescribeTable` reply without `Table`, or with a missing field Go dereferences: Go's
  `panic:` line, exit 2 (D7; `dynamo::tests`).
- Login sessions: refreshing is awscore's; the offline fixture's placeholder key makes Go
  panic while signing the DPoP proof, which is recorded as Go's panic (D7,
  `tests/fixtures/aws/unsupported.txt` now lists only Go panics).
- The compiled-in models (`awscore::schema`) always load; a broken model would be an
  ordinary error, never a fallback.
- Body read errors, redirects, XML/JSON/date texts, SSO cache fields, INI quoting, `HOME`
  without a passwd entry: awscore gives Go's texts or a meaningful error (P6, see its
  README).
- Not observable in outputs but different on the wire: gohttp offers ALPN `http/1.1` only,
  where Go's SDK transport (`ForceAttemptHTTP2`) also offers `h2`; a server that would pick
  HTTP/2 for Go talks HTTP/1.1 to the port (same requests and responses, other framing).

## Pure Rust

No AWS SDK crate (they default to `aws-lc-rs`). HTTP and TLS come from `crates/gohttp`
(rustls with the RustCrypto provider), SigV4 from RustCrypto `sha2` + `hmac`, CRC32 / SHA-1
/ SHA-256 from RustCrypto. `cargo tree -e normal,build` has no `*-sys`, `cc`, `cmake`,
`bindgen`, `ring`, `aws-lc`, `openssl`, `native-tls` or `links =` (only `libc`); the build
scripts in the graph are version / feature probes. Nothing launches an executable.

## Proof

- `tests/aws.rs` (offline, no Go, no network): 166 differential cases
  (`tests/fixtures/aws/cases`): each starts scripted HTTP / HTTPS (scratch CA) / CONNECT
  proxy servers (DynamoDB, STS, SSO, SSO OIDC, IMDS, container endpoints), writes the
  case's files, runs the port with a fixed clock and random source, and compares the
  error text, the `output/json` result, every request the servers received (method, path,
  headers incl. the SigV4 `Authorization`, body), the SDK warnings and written files byte
  for byte with what the Go probe produced against the same servers
  (`tests/fixtures/aws/expected`). Result (2026-12-13, T3): 165 identical (all compared byte
  for byte, the 10 endpoint-discovery cases included), 1 Go panic recorded
  (`login_session_expired`), 0 declined, 0 different (incl. IMDS endpoints slower than
  the 500 ms `ResponseHeaderTimeout`: token, role list, credentials). `TBLS_DDB_CASE=<name>`
  runs one case.
- `tests/analyze.rs` (live, `TBLS_LIVE_DB=1`, the compose DynamoDB Local on
  `localhost:18000` with the compose tables loaded): 17 DSNs over 4 cases, 17 identical
  to Go (`output/json` indented and inline, error texts with request ids normalized).
- Front door (`tests/frontdoor/run.py`, see its README): Go `./tbls` vs
  `rust/app/target/debug/tbls` for all 157 offline cases (HTTPS endpoints trusted through
  `AWS_CA_BUNDLE` / `ca_bundle`, CONNECT proxies through `HTTPS_PROXY`, `AWS_ENDPOINT_URL`,
  STS / SSO / OIDC / IMDS / container credentials, retries, throttling, clock skew) over the
  command matrix of `rust/scripts/frontdoor_matrix.py` (doc with ER images, out
  json/yaml/md/dot/plantuml/mermaid/config/xlsx, lint, diff, ls; png, coverage and config
  variants for 9 cases), fresh servers per command, on the real clock: stdout, stderr (SDK
  warnings), exit code, files, every request the servers received and the SSO token cache
  compared after normalizing SigV4 dates / signatures, invocation ids, session names and
  time stamps. Result (2026-12-10): 2,167 steps: 2,114 identical, 53 declined, 0 different.
  Declines (2026-12-10; `credential_process` is no longer one since 2026-12-11): `credential_process`, endpoint discovery and the two login-session cases (on
  the real clock the fixture's session has expired, so both need the unported DPoP refresh),
  12 each; `lint -c` with `unrelatedTable` over two or more tables (Go's random map order), 5.
- Unit tests: SigV4 against Go, INI, endpoint rules, retry, JSON / XML deserializers.
- Production endpoints are proven only against local fakes serving the documented
  responses: requires live-account verification.

    cd rust/drivers-dynamo-rs && cargo test            # offline
    cd rust/drivers-dynamo-rs && TBLS_LIVE_DB=1 cargo test --test analyze

See `tests/fixtures/README.md` for regenerating the expected outputs.

## Wave 9 (2026-12-11)

A nil string member Go dereferences is a recorded crash (ADR-024). With `crates/awscore`: a
lone-quote INI value records `panic: runtime error: slice bounds out of range [1:0]`, and
several bad SSO cache fields report the first in document order (ADR-026; Go gave 4 different
answers in 30 runs, the port's among them). Harnesses normalize only the DynamoDB request id
inside error texts (D9).

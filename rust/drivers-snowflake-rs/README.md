# drivers-snowflake-rs

Rust port of tbls `drivers/snowflake` (`snowflake.go`) together with the parts of
gosnowflake v2.4.0 (tbls' `go.mod`, release build tag `minicore_disabled`) and Go's
`database/sql` that tbls goes through: it reads a Snowflake schema into a
`schema_rs::Schema` exactly as the Go original does (tables of `information_schema.tables`
with `GET_DDL` for tables and views, columns of `information_schema.columns`,
`CURRENT_VERSION()` as `driver.database_version`), and talks to Snowflake the way
gosnowflake does: same requests (paths, query parameters, headers, JSON bodies), same
errors, same stderr log lines.

Pure Rust (ADR-011): HTTP/HTTPS through `crates/gohttp` (rustls + RustCrypto, Go's
`net/http` and `crypto/x509` texts), TCP through `crates/gonet`, RS256 with RustCrypto `rsa`,
gzip with `miniz_oxide`, an own minimal Arrow IPC reader, no `unsafe`.

```rust
// datasource.Analyze for snowflake:// and sf:// URLs (dburl.Open + Ping, New, Analyze,
// deferred db.Close):
let t = match datasource_rs::analyze(&datasource_rs::Dsn::new(url))? {
    datasource_rs::Analysis::Sql(t) if t.kind == datasource_rs::DriverKind::Snowflake => t,
    _ => unreachable!(),
};
let mut s = schema_rs::Schema::new();
s.name.clone_from(&t.schema_name);
drivers_snowflake_rs::Snowflake::open_target(&t)?.analyze(&mut s)?;   // or analyze_target(&t)
```

In `cmd-rs/src/source.rs` the glue is one arm next to the other drivers:
`DriverKind::Snowflake => Snowflake::open(&t.driver_dsn, Options { skip_telemetry: true, platforms: Some(vec!["disabled".into()]), ..Default::default() })?.analyze(&mut s)?`
(ADR-019: no client telemetry, and no platform detection: the login says
`"PLATFORM":["disabled"]` as Go with `SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true`, without the
metadata probes and the signed STS call whose only use is that list).

## Public API

- `Snowflake::open_target(&SqlTarget)` / `Snowflake::open(driver_dsn, Options)`:
  `sql.Open("snowflake", dsn)` (gosnowflake `ParseDSN`) + `db.Ping()`; on a ping error the
  pool is closed (the session is deleted, as Go's deferred `db.Close()` does) and the error
  returned. `Snowflake::analyze(self, &mut Schema)`: Go `Analyze`, then `db.Close()`.
  `analyze_target(&SqlTarget) -> Result<Schema>` does all of it.
- `Options { transport, platforms, logger, skip_telemetry }` (all `Default`): `transport: None` builds
  gosnowflake's transport per connection (`transport::GoHttp`); `platforms: None` runs
  gosnowflake's platform detection; `logger` writes gosnowflake's log lines to stderr
  (`log::Logger::capture()` collects them, for tests).
- Lower layers: `config::parse_dsn` (ParseDSN, `Config`), `db::Db` (`database/sql` pool),
  `conn::Conn` (session: login, `exec`, `query`, `close`), `rest::Rest` (retry loop, REST
  calls), `auth`, `jwt`, `arrow`, `transport::{Transport, GoHttp, PlainHttp}`.
- Errors are `schema_rs::Error`: `Go(text)` is exactly Go's `err.Error()`,
  `Unsupported(reason)` means this port does not reproduce what Go would do.

## Go behavior kept

- DSN: gosnowflake `ParseDSN` byte for byte (account / `host:port` forms, regions,
  `.global`, `us-west-2` stripping, every documented parameter, unknown parameters as
  session parameters, Go's error texts and its `err` quirks: `crlAllowCertificatesWithoutCrlURL`
  and `proxyPort` errors survive only when no later parameter resets them),
  `FillMissingConfigParameters`, `Config.Validate`. tbls' `genSnowflake` (in datasource-rs)
  produces the DSN.
- Pool: `database/sql` semantics: the tables query keeps its connection busy while tbls
  reads `GET_DDL` and columns, so a second session logs in (as in Go); idle connections are
  reused LIFO, at most two kept, closed in pool order at the end (two `DELETE` session
  requests). Sequence ids, request ids and GUIDs per request as gosnowflake.
- Login: the `login-request` body field for field (`CLIENT_ENVIRONMENT` with OS details from
  `/etc/os-release`, glibc version from the ELF version definitions, linking mode, OCSP and
  CRL modes, platform list), session parameters from the DSN, password / MFA passcode /
  OAuth token / PAT (also from `tokenFilePath` with its permission checks) / key-pair JWT
  (RS256; the same token bytes as golang-jwt for the same second).
- Queries: request JSON as Go's `json.Marshal` (HTML escaping), bindings, the HTAP query
  context cache (including gosnowflake's bug that never sends the context data, and
  `queryContext: null` clearing it), `X-Snowflake-Service`, session renewal on `390112`,
  `333333`/`333334` polling of `getResultUrl`, retries (5xx/408/429 and transport errors,
  `retryCount`/`retryReason`/`clientStartTime`, the request GUID quirk on later retries, Go's
  back-off algorithm), JSON and Arrow results, result chunks (SSE-C headers or
  `chunkHeaders`, gzip detection).
- Errors as Go prints them: `SnowflakeError` (`%06d (state): msg`), `failed to POST. HTTP: ..`,
  `timeout after 5m0s and 2 attempts. HTTP Status: 500. Hanging?`, Go 1.27's `encoding/json`
  type errors (`json: cannot unmarshal string into Go struct field execResponse.data.rowtype
  of type []query.ExecResponseRowType`), `database/sql` scan errors, `sql: no rows in result
  set`, `*url.Error` dial/TLS errors (through gohttp/gonet).
- stderr: gosnowflake logs at level `error` through `log/slog` with source locations and
  secret masking: the same lines (`time=… level=ERROR source=auth.go:338 msg="Authentication
  FAILED"`, `LOG_SESSION_ID=…`), timestamps in the local zone (TZif + POSIX TZ rules).
  `GITHUB_ACTIONS` silences them as in Go.
- Telemetry (library default only): `client_connection_identifier_shape` and
  `client_connection_parameters` after login, the process's first batch carrying the minicore
  lines, `client_sql_exception` on SQL errors flushed at close, `CLIENT_TELEMETRY_ENABLED`
  honored, failures only logged. The tbls front door sets `Options { skip_telemetry: true }`
  (ADR-019): no `/telemetry/send` request and none of its `telemetry.go` log lines, whatever
  the server enables; output, errors and all other requests are unchanged. It also passes
  `platforms: Some(["disabled"])` (ADR-019): no platform detection requests; the login's
  PLATFORM list is the only difference from Go (`tests/frontdoor/run.py` leaves it out of the
  comparison and fails if a front-door login carries anything else).
- Heartbeat: started when `CLIENT_SESSION_KEEP_ALIVE` is true (interval clamped to
  900–3600 s), stopped at close.
- OCSP: gosnowflake 2.4.0 does not check OCSP unless asked (`OCSP_MODE: INSECURE`); TLS
  verification is Go's (system roots, hostname), reproduced by gohttp — fail-closed on any
  certificate problem. Opting into OCSP (`ocspFailOpen=…`, or `SF_DISABLE_OCSP_CHECKS` set to
  a boolean, which *enables* fail-open OCSP) answers Unsupported for HTTPS.

## Unsupported (with the reason in the error)

- Authenticators: `externalbrowser` and `OAUTH_AUTHORIZATION_CODE` (they launch a web
  browser, an external program: needs the user's approval), native Okta (`authenticator=https://…`),
  `OAUTH_CLIENT_CREDENTIALS`, `WORKLOAD_IDENTITY`, `TOKENACCESSOR`, `USERNAME_PASSWORD_MFA`
  with the MFA token cache (`clientRequestMfaToken=true`, or macOS/Windows).
- OCSP (see above), CRL checks (`certRevocationCheckMode`), `proxyHost`… DSN proxy settings
  (the environment's `HTTPS_PROXY`/`NO_PROXY` are supported through gohttp), `tracing`,
  `connectionDiagnosticsEnabled`, easy logging (`clientConfigFile`, `SF_CLIENT_CONFIG_FILE`,
  `sf_client_config.json` next to the executable or in `$HOME`), SPCS
  (`SNOWFLAKE_RUNNING_INSIDE_SPCS`), `SNOWFLAKE_WIF_ALLOWED_HOST_SUFFIXES`, a missing
  `tmpDirPath`, negative or overflowing timeouts.
- Platform detection where Go's outcome needs aws-sdk-go-v2 (IMDS answering 200/5xx, IMDS
  endpoint settings, AWS credentials together with a region: a signed STS call). Environment
  detectors, Azure/GCE metadata probes and the "nothing detectable" AWS cases are reproduced.
  `SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true` turns detection off in both.
- `CLIENT_ENVIRONMENT` outside Linux (uname / Windows registry OS version).
- Results: columns other than `TEXT` (tbls only reads text), multi-statement and async
  results, Arrow dictionaries / compression / big-endian, a result chunk that fails to
  download (gosnowflake's concurrent retry bookkeeping), malformed JSON other than an empty
  or truncated body, a non-integer number in an integer field, a response body read error.
- A non-RSA PKCS#8 `privateKey` (gosnowflake panics), two DSN session parameters differing
  only in case (Go keeps one at random).

## Deviations that need the user's approval (telemetry only, never shown to the user)

- `client_sql_exception` telemetry carries a fixed `Stacktrace` text instead of a Go stack
  (library default only; the front door sends no telemetry).
- The login request and telemetry identify the client as the Go build does
  (`User-Agent: Go/2.4.0 (linux-amd64) gc/go1.27.3`, `GO_VERSION`, `CGO_ENABLED: true`,
  `CORE_LOAD_ERROR`), so Snowflake sees the same client; the alternative is to report the
  Rust port truthfully.

## Proof

- `tests/replay.rs`: 55 cases (`tests/fixtures/cases.json`) against a scripted Snowflake
  endpoint (`tests/common/mock.rs`, modeled on gosnowflake's wiremock fixtures; answers in
  JSON and in Arrow IPC streams encoded by arrow-go). The Go probe (tbls'
  `datasource.Analyze` + `output/json`) ran each case against the same endpoint
  (`tests/fixtures/expected/`); the port must give the same outputs (both JSON forms) or error
  text, the same stderr lines and the same requests (method, target, headers in wire order,
  body), modulo UUIDs, clock times, the executable path and the JWT's times. Run twice: with
  gohttp (default) and with `PlainHttp`. Result: 54 identical, 1 Unsupported (native Okta),
  0 different, for each transport.
- `tests/dsn.rs`: gosnowflake `ParseDSN` over 2,813 DSNs: 0 different.
- `tests/jwt.rs`: the port's JWT verifies with the fixture key and equals Go's token byte for
  byte for the same second.
- One-off (scripts in `tests/fixtures/generator/`): `sample/snowflake/*.md` (9 files) are
  reproduced byte for byte by Go `tbls doc` against the TPCH_SF1 scenario and by the Rust
  front door (`doc` from the Rust analysis); an HTTPS run (TLS relay with a test CA) gives
  identical output from Go and Rust, and the same `x509: certificate signed by unknown
  authority` error without the CA; with platform detection on in this sandbox (AWS
  credentials without a region, IMDS answering 403) Go and Rust send the same login body.
- Front door (`tests/frontdoor/run.py`, needs `cargo build --example mock` and
  `rust/scripts/tlsfront.go.txt` built): Go `./tbls` vs `rust/app/target/debug/tbls` for all
  55 cases of `cases.json` plus HTTPS through a CONNECT proxy and a TLS terminator (trusted
  test CA; untrusted CA) and a run with platform detection on, over the command matrix of
  `rust/scripts/frontdoor_matrix.py` (doc with ER images, out json/yaml/md/dot/plantuml/
  mermaid/config/xlsx, lint, diff, ls; png, coverage and config variants for the TPC-H, edge
  and HTTPS cases); a fresh mock per command; stdout, stderr (time stamps normalized),
  exit code, files and every request (normalized as `tests/replay.rs`) compared. Result
  (2026-12-10): 58 cases, 824 steps: 777 identical, 47 declined, 0 different. Declines:
  native Okta (`err_dsn_15`, 12); `lint -c` with `unrelatedTable` hitting two or more tables
  (Go prints them in random map order, 23); `edge_json`/`edge_arrow`: `doc` (graphviz-pure
  rejects the quoted table names in the ER diagram: `syntax error in line 1 near 'Quoted'`)
  and `ls` (`a cell needs go-runewidth widths`), 12 - both outside this driver. ADR-019:
  Go sent 933 `/telemetry/send` uploads (and printed 28 `telemetry.go` error lines), the
  front door none; they are left out of the comparison.
- `tests/skip_telemetry.rs`: `skip_telemetry` sends no `/telemetry/send` and leaves the
  result and every other request as the default.
- `tests/live.rs` (only with `TBLS_SNOWFLAKE_DSN`): a real account.

Requires live-account verification: TLS to `*.snowflakecomputing.com` and to the result
storage (S3/Azure/GCS presigned URLs with SSE-C headers), the Arrow streams Snowflake
actually sends for `information_schema` and `GET_DDL`, result chunking on large schemas,
key-pair, OAuth, PAT and MFA-passcode logins, session renewal and query polling with real
timings, the heartbeat on runs over 15 minutes, `HTTPS_PROXY` through a real proxy.

See `tests/fixtures/README.md` to regenerate the fixtures.

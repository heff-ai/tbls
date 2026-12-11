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
`DriverKind::Snowflake => drivers_snowflake_rs::Snowflake::open_target(&t)?.analyze(&mut s)?`.
The driver itself sends no client telemetry and runs no platform detection (ADR-019, see
"Not reproduced").

## Public API

- `Snowflake::open_target(&SqlTarget)` / `Snowflake::open(driver_dsn, Options)`:
  `sql.Open("snowflake", dsn)` (gosnowflake `ParseDSN`) + `db.Ping()`; on a ping error the
  pool is closed (the session is deleted, as Go's deferred `db.Close()` does) and the error
  returned. `Snowflake::analyze(self, &mut Schema)`: Go `Analyze`, then `db.Close()`.
  `analyze_target(&SqlTarget) -> Result<Schema>` does all of it.
- `Options { transport, logger }` (all `Default`): `transport: None` builds gosnowflake's
  transport per connection (`transport::GoHttp`); `logger` writes gosnowflake's log lines to
  stderr (`log::Logger::capture()` collects them, for tests).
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
  CRL modes, `"PLATFORM":["disabled"]` (ADR-019, below); outside Linux `OS_VERSION` is
  `unix.Uname` (rustix, libc on macOS) or the Windows `CurrentVersion` registry values
  (`windows-sys`), OS bindings only), session parameters from the DSN, password / MFA passcode /
  OAuth token / PAT (also from `tokenFilePath` with its permission checks) / key-pair JWT
  (RS256; the same token bytes as golang-jwt for the same second).
- Authenticators without a browser (`src/oauth.rs`, `src/okta.rs`, `src/wif.rs`,
  `src/credcache.rs`): `OAUTH_CLIENT_CREDENTIALS` (golang.org/x/oauth2's client-credentials
  flow: header then body auth, JSON and form token answers, its error texts, the token cache
  and the cache refresh on `260018`/`390303`/`390318`), native Okta (`authenticator=https://<org>.okta.com`:
  authenticator-request, `/api/v1/authn`, the SSO form and its `postBackURL` checks, HTML
  unescaping), `WORKLOAD_IDENTITY` for AWS (aws-sdk-go-v2's credential chain and SigV4 of a
  `GetCallerIdentity` request through `crates/awscore`), GCP (metadata identity token, and
  IAM `generateIdToken` impersonation), Azure (IMDS and Azure Functions identity endpoints)
  and OIDC (`token`/`tokenFilePath`, JWT claim checks), `SNOWFLAKE_WIF_ALLOWED_HOST_SUFFIXES`;
  `USERNAME_PASSWORD_MFA` with the MFA token cache and the OAuth token cache in gosnowflake's
  file cache (`~/.cache/snowflake/credential_cache_v2.json`, its lock directory and
  permission checks) on Linux.
- DSN proxy settings (`proxyHost`, `proxyPort`, `proxyUser`, `proxyPassword`,
  `proxyProtocol`, `noProxy`) as gosnowflake's `createProxy` (httpproxy rules), and the
  environment's `HTTPS_PROXY`/`NO_PROXY` through gohttp.
- Queries: request JSON as Go's `json.Marshal` (HTML escaping), bindings, the HTAP query
  context cache (including gosnowflake's bug that never sends the context data, and
  `queryContext: null` clearing it), `X-Snowflake-Service`, session renewal on `390112`,
  `333333`/`333334` polling of `getResultUrl`, retries (5xx/408/429 and transport errors,
  `retryCount`/`retryReason`/`clientStartTime`, the request GUID quirk on later retries, Go's
  back-off algorithm), JSON and Arrow results, result chunks (SSE-C headers or
  `chunkHeaders`, gzip detection).
- Results of every column type (tbls scans strings): JSON cells through `stringToValue`
  (dates, times, timestamps with the session `TIMEZONE`, `TIMESTAMP_TZ` offsets, hex
  `BINARY`, their error texts), Arrow columns through `arrowToValue` (`Int8`..`Int64` and
  `Decimal128` with the row type's scale, `Float64` as `strconv.FormatFloat(f, 'g', -1, 64)`,
  `Bool`, `Binary`, `Date32`, `TIME` in `Int32`/`Int64`, timestamp `Int64` and struct forms,
  `TIMESTAMP_TZ` structs, `DECFLOAT` structs, `ARRAY`/`OBJECT`/`VARIANT` text, unknown type
  names as `FIXED`) and `database/sql`'s `convertAssign`; arrowToValue's errors with Go's
  text (`decoding arrow chunk: unsupported data type`, `semi-structured OBJECT arrived as
  int64, expected a JSON string`, ...).
- Result chunks that fail (`src/conn.rs`): `getting chunk: ...`, the `262000` status error,
  `peeking for gzip magic bytes`, `creating gzip reader`, JSON decode errors, arrow-go's
  `ipc.Reader` texts for a stream cut short (`creating ipc reader: arrow/ipc: could not read
  message schema: ...`, `decoding arrow chunk: arrow/ipc: could not read message body:
  unexpected EOF`, a clean end at a message boundary), the error log line per failed
  download and the 5 retries before `checking for error: ...` (tbls does not check
  `rows.Err()`, so the tables read so far are output), a response body that fails to read
  (login, query, close, Okta), numbers Go's json reports with their literal (`1.5` in an
  integer field: `json: cannot unmarshal number 1.5 into Go struct field ...`), malformed
  JSON with Go 1.27's json/v2 texts.
- Errors as Go prints them: `SnowflakeError` (`%06d (state): msg`), `failed to POST. HTTP: ..`,
  `timeout after 5m0s and 2 attempts. HTTP Status: 500. Hanging?`, Go 1.27's `encoding/json`
  type errors (`json: cannot unmarshal string into Go struct field execResponse.data.rowtype
  of type []query.ExecResponseRowType`), `database/sql` scan errors, `sql: no rows in result
  set`, `*url.Error` dial/TLS errors (through gohttp/gonet).
- stderr: gosnowflake logs at level `error` through `log/slog` with source locations and
  secret masking: the same lines (`time=… level=ERROR source=auth.go:338 msg="Authentication
  FAILED"`, `LOG_SESSION_ID=…`), timestamps in the local zone (TZif + POSIX TZ rules).
  `GITHUB_ACTIONS` silences them as in Go.
- Heartbeat (session keep-alive): started when `CLIENT_SESSION_KEEP_ALIVE` is true
  (interval clamped to 900–3600 s), renews the session on `390112`, stopped at close.
- OCSP (`src/ocsp.rs`): gosnowflake 2.4.0 does not check OCSP unless asked (`OCSP_MODE:
  INSECURE`); with `ocspFailOpen=true|false`, or `SF_DISABLE_OCSP_CHECKS` set to a boolean
  (which *enables* fail-open checks), every gosnowflake transport (Snowflake, result storage,
  OAuth, WIF) checks each pair of every verified chain in its `VerifyPeerCertificate`
  callback (an additive hook in `crates/gohttp`'s `tls::Config`): the process-wide response
  cache, the OCSP response cache server (`SF_OCSP_RESPONSE_CACHE_SERVER_URL`, else
  `http://ocsp.snowflakecomputing.com/ocsp_response_cache.json` or `http://ocsp.<host>/...`
  for other hosts and PrivateLink), the responder of the certificate (POST with gosnowflake's
  retries, `SF_OCSP_TEST_RESPONDER_URL`), validity windows with Go's clock-skew tolerance,
  `ocsp_response_cache.json` in `SF_OCSP_RESPONSE_CACHE_DIR` or the user cache directory
  (read at the first check, rewritten after one, its `.lck` directory),
  `SF_OCSP_RESPONSE_CACHE_SERVER_ENABLED`, fail-open (only revoked and unverifiable answers
  fail) and fail-closed modes, Go's error texts (`269001: OCSP revoked: reason:1, at:...`,
  `269004: no OCSP server is attached to the certificate. CN=...`) and the error-level log
  lines (`failed to get OCSP cache from OCSP Cache Server. ...`, `failed to decode OCSP
  cache. ...`). OCSP parsing and signatures are gohttp's port of `x/crypto/ocsp`.
- CRL (`src/crl.rs`): `certRevocationCheckMode=ADVISORY|ENABLED` checks each non-root,
  non-short-lived certificate against the CRLs of its distribution points
  (`crlAllowCertificatesWithoutCrlURL`, `crlDownloadMaxSize`, `crlHttpClientTimeout`,
  `crlInMemoryCacheDisabled`, `crlOnDiskCacheDisabled`): downloads, `x509.ParseRevocationList`
  (ported here, success or failure as Go), issuer name, `CheckSignatureFrom`, the
  issuingDistributionPoint check, the in-memory cache, the on-disk cache
  (`SNOWFLAKE_CRL_ON_DISK_CACHE_DIR` or `~/.cache/snowflake/crls`, URL-escaped file names,
  modes), the hourly cache cleaner, and Go's verdicts (`every verified certificate chain
  contained revoked certificates`, `certificate revocation check failed`); OCSP and CRL
  together fail as in Go. TLS verification itself is Go's (system roots, hostname),
  reproduced by gohttp, fail-closed on any certificate problem; gosnowflake's transports set
  no TLS handshake timeout, and neither does the port.

## Logging (`tracing`, ADR-019: user-configurable logging is kept)

`OpenWithConfig` applies the DSN's `tracing` to gosnowflake's global logger
(`rawLogger.SetLogLevel`, `sflog.ParseLevel` of the per-rune upper-cased value) and the
level stays for the rest of the process (`src/log.rs` `parse_tracing` / `set_tracing_level`):
`error` prints the usual error lines (also under `GITHUB_ACTIONS`), `fatal` / `off` print
none, an unknown value fails the connection with `error while setting log level. unknown
log level: <VALUE>`; `trace`/`debug`/`info`/`warn` decline (above). Checked against Go
`./tbls` on a refused login with and without `GITHUB_ACTIONS` (`""`, `error`, `OFF`,
`fatal`, `bogus` identical; `info` declined). Init-time lines from other packages
(`DATABRICKS_LOG_LEVEL`) are written before the first error line (`goslog::prelude`).

## Not reproduced: incidental telemetry (ADR-019, the user's standing policy)

- Client telemetry (`telemetry.go`): when the login answer enables `CLIENT_TELEMETRY_ENABLED`,
  Go posts to `/telemetry/send` the connection identifier shape (which of account, region,
  organization, host the DSN gave), every session parameter, the minicore load lines (first
  batch of the process) and, at close, a `client_sql_exception` (query id, SQL state,
  message, error number, Go stack trace) for each SQL error; a failed upload prints
  `telemetry.go` error lines on stderr. The port has no telemetry code: it sends none of it
  and prints none of those lines, whatever the server enables. Output, errors and all other
  requests are unchanged (`tests/replay.rs`, `tests/no_telemetry.rs`, front door).
- Cloud platform detection (`platform_detection.go`): at the first connection Go probes the
  EC2 (IMDS through aws-sdk-go-v2), Azure (instance, managed-identity token) and GCE metadata
  servers (200 ms), may sign an STS `GetCallerIdentity` call with the user's AWS credentials,
  and reads FaaS/CI variables, only to put the result in the login request's
  `CLIENT_ENVIRONMENT.PLATFORM`. The port makes none of these requests and always sends
  `"PLATFORM":["disabled"]`, as Go does with `SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true`
  (Snowflake's documented switch); the login body is otherwise byte-identical. This also
  removed the former declines that existed only because detection depended on aws-sdk-go-v2
  (IMDS answering 200/5xx, `AWS_EC2_METADATA_*` / `AWS_ENDPOINT_URL*` settings, IMDS
  settings in the AWS config file, AWS credentials together with a region). Side effect
  dropped with it: Go's detection resolves the AWS credential chain, so a profile's
  `credential_process` runs at every connection and its stderr reaches tbls' stderr; the
  port runs no program (ADR-011) and prints nothing, as Go with the kill switch does
  (`tests/frontdoor/adversarial_adr019.py`, case `aws_credential_process_stderr`).
- Kept (operational, not telemetry): the heartbeat and session renewal, retries with
  `retryCount`/`retryReason`/`clientStartTime` (part of the server's retry protocol), request
  ids, and the client identity (`CLIENT_APP_ID: Go`, `CLIENT_APP_VERSION: 2.4.0`,
  `User-Agent`) that the server uses for version and feature decisions.
- CRL download telemetry (`crl.go`, `client_crl_stats`: CRL URL, size, download and parse
  times, number of entries) is not produced (ADR-019); the CRL checks themselves are kept.
  OpenTelemetry `traceparent` propagation is not ported (Go injects it only from a span in the
  context; tbls has none).

## Unsupported (with the reason in the error)

For the user's approval (external programs or the OS keychain, which the port does not use):

- `authenticator=externalbrowser` and `OAUTH_AUTHORIZATION_CODE`: they open a web browser.
- The credential cache outside Linux: gosnowflake keeps the MFA token, ID token and OAuth
  tokens in the macOS Keychain / Windows Credential Manager (and caches them by default
  there), so `USERNAME_PASSWORD_MFA`, `OAUTH_CLIENT_CREDENTIALS` and
  `clientStoreTemporaryCredential=true` decline on darwin and windows.

Not reproduced:

- `TOKENACCESSOR` (an in-process Go interface; tbls has no way to set one).
- `tracing=trace|debug|info|warn` (gosnowflake's info and debug lines, dozens of call sites
  with source locations, are not ported), `connectionDiagnosticsEnabled`, easy logging
  (`clientConfigFile`, `SF_CLIENT_CONFIG_FILE`, `sf_client_config.json` next to the
  executable or in `$HOME`: it replaces the global logger with one at the file's level,
  writing to `<log_path>/snowflake.log` or stdout; same reason), SPCS
  (`SNOWFLAKE_RUNNING_INSIDE_SPCS`), a missing `tmpDirPath`, negative or overflowing
  timeouts.
- Results: multi-statement and async results, Arrow dictionaries / compression / big-endian
  data / other Arrow types, Arrow type mismatches gosnowflake panics on (`a real column sent
  as Arrow Int(64)`), an Arrow chunk without rows (gosnowflake waits for it forever),
  several result chunks failing at once (Go's output then depends on goroutine scheduling:
  5 different stderr outputs in 6 runs of the same case), a gzip chunk cut short (flate's
  texts), MAP columns.
- OCSP: responses Go's `encoding/asn1` rejects (gosnowflake then retries with GET; gohttp
  declines such DER), a cache server answer with a JSON type error or a body read error,
  unusual cache keys (Go logs `%#v` of an unknown hash), subjects with attributes `pkix.Name`
  does not name (in the `no OCSP server` text), a PrivateLink retry URL that needs escaping.
- CRL: DER whose verdict this parser is not sure of (non-canonical times, T61/BMP strings,
  RSA-PSS parameters), `SNOWFLAKE_CRL_CACHE_VALIDITY_TIME` and
  `SNOWFLAKE_CRL_ON_DISK_CACHE_REMOVAL_DELAY` (`time.ParseDuration`).
- Okta: HTML entities and malformed numeric references `html.UnescapeString` maps with its
  tables, a non-UTF-8 SAML response.
- A non-RSA PKCS#8 `privateKey` (gosnowflake panics), two DSN session parameters differing
  only in case (Go keeps one at random).

## Decisions for the user (requests only, never shown to the user)

- The login request identifies the client as the Go build does (`User-Agent: Go/2.4.0
  (linux-amd64) gc/go1.27.3`, `CLIENT_APP_ID`/`CLIENT_APP_VERSION`, `GO_VERSION`), so
  Snowflake applies the same version and feature decisions; the alternative is to report the
  Rust port truthfully (a client id the server does not know: not recommended).
- `CLIENT_ENVIRONMENT` descriptive fields. Not needed operationally as far as the Go driver
  shows: Go declares `OS_DETAILS` (the `/etc/os-release` fields), `ISA`, `CGO_ENABLED`,
  `CORE_VERSION`/`CORE_LOAD_ERROR`/`CORE_FILE_NAME` (minicore), `LINKING_MODE`, `LIBC_FAMILY`
  and `LIBC_VERSION` `omitempty` and omits them itself depending on the build (cgo off,
  minicore, static linking) and the machine, so the server accepts their absence;
  gosnowflake's own code calls them "client environment telemetry". `GO_VERSION`, `OS`,
  `OS_VERSION`, `OCSP_MODE`, `APPLICATION` (the user's `application` DSN parameter) and
  `APPLICATION_PATH` are always sent by Go. Recommendation: keep the body identical to Go
  until the user decides (no extra request, no resource cost); under ADR-019 the
  privacy-minded option is to drop the `omitempty` fields above (what a cgo-free, static Go
  build with minicore off would mostly omit too) and keep the always-sent ones. Not done
  without approval: it changes the login body Snowflake stores in its login history.

## Proof

- `tests/replay.rs`: 55 cases (`tests/fixtures/cases.json`) against a scripted Snowflake
  endpoint (`tests/common/mock.rs`, modeled on gosnowflake's wiremock fixtures; answers in
  JSON and in Arrow IPC streams encoded by arrow-go). The Go probe (tbls'
  `datasource.Analyze` + `output/json`) ran each case against the same endpoint
  (`tests/fixtures/expected/`); the port must give the same outputs (both JSON forms) or error
  text, the same stderr lines and the same requests (method, target, headers in wire order,
  body), modulo UUIDs, clock times, the executable path and the JWT's times. Run twice: with
  gohttp (default) and with `PlainHttp`. Result: 54 identical, 1 Unsupported (native Okta),
  0 different, for each transport. ADR-019: Go's 57 `/telemetry/send` requests and 2
  `telemetry.go` stderr lines are left out of the expectation; the port sent none (checked).
- `tests/dsn.rs`: gosnowflake `ParseDSN` over 2,813 DSNs: 0 different.
- `tests/jwt.rs`: the port's JWT verifies with the fixture key and equals Go's token byte for
  byte for the same second.
- One-off (scripts in `tests/fixtures/generator/`): `sample/snowflake/*.md` (9 files) are
  reproduced byte for byte by Go `tbls doc` against the TPCH_SF1 scenario and by the Rust
  front door (`doc` from the Rust analysis); an HTTPS run (TLS relay with a test CA) gives
  identical output from Go and Rust, and the same `x509: certificate signed by unknown
  authority` error without the CA.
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
  front door none; they are left out of the comparison, as is the login's `PLATFORM` list
  (Go detected a platform in 39 logins; every front-door login sent `["disabled"]`). Re-run
  after the telemetry and detection code was removed from the driver (2026-12-10): same
  result. `tests/frontdoor/adversarial.py` (23 cases, 301 steps, incl. the former
  platform-detection declines `AWS_EC2_METADATA_SERVICE_ENDPOINT`, `AWS_ENDPOINT_URL`, AWS
  credentials with a region): 235 identical, 66 declined (`tracing` and OCSP fail-open
  over HTTPS: Unsupported, 52; `lint -c` random map order, 14), 0 different.
- `tests/frontdoor/probe_auth.py` (2026-12-11): the Go probe (tbls' `datasource.Analyze`
  with gosnowflake v2.4.0, release tags) vs `examples/analyze` (the front door's code path),
  each against a fresh scripted endpoint, over HTTP or HTTPS (`rust/scripts/tlsfront.go.txt`,
  or `tests/fixtures/generator/ocspfront.go.txt`: a three-level chain whose certificates name
  a local OCSP responder, OCSP cache server and CRL endpoints), with a private HOME; compared:
  the error or schema JSON, stderr, every request (SigV4 signatures verified), the credential
  cache files, the OCSP/CRL requests and cache files. Cases: OAuth client credentials, MFA
  cache, native Okta, WIF (AWS/GCP/Azure/OIDC, host suffixes), DSN proxies, body read errors,
  typed JSON cells, Arrow columns of every type (`tests/fixtures/scenarios/arrow_types.json`,
  streams by arrow-go via `generator/gen_arrow_types.go.txt`), Arrow chunks cut short,
  fractional numbers, malformed JSON, OCSP (33) and CRL (19). Result (2026-12-11): 243 cases, 240 identical, 3 declined (a type mismatch gosnowflake panics on; an Arrow chunk without rows, on which gosnowflake waits forever; two chunks failing at once, nondeterministic in Go), 0 different (the WIF host-suffix and OCSP cache-server retry cases re-run after a harness fix). Retry counts
  of failing OCSP/CRL fetches depend on Go's random back-off, so those cases compare the set
  of requests. ADR-019: Go's `/telemetry/send` requests are left out; the port sent none.
- `tests/no_telemetry.rs`: telemetry-enabled scenarios: no `/telemetry/send` request, no
  `telemetry.go` line, every login says `"PLATFORM":["disabled"]`.
- `tests/live.rs` (only with `TBLS_SNOWFLAKE_DSN`): a real account.

Requires live-account verification: TLS to `*.snowflakecomputing.com` and to the result
storage (S3/Azure/GCS presigned URLs with SSE-C headers), the Arrow streams Snowflake
actually sends for `information_schema` and `GET_DDL`, result chunking on large schemas,
key-pair, OAuth, PAT and MFA-passcode logins, session renewal and query polling with real
timings, the heartbeat on runs over 15 minutes, `HTTPS_PROXY` through a real proxy.

See `tests/fixtures/README.md` to regenerate the fixtures.

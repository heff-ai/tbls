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
- Errors are `schema_rs::Error`: `Go(text)` is exactly Go's `err.Error()` (or
  `internal error: snowflake driver: ...` for a state shown unreachable). `Unsupported`
  only carries a Go crash (D7: the panic's first line, exit 2) or a decline passed through
  from a shared crate (gohttp, gonet, goexec, awscore, datasource-rs); this crate declines
  nothing of its own (wave 11b, P10).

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
- Login: the `login-request` body field for field (`CLIENT_ENVIRONMENT` without the
  descriptive fields ADR-019 drops, `APPLICATION_PATH` and `OS_VERSION` `unknown`, OCSP
  and CRL modes, `"PLATFORM":["disabled"]` (ADR-019, below)), session parameters from the DSN, password / MFA passcode /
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

## Logging (`tracing`, easy logging, ADR-019: user-configurable logging is kept)

gosnowflake's leveled logger is ported (`src/log.rs`, `src/easylog.rs`): slog's text
handler (`level=… source=file.go:N msg=…`, `LOG_SESSION_ID`, secret masking), the levels
TRACE (`DEBUG-4`) … FATAL, and the global level (`error`, or `fatal` under
`GITHUB_ACTIONS`). Lines go to stderr through `gostdio::print`.

- `tracing=trace|debug|info|warn|error|fatal|off` sets the global level for the rest of the
  process; an unknown value fails with `error while setting log level. unknown log level:
  <VALUE>`. The driver's lines (connection, login, query, rows, chunk downloads, retries,
  heartbeat, OCSP/CRL setup, Okta, WIF, credential cache) are written at their Go source
  locations.
- Easy logging (`clientConfigFile`, `SF_CLIENT_CONFIG_FILE`, `sf_client_config.json` next to
  the executable or in `$HOME`): the file is searched, permission-checked and parsed as Go
  does (client_configuration.go), and the global logger is replaced by one at the file's
  level writing to `<log_path>/go/snowflake.log` (dir 0700, file 0640) or to stdout; errors
  are Go's (`client configuration failed: …`, code 260012).
- `connectionDiagnosticsEnabled=true` runs the connectivity diagnosis and exits with status
  0, as `OpenWithConfig` does: the allowlist file, DNS lookups, `checkProxy`, HTTP/HTTPS
  checks on the Snowflake transport of the configuration (its `createTransport` lines and
  its OCSP or CRL check), the peer certificates of each HTTPS check (serial, subject,
  issuer, validity, CRL distribution points, PEM at debug level) taken from a
  `VerifyPeerCertificate` hook on a transport without keep-alives, and with
  `certRevocationCheckMode=ADVISORY|ENABLED` the CRL downloads (`fetchCRL`: issuer, update
  times, revoked count). Not written yet: `createDiagnosticDialContext`'s info line with the
  remote IP of each new connection, which needs a dial hook in gohttp. Checked against Go
  `./tbls` with a local TLS server, its CA, a CRL and an allowlist (debug, info, trace;
  CRL ADVISORY / ENABLED / in-memory cache off; OCSP fail-open / fail-closed): identical
  apart from that line and Go's random retry backoff.
- The CRL validator (`crl.go`) and the OCSP validator (`ocsp.go`) write Go's debug, info
  and warn lines (chain validation, cache hits, downloads, parse failures, revocations,
  `cache missed`, cache file and cache server lines, GET fallback). A CRL `x509` parse error
  is written as `x509: malformed crl` and an IDP `asn1` error as `asn1: malformed DER` (Go's
  texts name the DER part it rejected). Malformed OCSP cache entries are warned about as in Go
  (`cannot cast %v as float64`, sorted by key where Go follows map order, D8). Not written:
  the CRL cache cleaner's hourly debug lines (they print `time.Now()` with its monotonic
  reading; the cleanup itself runs).
- The external-browser callback server retries temporary accept errors (EMFILE, ENFILE,
  ...) with net/http's backoff and its standard-logger line, and returns Go's `accept tcp
  ...` text for a permanent one; the OAuth socket logs `error creating socket. ...` and
  waits for the timeout, as `handleOAuthSocket` does.
- Deterministic where Go is not: chunk download lines in chunk order (Go: goroutine
  order), map-valued `%v` sorted (D8), `%p` pointers as `0xc000010000`.
- Checked against Go `./tbls`: 55 replay cases at `tracing=trace` (identical except the
  goroutine order of two chunked results, identical as multisets, and Go's random retry
  backoff on a refused connection) and 16 easy-logging cases (log lines and files
  identical except the dropped telemetry request, ADR-019, and `%p` values).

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

## Browser sign-in and the OS keychain (ADR-020, approved 2026-12-11)

- `authenticator=externalbrowser` (`src/extbrowser.rs`, `src/browser.rs`): a loopback
  listener (`0.0.0.0:<port>` opened and closed, then 127.0.0.1, as `createLocalTCPListener`),
  the IdP URL and proof key from `/session/authenticator-request` (`disableConsoleLogin`, the
  default) or the console login URL with a fresh proof key, pkg/browser's opener (Linux: the
  first of `xdg-open`, `x-www-browser`, `www-browser` that `exec.LookPath` finds; macOS:
  `open`; Windows: `ShellExecuteW`), the URL as the only argument (no shell), stdin
  `/dev/null`, stdout and stderr tbls' own, waited for. If it fails Go does not print the URL:
  it logs `failed to open a browser. err: ...` and the login fails with the opener's error,
  as here. The callback server is gosnowflake's `net/http` handler: GET `/?token=`, POST JSON
  or form bodies, OPTIONS preflight, Origin checked against the account URL, `Connection:
  close` responses (sorted headers, `Date`), 10 s read/write timeouts per connection, the
  first token wins; `externalBrowserTimeout` (default 120 s) bounds the whole flow
  (`authentication timed out`). With `clientStoreTemporaryCredential` the cached ID token
  replaces the browser (`AUTHENTICATOR=ID_TOKEN`), is deleted when the login fails and stored
  after a successful one.
- `authenticator=OAUTH_AUTHORIZATION_CODE` (`src/oauth.rs`): the cached access token, else a
  listener on the `oauthRedirectURI` port (or a free one with `http://127.0.0.1:<port>`),
  `AuthCodeURL` with a UUID state and an S256 PKCE challenge (`LOCAL_APPLICATION` client when
  none is configured and Snowflake is the IdP), the browser, one raw callback connection (read
  until a short read), `http.ReadRequest`, the `error`/`state` checks, the code exchange
  (`AuthStyleInHeader`, `code_verifier`, `enable_single_use_refresh_tokens`), the answer to
  the browser after the exchange (`buildResponse`), all within `externalBrowserTimeout`
  (`authentication via browser timed out`). With the cache: access and refresh tokens are
  stored; a refresh token without an access token is `260018: `, after which (and after
  390303/390318 login errors) the refresh-token grant runs (`SetBasicAuth`, failures are
  warnings that drop the refresh token) and the login is retried.
- The token cache (`src/credcache.rs` `storage()`): the JSON file on Linux; on macOS and
  Windows the OS keychain (`src/keyring.rs`, 99designs/keyring as gosnowflake configures it):
  a generic password with service `snowflake_credential_cache` and account
  `SnowflakeTokenCache.v2.<type>.<sha256>` created with `SecAccessCreate("", [])` (no
  application trusted, so macOS asks before any program reads it, as for Go's items;
  `SecItemUpdate` on a duplicate), or the Windows credential
  `snowflake_credential_cache:snowflake_credential_cache:<key>` (`CredWriteW`,
  `CRED_PERSIST_LOCAL_MACHINE`). On darwin and windows the cache is on by default for
  `externalbrowser`, the OAuth authenticators and the MFA token (`apply_auth_defaults`), and
  console login is off by default, as `authenticateWithConfig` sets them. Tokens go only to
  the login request and the cache; they are never logged.
- Live checks still needed (not possible here): a real Snowflake account with SSO and with
  OAuth (both flows end to end in a real browser); on a Mac, the keychain items (the
  `Security` prompt for an item created with an empty trusted list, reading an item the Go
  binary created and vice versa, the update path); on Windows, `ShellExecuteW` opening the
  default browser and the Credential Manager entries (shared with the Go binary).

## Formerly declined, now reproduced (wave 11b, P10)

- `TOKENACCESSOR`: Go dereferences a nil token accessor (D7 crash, exit 2) after its
  info line. SPCS (`SNOWFLAKE_RUNNING_INSIDE_SPCS`): `/snowflake/session/spcs_token` is
  sent as `SPCS_TOKEN`.
- WIF on AWS: role chaining (`workloadIdentityImpersonationPath`: STS `AssumeRole` with
  each role in turn, session `identity-federation-session`) and
  `workloadIdentityAwsUseOutboundToken` (STS `GetWebIdentityToken`, audience
  `snowflakecomputing.com`, ES384), with `workloadIdentityHost` as the STS base endpoint
  (FIPS / dual-stack off). Role chaining goes through awscore's AssumeRole provider, which
  sends `DurationSeconds=900` where gosnowflake's direct call omits it (STS default 3600 s);
  the credentials are used once, at once.
- Results: Arrow dictionaries, LZ4/ZSTD compression, every Arrow type with Go's
  `DataType.String()` and type-assertion panics, MAP, DECFLOAT, decimal scales, an empty
  Arrow chunk (zero rows; Go waits forever: deterministic), chunk download failures
  (downloads and retries in chunk order, errors FIFO: deterministic), a gzip chunk cut
  short (flate's texts), multi-statement results (internal error: tbls sends none).
- Timeouts: negative values (no timeout, as Go) and overflowing ones; `tmpDirPath`
  that does not exist (Go's `*PathError`).
- OCSP: cache server and PrivateLink retry URLs built with `url.URL.String()`
  (escaped hosts), `strings.ToLower` with Go's tables, cache documents decoded like
  `json.Decoder` (syntax, type and read errors with Go's texts), cache keys decoded with
  Go's asn1 leniency (unknown hash: Go's error line, SHA-1), `pkix.Name.String()` for every
  attribute x509 parses, `ocsp.CreateRequest` failures (Go's status and line), and
  gosnowflake's GET fallback after an ASN.1 error in an OCSP response (gohttp's
  `asn1: structure error: malformed DER` stands in for asn1's detailed text).
- CRL: every canonical UTCTime / GeneralizedTime form (`time.Parse` + round trip),
  T61/BMP issuer strings, padded signature BIT STRINGs (`RightAlign`), the IDP extension
  and distribution points with Go's asn1 rules.
- Okta: `html.UnescapeString` with Go's 2,231 entity table (`src/htmlentity.rs`,
  generated from `html/entity.go`), malformed numeric references, non-UTF-8 form actions
  (ADR-018 Go bytes).
- OAuth: `mime.ParseMediaType` parameters, `expires_in` through `json.Number` (Go's
  texts), non-UTF-8 bodies, `oauthRedirectURI` ports Go's `net.Listen` rejects (`listen
  tcp: address N: invalid port`).
- Credential cache: Go's package-init creation of `$HOME/.cache/snowflake` (0700) when the
  driver starts (only then: Go does it in every tbls command, which ADR-019 records as an
  incidental side effect not reproduced outside this driver), `strings.ToLower` with Go's
  tables, write failures as Go's warnings.
- Non-UTF-8 environment values, metadata tokens and keychain items are Go-bytes strings
  (ADR-018); `%q` quotes them as Go does.
- `PlainHttp` is a test double for the replay suite only (tbls always uses `GoHttp`);
  what it does not cover is an internal error.

## Decisions for the user (requests only, never shown to the user)

- The login request identifies the client as the Go build does (`User-Agent: Go/2.4.0
  (linux-amd64) gc/go1.27.3`, `CLIENT_APP_ID`/`CLIENT_APP_VERSION`, `GO_VERSION`), so
  Snowflake applies the same version and feature decisions; the alternative is to report the
  Rust port truthfully (a client id the server does not know: not recommended).
- `CLIENT_ENVIRONMENT` descriptive fields: decided and applied 2026-12-11 (ADR-019 standing
  policy), see "Client identification" below.

## Client identification (ADR-019, applied 2026-12-11)

| Field | What Go sends | Why it is not required | What Rust sends |
|---|---|---|---|
| `OS_DETAILS` | `/etc/os-release` `NAME`, `PRETTY_NAME`, `ID`, `VERSION`, `VERSION_ID`, `BUILD_ID`, `IMAGE_ID`, `IMAGE_VERSION` | `omitempty` (Go omits it off Linux) | nothing; `/etc/os-release` is not read |
| `ISA` | `amd64` | `omitempty` | nothing |
| `CORE_VERSION`, `CORE_LOAD_ERROR`, `CORE_FILE_NAME` | `Minicore is disabled at compile time (built with -tags minicore_disabled)` | `omitempty`; describes a library tbls does not ship | nothing |
| `CGO_ENABLED` | `true` | `omitempty` | nothing |
| `LINKING_MODE` | `dynamic` / `static` (`/proc/self/exe` parsed as ELF) | `omitempty` | nothing; the executable is no longer read at every login |
| `LIBC_FAMILY`, `LIBC_VERSION` | `glibc`, `2.36` (`/proc/self/maps`, libc's ELF version definitions) | `omitempty` | nothing |
| `APPLICATION_PATH` | `os.Executable()` (absolute path of the binary) | unused by the service, but not `omitempty` | `unknown` (Go's own value when `os.Executable` fails) |
| `OS_VERSION` | the host's kernel or Windows release: `uname` sysname + `-` + release (e.g. `Linux-6.8.0-45-generic`), or the `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` product name and build (added by the wave 10 verification) | unused by the login, but not `omitempty` | `unknown`; neither `uname` nor the registry is read |
| `CLIENT_APP_ID`, `CLIENT_APP_VERSION` | `Go`, `2.4.0` | the server's version and feature decisions | kept |
| `APPLICATION` | the `application` DSN parameter | user-configured | kept |
| `OS`, `GO_VERSION`, `OCSP_MODE`, `OAUTH_TYPE`, `CERT_REVOCATION_CHECK_MODE`, `PLATFORM`, `User-Agent: Go/2.4.0 (<os>-<arch>) gc/go1.27.3` | as Go | always sent by Go (not `omitempty`) or configuration-derived | kept |

Proof: `tests/replay.rs` applies exactly this to Go's recorded bodies (`adr019_go_body`; 60
login requests), compares every other byte and asserts no port body carries a dropped field;
`tests/no_telemetry.rs` checks each login has none of them, `APPLICATION_PATH` and
`OS_VERSION` `unknown` and
`CLIENT_APP_ID`/`CLIENT_APP_VERSION`; the front-door harnesses (`run.py`, `probe_auth.py`,
`browser_probe.py`, the `adversarial*.py` on top) normalize Go's side only
(`tests/frontdoor/adr019.py`).

## Proof

Browser sign-in (`tests/frontdoor/browser_probe.py`, 2026-12-11): Go `./tbls` vs the front
door on `out -t json`, a fresh `examples/mock` per run and a fake `xdg-open` (records argv,
fds, cwd and the environment, then performs the case's callback from a detached child and
records the HTTP answers): 45 cases (27 `externalbrowser`: IdP and console login, GET/POST/
OPTIONS callbacks, bad and null origins, bad paths and methods, bad escapes, opener
stdout/stderr, failing / missing / non-executable openers, `x-www-browser`/`www-browser`,
relative PATH entries, timeouts, IdP errors and bad URLs, login failures, ID token cache on/off
and rejected; 18 `OAUTH_AUTHORIZATION_CODE`: default and explicit clients, scopes and roles,
redirect URIs, state and error callbacks, garbage requests, token endpoint errors, single-use
refresh tokens, timeouts, cache reuse and the refresh-token grant after 390318/390303), plus
27 adversarial cases (replayed callbacks, idle pre-connections, Origin variants, absolute-form
URIs, `BROWSER` set, slow / signalled openers, `.` and empty `PATH` entries, OAuth replay,
garbage first connection, missing / upper-case / repeated `state`, occupied redirect ports);
every run also checks that the callback port listens only on 127.0.0.1, that the opener
inherits no descriptor beyond 0-2, that no token or code reaches tbls' output, and the cache
file and directory modes: 72 identical, 0 declined.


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

## Integration pass (wave 11, 2026-12-13)

- `%XX` in DSN user/password/database/schema/role/warehouse that decodes to bytes that are not
  UTF-8 keeps Go's bytes (formerly a stop): JSON writes `\ufffd` per byte (`write_go_string`),
  URL parameters `%XX`, log lines the bytes. Tests `int_tests::percent_bytes_stay_go_bytes`,
  `gojson::tests::go_string_of_escapes`.
- `credcache::package_init` returns the slog `WARN` line Go prints at package init for an
  unusable `SF_TEMPORARY_CREDENTIAL_CACHE_DIR` (Go's `lookupCacheDir` texts); `Db::open`
  writes it to stderr when a Snowflake DSN is used (FIN, 2026-12-13: cmd-rs no longer runs it
  for every command, ADR-019).

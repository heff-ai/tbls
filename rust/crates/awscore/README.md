# awscore

Pure-Rust port of the parts of aws-sdk-go-v2 (v1.48.0; config v1.33.18, credentials
v1.21.0, feature/ec2/imds v1.20.9, service/sts v1.52.0, service/sso v1.39.5, service/ssooidc
v1.44.5, service/dynamodb v1.74.0) that tbls runs, with Go's exact error texts, over
`crates/gohttp` (Go's net/http and crypto/tls in pure Rust). Extracted from
`drivers-dynamo-rs` (2026-12-10), which re-exports every module under its old path; the
MONGODB-AWS credential providers of `drivers-mongodb-rs` reuse its environment view, file
and time helpers.

Errors are `schema_rs::Error`: `Go(msg)` is exactly Go's `err.Error()`, `Unsupported(reason)`
means the caller declines (never a guessed text).

## Modules

- `env` (`Env`: `os.Getenv` over the process environment or a fixed one, plus the `os.Setenv`
  overlay tbls' `datasource` applies), `rt` (`Runtime`: clock, random reader, sleeping and the
  SDK logger, deterministic in tests; the logger's `SDK <date time> WARN` line is one write to
  `os.Stderr` through `crates/gostdio`, so a failing stderr is ignored as in Go instead of
  panicking, and a broken pipe kills with SIGPIPE; proved by `rust/scripts/stdio_harness.py`
  cases `dynamo-warn*`), `ini` (the SDK's INI parser).
- `awscfg`: `config.LoadDefaultConfig` (`NewEnvConfig`, shared config / credentials files,
  profiles, `sso-session`, `services`, region, endpoint URLs, retry / defaults modes, CA
  bundle, account id endpoint mode, auth scheme preference); `awscfg::read_file` is
  `os.ReadFile` with Go's `*PathError` texts.
- `credchain` + `creds`: `resolveCredentialChain` (environment, shared keys, AssumeRole with
  `source_profile` / `credential_source`, web identity, SSO and its token cache / OIDC
  refresh, login sessions, `credential_process` declined) and `aws.CredentialsCache`;
  `endpointcreds` (container credentials, `parse_rfc3339`), `imds` (IMDSv2 / v1 fallback with
  the client's 250 ms dial and 500 ms `ResponseHeaderTimeout`), `sso`, `sts`.
- `client`, `retry`, `goerr`, `sigv4`, `http`: the smithy middleware stack (invocation id,
  User-Agent, retryer, clock skew, SigV4, error wrapping) on `awshttp.BuildableClient`.
- `endpoints`, `proto`, `sjson`, `xml`, `schema` (`src/data/schemas.json`): endpoint rules and
  the awsJson1.0, restJson1 and awsQuery codecs of DynamoDB, STS, SSO and SSO OIDC.

## Unsupported

See `drivers-dynamo-rs/README.md` ("Unsupported"): `credential_process` (runs an external
program; needs the user's approval, ADR-011), endpoint discovery, login-session refresh, IMDS
bodies slower than 2 s (Go's 5 s operation timeout may apply), and the listed text cases.
Timestamps (`xml::parse_date_time`, `endpointcreds::parse_rfc3339`) are Unix nanoseconds in an
`i64`: a date outside 1677-09-21..2262-04-11 (e.g. a `0001-01-01T00:00:00Z` expiration) is
declined rather than overflowing.

## Platforms

Linux, darwin and windows (`cargo clippy --all-targets --target {x86_64-unknown-linux-gnu,
x86_64-apple-darwin,aarch64-apple-darwin,x86_64-pc-windows-gnu} -- -D warnings` clean); only
Linux is run here.

- Home directory (`shareddefaults.UserHomeDir`): `os.UserHomeDir()` (`HOME`; `USERPROFILE` on
  windows), then `user.Current().HomeDir`, read from `/etc/passwd` on Linux (pure-Go `os/user`);
  on darwin and windows, where Go asks the OS, an unset home declines.
- Paths are `filepath.Join` of the running OS (`gosys::filepath`), cleaned as Go does:
  `HOME=h//` gives `h/.aws/sso/cache/<sha1>.json` in error texts (`std::path` kept `h//.aws`).
- File errors are `*os.PathError` texts from `gosys::oserror::path_error` (the running OS's
  errnos: `ENOENT`, `EACCES`, `EISDIR`, `ENOTDIR`, `ENAMETOOLONG`, `ELOOP`; on windows only
  file and path not found, others decline); a NUL byte in a path is Go's `invalid argument`.
- SSO token refresh writes the cache like `storeCachedToken`: Unix `open(O_CREAT|O_TRUNC|O_RDWR,
  mode)` and `rename(2)`; windows `fileInfo.Mode()` (0444 read-only, else 0666), `syscall.Open`
  (`OPEN_ALWAYS`, `FILE_ATTRIBUTE_READONLY` without an owner write bit, share read|write, then
  truncate) and `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` (`gosys::osfile`). A cache path whose
  temporary name reaches 248 bytes declines on windows before the refresh request. An open or
  rename error Go's text is not reproduced for declines after the request (as on Linux).
- Proof (Linux): `probes/paths_probe.py <scratch>` runs `tbls out dynamodb://...` through Go
  `./tbls` and the front door with SSO (legacy and `sso-session`) and login-session profiles
  under `HOME` values `h/`, `h//`, `./h`, `h/./x/..`, `/nonexistent//a/`, unset and empty,
  `AWS_LOGIN_CACHE_DIRECTORY` shapes, web identity token files missing / a directory / with a
  NUL byte, and config and credentials files that are directories (2026-12-10: 34 identical,
  0 declined, 0 different; no request leaves the machine).
- Adversarial proofs (Linux, 2026-12-11): `probes/adv_paths_probe.py <scratch>` (ELOOP,
  ENOTDIR, ENAMETOOLONG, EACCES under a capability-less root, sockets and `/proc/self/mem`
  (ENXIO / EIO: declined), SSO and login caches that are directories, loops, sockets, empty or
  bad JSON, `HOME` values `/`, `.`, `..`, `/..`, `~`, `h/.`, `//`, a home without search
  permission, non-UTF-8 values (declined); 163 cases: 146 identical, 17 declined, 0 different) and
  `probes/ssowrite_probe.py <scratch>` (a token refresh against a local HTTP stand-in: cache
  modes 0, 200, 400, 600, 644, 777, 1644, 2700, 4755, 7777 under umask 0, 022 and 077, an
  unwritable cache directory, unreadable / read-only / symlinked / hardlinked caches, cleaned
  `HOME`; files and modes compared; 39 cases: 38 identical, 1 declined, 0 different).
- A non-UTF-8 value in a process variable awscore reads (`AWS_*`, `HOME`, `USERPROFILE`,
  `REQUEST_METHOD`, `_X_AMZN_TRACE_ID`) declines in `load_default_config` (`Env::non_utf8_var`):
  Go uses the bytes (paths it opens and prints), `Env::lookup` could only pass them on with
  replacement characters. Other users of `Env` (the MongoDB AWS provider) should call it too.
- A cached SSO token with a numeric unknown field (`marshal_token` cannot re-encode Go's
  float64) declines before the refresh request instead of after it, so the Go fallback does not
  refresh twice.
- Random bytes (invocation ids, retry jitter): `/dev/urandom` on Unix, `getrandom` on windows.

Needs a real machine: on windows, `USERPROFILE` paths in the shared config and SSO cache, the
SSO refresh cache write (read-only attribute, `MoveFileExW` onto a file another process holds
open); on darwin, the file error texts (the errno tables are Go's own; the system calls were only
reasoned to be the same).

## Pure Rust

No AWS SDK crate (they default to `aws-lc-rs`); TLS and HTTP from `crates/gohttp` (rustls +
RustCrypto), SigV4 / SHA-1 / SHA-256 from RustCrypto, JSON from `serde_json` and
`crates/gcpauth`'s Go `encoding/json` port. `cargo tree -e normal,build --target all` has no
`*-sys`, `cc`, `cmake`, `bindgen`, `links =`, ring, aws-lc, openssl, native-tls or WASM. Nothing
launches an executable. No background telemetry (ADR-019). Open question for the user: the
`User-Agent` is reproduced as Go sends it, including the SDK's feature ids (`m/E,P,...`,
"business metrics" naming SDK features in use); dropping them would be an ADR-019 deviation
that changes every request's bytes (not done without approval).

## Proof

The differential proofs run in `drivers-dynamo-rs` (`tests/aws.rs`: 157 cases against the
Go SDK on scripted endpoints, 154 identical, 3 declined, 0 different; `tests/analyze.rs`
against DynamoDB Local). The unit tests here (`cargo test`) cover SigV4 vectors from Go, the
INI parser, endpoint rules, retries and the JSON / XML deserializers.

Request URL (`client.rs`): as aws-sdk-go-v2's `resolveEndpointV2Middleware`, only the
endpoint's scheme, host, path (`smithyhttp.JoinPath`) and raw path go into the operation's
empty request URL; an endpoint Go parses as opaque (`AWS_ENDPOINT_URL=localhost:8000`) gives
`localhost:///` in Go's error text. Found and proved through the front door by
`drivers-dynamo-rs/tests/frontdoor/adversarial.py` (2026-12-10).

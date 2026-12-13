# awscore

Pure-Rust port of the parts of aws-sdk-go-v2 (v1.48.0; config v1.33.18, credentials
v1.21.0, feature/ec2/imds v1.20.9, service/sts v1.52.0, service/sso v1.39.5, service/ssooidc
v1.44.5, service/dynamodb v1.74.0) that tbls runs, with Go's exact error texts, over
`crates/gohttp` (Go's net/http and crypto/tls in pure Rust). Extracted from
`drivers-dynamo-rs` (2026-12-10), which re-exports every module under its old path; the
MONGODB-AWS credential providers of `drivers-mongodb-rs` reuse its environment view, file
and time helpers.

Errors are `schema_rs::Error`: `Go(msg)` is exactly Go's `err.Error()` (or `awscore: internal
error: ...` for an invariant of the port, shown unreachable at each site); `Unsupported` only
carries a recorded Go crash (D7). Nothing in this crate falls back to Go.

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
  refresh, login sessions, `credential_process`) and `aws.CredentialsCache`;
  `endpointcreds` (container credentials, `parse_rfc3339`), `imds` (IMDSv2 / v1 fallback with
  the client's 250 ms dial and 500 ms `ResponseHeaderTimeout`), `sso`, `sts`.
- `client`, `retry`, `goerr`, `sigv4`, `http`: the smithy middleware stack (invocation id,
  User-Agent, retryer, clock skew, SigV4, error wrapping) on `awshttp.BuildableClient`.
- `endpoints`, `proto`, `sjson`, `xml`, `schema` (`src/data/schemas.json`): endpoint rules and
  the awsJson1.0, restJson1 and awsQuery codecs of DynamoDB, STS, SSO and SSO OIDC.

## `credential_process` (ADR-020 item 2, `src/process.rs`)

`processcreds` v1.21.0 as the SDK runs it: `exec.CommandContext(ctx, "sh", "-c", <command>)`
(`cmd.exe /C` on Windows; the shell is the documented behaviour of the setting), `sh` found
with `exec.LookPath` on `PATH`, `cmd.Env = os.Environ()` (the startup environment in order
with the `aws_*` DSN parameter tbls `os.Setenv`s, `crates/goexec`), stdin and stderr passed
through (MFA prompts), stdout captured, a one-minute deadline that kills the shell
(`process provider error: credential process timed out: signal: killed`), otherwise
`error in credential_process: <exit status | start error>`. The output is decoded as
`CredentialProcessResponse` with `encoding/json`'s case-insensitive field matching, the first
failing member reported (`json: cannot unmarshal ...` or the `time.Parse` error of
`Expiration`), then `Version` 1, `AccessKeyId`, `SecretAccessKey` checked (`parse failed of
process output: <out>, error: ...`, `wrong version in process output (not 1)`, `missing
AccessKeyId in process output`, ...). Sources `v`, `w` in the user agent; a `role_arn` in the
same profile assumes the role with these credentials. The credentials are only kept in
memory. MONGODB-AWS uses mongo-go-driver's own chain, which has no `credential_process`.

Deliberate deviation (ADR-020, verification pass): Go's `parse failed of process output:
<out>, error: ...` echoes the whole output, secrets included; the port masks the string value
of every `SecretAccessKey` / `SessionToken` member with `xxxxx` (`mask_secret_members`,
matched as `encoding/json` folds names, lexically so that cut-off output is masked to its end).

Proof: `probes/credproc_probe.py` (Go `./tbls` vs the front door on `dynamodb://` against a
recording fake endpoint; a fake credential program records argv, fds, cwd and the whole
environment): 61 cases identical (shell features and `$VAR` expansion in the command, relative
and PATH commands, stdin/stderr passthrough, DSN `aws_profile` overlay, env order, assume role,
exit codes, signals, missing `sh`, empty PATH, invalid / trailing / null / array JSON, type
errors, 15 `Expiration` shapes, two-error orderings, a grandchild keeping stdout open), 30
adversarial cases (secrets in unparsable output, compared against Go's text with the same
masking and checked for leaks; quoting and spaces; `;`, `$(...)`, globs; fake `sh` in relative,
`.`, empty and absolute `PATH` entries; 3 MB / 200 KB / slow / NUL / BOM / CRLF output;
signals), 91 in all, plus `--slow` (the 60 s timeout) identical. `drivers-dynamo-rs` `tests/aws.rs` case
`credential_process_unsupported` now answers Go's recorded error.

## No declines (wave 11, P6)

No path declines to Go: `Unsupported` only carries a recorded Go crash (D7, `godiag::crash`).
Closed this wave: 307/308 redirects (`limitedRedirect`; bodiless requests only, as smithy's
requests have no `GetBody`); response body read errors (`failed to decode response body` /
`failed to copy error response body`, IMDS `read response body failed`, endpointcreds
`failed to deserialize json response` / `read response`); `Date` header parse warnings and
JSON/XML `date-time`/`http-date` timestamps (smithy's layouts and joined errors); `time.Time`
members (`Ty::Time`: json/v2 legacy semantics, Go's parse/type texts, instants clamped to
`i64` nanoseconds); `encoding/xml` syntax errors (`XML syntax error on line N: ...`),
directives, repeated attributes, CDATA outside the root, invalid UTF-8 / illegal characters;
a section without a name (sorted, D8); `HOME` unknown (`""`); non-UTF-8 environment values
(paths keep their bytes through `env::os_path`, texts show U+FFFD) and bodies (U+FFFD);
endpoint discovery (implemented in T3: `DescribeEndpoints` synchronously after the attempt that starts it, then Go's cache and routing, ADR-026; `client.rs` `discover`); negative `max_attempts`; SSO cache
numbers beyond `float64` (document ignored, as Go); refreshing an expired `aws login` session
(`login.rs`: `signin:CreateOAuth2Token` v1.13.1, restJson1, anonymous, its endpoint rules in
`endpoints::resolve_signin`, an ES256 DPoP proof per attempt signed with the session's
`dpopKey`, logincreds' `AccessDeniedException` texts, the token validated and written back
`0600`; a `dpopKey` that is not PEM is Go's nil-dereference crash, D7) — see
`rust/research/feature-parity-ledger.md` (P6).

FIN (wave 11, 2026-12-13): the last sites that answered through the old `unsupported(...)`
helper (renamed `failed`: a Go text, or the crash record after a D7 crash) are closed. A
container endpoint whose scheme is not `http`/`https` (`AWS_CONTAINER_CREDENTIALS_FULL_URI=
ftp://...`, which config accepts: only `http` hosts are checked) now goes to net/http as in Go
(`Get "ftp://x/creds": unsupported protocol scheme "ftp"` after the provider's 3 attempts and
the operation's 4; test `endpointcreds::tests::non_http_scheme_as_go`, same text as Go
`./tbls`). Internal errors (`client::internal`, never a crash record or fallback; test
`endpointcreds::tests::internal_errors_are_plain_errors`): a provider built from another
`CredSpec` kind (`endpointcreds`, `imds`, `sso`: every caller passes the matching kind), an
endpoint URL that does not re-parse (the rules parsed the same string, `endpoints::ep`), an SSO
cache number beyond `float64` at re-encode time (such documents are already ignored by
`load_cached_token`), an unknown shape or a missing embedded model (compiled in).

## Platforms

Linux, darwin and windows (`cargo clippy --all-targets --target {x86_64-unknown-linux-gnu,
x86_64-apple-darwin,aarch64-apple-darwin,x86_64-pc-windows-gnu} -- -D warnings` clean); only
Linux is run here.

- Home directory (`shareddefaults.UserHomeDir`): `os.UserHomeDir()` (`HOME`; `USERPROFILE` on
  windows), then `user.Current().HomeDir`: read from `/etc/passwd` on Linux (pure-Go `os/user`);
  darwin asks libSystem's `getpwuid_r` and windows the process token's profile directory
  (`GetUserProfileDirectoryW`) as Go does (`gosys::user::current_home_dir`); when that fails
  too the home is empty and the files are `.aws/...` relative to the working directory, as in
  Go (2026-12-11, wave 9 B2).
- Paths are `filepath.Join` of the running OS (`gosys::filepath`), cleaned as Go does:
  `HOME=h//` gives `h/.aws/sso/cache/<sha1>.json` in error texts (`std::path` kept `h//.aws`).
- File errors are `*os.PathError` texts from `gosys::oserror::path_error` (the running OS's
  errnos: `ENOENT`, `EACCES`, `EISDIR`, `ENOTDIR`, `ENAMETOOLONG`, `ELOOP`; on windows every
  code, `FormatMessageW`'s text, and a directory read as Go's `Incorrect function.`,
  `gosys::osfile::read_file`); a NUL byte in a path is Go's `invalid argument`.
- SSO token refresh writes the cache like `storeCachedToken`: Unix `open(O_CREAT|O_TRUNC|O_RDWR,
  mode)` and `rename(2)`; windows `fileInfo.Mode()` (0444 read-only, else 0666), `syscall.Open`
  (`OPEN_ALWAYS`, `FILE_ATTRIBUTE_READONLY` without an owner write bit, share read|write, then
  truncate) and `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` (`gosys::osfile`, with Go's
  `fixLongPath` `\\?\` form for paths of 248 bytes or more). An open or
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
launches an executable. No background telemetry (ADR-019).

## Client identification (ADR-019, applied 2026-12-11)

The `User-Agent` (`client.rs` `user_agent`, `imds.rs`) keeps what is static or user-configured
and leaves out aws-sdk-go-v2's usage analytics. The header is optional for every AWS API and
SigV4 does not sign it, so signatures and every other byte of the requests are unchanged.

| Field | What Go sends | Why it is not required | What Rust sends |
|---|---|---|---|
| `os/`, `lang/go#`, `md/GOOS#`, `md/GOARCH#` | `os/linux lang/go#1.27.3 md/GOOS#linux md/GOARCH#amd64` | SDK usage analytics | nothing |
| `exec-env/` | `exec-env/<AWS_EXECUTION_ENV>` | execution-environment detection | nothing |
| `m/` | business-metric feature ids (`m/E,P,g`: retry mode, account-id endpoint mode, credential source ids `g`, `n`, `o`, `v`, `w`, ...) | feature-use analytics | nothing |
| `app/` | `app/<sdk_ua_app_id or AWS_SDK_UA_APP_ID>` | user-configured | kept |
| SDK name and version, format, service | `aws-sdk-go-v2/1.48.0 ua/2.1 api/<service>#<version>` (IMDS: `ft/ec2-imds`) | static | kept |

Proof: `drivers-dynamo-rs` `tests/aws.rs` (Go's recorded `User-Agent` with exactly these
tokens removed, everything else byte for byte, the port's requests checked to carry none),
`drivers-dynamo-rs/tests/frontdoor/run.py` and `probes/credproc_probe.py` (Go side only).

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

## Wave 9 (2026-12-11)

`unquote` of a lone quote records Go's crash (`slice bounds out of range [1:0]`, ADR-024); a
cached SSO token with several bad fields reports the first in document order (a repeated key
keeps its first position), one of Go's map orders (ADR-026).

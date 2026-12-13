# Handoff

Load the `rust-anything` skill (whole-app guide), then read [MAP.md](MAP.md) and
[DECISIONS.md](DECISIONS.md) (ADR-005 replay environment, ADR-008 hand-written crates).

## Standalone binary (app lift, 2026-12-13)

`rust/app` is now tbls in pure Rust: one binary, no Go original behind it (see
[app/README.md](app/README.md)). The lift was done by hand (the steps of `rust-anything app
lift`; the tool refuses a hand-written `main.rs`: it asks for `original::report_fallbacks()`
to be removed and then for the build to report its fallbacks, which cannot both hold):

- Removed: `app/src/original.rs` (the Go runner, `RUST_ANYTHING_FALLBACK_LOG`/`_JOURNAL`),
  `app/src/cli.rs` and the `clap` pre-parser (it only routed; cobra-rs parses every argv),
  the kill switches `RUST_ANYTHING_MODE=old` and `RUST_ANYTHING_UNIT_CMD=original`, and
  `units/cmd.rs` `unanswered` with its `TBLS_RUST_NO_FALLBACK` switch (the probes that still
  set the variable are unaffected: it is ignored). Every stop without an answer is now
  `internal_error` (`tbls: internal error: <reason>` on stderr, exit 1); a recorded Go crash
  (D7, ADR-024) still prints Go's first panic line, exit 2.
- Renamed: `cmd_rs::answer::Fail::Decline` -> `Fail::Internal` (`decline()` -> `internal()`),
  `cobra_rs::Outcome::Decline` -> `Outcome::Internal` (the probe prints `INTERNAL:`), and the
  never-produced `Unsupported` variants of the crates that record no crash -> `Internal`:
  `gonet::Error`, `gonet::dns::LookupError`, `gohttp::Error` (`is_internal()`), gohttp's
  `VErr`, `azidentity::Error`, `gosys::user::UserError`, `gosys::osfile::FileError`,
  `goexec::Error`, `goexec::StartError` (Display `internal error: ...`). The crash carriers
  keep `Unsupported` (`schema_rs::Error`, `datasource_rs::Error`, and the crates that call
  `godiag::crash`: awscore, gcpauth, goyaml, gotemplate, config-rs, tbls-expr, bq,
  snowflake, ...): the front door prints the recorded crash, or the internal error.
- Check: `rust/app/tests/no_fallback.rs` (`cargo test` in `rust/app`) fails if
  `src/original.rs` comes back, or if any `src/**/*.rs` under `rust/` (outside `vendor/`)
  names a kill switch, `original::`, `Fail::Decline`/`Outcome::Decline`/`decline(`, or an
  `Unsupported(` variant in the renamed crates.
- Not converted: `cmdutil-rs` and `ddl-rs` are still bridge crates (`cdylib`, Go bindings in
  `go/`) used for `rust-anything diff`/`gate` against Go; the app compiles only their
  `port.rs` (`#[path]` in cmd-rs), so the binary links no bridge or FFI. There is no
  `rust/app/tests/app_cases.rs` (trycmd): the cases need the replay environment (ADR-005:
  fresh copies, database containers); `rust-anything app replay . --build <binary>` is the
  check.
- Release build: `cargo build --release` in `rust/app` (`[profile.release] strip =
  "symbols"`). Sizes 2026-12-13: Linux x86_64 37.6 MB (glibc dynamic: libc, libm, libgcc_s),
  windows-gnu 42.5 MB (system DLLs only); Go's `-s -w` builds are 100.6 MB (linux, static)
  and 101.9 MB (windows).
- Standalone verification 2026-12-13: a copy of the repository without `./tbls` and with no
  Go toolchain on `PATH` replays 738/738 against the release binary under
  `strace -f -e trace=execve`: the only programs executed are the binary itself and the
  recorded external driver/subcommand scripts (`testdata/bin/tbls-driver-foodb`,
  `tbls-echo`, which run `cat`/`dirname`); nothing named `go` or `tbls` other than it.
- Windows under Wine (`rust/scripts/wine_compare.py GO_EXE RUST_EXE SCRATCH`): Go's
  `.goreleaser/windows.yml` build vs the Rust windows-gnu build, 41 command lines (version,
  help, completion, out in every format, ls, doc with and without ER images, lint, diff,
  coverage, error cases): 36 identical; the other 5 are approved deviations only (SVG bytes,
  ADR-009/ADR-013, identical to each side's Linux output; xlsx relationship ids, ADR-028:
  Go's Windows build takes excl's clock-based ids, contents equal after renumbering). Found
  and fixed: `diff` with a missing doc directory said ERROR_PATH_NOT_FOUND (FindFirstFileW)
  where Go's `os.ReadDir` says ERROR_FILE_NOT_FOUND (CreateFileW with
  FILE_FLAG_BACKUP_SEMANTICS), and a doc path that is a file now gives Go 1.27's
  `open <path>: ENOTDIR` (`output-md-rs/src/gofs.rs`). Note: `/usr/local/go/src` is an older
  Go tree than the toolchain that builds `./tbls` (`go env GOROOT` =
  `~/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.3...`); read Go sources there.
- Wine here: Ubuntu's wine 9.0 aborted with `free(): invalid pointer` because
  `/run/user/0` did not exist (it then falls back to a server directory in the prefix and
  frees a bad pointer). `mkdir -m 700 /run/user/0`, a fresh `WINEPREFIX`, then
  `/usr/lib/wine/wine64 wineboot -u` (no X server needed for console programs; there is no
  `wine64` on `PATH`, use the full path). After a container restart, recreate `/run/user/0`.

## Where the port stands (2026-12-10)

- Recording: 545 CLI cases in [app-cases/](app-cases/) (inputs from
  [app-inputs/gen.py](app-inputs/gen.py)); the original replays 545/545.
- Front door: [app/](app/), replay 545/545, fallback rate 0.0%. Every command line goes through `cobra-rs` (routing, usage, help, flag errors, completion, version, external `tbls-<name>` subcommands) and `cmd-rs`; no bridge crate is linked into `rust/app`.
- Functional progress (`python3 rust/scripts/progress.py`, 2026-12-10), all 545 cases: 210
  rust-success (38.5%), 335 rust-error (61.5%, mostly generated trap inputs and README examples
  aimed at hosts that do not exist), 0 fallback. The 223 DB-matrix cases: 200 rust-success, 23
  rust-error. Report this split, not only the fallback rate.
- Wired via `cmd-rs`: `version`; `out` (json, yaml, config, md, dot, plantuml, mermaid), `ls`,
  `lint`, `diff`, and `doc` without ER images, for SQLite and `json://` sources. `coverage` only
  answers `--when` (via `cmdutil-rs`). Other sources (drivers in progress), ER images (gviz in
  progress), xlsx and `completion` decline to the original.
- Library crates compile a bridge unit's `port.rs` through `#[path]` (see `cmd-rs/src/lib.rs`,
  `drivers-sqlite-rs/src/lib.rs`): two bridge crates in one binary clash on their FFI symbols.
- SQLite is read by the pure-Rust `crates/sqlite-catalog` (ADR-016); no C anywhere in the build.
- Connection errors: `crates/gonet` ports Go's resolver and dialer texts as the released
  binaries behave (ADR-021, D4): on Linux Go's pure resolver for every lookup (`netgo`); the
  ported glibc/cgo path stays behind the non-default `System::cgo_resolver`; darwin keeps
  libSystem's `getaddrinfo`.
- Platforms (2026-12-10): `crates/gosys` is the one copy of Go's per-OS behavior (errno and
  signal tables for linux/darwin amd64+arm64 and windows, `FormatMessageW` on windows,
  `*PathError`/`ProcessState` texts, Unix and Windows `path/filepath`), generated from and
  checked against Go; every crate that printed an errno or handled a path uses it (wave 8:
  `awscore`, `gonet`, `gcpauth`, `tbls-expr` too; `os.Rename` = `MoveFileExW` on windows in
  `gosys::osfile`). `crates/goexec` uses darwin's `pipe` + `FD_CLOEXEC` under a fork lock like
  Go's `os.Pipe`; `crates/awscore` builds for windows (`USERPROFILE`, Go's SSO cache write).
  Cross check 2026-12-10 (`cargo check`/`clippy` of `rust/app`, scratch target dir): the
  remaining errors are in crates other agents own: darwin `drivers-sqlite-rs/src/open.rs`
  (`OFlag::O_LARGEFILE`, Linux-only in nix), windows `drivers-postgres-rs` (`std::os::unix`
  in `pq/config.rs`, `pq/conn.rs`, `pq/ssl.rs`); with those stubbed in a scratch copy every
  other crate type-checks for all three targets. gonet on darwin calls libSystem's
  `getaddrinfo` like Go (ADR-022, proposed); windows dials decline. Nothing was run on a Mac
  or Windows machine (lists in `crates/gosys/README.md`, `crates/goexec/README.md`,
  `crates/awscore/README.md`). Adversarial re-check 2026-12-11 (Linux, vs `./tbls`): awscore
  `probes/adv_paths_probe.py` and `probes/ssowrite_probe.py`, tbls-expr
  `probes/zoneinfo_probe.py`, gonet with `/etc` files replaced by directories (mount
  namespace), extdriver_e2e; fixed: non-UTF-8 `AWS_*`/`HOME` values decline (were printed
  lossily), numeric unknown SSO-token fields decline before the refresh request, two
  `ZONEINFO` error texts.
- Platforms, wave 9 B2 (2026-12-11, D11/ADR-022 update): the front door checks and lints for
  linux, darwin x86_64/aarch64 and windows-gnu with 0 errors. No CI (amended D11): the draft
  `.github/workflows/rust-port.yml` is git-excluded and not part of the port, and its
  `TBLS_RUST_CI` test skip was removed (verifier). Windows now dials and resolves like Go's netgo build (`gonet/src/windows.rs`),
  verifies TLS with CryptoAPI like Go (`gohttp/src/winverify.rs`), runs lib/pq's per-OS code
  (`GetUserNameExW`, `%APPDATA%\postgresql`), unix sockets (`gonet::unix`), long-path renames
  and external drivers/subcommands (`goexec`; `datasource-rs`/`cobra-rs` still decline there).
  Driver file reads use `gosys::osfile::read_file` (no raw errno numbers). Open: macOS TLS
  trust through Security.framework needs the user's approval (ADR-022 point 4); nothing has
  run on macOS/windows yet (live-check list in `crates/gosys/README.md`; `wine` here aborts).
  Verifier (ADR-022 point 7): 62 new differential cases vs `./tbls`, one decline fixed
  (unix-socket path with a NUL byte, `gonet::unix`).
- Open (found 2026-12-11, not in a crate of the platform package): Go `./tbls` creates
  `$SF_TEMPORARY_CREDENTIAL_CACHE_DIR`, `$XDG_CACHE_HOME/snowflake` or `$HOME/.cache/snowflake`
  (0700, parents 0755) at start-up for every command (gosnowflake's package-level
  `credentialsStorage = newSecureStorageManager()`), and logs a `level=WARN` line when
  `SF_TEMPORARY_CREDENTIAL_CACHE_DIR` is set but unusable; the front door does neither unless
  the Snowflake driver runs. The replay does not see it (its `HOME` already has the directory).
- JSON: Go 1.27.3's `encoding/json` is json/v2 underneath (GOEXPERIMENT=jsonv2 is on by
  default; the reference binary has `transformSyntacticError`, no v1 `decodeState`), so its
  error texts are v2's (`unexpected EOF` for every truncation, ``invalid escape sequence `\q`
  in string``, type errors with root type and JSON path). `crates/gojson` holds the shared
  syntax check, `json.Decoder` read-buffer model and `strconv.IsPrint` tables; `schema-rs`
  reproduces `json://` decode errors and duplicate-key merges (0 mismatches over 12,455
  mutations, see its README).
- External database drivers `tbls-driver-<scheme>` (2026-12-10) run in Rust
  (`cmd-rs/src/extdriver.rs` on `crates/goexec`: Go's argv, environment order and bytes,
  stdin/stdout/stderr, signal mask and dispositions, `fork/exec`/exit/signal texts); 80 scripted
  driver cases vs `./tbls` identical (`cmd-rs/tests/probes/extdriver_e2e.py`). `DEBUG=1` and
  `GODEBUG=execerrdot` decline. A command that declines after the driver ran (e.g. ER images)
  runs the driver again in the Go fallback. `tbls ls` measures any Unicode with go-runewidth
  (`cmd-rs/src/table.rs`, tablewriter v0.0.5; `tests/probes/ls_corpus.py`).
- Arguments that are not UTF-8 (wave 8 package U, 2026-12-11): the front door passes the OS's
  argv to `cobra_rs::answer_os`; a command line with a non-UTF-8 word (or `TBLS_DSN` /
  `TBLS_DOC_PATH` that is not UTF-8) runs as an escaped run (`config_rs::argbytes`: each invalid
  byte is U+10FF00+byte in the `String`s, turned back into Go's bytes at the file system and in
  what is printed). Answered as bytes: every cobra/pflag answer (`%q` as `\xff`), external
  `tbls-<name>` (name, args, `PATH`, `TMPDIR`, `TBLS_DSN`/`TBLS_CONFIG_PATH`), `-c`, `json://`
  paths, `out -o`/`-t`, `ls` patterns, `doc` doc path, invalid `--er-format`. Declined: other
  DSNs (`sq://<bytes>` needs `drivers-sqlite-rs` to open a byte path), `--when`, `__complete`,
  table/label filters, `--base-url`, `diff` DSN/doc path, Windows. Proof:
  `cobra-rs/tests/probes/argv_bytes.py` (see `cobra-rs/README.md`). Adversarial re-check
  2026-12-11 (`argv_bytes_adv.py`, 1257 more cases, 0 mismatched): fixed `$PWD` that is not
  UTF-8 (now declines, `gosys::filepath::getwd`) and the environment order of `tbls-<name>`
  subcommands (Go's order via `goexec::run_inherit`; `std::process::Command` sorted it).
- `github://` (`datasource-github-rs`: ghfs, go-github-client, go-gh auth, go-github v90 on
  `crates/gohttp`) is wired (2026-12-10); proved against `./tbls` on a scripted fake GitHub API
  (`tests/probes/e2e.py`). Declines: gh config files, `gh auth token` (ADR-020 item 5), GitHub
  App auth. Live checks with a real token are listed in its README.
- BigQuery (`drivers-bq-rs`) and Spanner (`drivers-spanner-rs`) are wired (2026-12-10), over
  `crates/gohttp` (pure-Rust TLS/HTTP/1.1/HTTP/2) and `crates/gcpauth` (Google credentials).
  Proved against the Go driver on scripted servers and the local emulators; live-account checks
  are listed in each crate's README.
- Snowflake (2026-12-11, `drivers-snowflake-rs`): OAuth client credentials, native Okta,
  WORKLOAD_IDENTITY (AWS/GCP/Azure/OIDC), the Linux MFA/OAuth token file cache, DSN proxies,
  non-Linux `CLIENT_ENVIRONMENT`, every result column type (JSON and Arrow), chunk failure
  texts, OCSP opt-in modes and CRL checks (`VerifyPeerCertificate` hook added to
  `crates/gohttp`) run in Rust; proof `tests/frontdoor/probe_auth.py` vs the Go probe (see
  its README). externalbrowser, OAUTH_AUTHORIZATION_CODE and the macOS/Windows keychain
  cache decline for the user's approval.
- Snowflake, Databricks, MongoDB TLS/X.509/replica sets and production-style DynamoDB are
  proved through the front door against Go `./tbls` (2026-12-10, 0 different; harnesses
  `tests/frontdoor/` or `tests/tools/frontdoor.py` in each crate, on
  `scripts/frontdoor_cloud.py` + `scripts/tlsfront.go.txt`); live accounts still unverified.
- Databricks SDK (2026-12-10, `drivers-databricks-rs` `src/sdkcfg.rs`, `src/sdkauth.rs`):
  `DATABRICKS_*`/`ARM_*`/`ACTIONS_*` configuration, `~/.databrickscfg` profiles, the default
  credential chain without external programs, 5-minute retries, Invalid SessionHandle retries,
  float/decimal/date/timestamp scanning and LZ4 Arrow run in Rust (203 replay fixtures vs Go,
  0 mismatches); the databricks/az CLIs (only when found on `PATH`) and Google strategies
  decline (ADR-020).
  Independent re-check 2026-12-11: 171 more SDK scenarios, 1,612 front-door steps and 147k
  value conversions vs Go; fixed float shortest-digit ties (Go rounds half to even) and the
  `read <path>: is a directory` text of a `file-oidc` directory (363 replay fixtures now).
- ADR-019 (no incidental telemetry) applied across the port (2026-12-10): `drivers-snowflake-rs`
  has no client telemetry and no cloud platform detection (login `"PLATFORM":["disabled"]`);
  the audit of every crate and of tbls' Go dependencies is in ADR-019. In-band client
  identification applied 2026-12-11 (wave 10 package T, table in ADR-019): no aws-sdk-go-v2
  `os/ lang/ md/ exec-env/ m/` User-Agent tokens, no Google `x-goog-api-client` metrics
  (BigQuery, Spanner, gcpauth STS), no databricks-sdk-go/sql-go environment tokens, no
  Snowflake `CLIENT_ENVIRONMENT` descriptive fields (`APPLICATION_PATH`, `OS_VERSION`
  `unknown`), MongoDB
  handshake `client` = application/driver/os.type; the differential tests normalize only
  those fields, on Go's side. Open for other owners: MySQL connection attributes,
  ClickHouse/MSSQL client host names, ClickHouse's `lv:go/...; os:...` client-name
  comment, azidentity's User-Agent.
- User templates (`templates:` in the config, README "Personalized Templates") run in Rust
  (2026-12-10) on `crates/gotemplate`, a port of Go's `text/template` (lexer, parser, exec,
  builtins, `fmt`) with a `reflect`-like value model, and `output-rs/src/tmpl.rs` (the Go
  values tbls passes: `*schema.Schema`, `*schema.Table`, ... with Go's type names, fields
  and method sets). A template Go cannot parse still declines (Go panics in
  `template.Must`); see the two READMEs for the rest.
- `http(s)://` with `dsn.headers` (`datasource-http-rs`) and `dsn.tls` for PostgreSQL,
  MySQL/MariaDB and SQL Server run in Rust (wave 4, 2026-12-10); json/v2 error texts are exact
  (`crates/gojson`). SQL-driver wave 7 (PostgreSQL sslmode/params, MySQL params/auth, SQL
  Server verification/NTLM + `azuresql://` Azure AD, ClickHouse TLS/HTTP/types, SQLite open
  params/WAL) is in progress.
- stdout/stderr write failures (ADR-023, 2026-12-11): `crates/gostdio` reproduces Go's
  `os.Stdout`/`os.Stderr` writes (errors dropped by `fmt`/cobra/tablewriter, checked only
  where `RunE` returns them: `completion`, `out` except yaml/config, `coverage -t json`;
  SIGPIPE death on fd 1/2, SIGXFSZ dropped, EAGAIN waits). `rust/scripts/stdio_harness.py`
  (88 command lines x stdout/stderr on `/dev/full`, a closed pipe with SIGPIPE default and
  ignored, EBADF, a closed fd, early-closing readers, `RLIMIT_FSIZE` partial writes, a
  non-blocking pipe, both on one pipe, the two broken in different ways), verifier run
  2026-12-11: 3,116 comparisons, 3,073 identical, 36 declined (`doc`, `out -t xlsx` under
  `RLIMIT_FSIZE`), 0 port mismatches (2 harness normalisation misses, fixed, `ext*` re-run
  140/140), 5 KNOWN. Verifier fix: writes to files Go opens itself (`out -o /dev/stderr`,
  `completion -o`, `BASH_COMP_DEBUG_FILE`, `doc`) run in `gostdio::file_writes`, so EPIPE
  there is the write's error as in Go, not a SIGPIPE death. KNOWN, in
  crates owned elsewhere: `eprintln!` in `drivers-mysql-rs` `src/proto.rs` (exit 101 when
  stderr fails; harness case `mysql-log`) and `drivers-databricks-rs` `src/env.rs`: use
  `gostdio::print`.
- Wave 9 lane A1 (2026-12-11, D2/D10/D3): `sqlite-catalog` names the 6th+ same-named view
  columns `a:5`, `a:6`, ... collision-free (ADR-017; the driver no longer declines them);
  hot journals are rolled back in memory and proven against Go's rollback byte for byte
  (ADR-016 addendum; `drivers-sqlite-rs/tests/probes/journal_probe.py`); text that is not UTF-8
  is carried as escapes from the reader through `schema-rs` (`gostr`, `Schema::holds_go_bytes`)
  to every output (ADR-018; `tests/probes/bytes_probe.py`: 0 mismatches). The drivers still
  decline such text until `cmd-rs` opts in for `out`/`doc`/`diff`:
  apply `research/adr018-cmd-rs.patch` (owned by the cmd-rs lane). Still declined on such a
  schema: ER images, user templates, `ls`/`lint`/`coverage`.
  Adversarial verifier (2026-12-11): fixed the counter's cubic cost (2,000 same-named
  columns: 18.6 s -> 0.7 s debug; hashed names, test `deterministic_suffix_wide`), the
  `pager_delsuper` reads of hot journals that name a super-journal (`disk I/O error: is a
  directory` as Go; `tests/superjournal.rs`), `out -t config` key order and quoting of Go bytes
  and xlsx sheet keys of Go bytes (ADR-018; `tests/go_bytes.rs` in both output crates). The
  patch was regenerated against the current `cmd-rs` (the old one no longer applied). Still
  declined with it: `--table`/`--include` arguments that are not UTF-8 on such a schema (cmd-rs).
- ADR-020 / D1 (wave 10, 2026-12-11): the authentication integrations that run a program or
  use the OS keychain run in Rust where Go runs them, on `crates/goexec` `run_spec` (no shell,
  Go's argv/env order/fds, deadlines): Snowflake `externalbrowser` and
  `OAUTH_AUTHORIZATION_CODE` (pkg/browser openers, loopback callback servers, ID/OAuth token
  caches), the macOS Keychain / Windows Credential Manager token cache (`security-framework-sys`
  + `core-foundation`, `windows-sys`; type-checked only, live Mac/Windows checks listed in the
  crate README), AWS `credential_process` (`sh -c`), Databricks `databricks-cli` and
  `azure-cli`, go-gh `gh auth token`. Proofs vs `./tbls`: browser_probe.py 45/45,
  credproc_probe.py 62/62, cli_probe.py 36/36, gen_cases_ghauth.py 30 + 1 declined (GitHub App).
  Still declined: Databricks `google-*`, gh config files, GitHub App auth, azidentity's
  developer-tool credentials (Azure CLI/azd/PowerShell) and interactive/device-code flows.
  D12 audit table in DECISIONS.md (ADR-020): no weaker method or TLS mode than Go anywhere.
- ADR-020 adversarial verification (wave 10, 2026-12-11): +30 credential_process, +27 browser
  (loopback-only listener, no inherited fds, no token in output checked on every run), +25
  Databricks CLI, +39 gh cases, all identical. Fixed: `credential_process` parse errors no
  longer print `SecretAccessKey`/`SessionToken` (masked `xxxxx`, deliberate deviation from Go);
  the missing `response is malformed.` log; `az` `expiresOn` errors (were declines); gh
  `config.yml`/`hosts.yml` read for the YAML subset gh writes (was a decline for every
  logged-in gh user); OAuth `state` never all-zero. Remaining: Databricks `google-*`, GitHub
  App auth, gh YAML outside the subset, azidentity developer-tool / interactive credentials,
  non-UTF-8 program output in errors.
- Wave 9 package B1 (2026-12-11; D5, D7, D8, D9; ADR-024..026, ADR-019 list): new
  `crates/godiag` (crash slot, DEBUG diagnostics, credential redaction). Go panics are
  ordinary error paths: the front door prints what Go printed before, Go's first stderr line
  (`panic: ...`; `fatal error: stack overflow` for alias recursion) and exits 2, no goroutine
  dump (bq/spanner/snowflake DSNs, goccy/go-yaml, interpolate overflow, go-pluralize and
  output-rs guards, `template.Must`, MySQL, SQL Server, BigQuery, Databricks, Spanner,
  DynamoDB/awscore, MongoDB key sites). `DEBUG=1` no longer falls back: same stdout and exit
  code as without it, plus a redacted Rust error chain and backtrace on stderr. Map order:
  fixed orders Go can produce (unrelatedTable, comment keys, aws_*, SQL Server keys,
  ClickHouse dependencies, SSO token fields). MongoDB lsid echoes are printed as received.
  lib/pq `.pgpass` warnings are deferred (printed once, as Go). Proofs:
  `cmd-rs/tests/probes/crash_order.py` (35 cases, 0 mismatched), `config-rs/tests/probes/
  panic_corpus.py` (820/820), `config-rs/tests/probes/lint_unrelated_order.py` (97/97 among
  Go's answers), bq JSON corpus (47 panics), MongoDB enckeys (2), datasource-rs DSN corpus
  (94 fewer declines). Remaining declines of this kind: Snowflake Arrow type assertions, Databricks
  `FetchResults`/Arrow LZ4 panics, MySQL non-RSA server key, goccy/go-yaml merge-map duplicate
  keys, ClickHouse `connection_open_strategy=random`, lane A crates' own panic sites
  (output-md-rs short row/viewpoint, output-yaml-rs, output-gviz-rs fonts, drivers-postgres-rs,
  schema-rs negative `er.distance`).
  Verifier (2026-12-11): re-ran every proof (crash_order 35/35 as reported) and 132 new
  adversarial front-door cases vs `./tbls` (D7 YAML tags/aliases/interpolation, bq/spanner via
  `--dsn`/config/doc/lint, templates, aws config quotes; D5 DEBUG on every printError path,
  cobra errors, external subcommands/drivers, secrets in argv/env/config/URLs; D8 orders).
  Fixed: (1) `godiag::redact` leaked the rest of a URL password holding an unescaped `@`
  (`u:se@cret@host` kept `cret`) or `/` (Go's `invalid port ":<password>"` echo); now hidden,
  with tests. (2) `doc` with a template `template.Must` rejects declined; now Go's panic line
  and exit 2 without half-written files (ADR-024 addendum, 5 `crashdoc` probe cases).
  Found, not fixed (outside D5/D7/D8/D9, pre-existing): goccy/go-yaml nesting deeper than the
  port's recursion guards (`crates/goyaml` parser 200, decoder 2000, format 1000) declines,
  e.g. `labels:` with 1,000 nested `[`, which Go answers; needs an iterative parser or a
  large-stack thread before `app lift`.
- Wave 9 package A2 (2026-12-11; D4, D6; ADR-021, ADR-027): reference build = the released
  `netgo` binaries. `tbls.netgo` built exactly like `.goreleaser/linux.yml` (static) replays
  the 545 cases exactly as the old reference `./tbls` does (both 517/545; the 28 others are
  the graphviz-pure ER image files of ADR-013; 0 cases where the two Go builds differ;
  `rust/scripts/netgo_compare.py`). `sqlite_json1` has no effect (no such tag in go-sqlite3
  v1.14.53). `crates/gonet` on Linux is `netgo` (Go's resolver and service table only;
  `LOCALDOMAIN`/`RES_OPTIONS`/`HOSTALIASES`, unknown `resolv.conf` options, NSS sources such as
  `resolve`/`sss`/`myhostname`/`mdns*`, nscd, `host.conf`/`gai.conf` no longer reach a glibc
  path or a decline); proof `crates/gonet/tests/probes/netgo_probe.py`: 554 probes vs Go
  `net -tags netgo` 542 identical + 12 GODEBUG debug-line deviations, 268 e2e runs vs
  `tbls.netgo` 260 + 8, 0 declined, 0 different. `GODEBUG` is ignored everywhere (ADR-027):
  removed declines in `cobra-rs` (external subcommands with any GODEBUG; `__complete`
  `execerrdot`), `datasource-rs` (external driver under `execerrdot`), `gonet` (`netdns`
  debug levels, `netedns0`), `gohttp` (`http2debug`; `http2client`, `tlsmlkem`,
  `tlssecpmlkem` no longer honoured), `drivers-mongodb-rs` (`x509rsacrt`), `config-rs`
  (http(s) DSN hosts with several colons now answered as Go 1.27's default). Kept for the
  user: `GODEBUG=fips140=on|only` still declines TLS (security policy; ADR-027 options).
  Adversarial verification (2026-12-11, fresh static netgo build): proofs re-run and
  confirmed (netgo_compare 0 build differences; gonet 727 probes / 340 e2e incl. 26 new
  `adv-*` configurations, 0 different); new `rust/scripts/godebug_compare.py` (145 front-door
  runs vs the netgo build: 102 identical, 43 approved deviations, 0 declined, 0 different).
  Fixed: `fips140=debug` (Go enables FIPS mode) now declines like `on|only`
  (`gohttp::fips140_enabled`); `netgo_compare.py --reference` (HANDOFF step 4 compared the
  new `./tbls` with itself). Documented in ADR-027: Go's start-up `fatal error: removed
  GODEBUG ...`/`fips140` panics are not reproduced (D6). Open, outside the package's crates:
  `drivers-mssql-rs/src/tls.rs` `skip_verify_config` ignores `fips140` (SQL Server's default
  login TLS and `TrustServerCertificate` connect with a non-FIPS offer): add the
  `gohttp::fips140_enabled()` decline there; `fips140=only` non-TLS crypto (ADR-027).
- Wave 9 package A3 (2026-12-11; D15; ADR-028): `output-xlsx-rs` writes the same bytes on
  every run: relationship ids numbered `rId3`, `rId4`, ... (Go: clock + random); everything
  else was already fixed (zero zip times, excl's member order, no docProps, miniz_oxide).
  Proof: ADR-015 comparison 7,530 workbooks / 76,345 parts vs Go, 0 mismatches, 0
  unsupported (was 17); `tests/deterministic.rs` (two runs identical, pinned digest). All 8
  declines of the crate closed except two narrow error-text ones: Go's NFKC algorithm for
  sheet keys (`src/gonorm.rs`; stream-safe CGJ, Go's Unicode 17 unassigned runes inert;
  `tests/fold.rs` 0 differences over every rune, Go's properties/pairs, 86,240 names),
  Zip64 exactly as Go 1.27 `archive/zip` (`tests/zip64.rs`, 7 Go archives up to 5 GiB),
  temp-directory errors as Go's texts (`stat`/`mkdir`, fixed `excl_<n>` name), the nil-file
  crash via ADR-024, a failed temp-copy write fails the command (exit 1; Go fails earlier,
  staging). Adversarial verification (same day): 92 front-door cases vs Go, 200,000 random
  sheet keys vs Go, disk-full and fd-limit runs; new deviations for the user's review in
  ADR-028 (Go's workbook breaks with an unclean `TMPDIR` such as `./tmp`, a nearly full
  `TMPDIR` or few file descriptors; the port's never depends on the directory). Proposed inputs `obl-out-xlsx-file` / `obl-out-xlsx-stdout`: at re-recording
  their bytes come from the front door and differ from Go's on every Go run, so step 6 below
  fails on them too; they are approved deviations (D15) once `cargo run --example
  xlsx_compare -- <go.xlsx> <rust.xlsx>` (in `rust/output-xlsx-rs`) prints `same`. Still for
  the user: removing the leaked `$TMPDIR/tbls.xlsx<random>` copy (ADR-015/028).
- Remaining before `app lift`: fallback closures, and the obligation registry (189 items, user
  review). DONE 2026-12-13 (W12 obligations package, below).
- W12 obligations + final re-recording (2026-12-13; D4, D13-D16): `./tbls` is now the netgo
  release build (ADR-005, ADR-021; `netgo_compare.py` 0 build differences). Recording: 738
  cases (`rust/app-inputs/gen.py`: reviewed obligation inputs, `route-eq-*` `--flag=value`,
  `w6-*`, group-C `obl-*`, `kept-traps.jsonl`); ADR-013 acceptance: the 545 previous cases
  unchanged; replay 738/738, fallback 0.0%; netgo Go build 704/738 identical, the 34 others
  only ADR-009/013 ER images (32) and ADR-028 xlsx (2, `xlsx_compare` same). Obligations:
  `rust/obligations-bindings.toml` (147 bindings), 36 individual waivers (ADR-034..069), 6
  family attestations (ADR-070..075); `rust-anything obligations . --check` passes;
  reconciliation of all 189 items: `research/obligations-reconciliation.md`. Fixed on the way:
  `(*os.File).Close` errors (md pages, `out -o`, `completion -o`) via `gosys::osfile::close`;
  proof `rust/scripts/env_faults.py` (strace fault injection + removed cwd + socket, 13/13 vs
  Go). Review correction: datasource.go:135 (`dburl.Open`) is reachable (Snowflake DSN parse).
  Re-record again with the same command (`python3 rust/app-inputs/gen.py >
  rust/app-inputs/cases.jsonl && rust-anything app record . --inputs
  rust/app-inputs/cases.jsonl`); traps are a 300 sample of a pool that grows with the inputs,
  so compare old and new by arguments (not trap names) and keep dropped traps in
  `kept-traps.jsonl`.
- Old note, done: output formats (`output/yaml`, `output/config`, `output/dot`, `output/mermaid`,
  `output/plantuml`, `output/md`), then `lint` (config/lint.go), then the other drivers.
  Debug a decline with `cargo run --example why -- <command> <args>` in `rust/cmd-rs`, from a
  copy of `rust/app-cases/files`.

- Wave 11 package P2 (2026-12-11; tbls-expr, gotemplate, goyaml, gojson, schema-rs; ledger
  `research/feature-parity-ledger.md`): tbls-expr never declines (address placeholders
  `0x4f8300`/`0xc000010000`, Go's type-descriptor key order, compiler-panic errors with a fixed
  stack, bytes end to end through `gobytes` and the new `is_allowed_to_execute_bytes`, non-UTF-8
  `ZONEINFO`/zone names, no parenthesis depth limit, amd64 Exp/Log everywhere); gojson never
  returns `UNSUPPORTED_SYNTAX`; goyaml closes hex-float boundaries, pointer aliases, D8 merge
  keys and `!!timestamp` with offsets (via `tbls_expr::gotime`; config-rs corpus 42,833
  identical); gotemplate closes complex/imaginary/hex-float constants, float32 parameters and
  address printing; schema-rs `null` elements Repair walks are Go's crash, collect has no depth
  limit. Still open (ledger): deep nesting in goyaml/gotemplate (needs the command on a 1 GiB
  stack: front door), `%` in template names, byte strings in gotemplate, schema nil elements
  Go keeps (model + output crates), cobra-rs must call `is_allowed_to_execute_bytes`.
- Wave 11 P2 verifier (2026-12-11): gotemplate now prints float32/complex64 and `[]byte` like Go,
  sorts any map key kind, reports `eq` on uncomparable interfaces with Go's runtime error, formats
  `%.999999f`, builds struct zero values from `TypeInfo::field_types`, parses on its own sized
  thread (no nesting limit) and checks the real stack when executing; goyaml's comment-in-
  parseToken site is an internal error (unreachable). **P1 action:** run commands on a large-stack
  thread and call `gotemplate::set_stack_budget(bytes)` and `goyaml::set_stack_budget(bytes)` at
  its top; that closes `{{template}}` recursion (Go's 100,000) and goyaml/gotemplate deep nesting
  (adversarial corpus on 1 GiB: 2,840/2,840 identical). Still open: byte strings in gotemplate,
  goyaml scanner `bad(...)` invariants, output-rs data gaps (P3; `user_templates.rs` must count
  `o=None` address cases and decide how `dict.Dict` prints: Go shows `sync.Map` internals with a
  random seed).
- Wave 11 package P2R (2026-12-11; tbls-expr, gotemplate, goyaml, gojson, schema-rs, new
  `crates/gostack`, `app/src/main.rs`; ledger section P2R): no Go fallback left in these crates.
  The front door runs every command on a 1 GiB `main` thread; goyaml/gotemplate check the
  thread's real stack (`gostack`, no `set_stack_budget` any more) and report Go's stack overflow
  past it (Go's `{{template}}` depth 100,000 and paren depth 10,000 apply). gotemplate strings
  are Go's bytes (`gobytes`, `parse_go_bytes`, `execute_bytes`); unrecorded slice nil-ness/
  capacity follow `append` from nil (`go_append_cap` = Go's growslice). goyaml keeps non-UTF-8
  `!!binary` strings and rune-cutting re-indentation as `gostr` escapes; scanner `bad()` sites
  proven unreachable. schema-rs keeps nil enum/label/trigger/group elements
  (`Schema::nil_elements`, JSON prints `null`) and duplicate-key backing-array tails.
  **P3 action:** consult `Schema::nil_elements()` in YAML/config (`null`), Markdown (crash on
  nil enums/labels), xlsx (crash on nil triggers); drop output-rs's two template declines (use
  `Template::parse_go_bytes` for non-UTF-8 template files and `execute_bytes`, which works
  inside a `gostr::Scope`). **P1 action:** `cobra-rs` `--when` `Crash` arm and cmd-rs
  `when` `decline(r)` are dead (tbls-expr never produces `Crash`); config-rs must treat goyaml
  string escapes as Go bytes (argbytes convention).
- Wave 11 P2R verifier (2026-12-11; ledger "P2R verifier"): goyaml now fails like go-yaml
  past `maxDecodeDepth` (`exceeded max depth`, = `./tbls` at the boundaries; P2R had
  dropped the cap and succeeded past it); the front door's command thread reserves up to
  16 GiB (`gostack::LARGE_STACKS`; Rust frames are up to ~10x Go's, 1 GiB failed on nesting
  Go completes) and gotemplate parses on the caller's thread or the largest grantable stack;
  schema-rs crashes on a negative distance only when a relation cycle is reachable (Go
  completes otherwise). **Blocking for app lift (P3):** until output-rs writes templates with
  `execute_bytes` and output-yaml/md/xlsx consult `Schema::nil_elements()`, `"\xff"` template
  constants and `null` enums/labels/triggers/groups give wrong output (they used to fall back
  to Go).
- Wave 11 package P4 (2026-12-11; sqlite-catalog, drivers-sqlite-rs; ledger section P4):
  no Go fallback left except the approval items. Locks (busy handler with `_busy_timeout`,
  RESERVED = journal not hot, live WAL readers), `unix-dotfile`, `modeof=`/`readonly_shm=`,
  `_auto_vacuum`/`_journal_mode`/`_locking_mode` and tbls' second connection (`open::Wait`,
  `database is locked` after the timeout), WAL side-file errors, FIFOs/devices, overlong
  paths/links, native Windows open; catalog: CREATE TABLE AS/TEMP rows, trigger and NULLS
  texts, CHECK/generated resolution through the view resolver (`self_reference`), DEFAULT
  constness, REAL `%!.17g`, UTF-16 BLOB rows, SQLite's expression height (also across inlined
  views), fts3tokenize/eponymous/fts5 config/fts4 content views/rtree shadow texts, read-only
  PRAGMAs through spliced names. Tests `drivers-sqlite-rs/tests/w11.rs` (155 Go-recorded
  databases), `w11_open.rs`, strict `open.rs` (2,361, 0 declined). Needs approval: SQL other
  than PRAGMA via spliced names, PRAGMA setters, an fts5 config view, and the files Go writes
  (journal_mode/auto_vacuum conversions, WAL checkpoint, empty-file page 1).
  P4 verifier: a DSN query value that is not UTF-8 no longer declines in the driver
  (`open::go_parse_query`, test `query_values_that_are_not_utf8`). Cross-package blockers
  before app lift: `datasource_rs::dburl` declines such queries first, and no command calls
  `schema_rs::gostr::allow_go_bytes(true)`, so a SQLite schema with non-UTF-8 text still falls
  back to Go in every command (Go succeeds there).
- Wave 11 package P4R (2026-12-13; sqlite-catalog, drivers-sqlite-rs; ledger section P4R):
  the fts5 `%_config` evaluator now ports JSON (`eval/json.rs`, JSONB), date/time
  (`eval/date.rs`, glibc `localtime_r` rules in `eval/localtime.rs`), `pragma_*` TVFs (SQLite
  hash orders in `sqlhash.rs`), UTF-16 databases, deep rtree scans and rtreecheck, fts
  `content=`/contentless, VIRTUAL generated columns, ADD COLUMN defaults, recursive CTE ORDER BY,
  the LIMIT-subquery flattening and the remaining functions (fts5cfg 268 Go-recorded, 266
  identical; ~14,000 expressions vs go-sqlite3 0 unexplained). ADR-029 point 1 implemented
  (backticks escaped: crafted names read their own object; w11/analyze/open expectations
  marked). `open.rs` opens Go's bytes of escaped file names: cmd-rs can drop its
  "sqlite: a database path that is not UTF-8" stop in `source.rs` (P1/INT). Still
  `Unsupported`: planner-dependent `version` row orders (user decision); Windows `localtime`
  without `TZ` reads UTC. P4R verification (2026-12-13): fts4aux and fts5vocab rows ported
  (`eval/fts3aux.rs`, `eval/fts5vocab.rs`, 46 new Go-recorded fts5cfg cases, all identical).
- Wave 11 package S3 (2026-12-13; sqlite-catalog, drivers-sqlite-rs, new
  `crates/gosys/src/wintz.rs`; ledger section S3): no `Unsupported` left in either crate
  (`sqlite_catalog::Error` lost the variant). Planner-dependent fts5 `version` rows use the
  plain scan order (ADR-031 point 3; `tests/fixtures/fts5cfg/deviations.txt`: `pl_index`);
  subtypes follow SQLite's flattener (`eval/flatten.rs`); `UNION ... LIMIT 1`, scalar-subquery
  column errors; `pragma_integrity_check`/`quick_check` run SQLite's checks (`integrity.rs`,
  read-only connections skip CHECK: `Pager::read_only`); Windows `localtime` follows msvcrt
  (`GetTimeZoneInformation` via `gosys::wintz`, `windows-sys` feature `Win32_System_Time`
  added to gosys); column `PRIMARY KEY DESC` of WITHOUT ROWID tables fixed. S3 verifier: table and
  index B-trees are read the way SQLite's cursor reads them (`Pager::walk_tree`: masked cell
  pointers, shared child pages read twice, header size 0 and serial types 10/11 as NULL), so
  damaged pages give Go's rows and integrity reports. Open: fts `xIntegrity` of damaged
  full-text indexes (ledger S3). fts5cfg 361 Go-recorded cases (1 approved deviation).
- Wave 11 package P11 (2026-12-11; drivers-databricks-rs; ledger section P11): no Go fallback
  left (`Error::Unsupported` only for recorded Go panics). DSN driver options (incl. the
  user's `userAgentEntry`), session parameters in key order (D8), Reyden/`useKernel` as Go's
  default build (kernel not compiled in), redirects, IPv6 endpoints, ZSTD Arrow bodies,
  Arrow schemas from the Thrift schema, Go's `unhandled type` errors, values in the session
  `timezone`, non-UTF-8 text as ADR-018 escapes, SDK `skip_verify`/SPOG hosts/interpolated
  default profile/ARM errors/`Retry-After` dates, `google-credentials` and `google-id`
  (`src/google.rs` on crates/gcpauth), OAuth U2M (`src/u2m.rs`). `DATABRICKS_LOG_LEVEL`: Go
  writes nothing after the init line (tbls' databricks driver disables zerolog globally), the
  port neither; `zlog::init_lines_for` gives cmd-rs the ConsoleWriter form (P1). Deviation:
  SDK unmarshal errors end before Go's request dump (random traceparent). Open (shared
  crates): Go's `doc`/`diff`/`out -t xlsx` panic on an FK to a table that is not analyzed
  (schema-rs + outputs). Tests `tests/closures.rs`, `tests/u2m.rs`, replay fixtures updated.
- Wave 11 P11 verifier (2026-12-11; drivers-databricks-rs): Arrow batches are now read as
  Go's scanner reads them (lazily per row: decode errors, unhandled types, rowCount mismatches
  and short CloudFetch files fail only that row's `rows.Next`, which tbls ignores, instead of
  the query); arrow-go's recovered reader panics (corrupt LZ4/ZSTD, short compressed buffer,
  nesting past 64) are errors, not recorded crashes; schemas deeper than 100,000 levels no
  longer fail; nested JSON writes `\ufffd` for invalid bytes as Go. Tests:
  `unreadable_batches_fail_the_row_not_the_query`, `arrow_reader_panics_are_recovered_errors`.

- Wave 11 package P10 (2026-12-11; drivers-snowflake-rs; ledger section P10): no Go
  fallback left (`Error::Unsupported` only for recorded Go crashes, D7, and declines passed
  through from shared crates). New: gosnowflake's leveled logger with every driver line
  (`tracing=...`), easy logging (`clientConfigFile` and the config-file search), the
  connectivity diagnosis, SPCS tokens, `TOKENACCESSOR`, AWS WIF role chaining and outbound
  token, the full Arrow type model, deterministic chunk downloads, Go's HTML entity table,
  OCSP/CRL asn1/time/name semantics, Go's package-init `$HOME/.cache/snowflake`. Verifier
  (same day) added: the diagnosis' certificate details, `checkProxy`, `fetchCRL` and its
  OCSP/CRL check; the CRL/OCSP validators' log lines; the OCSP GET fallback on asn1 errors;
  accept-error handling of the sign-in listeners (checked against Go `./tbls` with a local
  TLS server and CRL). Open (shared crates): a gohttp dial hook for the diagnosis'
  remote-IP info line (P5); awscore AssumeRole without `DurationSeconds` (P6); cache-dir
  creation for non-Snowflake commands (P1).
- Wave 11 package P12 (2026-12-11; drivers-bq-rs, drivers-spanner-rs, datasource-rs,
  datasource-http-rs, datasource-github-rs; ledger section P12): no Go fallback left except
  Go-crash sites (godiag, D7) and one site waiting for a byte-path runner in cmd-rs (P1): a
  `tbls-driver-*` in a non-UTF-8 PATH directory. Verifier: `%FF` percent-decoding kept as Go's
  bytes (datasource-rs `gobytes`, ADR-018 escapes; Go-byte escaping, `%#v`/`%q` = `"\xff"`,
  case mapping, key order), closing P1's `%#v` item; drivers must still write
  `gobytes::unescape` bytes on the wire (`my://.../testdb%FF` succeeds in Go, fails in Rust:
  drivers-mysql-rs, P7); `sq:` names with such bytes stay stopped until drivers-sqlite-rs opens
  Go's bytes (P4). New: gh config in full YAML
  (vendored libyaml-safer with yaml.v3's scanner), GitHub App auth, BigQuery redirects and
  project detection, grpc-go WARNING/INFO logs and gax warnings for Spanner,
  `Analysis::HttpResource` / `GitHubContent` (cmd-rs should route them).
- Wave 11 package P7 (2026-12-11; drivers-postgres-rs, drivers-mysql-rs; ledger section P7):
  no Go fallback left except recorded Go crashes (D7) and the ADR-018 gate shared with
  drivers-sqlite-rs (text that is not UTF-8 is carried as Go's bytes and handed out once
  cmd-rs sets `allow_go_bytes`, P1). New: database/sql's pool and bounded `ErrBadConn`
  retries for both drivers, lib/pq's full result decoding (text and binary formats,
  timestamps through `tbls_expr::gotime`), lib/pq `readBuf` panics, cgo `getpwuid_r`,
  go-sql-driver LOCAL INFILE / multi-results / long data / sequence and timeout texts,
  `fips140=only` crashes, MySQL log lines through gostdio (stdio harness KNOWN entry
  dropped). Probes: `drivers-postgres-rs/tests/probes/w11_*.txt`.

- Wave 11 package P1 (2026-12-11; app, cmd-rs, cobra-rs, config-rs, cmdutil-rs, gosys,
  goexec, gostdio, godiag, goslog; ledger section P1): no "let Go answer" left in these crates
  except one cross-package stop. `golog::init` cannot fail (zerolog ConsoleWriter on a
  terminal, Go's `time.Local` via `tbls_expr::gotime`); escapes are collision-free (a real
  U+10FF80..U+10FFFF is carried byte by byte, `argbytes` = `gostr`), and a run is escaped when
  argv, `TBLS_DSN`/`TBLS_DOC_PATH` or the working directory is not UTF-8 or holds such a
  character; `--when`, `__complete`, patterns, `diff`/`out -t config` byte paths, `${VAR}`
  bytes and byte slicing, non-UTF-8 environment values, IP-literal `MaskedDSN`
  (`netip.ParseAddr`), go-pluralize simple case mapping and byte slicing, ADR-018 in every
  command (`ls`/`lint`/`coverage` too), RLIMIT_FSIZE as an ordinary write error, gosys/goexec
  texts total, goslog through `gostdio`. The front door's three aggregation sites go through
  `units/cmd.rs` `unanswered` (Go until lift; `TBLS_RUST_NO_FALLBACK=1` already gives the
  lift's `internal_error`, exit 1, never Go). Left for other packages: drivers-sqlite-rs must
  open Go's bytes of a file name (P4, one line, then drop the stop in `cmd-rs/src/source.rs`),
  output-xlsx-rs non-UTF-8 TMPDIR error text and output-md-rs write errors as `Unsupported` (P3;
  cmd-rs already turns the latter into Go's `write <path>: <errno>`),
  datasource-rs's dburl `%#v` dump of byte DSNs (P12, error text only). Proof:
  `cmd-rs/tests/probes/w11_p1_probe.py` (88 vs `./tbls`, 86 identical; SQLite byte path, xlsx RLIMIT text),
  `cobra-rs/tests/probes/argv_bytes.py` (1,526: 1,470 identical, 56 known, 0 declined),
  `argv_bytes_adv.py` (1,257 identical), stdio harness RLIMIT modes (18 xlsx known),
  config-rs `tests/w11_p1.rs` (2,100 Go-recorded).
- Wave 11 package P6 (2026-12-11; crates/awscore, azidentity, gcpauth; ledger section P6): no
  decline left; `Unsupported` only carries D7 crashes. Ported: Azure CLI / azd / PowerShell,
  interactive browser, device code, Pipelines, on-behalf-of, every managed-identity source,
  PKCS#12, ADFS/dSTS, regional authorities, `AZURE_SDK_GO_LOGGING`; GCP gdch, AWS- and
  executable-sourced external accounts, EC/Ed25519 keys, x/oauth2 id_token; AWS 307/308
  redirects, body read errors, `encoding/xml` syntax errors, json/v2 `time.Time` members,
  non-UTF-8 env values (paths keep their bytes via U+10FF80..U+10FFFF, the same mapping as P1).
  Verifier added: AWS login-session refresh (`awscore/src/login.rs`, signin + DPoP), Azure
  WS-Trust federated realms (`azidentity/src/wstrust.rs`, azidentity now depends on awscore
  for `encoding/xml`), GCP Regional Access Boundary (`gcpauth/src/rab.rs`). Still open
  (Go succeeds, Rust errors): GCP client-certificate mTLS / `GOOGLE_API_USE_MTLS_ENDPOINT=always`,
  S2A, DirectPath on GCE, X.509 external-account source. For others: drivers-dynamo-rs
  `tests/fixtures/aws/unsupported.txt` drops only `endpoint_discovery_enabled` (P9; the
  fixture's `login_session_expired` key is not PEM, Go and Rust both crash there, D7);
  drivers-bq-rs calls `ClientAuth::regional_access_boundary(url)` for `X-Allowed-Locations`
  (P12); drivers-mssql-rs wires the new azidentity constructors (P8).
- Wave 11 package P5 (2026-12-11; crates/gohttp, crates/gonet; ledger section P5): no Go
  fallback left except TLS 1.0/1.1 + CBC (`tls.rs` `build_rustls`, NEEDS USER APPROVAL). New:
  IDNA (`idna` crate), HTTP/1.1 Trailer, Expect: 100-continue, 101, any proxy scheme, h2 via
  HTTPS proxies, x/net/http2 texts and retries, X.509 name constraints and policies
  (`constraints.rs`, `policies.rs`), RSA-PSS, P-224 (`p224`), OCSP EXPLICIT leniency, EC key
  derivation, FIPS 140-3 ClientHello (`fips140_mode()`), embedded-tzdata `time.Local`;
  gonet: glibc/cgo resolver deleted (never enabled), empty-host dials, darwin named ports and
  SRV/TXT, Go's pdqsort for SRV, `lookup_txt_bytes`. Proof: http_diff 353/354 (1 = TLS 1.0),
  x509 592/592 + 20/20, OCSP 0 different, kx FIPS hello equal. Open: macOS SecTrust (darwin
  still uses on-disk roots), mongodb should use `lookup_txt_bytes` (P9), http_diff
  `x-socks-https-default-port` depends on nothing listening on 127.0.0.1:443.
- Wave 11 package P8 (2026-12-11; drivers-clickhouse-rs, drivers-mssql-rs; ledger section P8):
  no Go fallback left; `Unsupported` only for D7 crashes and what gonet/gohttp/azidentity
  pass on. ClickHouse: `debug=true` log (slog TextHandler, `src/slog.rs`), database/sql pool
  semantics (health check, `ResetSession`, `DB.retry`, `driver: bad connection`), ZSTD frames
  (`ruzstd`), brotli (`brotli-decompressor`, new pure-Rust dependency), every column type with
  `convertAssign` scans, totals/extremes, full client-side binding, Go-text wire errors,
  deterministic choices for Go's random/map orders. SQL Server: ADO/ODBC strings, Always
  Encrypted (live-proved), text/ntext/image/sql_variant, RETURNVALUE, the remaining fedauth
  workflows (ADR-020 browser/device code/az/azd, Pipelines, OBO), setupTLSCommonName, FIPS
  140-3 in the skip-verify TLS config, Duration wrap, `Invalid TDS stream` / `net.OpError`
  texts. OPEN (errors): EPA over TLS 1.2 (tls-unique), ClickHouse `Dynamic`/`JSON`/`QBit`
  values. Probes: `drivers-clickhouse-rs/tests/probes/w11_p8_ch.py.txt` (36/36),
  `drivers-mssql-rs/tests/probes/w11_p8_ms.py.txt` (15/15).
- Wave 11 package P6R (2026-12-11; gcpauth, drivers-bq-rs, drivers-spanner-rs, awscore
  AssumeRole; ledger section P6R): restart of the P6R run stopped by the spend limit (its
  cert/ECP/X.509 work kept; its ECP gob decoder fixed). S2Av2 client (`gcpauth::s2a`, own
  bidirectional HTTP/2 gRPC client `h2bidi`) wired into BigQuery and Spanner and proved
  against s2a-go's fake S2A + Go's client; X.509 subject token proved against Go (14 cases);
  ECP RPC proved against ECP's test signer; DirectPath decision/warnings as Go. Still errors
  where Go succeeds: remotely held client keys (ECP, S2A-issued certificates) need a gohttp
  remote-signing hook (P5's crate), and DirectPath (xDS + ALTS) is not ported yet.
- Wave 11 package P3 (2026-12-11; output-rs, output-md-rs, output-gviz-rs, output-xlsx-rs,
  output-yaml-rs; ledger section P3): no Go fallback left; `Unsupported` only carries D7
  crashes. New: every tbls method a user template can call (`output-rs/src/tmpl_methods.rs`:
  marshaling, `ToJSONObject`, `Clone`, `FindRelation`, `Sort`, `Repair`, `Scan`,
  `Unmarshal{JSON,YAML}`, in-place `NormalizeTableNames`/`Viewpoints.Merge`); in-place
  changes reach later pages, images and `schema.json` through `tmpl::current` (md pages now
  render after `--rm-dist` and the images, as in Go). The stopped run's work was audited
  (its non-UTF-8 ER and font work kept; nothing it turned into an error was left so). The
  xlsx temp copy Go leaks is removed (ADR-028 addendum). Shared files touched: none outside
  the P3 crates except `app/Cargo.lock` (output-rs now depends on gojson, goyaml,
  output-yaml-rs). Known deviation: variables bound by `index`/`range` before an in-place
  change keep their values (Go's are reflect slots). Proof: `output-md-rs/tests/template_methods.rs`
  (15 Go cases) and the front door vs `./tbls` (same templates, ER-template renames, non-UTF-8
  ER images on 5 databases x svg/png/jpg).
- Wave 11 P3 re-run (2026-12-13; ledger "P3 re-run"): re-scan found no Go fallback in the
  output crates. The stopped run's regenerated user-template corpus showed Go's nil versus
  empty slices in template data (now modeled: table templates' `Tables`/`Relations`,
  filtered viewpoint schemas, groups) and an address-keyed record leaking between runs
  (fixed: all such records end with the outermost `tmpl::Run`); `user_templates.rs` 0
  mismatched, 0 Unsupported. **Cross-package (P1/P12):** the loader should call
  `output_rs::tmpl::note_non_nil_slices(&s, NonNil{..})` before output (JSON `"tables": []`
  / `"relations": []`; drivers: `Tables` for PostgreSQL, MySQL, SQLite, SQL Server, Spanner,
  MongoDB, DynamoDB, BigQuery, Snowflake, `Relations` for the first five; after an
  `include`/`exclude` that excluded a table also `column_relations`), and `out --viewpoint`
  should call `note_viewpoint_schemas(&full_schema)`; until then an empty top-level slice
  reads as nil (only `ne .X nil`, `eq .X .X` and `%#v` see it).
- Wave 11 package P9 (2026-12-13; drivers-mongodb-rs, drivers-dynamo-rs; ledger section P9):
  no Go fallback left in either crate (`Unsupported` only for recorded Go panics or another
  crate's answer passed on). mongo-go-driver's logger runs (`MONGODB_LOG_*`,
  `MONGODB_LOG_PATH`; pool cleared/ready, single "Waiting" line, monitor ids from `[-2]`),
  X25519 / ML-DSA / P-224 encrypted keys are re-marshaled, OIDC Azure/GCP replies and the
  MONGODB-AWS server message decode as Go does, credential bodies are read as Go's decoder
  reads them. Harness lists of declined cases are empty (mongo) or list only Go panics
  (dynamo `login_session_expired`); `tests/analyze.rs` masks lsid UUIDs. **Cross-package:**
  gohttp `x509_key_pair` should say `tls: found unknown private key type in PKCS#8 wrapping`
  for X25519 keys and accept ML-DSA client keys (Go 1.27 signs with them); gohttp headers
  cannot carry non-UTF-8 bytes (IMDS tokens sent as U+FFFD); awscore skips Go's
  `DescribeEndpoints` request and its WARN lines under endpoint discovery. Verifier
  (2026-12-13): logged `operationId`/`requestId` values now follow Go's shared request id
  counter (legacy handshakes take two ids, streaming start three more; were 5 low), and the
  URI's `serverMonitoringMode` is ignored as v1.17.10 ApplyURI ignores it
  (`tests/mlog.rs` `live_operation_ids_like_go`).
- Wave 11 package P6R2 (2026-12-13; gohttp `tls/remote.rs` + darwin trust, gcpauth,
  drivers-spanner-rs, drivers-bq-rs; ledger section P6R2): the last Go-succeeds errors of P6R
  are gone. gohttp `tls::Certificate::with_signer` (remote `crypto.Signer`: Go's schemes,
  digests, `SignerOpts`, error texts) carries ECP keys and S2A-issued certificates
  (`ecp::NOT_IMPLEMENTED`, `s2a::REMOTE_KEY_NOT_IMPLEMENTED` deleted; `ecp_tls_probe` 12/12 and
  `s2a_probe` identical to Go). DirectPath is ported: gcpauth `xds/` (google-c2p bootstrap,
  ADS client, LDS/RDS/CDS/EDS with grpc-go's validations) and `alts.rs` (handshaker client,
  ALTSRP_GCM_AES128_REKEY), drivers-spanner-rs `Endpoint::DirectPath` (ALTS for DirectPath
  clusters, TLS for CFE ones), proved by `tests/dp_probe.rs` against go-control-plane, grpc-go's
  fake handshaker and grpc-go's own client. macOS trust uses Security.framework
  (`gohttp/src/darwinverify.rs`, needs a live Mac run). Shared edits: one line in
  `gohttp/src/tls/legacy.rs` (`signing_key`, GoVerifier `tls12` field) for the legacy-TLS
  package; gcpauth gained `aes-gcm`, `hmac`, `regex` (pure Rust, already in the lock), gohttp
  `security-framework-sys`/`core-foundation-sys` on macOS only. Verifier: GCE detection for
  DirectPath now per OS as Go (Windows runs `powershell.exe Get-WmiObject -Class Win32_BIOS`;
  macOS: not GCE, no log); darwin trust gained Go's distrusted-SPKI check. Open: metadata.OnGCE
  "try harder" on Windows reads the registry (needs a gosys registry reader; timing only).

## User-configurable logging (ADR-019), 2026-12-10

Reproduced (`crates/goslog`; proofs in each README): `GOOGLE_SDK_GO_LOGGING_LEVEL` for BigQuery,
Spanner and gcpauth's token/metadata requests, Spanner's client-options log, the
`GRPC_GO_LOG_*` values that print nothing, Snowflake `tracing=error|fatal|off|<unknown>`,
`DATABRICKS_LOG_LEVEL`'s init-time lines (every command; `cmd_rs::golog`), `MONGODB_LOG_*`
values that leave the logger off. Still declined (listed in ADR-019 for the user): grpc-go
WARNING/INFO, gax experimental logging, gosnowflake info/debug tracing and easy logging,
databricks-sql-go at info and below, mongo-go-driver logging on, `DEBUG` stack traces,
`GODEBUG=http2debug=1|2`.

## Pending: benchmark Go vs Rust after the migration (user request, 2026-12-10)

Run once the cloud-driver, TLS and audit workflows have landed and replay is 545/545, on a quiet
machine (no agents or builds running; the container has 4 vCPUs, so report medians and spread,
not single runs). Write results to `research/benchmarks.md` with the raw data and charts.

- Builds compared as shipped: Go per `.goreleaser/linux.yml` (`netgo,timetzdata,sqlite_fts5,
  minicore_disabled`, static, `-s -w`) vs the Rust front door in release mode (also with
  `lto = "fat"`, `codegen-units = 1`, `strip = true`, reported separately).
- Execution time: `doc`, `out` (each format), `lint`, `diff` against every compose DB and
  `json://` (the latter isolates tbls from DB latency). Tool: `hyperfine` (pure Rust dev tool).
- Cold startup: `tbls version` / `tbls --help` after evicting the binary from the page cache
  (`posix_fadvise DONTNEED`), and warm startup separately.
- Peak memory and CPU: `getrusage` per run (max RSS, user + sys time, CPU utilisation).
- Binary size: stripped and unstripped, plus the size of each dependency (`cargo bloat`).
- Schema sizes: small (testdata), medium (~200 tables), very large (~5,000 tables, ~100k
  columns, many relations), generated in the scratchpad (never under `testdata/` or `sample/`),
  loaded into PostgreSQL and as `json://`.
- ER rendering: `out -t svg/png/jpg` and `doc` with and without `--er-format` images, per table and
  whole schema; go-graphviz vs graphviz-pure.

## Before running anything

1. DBs up and loaded: `scripts/cloud-dbs.sh` (cloud sessions run it at start). DynamoDB needs
   the `aws` CLI (`pip install awscli`) and `AWS_ACCESS_KEY_ID=dummy AWS_SECRET_ACCESS_KEY=dummy
   AWS_DEFAULT_REGION=ap-northeast-1 ./testdata/ddl/dynamodb.sh`.
   After the database containers restart, DynamoDB Local is empty (rerun the script above) and
   MySQL 5.6 forgets AUTO_INCREMENT counters (cases then lack `AUTO_INCREMENT=`): reload it with
   `docker exec -i tbls-mysql56-1 mysql --default-character-set=utf8mb4 -uroot -pmypass testdb
   < testdata/ddl/mysql56.sql` (without the charset flag the Japanese comments are garbled).
2. Reference binary: `go build -tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled" -o tbls .`
   (the recordings' build; from the final re-recording on, the release build of the section
   "Re-recording against the netgo reference" below).
3. `rust-anything app replay .` must say 545/545. Since ADR-013 the recording's `run` is the front
   door (`rust/app/target/debug/tbls`): build it first (`cargo build --manifest-path
   rust/app/Cargo.toml`). `testdata/testdb.sqlite3` must equal the snapshot in
   `rust/app-cases/files/testdata/` (copy it back if it was regenerated).

## Re-recording against the netgo reference (prepared 2026-12-11, performed 2026-12-13)

The final re-recording (orchestrator, once, at the end of wave 11) uses the release build of
tbls as the original (ADR-021, D4). Steps, from `/home/user/tbls`:

1. Databases up and freshly loaded (section above): DynamoDB tables
   (`AWS_ACCESS_KEY_ID=dummy AWS_SECRET_ACCESS_KEY=dummy AWS_DEFAULT_REGION=ap-northeast-1
   ./testdata/ddl/dynamodb.sh`) and MySQL 5.6's AUTO_INCREMENT (`docker exec -i
   tbls-mysql56-1 mysql --default-character-set=utf8mb4 -uroot -pmypass testdb <
   testdata/ddl/mysql56.sql`); `cp rust/app-cases/files/testdata/testdb.sqlite3
   testdata/testdb.sqlite3`.
2. Keep the old reference for comparison: `cp tbls <scratch>/tbls.cgo-reference`.
3. Build `./tbls` exactly like `.goreleaser/linux.yml` (static; Go 1.27.3, Ubuntu's static
   glibc; the `-X` values only feed variables the root package does not have, so they do
   not change output):
   `CGO_ENABLED=1 go build -a -tags netgo,timetzdata,sqlite_fts5,minicore_disabled
   -installsuffix netgo -ldflags "-s -w -X github.com/k1LoW/tbls.commit=$(git rev-parse
   --short HEAD) -X github.com/k1LoW/tbls.date=reference -linkmode external -extldflags
   '-static'" -o tbls .` (use a scratch `GOCACHE` and delete it after: `-a` rebuilds
   everything, about 1.2 GB). Check: `go version -m tbls` shows
   `-tags=netgo,timetzdata,sqlite_fts5,minicore_disabled`; `file tbls` says statically linked.
4. Verify first that the build change alters no recorded output:
   `python3 rust/scripts/netgo_compare.py --netgo ./tbls --reference
   <scratch>/tbls.cgo-reference` must print `cases where the netgo build and the reference
   build differ: 0` (the `--reference` of step 2 is required once `./tbls` is the netgo build:
   the default `./tbls` would compare the new build with itself, which the script refuses) (2026-12-11: 0; only the ADR-013 ER images differ
   from the recording, under both builds). Any other difference is listed in ADR-021 before
   going on.
5. Update ADR-005's reference build line to the command of step 3.
6. The new `./tbls` is the oracle and the front door's fallback: `rust-anything app replay .
   --build ./tbls` must fail only on the ADR-013 ER image files (28 cases on 2026-12-11) and,
   once recorded, the D15 xlsx cases (ADR-028; check each with `xlsx_compare`).
7. Re-record (`rust-anything app record .` with the saved settings and the proposed inputs of
   `research/obligations-proposed-inputs.jsonl`, D14). The recorded `run` is the front door
   (ADR-013): build it first (`cd rust/app && cargo build`). Acceptance check of ADR-013:
   against the previous recording only files an accepted ADR allows may change (the
   approved-deviation cases of the D-decisions: list them), anything else is a port bug.
8. Replay (`rust-anything app replay .`): 100%, fallback 0.0%; then re-run
   `TBLS_GO=./tbls python3 rust/crates/gonet/tests/probes/netgo_probe.py --e2e` (0 different).

- P8 light verification (2026-12-13): EPA (`epa enabled`) over TLS 1.2 now binds go-mssqldb's
  `tls-unique` for the rustls (trustservercertificate) setups (`drivers-mssql-rs/src/cbt.rs`,
  proved against crypto/tls `TLSUnique`); the verifying setups still error until crates/gohttp
  exposes the master secret (key-log hook). Always Encrypted decrypt errors use Go's texts.
- P3 verifier (2026-12-13): output-gviz-rs draws PNG/JPG ER diagrams above usvg's 1,000,000-node limit in parts (same pixels) and writes Go's 0x0 JPEG / empty PNG for an empty page (`pad=0` template) instead of failing; ledger "P3 verifier". Cross-package P3 items (`note_non_nil_slices` calls in cmd-rs/datasource-rs) still open.

- G2 (2026-12-13, ADR-031): gohttp retries a TLS handshake that a server refused for lack of a
  shared cipher suite with tlskit and Go's ClientHello (`tls::client_redial`; `dial`, HTTP
  transport and drivers-mssql-rs re-dial; certificate/host/auth failures never retried);
  vendored `rust/vendor/tlskit` sends client certificates over TLS 1.0/1.1; `tls::KeyLogWriter`
  gives mssql EPA `tls-unique` over gohttp; ML-DSA client keys. Proof: `tests/tls_fallback.rs`
  182/182 vs Go (live, probe `tests/probes/tlsfallback.go.txt`), `tests/mldsa_keypair.rs`
  14/14, lib/pq TLS 1.0/1.1 client certificates 20/20, mssql `g2-*` 8/8 (`cbt match`). Still
  to wire by their owners (one call each, ledger G2): lib/pq, MySQL, MongoDB, Spanner gRPC, S2A
  re-dial; `SignHash::Md5Sha1` for remote RSA keys over TLS 1.0/1.1 (with gcpauth's match).
- INT integration pass (2026-12-13): no non-crash decline origin left in cmd-rs, app (except
  the lift's aggregation), datasource-rs, schema-rs, config-rs, output-*-rs and the
  mysql/postgres/clickhouse/snowflake/dynamo/databricks/mssql-DSN drivers. Closed: SQLite byte
  paths, `tbls-driver-*` in non-UTF-8 PATH dirs, gosnowflake package init (cache dir + WARN) in
  every run, nil-vs-empty slices (`schema_rs::NonNilSlices`), Databricks nil-table FK crash
  (D7), Go bytes on the wire for `%FF` DSN parts (MySQL, PostgreSQL runes, SQL Server UCS-2,
  ClickHouse native, Snowflake). Probe `cmd-rs/tests/probes/w11_int_probe.py` 25/25; ledger "INT".

- R2 (2026-12-13, ADR-031/032): the ADR-031 retry is wired in lib/pq, go-sql-driver/mysql
  (second handshake packet, auth response for its scramble) and MongoDB (plus a retry after an
  `EOF`: mongod closes without an alert); CBC-only PostgreSQL 15 / MariaDB 10.5 / mongo 4.4 now
  work as with Go (`scripts/r2_tls_fallback.py`, 25/25). Not for gRPC (Spanner, S2A, xDS):
  grpc-go offers no CBC suite, so Spanner dials TLS itself (`dial_grpc_tls`) instead of gohttp's
  retrying `h2::dial_tls` (`scripts/r2_spanner_tls.sh`). `SignHash::Md5Sha1`: ECP RSA keys over
  TLS 1.0/1.1 (gcpauth `ecp_rsa_key_tls10_tls11_as_go`). Windows GCE detection reads the
  registry (gosys `registry`, no PowerShell). Live checks still needed: Windows
  (`gosys registry::reads_the_registry`, a GCE Windows VM's `BIOSVendor`).
- FIN (2026-12-13; awscore, tbls-expr, goyaml, drivers-bq-rs, snowflake init; ledger section
  FIN): no decline-to-Go path left in these crates. awscore: a container endpoint with a
  non-http(s) scheme now fails in net/http exactly as Go (`unsupported protocol scheme`,
  `endpointcreds::tests::non_http_scheme_as_go`); provably unreachable sites are
  `awscore: internal error: ...` (`client::internal`). tbls-expr/goyaml invariants were already
  internal errors (tests added); bq `model.rs` sites are D7 crash records
  (`nil_dereference_crash`). Reverted INT's gosnowflake package init in every command
  (`cmd-rs golog::init`): per ADR-019 the cache directory and WARN line happen only in the
  Snowflake driver (`Db::open`); this closes the "cache-dir creation for non-Snowflake commands"
  open item above as a deliberate deviation. `w11_int_probe.py` compares against Go without
  those side effects (21/21). Verifier: awscore's `*url.Error` texts now hide the endpoint
  password as Go's `stripPassword` does (`u:***@`; `url_error_strips_password`).

- W12-core pre-lift audit (2026-12-13; ledger "W12-core"): no decline-to-Go path in the core
  and output crates; all 111 class F rows have ledger lines; sweep `scripts/core_adv_w12/`
  (354 new cases vs `./tbls`, 352 identical + 2 ADR-028) found one difference, fixed:
  go-graphviz's cgraph lexer carries the rest of the last good graph's closing line into the
  next parse (`doc` reports `syntax error in line 2` for a later image), now
  `output-gviz-rs` `LEXER_CARRY`. All existing harnesses of these crates re-run green.
- W1 (2026-12-13; sqlite-catalog, drivers-sqlite-rs; ledger "W1", ADR-029 point 3 status):
  `_auto_vacuum` / `_journal_mode` writes, missing-file and empty-file page 1 are made as
  go-sqlite3 makes them under SQLite's locks (`sqlite_catalog::write`, driver `write.rs`,
  `walappend.rs` for a WAL with other connections attached); `tests/writes.rs` replays 195
  Go-recorded cases byte for byte (needs ~2 min: Go's 5 s busy timeouts). fts3/fts4/fts5
  `xIntegrity` damage detection (`src/ftsck/`, fts5cfg `w1_ic_*`); the W1 verifier added both
  porter stemmers (`ftsck/porter.rs`, 134,657 words x 3 tokenizers identical to SQLite via
  `FTSCK_PORTER_ORACLE`, fts5cfg `w1v_*`) and fts5's `checksum mismatch` text. Still OPEN:
  Windows WAL append with another connection attached (needs a gosys `LockFileEx` wrapper).
  Re-record writes: `tests/fixtures/writes/gen.py.txt`.
- W12-net pre-lift audit (2026-12-13; gohttp, gonet, vendor/tlskit, platform code of all
  crates; ledger "W12-net"): no decline-to-Go path; all 19 class F rows have ledger lines with
  tests (four added). Sweep `scripts/net_adv_w12/` (t1 openssl s_server TLS/certificates, t2 Go
  1.27 servers: ML-DSA/ML-KEM/h2 proxy, t3 HTTP/proxies/host names/driver DSNs): 280 new cases
  vs `./tbls`, 280 identical after fixes in gohttp: Go's handshake signature checks and
  `signature_algorithms` (`src/tls/hsig.rs`: P-521 server keys, ECDSA with another curve's hash
  in TLS 1.2), ML-DSA server certificates and chain signatures (Go 1.27), the tlskit retry's
  schemes/P-521 group (Ed25519/P-521 CBC-only servers), `VerifyHostname` with zones
  (`netip.ParseAddr`), `MaxResponseHeaderBytes` + linear header scan, the `http2: ` prefix
  (live h2_client 170/170), `tls: failed to parse certificate from server:`, and the
  `Unsolicited response received on idle HTTP channel` log line (gohttp now depends on
  gostdio). Re-run green: gohttp tests + live tls_fallback 182, kx_parity, h2_client;
  netgo_probe 727; r2_tls_fallback 25/25; cross clippy --lib (windows-gnu, aarch64-darwin) of
  the 32 crates with platform code.
- W2 (2026-12-13; crates/gosys `filelock`, drivers-sqlite-rs `write.rs` lock / `walappend.rs`;
  ledger "W2"): the W1 OPEN row is closed. gosys has a safe windows `lock_file_ex` /
  `unlock_file_ex` (LockFileEx/UnlockFileEx) and `read_mapped` / `write_mapped`
  (CreateFileMappingW/MapViewOfFile; unsafe confined there). On windows the writes take
  SQLite 3.54.1's `winLock`/`winUnlock` byte ranges (`write::winproto`, unit tests
  `write::tests::win_*` against a model of windows lock semantics) and a WAL write with
  another connection attached appends to the `-wal` (the unix `walappend.rs` now runs on both,
  with `winShmLock` locks and the wal-index through a mapped view; the unix `-shm` reset is now
  SQLite's `ftruncate(3)`). Live Windows check not run (wine aborts): see the drivers-sqlite-rs
  README "Windows (W2)" item. The read-only open path (`open.rs`) still does not probe other
  processes' locks on windows (owner of open.rs; the gosys call is available).

## Open questions for the user

See "Open questions" in [MAP.md](MAP.md): defaults taken overnight (ADR-002/003/004/006/008),
cloud drivers, and how to render Graphviz byte for byte
([research/github.com-goccy-go-graphviz.md](research/) once written).
- W12 cloud pre-lift audit (2026-12-13; bq, spanner, snowflake, databricks, mongodb, dynamo,
  awscore, azidentity, gcpauth; ledger "W12-cloud"): no decline-to-Go path; all 88 class F rows
  ledgered with tests (new: gcpauth go_oracle 194 scenarios incl. impersonation over a
  self-signed JWT and `id_token` decoding, gcpauth Go asn1 key texts, Databricks skip_verify /
  table-name targets / ARM errors / Retry-After dates, Snowflake result URLs, MongoDB multi-prime
  keys). New sweep `scripts/cloud_adv_w12.py` (125 cases, 0 mismatches). ADR-020 addendum lists
  azidentity dev tools, Google executable sources and the ECP signer. Open for the user:
  DynamoDB endpoint discovery (no `DescribeEndpoints`; outputs identical).
- W12 SQL-driver pre-lift audit (2026-12-13; postgres, mysql, mssql, clickhouse, sqlite,
  sqlite-catalog; ledger "W12-sql"): no decline-to-Go path; all 70 class F rows have ledger
  lines. New sweep `scripts/sql_adv_w12.py` (inputs `scripts/sql_adv_w12/setup.sh`, run
  `setup.sh down` afterwards: the MySQL live tests list every database's routines): 235 cases,
  808 steps, 0 mismatches. Fixed: ClickHouse's ping race with a server exception sent right
  after the handshake is now deterministic (`code: 81`, one of Go's outcomes); mysql
  `tests/live.rs` no longer expects the removed library stop. Open for the user: ClickHouse
  `Dynamic`/`JSON`/`QBit`/`SharedVariant` values (unreachable through ClickHouse's own system
  tables), and the `invalid DSN: parse ... -> &dburl.URL{...}` text that echoes the DSN password
  exactly as Go does (datasource-rs).
- T3 pre-lift audit items (2026-12-13; ledger "T3"): (1) TLS 1.0/1.1 with P-521: the vendored
  tlskit's TLS 1.0/1.1 engine has secp521r1 and verifies P-521 server keys (`vendor/PATCHES.md`
  tlskit 3, ADR-031 point 2), gohttp offers Go's four groups on the legacy path and signs a
  TLS 1.0/1.1 CertificateVerify with a P-521 client key correctly; live proof
  `crates/gohttp/tests/tls_fallback.rs` `legacy_p521_as_go` 56/56 vs Go (probe
  `tests/probes/tlsfallback.go.txt` has a new `-curves` flag and `server-p521` / `client-p521`
  certificates: re-run `gencerts`). (2) DynamoDB endpoint discovery is implemented
  (`awscore/src/client.rs` `discover`): `DescribeEndpoints` runs synchronously after the attempt
  that starts it, later requests use the cached in-partition address as Go; ADR-026 records the
  ordering difference; `drivers-dynamo-rs/tests/aws.rs` 10 `endpoint_discovery_*` cases byte for
  byte (the mock supports `delay_ms`; re-record those cases with
  `tests/fixtures/generator/record.py.txt` until Go's arrival order is its invocation order).
  (3) ADR-026 also records the idle-connection log line quoting fewer stray bytes than Go.
  Nothing open for the user from T3.
- T4 pre-lift audit items (2026-12-13; ledger "T4", ADR-033): (1) datasource-rs masks
  credentials in every `analyze` error (`src/redact.rs`): `invalid DSN: parse <url> -> %#v` and
  `net/url`'s `parse "<url>": ...` print the userinfo password and credential query values as
  `***`; the `%#v` is Go's own for the masked URL (`DSN:"host=h password=*** user=u"`). DSN
  corpus 0 mismatches with 169 inputs expected masked (`tests/fixtures/dsn_adr033_expected.jsonl`,
  regenerate with `generator/adr033_gen.py.txt`); no app case is affected; `sql_adv_w12.py`
  `my_no_db` now differs from Go by the mask only (approved). The databricks driver's own
  `invalid DSN: invalid format: parse "https://token:..."` texts are not masked yet (owner of
  drivers-databricks-rs). (2) ClickHouse `Dynamic`/`JSON`/`QBit`/`SharedVariant` value decoding
  waived under D13 (unreachable: tbls' four metadata queries read 29 `system.*` columns typed
  String/UInt8/Array(String)/UUID), recorded in the ledger and `research/obligations-review.md`
  "D13". Both items of the W12-sql "open for the user" note are closed.

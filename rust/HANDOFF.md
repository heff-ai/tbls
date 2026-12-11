# Handoff

Load the `rust-anything` skill (whole-app guide), then read [MAP.md](MAP.md) and
[DECISIONS.md](DECISIONS.md) (ADR-005 replay environment, ADR-008 hand-written crates).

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
  linux, darwin x86_64/aarch64 and windows-gnu with 0 errors; `.github/workflows/rust-port.yml`
  builds and tests natively on ubuntu, macos-latest, macos-15-intel (macos-13 is retired) and
  windows (fmt/clippy on Linux; `TBLS_RUST_CI=1` skips gohttp's machine-recorded
  differentials). Windows now dials and resolves like Go's netgo build (`gonet/src/windows.rs`),
  verifies TLS with CryptoAPI like Go (`gohttp/src/winverify.rs`), runs lib/pq's per-OS code
  (`GetUserNameExW`, `%APPDATA%\postgresql`), unix sockets (`gonet::unix`), long-path renames
  and external drivers/subcommands (`goexec`; `datasource-rs`/`cobra-rs` still decline there).
  Driver file reads use `gosys::osfile::read_file` (no raw errno numbers). Open: macOS TLS
  trust through Security.framework needs the user's approval (ADR-022 point 4); the first
  workflow run is the first live macOS/windows run.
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
- Remaining before `app lift`: fallback closures, and the obligation registry (189 items, user
  review).
- Old note, done: output formats (`output/yaml`, `output/config`, `output/dot`, `output/mermaid`,
  `output/plantuml`, `output/md`), then `lint` (config/lint.go), then the other drivers.
  Debug a decline with `cargo run --example why -- <command> <args>` in `rust/cmd-rs`, from a
  copy of `rust/app-cases/files`.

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

## Re-recording against the netgo reference (prepared 2026-12-11, not performed)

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
   --build ./tbls` must fail only on the ADR-013 ER image files (28 cases on 2026-12-11).
7. Re-record (`rust-anything app record .` with the saved settings and the proposed inputs of
   `research/obligations-proposed-inputs.jsonl`, D14). The recorded `run` is the front door
   (ADR-013): build it first (`cd rust/app && cargo build`). Acceptance check of ADR-013:
   against the previous recording only files an accepted ADR allows may change (the
   approved-deviation cases of the D-decisions: list them), anything else is a port bug.
8. Replay (`rust-anything app replay .`): 100%, fallback 0.0%; then re-run
   `TBLS_GO=./tbls python3 rust/crates/gonet/tests/probes/netgo_probe.py --e2e` (0 different).

## Open questions for the user

See "Open questions" in [MAP.md](MAP.md): defaults taken overnight (ADR-002/003/004/006/008),
cloud drivers, and how to render Graphviz byte for byte
([research/github.com-goccy-go-graphviz.md](research/) once written).

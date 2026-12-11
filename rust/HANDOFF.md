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
- Connection errors: `crates/gonet` ports Go's resolver and dialer texts: the pure Go resolver
  and the cgo path (glibc's `getaddrinfo`, NSS modules, named ports) without libc's resolver
  (ADR-021, open points for the user).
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
  the audit of every crate and of tbls' Go dependencies is in ADR-019 (in-band client
  identification fields await the user's decision).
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
3. `rust-anything app replay .` must say 545/545. Since ADR-013 the recording's `run` is the front
   door (`rust/app/target/debug/tbls`): build it first (`cargo build --manifest-path
   rust/app/Cargo.toml`). `testdata/testdb.sqlite3` must equal the snapshot in
   `rust/app-cases/files/testdata/` (copy it back if it was regenerated).

## Open questions for the user

See "Open questions" in [MAP.md](MAP.md): defaults taken overnight (ADR-002/003/004/006/008),
cloud drivers, and how to render Graphviz byte for byte
([research/github.com-goccy-go-graphviz.md](research/) once written).

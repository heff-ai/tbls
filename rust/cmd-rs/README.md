# cmd-rs

Rust port of tbls `cmd/` (the commands `doc out ls lint diff coverage` and their data
sources), called by the front door after cobra-rs parsed the command line. Notes on
individual areas are in the HANDOFF and the crates it calls; this file records the
cross-cutting behaviour of the command layer.

## Wave 9 (2026-12-11): Go panics, DEBUG, `.pgpass` warnings

- Go panics (ADR-024): an error of a lower crate whose site recorded a Go crash
  (`godiag::crash`) reaches the front door, which prints Go's first stderr line and exits 2.
  `out` keeps what a template wrote before the panic (stdout or `-o`). `doc` with a template
  Go's `template.Must` rejects answers too (verifier, 2026-12-11; was a decline): Go's first
  line and exit 2 after the paths written so far; Go's half-written files (README.md, ER
  images, an empty page) are not reproduced, as the port checks templates before it writes
  (deliberate deviation, ADR-024; probe kind `crashdoc`). Snowflake DSN without a schema path: login,
  logout (`db.Close()` while unwinding), then the crash (`source.rs`).
- `DEBUG=1` (ADR-025): no decline any more. `answer::print_error` prints the error line as
  without `DEBUG` and puts `godiag::debug::report` on stderr (`Done::stderr`); errors entering
  the command layer are recorded as raise sites. External drivers run under `DEBUG` too.
- lib/pq's `.pgpass` permission warnings are deferred (`golog::init` calls
  `pq::conn::defer_warnings`): written with the init-time lines when the port answers, dropped
  when it falls back (the original prints its own), so they appear exactly as often as Go
  prints them (checked on a throwaway trust-auth PostgreSQL: answered `out -t json` 1 = Go 1;
  a decline after the analysis 1 = Go 1, was 2).
- Proof: `tests/probes/crash_order.py` (front door vs `./tbls`; 35 cases at first, 39 after
  the verifier turned the `doc` decline into 5 `crashdoc` cases: 31 approved
  deviations (crash first line, one of Go's map orders, DEBUG), 3 identical, 1 expected
  decline, 0 mismatched).

## Wave 11 package P1 (2026-12-11): no Go fallback in the command layer

- Every command prints a database's text that is not UTF-8 as Go's bytes (ADR-018 applied:
  `allow_go_bytes`, error texts as bytes): `out`, `doc`, `diff`, and now `ls` (go-runewidth
  widths and `match_bytes` patterns on Go's bytes), `lint` and `coverage` (table and JSON).
- Escaped runs (`config_rs::argbytes`, arguments/environment/working directory that are not
  UTF-8): no per-flag guard any more. `--when` is evaluated on bytes
  (`cmdutil::when_outcome_bytes`), `--table`/`--include`/`--exclude`/`--label` patterns are
  bytes, `out -t config` and `diff` print byte DSNs and doc paths (`diff` walks a byte doc
  path), `doc --base-url` of bytes, a `json://` doc path that reads as JSON text, external
  drivers get `TBLS_DSN` as bytes. A schema with real U+10FF80..U+10FFFF text in such a run is
  put into the escape convention first (`gobytes::to_go_bytes`) so file names keep its bytes.
- `RLIMIT_FSIZE`: no decline for `doc` and `out -t xlsx`; EFBIG is an ordinary write error
  (`write <path>: file too large`, exit 1) where the command writes. `-o` open/write errors
  of every errno are Go's `*PathError` texts (`gosys`).
- `golog::init` cannot fail: `DATABRICKS_LOG_LEVEL` with stdout on a terminal prints
  zerolog's `ConsoleWriter` line, and the time is Go's `time.Local` from
  `tbls_expr::gotime` (zoneinfo directories, Go's embedded tzdata, UTC when unreadable).
- SQL Server/Azure AD environment values that are not UTF-8 are read with U+FFFD (Go would
  send the bytes; no valid tenant, client id or secret holds such bytes).
- Left (cross-package): a SQLite path that is not UTF-8 in an escaped run stops
  (`source.rs`) until drivers-sqlite-rs opens Go's bytes of the file name
  (`open.rs`: `parse_uri(&schema_rs::gostr::unescape(name))`); `doc` write errors are
  `Unsupported` in output-md-rs (cmd-rs turns `write <path>: <io error>` into Go's text); the
  SQLite stop reaches the front door's `unanswered` (Go until app lift).
- Proof: `tests/probes/w11_p1_probe.py` (front door vs `./tbls`, 88 cases, 86 identical: golog JSON/
  ConsoleWriter/zones, `__complete` and `--when` with bytes, real escape-range text,
  `${VAR}` bytes, byte paths in `ls`/`diff`/`out -t config`/`doc`, a non-UTF-8 working
  directory, `ls`/`lint`/`coverage`/`out`/`doc`/`diff` and byte patterns over the
  `bytes_dbs.py` SQLite databases, RLIMIT_FSIZE writes); unit tests `golog::tests`,
  `gobytes::tests`.

## Integration pass (wave 11, 2026-12-13)

- No stop is left in this crate that sends a command to Go. A SQLite file name holding bytes
  that are not UTF-8 (an escaped run's argument or `sq:/dir/a%FF.db`) opens exactly Go's bytes
  (formerly a stop); the schema name is then Go's bytes in every output.
- `tbls-driver-*` found in a `PATH` directory whose name is not UTF-8 runs through
  `goexec::run_spec` with the path's bytes (`extdriver::run_bytes_path`; formerly a stop in
  datasource-rs).
- gosnowflake's package init (Go: in every command, `$HOME/.cache/snowflake` 0700 or
  `XDG_CACHE_HOME` / `SF_TEMPORARY_CREDENTIAL_CACHE_DIR`, and a slog `WARN` line for an unusable
  `SF_TEMPORARY_CREDENTIAL_CACHE_DIR`) is not run by `golog::init` (reverted in FIN,
  2026-12-13): ADR-019 records it as an incidental side effect of linking the driver;
  `drivers-snowflake-rs` creates the directory and prints the line only when a Snowflake DSN is
  used.
- `source.rs` records which empty slices the data source builds non-nil
  (`schema_rs::NonNilSlices`: PostgreSQL/Redshift, MySQL/MariaDB, SQLite, SQL Server, Azure SQL,
  Spanner both; Snowflake, MongoDB, DynamoDB, BigQuery `Tables`; ClickHouse and Databricks
  neither), so templates see `ne .Relations nil` / `%#v` as Go does.
- What is left is the aggregation the orchestrator's `app lift` turns into an internal error:
  `Fail::Decline` carrying a recorded Go crash (answered by the front door, ADR-024) or an
  `Unsupported` passed on from a crate of another package.
- Proof: `tests/probes/w11_int_probe.py <go> <rust> <dir> [--live]` (25 cases, 25 identical:
  `sqbytes-*`, `extdrv-*`, `sfcache-*` (since FIN against Go's result without the ADR-019
  side effects, the probe's `adr019`), `nonnil-*`, live `dsnbytes-*`); `w11_p1_probe.py` 87/88
  (the remaining one is xlsx under RLIMIT_FSIZE, ADR-028).

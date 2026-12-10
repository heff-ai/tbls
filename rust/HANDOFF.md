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
- JSON: Go 1.27.3's `encoding/json` is json/v2 underneath (GOEXPERIMENT=jsonv2 is on by
  default; the reference binary has `transformSyntacticError`, no v1 `decodeState`), so its
  error texts are v2's (`unexpected EOF` for every truncation, ``invalid escape sequence `\q`
  in string``, type errors with root type and JSON path). `crates/gojson` holds the shared
  syntax check, `json.Decoder` read-buffer model and `strconv.IsPrint` tables; `schema-rs`
  reproduces `json://` decode errors and duplicate-key merges (0 mismatches over 12,455
  mutations, see its README).
- BigQuery (`drivers-bq-rs`) and Spanner (`drivers-spanner-rs`) are wired (2026-12-10), over
  `crates/gohttp` (pure-Rust TLS/HTTP/1.1/HTTP/2) and `crates/gcpauth` (Google credentials).
  Proved against the Go driver on scripted servers and the local emulators; live-account checks
  are listed in each crate's README.
- Remaining before `app lift`: Snowflake and Databricks (in progress), MongoDB TLS and production
  DynamoDB (in progress), fallback closures, and the obligation registry (189 items, user review).
- Old note, done: output formats (`output/yaml`, `output/config`, `output/dot`, `output/mermaid`,
  `output/plantuml`, `output/md`), then `lint` (config/lint.go), then the other drivers.
  Debug a decline with `cargo run --example why -- <command> <args>` in `rust/cmd-rs`, from a
  copy of `rust/app-cases/files`.

## Pending: user-configurable logging (ADR-019)

ADR-019 keeps user-configurable logging as a feature. These are declined (fall back) today and
must be implemented before `app lift`: `GOOGLE_SDK_GO_LOGGING_LEVEL` (BigQuery, Spanner),
`GRPC_GO_LOG_*` and Spanner client-options logging. Check other drivers' READMEs for the same.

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

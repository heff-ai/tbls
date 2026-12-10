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
- Connection errors: `crates/gonet` ports Go's resolver and dialer texts (pure Go resolver path).
- Remaining before `app lift`: cloud drivers (BigQuery, Spanner, Snowflake, Databricks; user to decide how to prove them) and the obligation registry (189 items for the user to bind/waive/attest).
- Old note, done: output formats (`output/yaml`, `output/config`, `output/dot`, `output/mermaid`,
  `output/plantuml`, `output/md`), then `lint` (config/lint.go), then the other drivers.
  Debug a decline with `cargo run --example why -- <command> <args>` in `rust/cmd-rs`, from a
  copy of `rust/app-cases/files`.

## Before running anything

1. DBs up and loaded: `scripts/cloud-dbs.sh` (cloud sessions run it at start). DynamoDB needs
   the `aws` CLI (`pip install awscli`) and `AWS_ACCESS_KEY_ID=dummy AWS_SECRET_ACCESS_KEY=dummy
   AWS_DEFAULT_REGION=ap-northeast-1 ./testdata/ddl/dynamodb.sh`.
2. Reference binary: `go build -tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled" -o tbls .`
3. `rust-anything app replay .` must say 545/545. Since ADR-013 the recording's `run` is the front
   door (`rust/app/target/debug/tbls`): build it first (`cargo build --manifest-path
   rust/app/Cargo.toml`). `testdata/testdb.sqlite3` must equal the snapshot in
   `rust/app-cases/files/testdata/` (copy it back if it was regenerated).

## Open questions for the user

See "Open questions" in [MAP.md](MAP.md): defaults taken overnight (ADR-002/003/004/006/008),
cloud drivers, and how to render Graphviz byte for byte
([research/github.com-goccy-go-graphviz.md](research/) once written).

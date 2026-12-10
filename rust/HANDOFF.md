# Handoff

Load the `rust-anything` skill (whole-app guide), then read [MAP.md](MAP.md) and
[DECISIONS.md](DECISIONS.md) (ADR-005 replay environment, ADR-008 hand-written crates).

## Where the port stands (2026-12-10)

- Recording: 545 CLI cases in [app-cases/](app-cases/) (inputs from
  [app-inputs/gen.py](app-inputs/gen.py)); the original replays 545/545.
- Front door: [app/](app/), replay 545/545, fallback rate 99.8% (only `tbls version` is Rust).
- Done: `ddl-rs` (gate pass, not wired: helper), `cmd-rs` (`version` wired).
- In progress: `cmdutil-rs` (`PickOption` 359/359; `IsAllowedToExecute` waits for
  `crates/tbls-expr`, an expr-lang v1.17.8 engine checked differentially against Go). Once its
  gate passes, wire it to `doc out lint diff ls coverage` so a false `--when` is answered in Rust
  and everything else declines to the original.
- In progress: `schema-rs`, then `config-rs`, `datasource-rs`, `drivers-sqlite-rs`, each proved
  against Go probe programs (fixtures in each crate's `tests/`). Next after them: wire `out -t json`
  and `ls` for SQLite and `json://` through `cmd-rs`.

## Before running anything

1. DBs up and loaded: `scripts/cloud-dbs.sh` (cloud sessions run it at start). DynamoDB needs
   the `aws` CLI (`pip install awscli`) and `AWS_ACCESS_KEY_ID=dummy AWS_SECRET_ACCESS_KEY=dummy
   AWS_DEFAULT_REGION=ap-northeast-1 ./testdata/ddl/dynamodb.sh`.
2. Reference binary: `go build -tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled" -o tbls .`
3. `rust-anything app replay .` must say 545/545.

## Open questions for the user

See "Open questions" in [MAP.md](MAP.md): defaults taken overnight (ADR-002/003/004/006/008),
cloud drivers, and how to render Graphviz byte for byte
([research/github.com-goccy-go-graphviz.md](research/) once written).

# tbls -> Rust: port map

Goal: a standalone Rust `tbls` with the Go original kept only as reference (see
[DECISIONS.md](DECISIONS.md), ADR-001..007). Measured state: `rust-anything map --write`
writes [PORT_MAP.md](PORT_MAP.md); this file is the plan and the claims.
Start a new session here, then [HANDOFF.md](HANDOFF.md) if present.

## Files

- [DECISIONS.md](DECISIONS.md): ADRs (source of truth).
- [GLOSSARY.md](GLOSSARY.md): domain terms and their Rust names.
- [RULES.md](RULES.md): behavior the user corrected (`rust-anything rules .`).
- [research/](research/): dependency research, one file per topic.
- [app-inputs/gen.py](app-inputs/gen.py): generates the `app record` inputs (DB matrix).
- [app-cases/](app-cases/): recorded CLI cases (trycmd); last report `app-cases/replay-report.md`.
- [unit-inputs/](unit-inputs/): `record --inputs` files for unit crates.
- [app/](app/): the Rust front door (`tbls`).

## Recording

545 cases: `doc`, `out` (json, yaml, md, dot, plantuml, mermaid, config; xlsx, svg, png to
files), `lint`, `diff` against every database in `compose.yml` (postgres 9.5/15/18, mysql
5.6/8 incl. `relations` and `relations_singular`, mariadb, mssql `testdb` and `azuresqldb`,
mongo, dynamodb local, clickhouse) plus SQLite, the Makefile config variants, the remaining
commands (`ls`, `coverage`, `completion`, `version`), `--when`, error paths, 22 README
examples and 300 traps. Two runs of the original agreed on every case (no noise).

Re-record: build `./tbls` (ADR-005), load the DBs (`make db`, needs `aws` CLI for dynamodb),
then
`rust-anything app record . --inputs rust/app-inputs/cases.jsonl --fresh testdata --fresh sample/<each dir in gen.py> --timeout 180 -- ./tbls`.

## Units (from `analyze --whole-app`; wave order)

State: `open`, `claimed by <session> <date>`, `done` (gate + replay results).

| Wave | Unit | State | Notes |
| ---: | --- | --- | --- |
| 0 | `ddl/` | done (gate pass, 256/256 exact; not wired: helper, wired with the first command that reads views) | rust/ddl-rs |
| 0 | `cmdutil/` | done: gate pass 570/570 exact; wired doc/out/lint/diff/coverage (false or failing `--when` answered in Rust); replay 545/545, fallback 97.2% | `crates/tbls-expr`: expr-lang v1.17.8 engine (whole language incl. closures, all builtins, time, JSON, RE2), 131,010 Go-checked cases, Unsupported only for address-dependent output and Go panics |
| 0 | `dict/` | folded into schema (ADR-008) | only export is an opaque constructor |
| 0 | `internal/dburlscheme/` | folded into the DSN layer (ADR-008) | `init()` only, no exports |
| 0 | `version/` | done: `rust/cmd-rs`, wired `version`; replay 545/545, fallback 99.8% | constants only (ADR-008) |
| 1 | `schema/` | done: `rust/schema-rs` (0 mismatches vs Go; ADR-008), used by wired `out`/`ls` | 1364 lines, core model; `dict/` folded in |
| 2 | `config/` | done incl. lint: `rust/config-rs` (0 mismatches vs Go); wired | |
| 2 | `drivers/` | open | |
| 2 | `drivers/sqlite/` | done: `rust/drivers-sqlite-rs` (0 mismatches vs Go, same SQLite 3.54.1 and options, ADR-010), used by wired `out`/`ls` | |
| 2 | `drivers/postgres/` (+ `drivers/redshift/`), `drivers/mssql/`, `drivers/clickhouse/` | done: own pure-Rust protocol clients, 0 mismatches vs Go on the live servers; wired | Redshift has no local server |
| 2 | `drivers/mongodb/`, `drivers/dynamo/` | done: own pure-Rust OP_MSG/SCRAM and SigV4/HTTP clients, 0 mismatches vs Go; wired (TLS paths decline) | aws-sdk-go-v2 port in `crates/awscore` (shared); MONGODB-AWS uses mongo-go-driver's own provider chain (web identity, ECS, EC2) on it |
| 2 | `drivers/bq/`, `drivers/spanner/`, `drivers/snowflake/`, `drivers/databricks/` | open | cloud only, ADR-006 |
| 2 | `output/`, `output/json/`, `output/yaml/` | done: `rust/output-rs` (Funcs), json in schema-rs, `rust/output-yaml-rs`; wired | 0 mismatches vs Go |
| 2 | `testutil/` | out of scope | test helpers |
| 2 | `scripts/jsonschema/main.go` | out of scope | ADR-001 |
| 3 | `drivers/mysql/` (+ `drivers/mariadb/`) | done: own pure-Rust protocol client, 0 mismatches vs Go on 5.6, 8, MariaDB 10.5; wired | |
| 3 | `output/config/`, `output/dot/`, `output/mermaid/`, `output/plantuml/` | done: `output-yaml-rs` (config), `output-rs`; wired | 0 mismatches vs Go |
| 3 | `output/xlsx/` | done: `rust/output-xlsx-rs` (contents equal to Go, ADR-015; deterministic bytes, ADR-028); wired | |
| 4 | `output/md/` | done: `rust/output-md-rs` (incl. diff, go-difflib, go-runewidth); wired | 0 mismatches vs Go |
| 4 | user templates (`templates:` in the config; Go `text/template`) | done 2026-12-10: `crates/gotemplate` (text/template + parse + fmt port) and the Go value model `output-rs/src/tmpl.rs`; wired in output-rs/output-md-rs | 40,123 Go text/template cases, 21,887 user-template records over tbls data, 83 e2e command lines vs `./tbls`: 0 mismatches |
| 4 | `output/gviz/` | in progress: `output-gviz-rs` on graphviz-pure (ADR-009, ADR-012) | |
| 4 | `coverage/` | done: `rust/coverage-rs` (0 mismatches vs Go); wired | |
| 5 | `datasource/` | done: `rust/datasource-rs` (0 mismatches vs Go over 6,536 DSNs; dburlscheme folded in), used by wired `out`/`ls` | non-SQLite drivers return their connection parameters; commands decline them |
| 5 | `datasource/` `github://` (ghfs, go-github-client, go-gh auth, go-github v90) | done: `rust/datasource-github-rs` over `crates/gohttp`; wired in `cmd-rs/src/source.rs` (e2e vs `./tbls` on a scripted fake API, 0 mismatches) | declines gh config files, `gh auth token`, GitHub App auth |
| 6 | `cmd/` | done: `rust/cmd-rs` (commands) + `rust/cobra-rs` (cobra/pflag surface, 740 command lines vs Go, 0 mismatches); replay 545/545, fallback 0.9% | |
| 7 | `main.go` | open | |

A CLI front door only stops falling back when a whole command is answered in Rust, so the
fallback rate stays at 100% until `version` (wave 0) and then the `doc`/`out`/`lint`/`diff`
pipeline (datasource + a driver + schema + config + output) is ported for at least one DB.

## Open questions (for the user)

1. ADR-002, ADR-003, ADR-004, ADR-006, ADR-008 were taken as defaults overnight: confirm or change.
2. Cloud drivers (BigQuery, Spanner, Snowflake, Databricks, Redshift): how to prove them
   (recorded fixtures, emulators, or keep falling back / waive)?
3. Resolved 2026-12-10: ER diagrams use graphviz-pure (ADR-009, accepted); pure Rust first
   (ADR-011). Open: the ADR-011 exceptions (C SQLite in `drivers-sqlite-rs`; external
   subcommands and drivers), awaiting the user's approval.

## Out of scope

`testutil/` (test helpers), `scripts/jsonschema` (developer tool, ADR-001).

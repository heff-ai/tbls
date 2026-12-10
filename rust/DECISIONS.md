# Decisions for the tbls Rust port

Each decision is a short ADR, numbered in order and never renumbered. A changed decision gets a
new ADR that supersedes the old one.

The user's request (2026-12-10) fixed the workflow: analyze, record `tbls doc`, `out`, `lint` and
`diff` against every database in `compose.yml`, scaffold the front door, then port one unit at a
time with `app wire`, `app replay` at 100%, and commit and push `rust/` after each unit. The
grilling rounds of the whole-app guide were not held: the ADRs below marked
"accepted (default, pending user review)" are the guide's recommended answers, taken so the work
could go on overnight. Any of them can be superseded.

## ADR-001: Port the CLI through a Rust front door
Status: accepted (2026-12-10)
Context: `analyze --whole-app` reads tbls as a CLI entered through `main.go` (cobra). A second
entry point, `scripts/jsonschema/main.go`, is a developer tool that regenerates
`spec/tbls.schema.json_schema.json`.
Decision: `rust/app` is a clap front door that owns `tbls` argv and falls back to the original Go
binary for every command no unit answers yet. `scripts/jsonschema` is out of scope for now.
Consequences: the app stays runnable at every step; fallback rate is the progress measure.

## ADR-002: Every unit is bridged with end state `scaffold`
Status: accepted (default, pending user review) (2026-12-10)
Context: the goal is a pure Rust app; no Go caller should keep importing Rust.
Decision: `bridge --end-state scaffold` for every unit; the lift deletes the bindings.
Consequences: binding surfaces are not public API and may change freely.

## ADR-003: Equivalence bar is byte for byte
Status: accepted (default, pending user review) (2026-12-10)
Context: tbls output (Markdown, SVG, JSON, YAML, lint messages, diff text) is committed by users
to their repositories and diffed in CI (`tbls diff`); any byte change shows up as a doc diff.
Decision: stdout, stderr, exit code and every written file must match the recorded case byte for
byte. Only noise `app record` found between two runs of the original is normalized, in the case,
never in the port.
Consequences: no float tolerance, no key-order relaxing, no message relaxing.

## ADR-004: Compatibility surface stays the same
Status: accepted (default, pending user review) (2026-12-10)
Decision: config files (`.tbls.yml` and `-c`), CLI commands and flags, environment variables
(`TBLS_DSN`, `TBLS_DOC_PATH`, `TBLS_CONFIG_PATH`, `TBLS_SCHEMA`, external subcommands
`tbls-<name>` on PATH), DSN schemes and every output format keep their current behavior.

## ADR-005: Replay environment
Status: accepted (2026-12-10)
Context: the cases read live databases.
Decision: cases are recorded and replayed against the containers in `compose.yml`, loaded with
`make db` (the SessionStart hook `scripts/cloud-dbs.sh` does both), plus
`testdata/testdb.sqlite3`. The reference original is `./tbls` at the repo root, built with
`go build -tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled" -o tbls .` (gitignored;
build it before `app record`, `app replay` or running the front door). The inputs are generated
by `rust/app-inputs/gen.py` into `rust/app-inputs/cases.jsonl`.
Consequences: replay needs the databases up and freshly loaded; a DB not loaded is a red replay,
not a port bug.

## ADR-006: Cloud-only drivers are not recorded yet
Status: accepted (default, pending user review) (2026-12-10)
Context: BigQuery, Spanner, Snowflake, Databricks and Redshift need cloud credentials; no
container stands in for them.
Decision: their units are ported last; their commands keep falling back to the original until
the user decides how to prove them (recorded fixtures, emulators, or waive).
Consequences: the lift cannot happen while they fall back; this is an open question in MAP.md.

## ADR-007: Checkpoint after every unit
Status: accepted (2026-12-10)
Decision: after each unit passes gate and (where wired) replay is 100%, commit `rust/` and push
branch `claude/admiring-noether-vmpswl`.

## ADR-008: Units the Go bridge cannot record are hand-written crates, proved by app replay
Status: accepted (default, pending user review) (2026-12-10)
Context: `analyze` lists 37 units, but the Go bridge records only exported top-level functions
with plain arguments: `ddl.ParseReferencedTables`, `cmdutil.PickOption`,
`cmdutil.IsAllowedToExecute`, one function in `output/` and one in `schema/`. Everything else
is constructors returning pointers, methods on structs (`schema.Schema`, drivers'
`Analyze(*schema.Schema)`), or `init()` registration (`internal/dburlscheme`), and `version/`
holds only constants. `app wire` accepts any crate under `rust/` (with `--skip-gate`).
Decision: bridgeable functions keep the full unit loop (bridge, record, diff, gate). The rest
are ported as plain Rust library crates under `rust/` and wired through the commands that use
them; their proof is `app replay` at 100% on the recorded CLI cases, plus Rust unit tests.
`cmd-rs` holds the command implementations (`cmd/` and `version/`); `dict/` and
`internal/dburlscheme/` fold into the crates that use them (schema and the DSN layer).
Consequences: `gate` does not cover these crates; fmt, clippy `-D warnings` and `cargo test`
are run on them by hand at each checkpoint, and the recorded CLI cases are the behavioral bar.
The user may prefer to record more cases (e.g. Go test tables through a test harness) first.

## ADR-009: Render ER diagrams with graphviz-pure and regenerate the SVGs once at cutover
Status: proposed (2026-12-10), awaiting the user's decision; would supersede ADR-003 for SVG,
PNG and JPG ER diagrams only
Context: [research/graphviz-pure.md](research/graphviz-pure.md). graphviz-pure 1.2.0 (Graphviz
16.1.0) gave 0/24 byte-identical SVGs against go-graphviz (Graphviz 12.1.2); after allowing
version-level renderer changes (banner, `xml:space`, `viewBox` rounding, edge-label baseline,
border draw order) 23/24 match, and one tail label is placed differently. Embedding go-graphviz's
`graphviz.wasm` instead keeps the SVGs byte identical.
Decision (if accepted): ER diagrams are rendered with graphviz-pure; the SVG, PNG and JPG files
tbls writes are regenerated once at cutover, reviewed by a person, and the recorded cases that
hold them are re-recorded from the Rust build. Markdown output stays byte for byte (ADR-003).
Consequences: every user's committed diagrams change once on upgrade (`tbls diff` checks only
Markdown, so CI keeps passing); no WASM runtime in the binary; same bytes on every platform.
Rejected alternative stays open: the WASM route (ADR-003 unchanged).

## ADR-010: The SQLite build flags live in the repository's root `.cargo/config.toml`
Status: accepted (2026-12-10)
Context: `drivers-sqlite-rs` needs the bundled SQLite built with the Go build's compile options
(`LIBSQLITE3_FLAGS`); otherwise it answers Unsupported at run time and every SQLite command
falls back. Cargo reads `[env]` only from config files in the directory it runs in and its
parents, and `rust-anything` builds `rust/app` from the repository root, so a config under
`rust/app/` was never read (replay stayed at the same fallback rate).
Decision: one `.cargo/config.toml` at the repository root carries `LIBSQLITE3_FLAGS` for every
cargo build in the repository. It is the only file of the port outside `rust/`.
Consequences: any cargo build started outside the repository (e.g. `cargo install --path`) must
set the variable itself; the lift checklist must keep it in the packaged build.

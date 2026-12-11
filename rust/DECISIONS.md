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
Status: accepted (2026-12-10, by the user); supersedes ADR-003 for SVG, PNG and JPG ER diagrams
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
Rejected: embedding go-graphviz's `graphviz.wasm` (byte identical, but not pure Rust; ADR-011).
Acceptance: the regenerated diagrams are checked for semantic equivalence (same graphs, nodes,
edges, labels, ports, colours and styles) and visual equivalence (rasterized side by side) before
the affected recorded fixtures are re-recorded; the review is kept in `research/`.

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

## ADR-011: Pure Rust first
Status: accepted (2026-12-10, by the user); refines ADR-003, ADR-004 and ADR-008
Context: the user stated the primary objective: a pure Rust implementation of tbls, not only an
app without the Go executable.
Decision:
- Pure Rust takes precedence over byte-for-byte compatibility where the differences are cosmetic
  or come from a dependency upgrade (for example a newer Graphviz). Each such difference is
  shown to be cosmetic or upgrade-related, reviewed, recorded in an ADR, and the affected
  recorded cases are re-recorded after the review. Behavior differences (data, structure,
  errors, exit codes, CLI and config compatibility) still follow ADR-003 and ADR-004.
- Native Rust implementations are preferred over embedded WASM, C libraries, FFI and external
  executables wherever reasonably possible.
- Unavoidable exceptions are listed below and each needs the user's approval.
Consequences: dependency choices are checked for C, FFI, WASM and spawned programs before use.
Temporary scaffolding that the lift removes (the Go fallback in `rust/app`, the cgo bindings of
bridged units, ADR-002) is not an exception.

### Exceptions
1. Closed by ADR-016 (no exception needed): `drivers-sqlite-rs` linked C SQLite 3.54.1 through
   `rusqlite` (`libsqlite3-sys`, bundled, FFI); it now uses the pure-Rust `sqlite-catalog`. A pure-Rust engine
   (Turso/Limbo and any other native option) is being evaluated against the catalog queries and
   pragmas tbls uses: [research/pure-rust-sqlite.md](research/pure-rust-sqlite.md).
2. Approved (2026-12-10, by the user): external subcommands (`tbls-<name>` on `PATH`,
   `cmd/root.go`) and external drivers (`tbls-driver-<name>`, `datasource`). They are intentional
   extensibility features, not implementation dependencies. Built-in functionality must not
   depend on external executables.
   Running an external driver (`crates/goexec`, `cmd-rs/src/extdriver.rs`) uses the OS bindings
   `libc` and `nix` on Unix (`posix_spawn`, `pipe2` on Linux / `pipe` + `fcntl(FD_CLOEXEC)` on
   darwin as Go's `os.Pipe`, `faccessat`, `sigprocmask`; no C compiled, no `*-sys` crate) and
   two small `unsafe` calls confined to `crates/goexec/src/sys.rs`: `sigaddset` for the
   real-time signals nix's `Signal` lacks, and `waitpid` keeping the raw status for signals
   outside nix's `Signal`. Windows declines external drivers.
3. Rule (2026-12-10, by the user): pure Rust applies to transitive dependencies too, including TLS,
   cryptography and the cloud SDKs. C, FFI, WASM or external executables need the user's approval
   before they are introduced, even as a shortcut. Check every new dependency tree (`cargo tree`,
   build scripts, `links =`, `cc`/`bindgen`/`*-sys` crates) before adopting it.

## ADR-012: Review of the graphviz-pure diagrams (ADR-009 acceptance)
Status: accepted (2026-12-10); the re-recording it allows happens when the ER renderer is wired
Context: [research/graphviz-pure-review.md](research/graphviz-pure-review.md) compared all 306
recorded ER images (284 SVG, 22 PNG from 28 cases) after proving the DOT inputs (the Go probe
reproduces every recorded image byte for byte). Reviewed by the porting agent on 2026-12-10,
including the side-by-side images in `research/graphviz-pure-review/`.
Findings and decisions:
- SVG, 282 equivalent: same graphs, nodes, edges, texts, colours, styles, arrowheads, cells and
  links; node boxes and edge paths unchanged. Accepted as Graphviz 12.1.2 to 16.1.0 upgrade
  changes: version banner, `xml:space="preserve"`, `viewBox` rounding (at most 0.5 pt), edge
  labels 1 pt lower, focused-table border drawn before its cells. `xml:space="preserve"` makes a
  leading space in a column comment visible (`[bigint] comments.id`), which Go's SVG dropped:
  accepted, the SVG now shows the label text as written.
- SVG, 2 with a moved tail label (`doc-dynamodb` `schema.svg`, `doc-hide-not-related-column`
  `comment_stars.svg`, and the same move in `doc-font` `users.png`): content is the same, but in
  `comment_stars.svg` the label now overprints `comment_star_id`. Accepted provisionally as a
  layout change; NOT yet shown to be Graphviz 16.1.0's own behavior rather than a graphviz-pure
  difference (C Graphviz 16.1.0 was not available as an oracle). Open item: check against C
  Graphviz 16.1.0 (as a test oracle only, never shipped) and report to graphviz-pure if it is
  theirs.
- PNG, 22: the recorded go-graphviz PNGs are broken renders (empty grey boxes, edges filled black,
  no cell borders); graphviz-pure draws the whole diagram. Accepted as a correction. Two defects of
  graphviz-pure-raster 1.2.0 must be fixed in the port before PNGs are re-recorded, both in pure
  Rust (resvg + fontdb): bold table names fall back to a serif face (no Arial Bold metric-compatible
  font mapped), and `er.font` is ignored (Japanese text becomes boxes). Render the raster SVG with
  `render_raster_svg_as` and draw it with resvg using a font database that holds the `er.font` file
  and metric-compatible bundled faces.
Consequences: when the gviz unit is wired, the affected `doc-*` cases are re-recorded from the Rust
build, and replay is checked to differ from the old recording only in ER image files.

## ADR-013: ER images from output-gviz-rs; recorded image fixtures re-recorded from the Rust build
Status: accepted (2026-12-10); implements ADR-009 and ADR-012 with the user's instruction to fix
readability regressions before re-recording
Context: [research/graphviz-pure-review.md](research/graphviz-pure-review.md), section "Fixes in
output-gviz-rs". C Graphviz 16.1.0 (built in scratch as a test oracle only) equals graphviz-pure on
306/306 diagrams, so the tail-label overlaps are Graphviz 16 behavior (`xladjust` scores with
rounded doubles where 12 truncated to ints), not a port bug.
Decisions:
- Tail/head labels: after layout, a label whose text reaches a table's text area moves to the first
  free Graphviz candidate position next to its port (render time only; `tbls out -t dot` output is
  unchanged). Over the 306 recorded diagrams: 35 images change, 37 labels move, labels over table
  text fall from 193 to 156, edge crossings from 254 to 239, no image gets worse. The 156 left are
  long FOREIGN KEY labels Go drew in the same places.
- PNG/JPG: drawn with resvg + fontdb (pure Rust) using bundled Arimo Regular/Bold (SIL OFL 1.1) for
  Arial/Arial Bold, with long bold names condensed to fit. `er.font` is loaded as the fallback face:
  it draws what Arimo lacks (Japanese), while Latin text stays in Arimo. Go drew all text with
  `er.font`, but the layout measures Arial widths, so Latin text in a wider font overran its cells.
  This is a deliberate readability deviation; the user may overrule it.
- Re-recording: `app record` replaces the whole recording and `app replay` rejects hand-edited
  cases, so the suite was re-recorded with the front door as the recorded command
  (`rust/app-cases/rust-anything.json` `run`: `rust/app/target/debug/tbls`; build it first). The
  front door answers in Rust what is wired and runs the Go original for the rest. Acceptance check
  (done): against the previous recording (commit 50392f6), the re-recording changed only ER image
  files (53: the four SQLite `doc` cases) and the tool's digests/settings/report; replay 545/545,
  no noise. Every later re-record must pass the same check: only files an accepted ADR allows may
  change; anything else is a port bug. The Go-only recording stays in git history as the oracle.
- `testdata/testdb.sqlite3` is an input of the recording: it must equal
  `rust/app-cases/files/testdata/testdb.sqlite3`. A background agent rebuilt it during the port,
  which reordered tables in every SQLite output; it was restored from the snapshot.
Consequences: `rust-anything app replay .` (no `--build`) now replays the front door. The
`doc` cases for the other databases, PNG and font still hold go-graphviz images until their drivers
are wired; they are re-recorded then, under the same check.
Re-record log: (2) 2026-12-10, after wiring the Postgres/MySQL/MSSQL/ClickHouse drivers: against
commit 35f6442, only 246 ER image files changed (22 `doc` cases incl. PNG and font), replay 545/545,
no noise. The PNG cases change once more when ADR-014 (er.font measured layout) lands.
(3) 2026-12-10, after ADR-014: against commit 2acada7, only the 22 PNGs of `doc-font` and `doc-png`
changed, replay 545/545. A stray empty `testdata/testdb.sqlite3--whenfalse` (created by a probe
opening a mistyped SQLite path) had entered the input snapshot; it was deleted and the suite
re-recorded before the check passed.
(4) 2026-12-10, after wiring MongoDB and DynamoDB: against commit ea85366, only the 7 ER images of
`doc-mongo` and `doc-dynamodb` changed, replay 545/545, no noise.

## ADR-014: `er.font` draws all text, and the layout is measured with it
Status: accepted (2026-12-10, by the user); supersedes the `er.font` part of ADR-013
Decision: when `er.font` is set, every text of a PNG/JPG ER diagram is drawn with that font, as the
Go original does; glyphs the font lacks fall back to the bundled faces. The layout measures text
with the selected font (pure Rust), so text fits its cells: an improvement over Go, whose layout
measured Graphviz's built-in Arial metrics while drawing with `er.font`. Arimo (Regular/Bold) stays
the default when no `er.font` is set. Cosmetic layout differences are acceptable as long as the
diagrams stay readable and semantically correct. SVG output is unchanged by `er.font`, as in Go
(the font loader only affects raster output).

## ADR-015: xlsx workbooks: same contents, pure-Rust zip container
Status: accepted (2026-12-10) under ADR-011 (cosmetic container differences)
Context: `output-xlsx-rs` ports `output/xlsx` and the part of loadoff/excl tbls uses. Go's
workbook relationship ids come from the clock and a random number (they differ between two Go
runs), and Go compresses with `compress/flate`.
Decision: workbook contents are proved equal to Go part by part (every zip record field except
compressed sizes and offsets, every uncompressed part byte for byte after renumbering
relationship ids, CRCs): about 7,500 workbooks and 144 live runs, 0 mismatches. The zip is
deflated with miniz_oxide (pure Rust), so compressed bytes, sizes and offsets differ from Go's.
Go's temp-file leak (`$TMPDIR/tbls.xlsx<random>` left behind on every run) is reproduced, as a
known Go bug kept by the faithful translation; removing it is a change for the user to approve.
Consequences: no recorded case holds xlsx bytes; `out -t xlsx` is answered in Rust.

## ADR-016: Pure-Rust SQLite reader replaces C SQLite; no C left in the build
Status: accepted (2026-12-10); supersedes ADR-010 and closes ADR-011 exception 1 without one
Context: [research/pure-rust-sqlite.md](research/pure-rust-sqlite.md) (sections 1-9). No pure-Rust
SQLite engine answers tbls' 9 catalog statements as C SQLite does; a read-only reader of the file
format with a Rust port of SQLite's logic behind those statements does.
Decision: `rust/crates/sqlite-catalog` (no dependencies, no unsafe) answers the driver's statements;
`drivers-sqlite-rs` uses it, and `rusqlite`/`libsqlite3-sys` are gone, so the root
`.cargo/config.toml` (`LIBSQLITE3_FLAGS`) is removed. It reports `sqlite_version()` 3.54.1, the
version the Go build bundles, so outputs are unchanged. Proof: 0 mismatches against go-sqlite3 over
2,782 databases and 166,598 statements (fixture, held-out, adversarial-view and mutated corpora;
300,000 fuzzed files without a panic). Anything it cannot answer exactly declines: view columns
using `pragma_*` table-valued functions, more than five same-named result columns, some nested
FROM shapes; hot rollback journals; corrupt files; names with a backtick or NUL.
Consequences: the dependency tree of `rust/app` has no C, FFI or WASM (only the OS bindings
`libc`/`windows-sys`; `ring` appears in Cargo.lock as a disabled optional dependency of
rustls-webpki and is never built). Test databases are written by the Go original's go-sqlite3,
outside the Rust tree.

## ADR-017: deterministic names for SQLite's random column-name suffix (approved by the user, 2026-12-11; D2)
Approval qualification: the deterministic names must stay collision-free (the counter advances past any name already in the result).
Context: `sqlite3ColumnsFromExprList` names the 2nd..5th result columns of one name `a:1`..`a:4`,
then draws the suffix from `sqlite3_randomness`, a ChaCha20 stream seeded once per process from
`/dev/urandom` (`unixRandomness`). Three runs of the same go-sqlite3 probe named the 6th column
`a:1201448407`, `a:714301139`, `a:456915085`: the Go original's output for such a view is not
reproducible, so no fixed answer can match it. `sqlite-catalog` models each draw with a number SQLite
can never print (so collisions, `:digits` stripping and propagation stay exact; a view whose error or
outer query hides the suffix answers exactly) and answers `Unsupported` when a view's own columns
carry one (12 + 9 statements of the views5 / views6 corpora).
Proposal: when the Go fallback is gone, answer such views with the draw replaced by the counter
(`a:5`, `a:6`, ...; one of the outputs SQLite can produce, the same on every run). Implemented behind
`Database::set_deterministic_suffixes(true)` (off by default; tested by `random_suffix_views`
against the views5 answers: identical except the random digits). Not enabled in `drivers-sqlite-rs`
until approved.

## ADR-018: text that is not valid in the database encoding (option (b) approved by the user, 2026-12-11; D3)
Context: SQLite passes such bytes through `sqlite3_column_text`, and go-sqlite3 into Go strings; tbls
then writes them raw (Markdown, DOT, ...) or replaced by U+FFFD per byte (JSON). The Rust port's
values (`sqlite-catalog`, `schema-rs`, every output crate) are Rust strings. In the corrupted
corpora this is now the main remaining `Unsupported` cause (134 of 1,500 mutated2 databases).
Options: (a) keep declining (current); (b) carry byte strings from the reader through `schema-rs`
to every output, reproducing Go's per-format behavior. (b) changes shared crates outside the
SQLite driver and needs the user's decision.

## ADR-019: No incidental telemetry; Spanner's background client metrics dropped (approved by the user, 2026-12-10)

Context: outside the emulator, and unless `SPANNER_DISABLE_BUILTIN_METRICS=true`, Go's
`cloud.google.com/go/spanner` client detects the GCP resource and exports OpenTelemetry client
metrics to `monitoring.googleapis.com` in the background and at `Close`. tbls prints nothing about
it, even when the export is rejected.

Decision: `drivers-spanner-rs` sends no metrics. This is an intentional deviation from Go. Output,
errors and exit codes are unchanged; credential errors the exporter's construction could raise
first carry the same texts as the client's own (verified for every offline credential case).

Standing policy (user, 2026-12-10): never reproduce incidental telemetry, analytics, usage
reporting or background monitoring from upstream dependencies unless user-facing functionality
needs it. Do preserve operational behaviour, authentication, diagnostics and user-configurable
logging (e.g. `GOOGLE_SDK_GO_LOGGING_LEVEL`, `GRPC_GO_LOG_*`, `DEBUG`), which are features, not
telemetry. Prefer fewer network requests, lower resource use, better privacy and simpler
pure-Rust code. Each dropped behaviour is listed here and in the crate's README.

Dropped so far:
- Spanner built-in client metrics (monitoring.googleapis.com).
- Databricks: databricks-sql-go's usage telemetry upload to `/telemetry-ext` (timings, OS and
  process details) when the workspace enables it (`TelemetryPolicy::Off` in cmd-rs), and with
  it the `RoundTripper returned a response & error; ignoring response` lines Go's `net/http`
  logs to stderr when an upload fails.
- Snowflake: gosnowflake's client telemetry to `/telemetry/send` (connection identifier shape,
  connection parameters, `client_sql_exception` with a stack trace, the minicore lines) when
  the account enables `CLIENT_TELEMETRY_ENABLED`, and with it gosnowflake's `telemetry.go`
  error lines on stderr when an upload fails. `drivers-snowflake-rs` has no telemetry code
  (2026-12-10): no request to `/telemetry/send` at all. Heartbeat and session renewal kept.
- Snowflake: gosnowflake's platform detection (Azure IMDS instance and managed-identity token
  probes, GCE metadata probes, the AWS IMDS / credential chain with a signed STS
  `GetCallerIdentity`), whose only use is the login request's `CLIENT_ENVIRONMENT.PLATFORM`
  list. `drivers-snowflake-rs` has no detection code (2026-12-10) and always sends
  `"PLATFORM":["disabled"]`, as Go does with `SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true`; the
  login body is otherwise identical. Saves up to 200 ms and several requests per run, never
  shown to the user, and removes the declines that existed only because detection needed
  aws-sdk-go-v2 (IMDS answering, `AWS_EC2_METADATA_*`/`AWS_ENDPOINT_URL*`, AWS credentials
  with a region). Side effects dropped with it (verified 2026-12-11,
  `tests/frontdoor/adversarial_adr019.py`): Go's detection resolves the AWS credential chain,
  so a profile's `credential_process` runs at every Snowflake connection and its stderr is
  shown (aws-sdk-go-v2 passes `os.Stderr` for MFA prompts); the front door runs no program
  (ADR-011) and prints nothing, as Go with the kill switch does.
- Databricks: databricks-sql-go's feature-flag GET
  (`/api/2.0/connector-service/feature-flags/GOLANG/<version>`), whose only use in v1.19.0 is
  deciding the telemetry upload (`TelemetryPolicy::Off` in cmd-rs; `Skip` still fetches), and
  with it Go's retries of a failing (5xx) flag GET and the `RoundTripper returned a response &
  error; ignoring response` lines `net/http` logs when they give up (fixture
  `feature_flags_500`: two lines and the retry waits in Go, none in the front door).
- Spanner, with `GOOGLE_SDK_GO_LOGGING_LEVEL=debug` (2026-12-10): the debug lines of the
  dropped metrics exporter (`api request` / `api response` of `monitoring.googleapis.com`
  `CreateServiceTimeSeries` and the exporter's own `created self-signed JWT`). Everything the
  Spanner client itself logs is reproduced; the logging proof runs Go with
  `SPANNER_DISABLE_BUILTIN_METRICS=true` on the live endpoint (drivers-spanner-rs README).
- Snowflake, with `certRevocationCheckMode=ADVISORY|ENABLED` (2026-12-11): gosnowflake's
  `client_crl_stats` telemetry event (CRL URL, size, download and parse times, number of
  revoked entries) queued for `/telemetry/send` after each CRL download. The CRL checks
  themselves (downloads, in-memory and on-disk caches, the hourly cache cleaner) and the
  OCSP checks (`ocspFailOpen`, `SF_DISABLE_OCSP_CHECKS`: responder requests, the OCSP
  response cache server and cache file) are kept as operational behaviour
  (`drivers-snowflake-rs/src/crl.rs`, `src/ocsp.rs`).

User-configurable logging kept (2026-12-10, `crates/goslog`): `GOOGLE_SDK_GO_LOGGING_LEVEL`
(BigQuery, Spanner, the auth library), Spanner's client-options log, `GRPC_GO_LOG_*` values
that print nothing on the reproduced paths, Snowflake `tracing=error|fatal|off` and its
unknown-level error, `DATABRICKS_LOG_LEVEL`'s init-time lines in every command, and
`MONGODB_LOG_*` values that keep the logger off. Still declined, for the user's review:
grpc-go `WARNING`/`INFO` diagnostics, gax's experimental `gcp.client.request` warnings,
gosnowflake `tracing=trace|debug|info|warn` and easy logging, databricks-sql-go events at
`info` and below, mongo-go-driver logger levels other than off and a `MONGODB_LOG_PATH` naming
a file (the topology's logger opens or creates it on every connect, component variables or
not; found by the 2026-12-11 verification), tbls' own `DEBUG` stack traces (Go runtime
frames of the Go build), `GODEBUG=http2debug`.

Audit of the port and of tbls' Go dependencies (2026-12-10), beyond the list above:
- Go does, the port does not, nothing else to drop: OpenTelemetry tracing/metrics hooks in
  the Google clients (otelhttp/otelgrpc), clickhouse-go (span context in the query packet,
  sent empty) and gosnowflake (`traceparent` from a context span) only feed the global
  providers, which tbls never sets (no-ops in Go too); gosnowflake's CRL telemetry (CRL checks
  run in Rust since 2026-12-11; the event is listed above as dropped); Spanner's gRPC/AFE
  built-in metrics (part of the dropped metrics; the AFE server-timing header is sent only
  when the user sets `SPANNER_DISABLE_AFE_SERVER_TIMING=false`).
- Not present in Go either: aws-sdk-go-v2 has no client-side monitoring (`AWS_CSM_ENABLED`
  is an SDK v1 feature, ignored by v2), grpc-go has no default stats export, and neither tbls
  nor its dependencies check for updates, report crashes or ping usage endpoints. The Go
  binaries do not upload Go toolchain telemetry (that is the `go` command only).
- Kept as operational: credential discovery probes (GCE metadata in `crates/gcpauth`, AWS
  IMDS/ECS in `crates/awscore` and the MONGODB-AWS chain), MongoDB server monitoring
  heartbeats, Snowflake heartbeat/session renewal, retries and request ids, user-enabled
  diagnostics (`SPANNER_ENABLE_END_TO_END_TRACING`), Databricks host-metadata discovery,
  MongoDB's OCSP responder requests (certificate revocation checking, skipped with
  `tlsDisableOCSPEndpointCheck` as in Go; 2026-12-11, nothing dropped in mongo-go-driver's
  compression, OCSP, load-balancer, retry or `timeoutMS` paths).
- In-band client identification inside requests that are made anyway (no extra request), kept
  identical to Go pending the user's decision (dropping any of them changes request bytes):
  User-Agent / `x-goog-api-client` versions (BigQuery, Spanner, gcpauth's
  `google-byoid-sdk source/... sa-impersonation/... config-lifetime/...` and `cred-type`
  metrics on token requests), aws-sdk-go-v2's `m/...` business-metric ids in the User-Agent,
  databricks-sdk-go's User-Agent (`auth/`, `cicd/`, `runtime/` and AI-`agent/` detection, `upstream/`), MongoDB's
  handshake client metadata (FaaS and container detection), MySQL connection attributes
  (`_client_name`, `_os`, `_platform`, `_pid`; note: the port sends `_client_name`
  `tbls-drivers-mysql-rs` where Go sends `Go-MySQL-Driver`), ClickHouse and MSSQL client host names, and Snowflake's
  `CLIENT_ENVIRONMENT` (see the drivers-snowflake-rs README: the `omitempty` descriptive
  fields `OS_DETAILS`, `ISA`, `CGO_ENABLED`, `CORE_*`, `LINKING_MODE`, `LIBC_*` are not needed
  operationally and could be dropped; `CLIENT_APP_ID`/`CLIENT_APP_VERSION` must stay).

## ADR-020: authentication that needs an external program or the OS keychain (approved by the user, 2026-12-11; D1)
Approval qualification: approved strictly as the existing user-facing authentication integrations; preserve the original trust boundaries and credential security; never use external programs as shortcuts for built-in functionality.

Context: ADR-011 forbids external executables for built-in features unless the user approves.
These Go authentication paths inherently run a program or use an OS service; the port declines
them today (they fall back to Go), so they block `app lift`:

1. Browser sign-in: Snowflake `authenticator=externalbrowser` and `OAUTH_AUTHORIZATION_CODE`,
   Databricks OAuth U2M. Go opens the system browser (`xdg-open`, `open`, `rundll32`) and waits on
   a localhost callback.
2. AWS `credential_process` (DynamoDB, MONGODB-AWS): runs the program named in the user's
   `~/.aws/config`.
3. Databricks SDK default-chain strategies that run CLIs the user installed (`databricks auth
   token`, `az account get-access-token`) when earlier strategies fail. Since 2026-12-10
   `drivers-databricks-rs` reproduces every other strategy of the chain and looks the two CLIs
   up on `PATH` without running them: absent (the common case), Go's behaviour is reproduced;
   present, the run declines. The Google strategies (`google-credentials`, `google-id`) are not
   ported yet (no external program involved).
4. Snowflake MFA / ID-token cache on macOS and Windows: Go stores tokens in the OS keychain
   (Keychain Services, Windows Credential Manager). Reaching them needs OS API bindings
   (`security-framework` on macOS, which links the system framework but compiles no C;
   `windows-sys` on Windows). Linux uses a plain file and is ported.
5. GitHub (`github://`, go-gh `auth.TokenForHost`) when no token is in the environment: go-gh
   runs `gh auth token --secure-storage --hostname <host>` (`GH_PATH`, or `gh` found on
   `PATH`); `datasource-github-rs` declines then.

Proposal: 2, 3 and 5 run programs the user chose and configured, the same reasoning as the approved
`tbls-<name>` subcommands and external drivers: allow them, only where Go runs them. For 1, launch
the platform's browser opener as Go does, and print the sign-in URL to stderr if it fails, as Go
does. For 4, allow OS keychain bindings (OS bindings like `libc`, no C compiled).

## ADR-021: Go's cgo resolver without libc's resolver; NSS modules glibc would load (decided 2026-12-11, D4: match the released netgo binaries)
Decision: the reference behavior is the officially released `netgo` binaries. The ported glibc/cgo path is switched off; recording differences caused by changing the reference build are documented and verified.

Context: the reference build the cases were recorded with (`go build`, cgo enabled by
go-sqlite3) sends some lookups to libc's `getaddrinfo` (`GODEBUG=netdns=cgo`, `LOCALDOMAIN`,
`RES_OPTIONS`, `HOSTALIASES`, unknown `resolv.conf` options, `nsswitch.conf` sources other than
`files`/`dns`, `myhostname`/`mdns*` for local and `.local` names, `%`/`\` in names) and named
ports (`host:postgresql`) to libc's service lookup; their error texts differ from Go's resolver
(`lookup db: no such host` without a server, `Temporary failure in name resolution`, errno texts
for `EAI_SYSTEM`). `crates/gonet` now reproduces this in Rust without calling libc's resolver
(only OS bindings via `nix`: sockets, `IP_RECVERR`, poll, netlink): glibc 2.39's `getaddrinfo`,
`res_send`/`res_query`/`res_search`, `nss_files`, `nss_dns`, `nsswitch.conf` actions, `host.conf`
(its warnings printed to stderr as glibc does), RFC 3484 sorting with `gai.conf`, `/etc/services`,
modules `dlopen` cannot find (`UNAVAIL`, `EBUSY`), and the `myhostname` (systemd 255) and nss-mdns
0.15.1 modules. Proof: differential runs against the Go original with the real glibc and the real
module libraries (see the crate docs), 0 mismatches.

Open points for the user:

1. Other NSS modules glibc would `dlopen` for `hosts` (`resolve`, `mymachines`, `sss`,
   `winbind`, `ldap`, `nis`, `wins`, `libvirt`, ...) talk to a daemon over a private protocol;
   gonet declines when such a module is installed (Go runs). Options per module: (a) a Rust client
   of the daemon's protocol, checked against the real module library with a scripted daemon
   (feasible for `resolve`: JSON varlink `io.systemd.Resolve.ResolveHostname` on
   `/run/systemd/resolve/io.systemd.Resolve`, the default on Fedora and Arch:
   `hosts: files myhostname resolve [!UNAVAIL=return] dns`; also `mymachines`); (b) behave as if
   the module were not installed (glibc's `dlopen` failure: `UNAVAIL`, then the next source),
   exact whenever the daemon does not know the name, different when it does; (c) keep declining.
   Proposal: (a) for `resolve`, (b) for the rest.
2. Which build is the original: tbls' release binaries (goreleaser, tag `netgo`) never use the
   cgo resolver: Go's resolver only, `GODEBUG=netdns=cgo` ignored, ports from Go's table and
   `/etc/services` only. gonet reproduces the recorded reference build by default and the
   release builds with `System::netgo = true`. Proposal: keep the reference build's behavior
   (the recordings), and decide whether the front door should switch to `netgo` to match the
   released binaries.
3. Version drift: the Go original's cgo path follows whatever glibc and NSS modules the machine
   has; gonet follows glibc 2.39 (Ubuntu 24.04), systemd 255 and nss-mdns 0.15.1. Proposal:
   accept (differences between glibc versions in these paths are rare: error texts are glibc's
   `gai_strerror` texts and `no such host`).
4. Remaining declines: a running nscd (its cache answers first), `myhostname`'s `_outbound`
   (interface-bound sockets), multipath default routes for `_gateway`, `host.conf` `trim`,
   `no-aaaa` with an AAAA query, `gai.conf` prefixes without `/bits` (glibc reads an
   uninitialized pointer), `GODEBUG=netdns=1` debug output, configuration files that are
   directories, DNS responses glibc would read past their end. Proposal: keep declining until
   one is seen in practice; for the lift, map each to the closest behavior (nscd: ignore it, as
   when it is not running).

## ADR-022: macOS and Windows targets; one shared `gosys` crate (approved by the user, 2026-12-11; D11)
Approval qualification: preserve all three platforms and add native CI verification on Linux, macOS and Windows wherever possible.

Context: tbls ships linux, darwin and windows binaries (`.goreleaser/`). The port had six
Linux-only errno tables applied on every OS (on macOS a refused connection, errno 61, would have
printed Linux's 61, `connect: no data available`) and Unix-only path handling.

Decision: `crates/gosys` holds Go 1.27.3's per-platform behavior (errno and signal tables of
`zerrors_{linux,darwin}_{amd64,arm64}.go` and `zerrors_windows.go`, generated and checked
against Go; `FormatMessageW` with Go's arguments on windows; `*PathError`/`ProcessState` texts;
`path/filepath` Unix and Windows rules, 3.6 million answers compared with Go, 0 mismatches).
Every crate that printed an errno or handled a path uses it with `cfg(target_os)` selection;
Linux output is unchanged. Windows declines what it cannot reproduce exactly (dial/lookup,
external drivers, external subcommands that are not an `.exe`/`.com` under an absolute `PATH`
entry, file errors other than file/path not found).

Points for the user:

1. darwin name resolution calls libSystem's `getaddrinfo` and `gai_strerror` through the
   `libc` crate (an OS binding, no C compiled; `unsafe` confined to `crates/gonet/src/darwin.rs`),
   because Go does the same on darwin (`goosPrefersCgo`) and the system resolver
   (mDNSResponder) cannot be reproduced otherwise. Alternative: decline every lookup on macOS.
2. windows: `gosys` calls `FormatMessageW` through `windows-sys` 0.101 (raw-dylib imports, no
   import libraries), `unsafe` confined to `crates/gosys/src/winapi.rs`.
3. Live verification needed (no Mac or Windows machine here; everything was type-checked with
   `cargo clippy --target {x86_64,aarch64}-apple-darwin,x86_64-pc-windows-gnu`): see
   `crates/gosys/README.md` and the gonet crate docs for the list.

## ADR-023: stdout/stderr write failures as Go's runtime handles them
Status: amended 2026-12-11 by the user's general direction (do not keep Go fallbacks merely to reproduce Go runtime behavior): user-visible exit codes and error texts stay; the `RLIMIT_FSIZE` decline goes (Rust handles `EFBIG` as an ordinary write error).
Context: the front door built every answer in memory and wrote it at the end through
`std::io`: Rust ignores SIGPIPE and hides `EBADF` on stdout, dies of SIGXFSZ, and exited 1 on
any write error, where Go exits 0 for `fmt.Print` paths, dies of SIGPIPE on fd 1/2, drops
SIGXFSZ (`EFBIG`) and waits on a non-blocking pipe.
Decision: `crates/gostdio` reproduces Go's `os.Stdout`/`os.Stderr` writes (`poll.FD.Write`,
`epipecheck`, `*PathError` texts) and the runtime's SIGPIPE/SIGXFSZ behaviour; cobra-rs and
cmd-rs mark the paths whose stdout write is checked (`completion`, `out` except yaml/config,
`coverage -t json`) and the `__complete` order. Output stays buffered; at each point where Go
writes as it goes (`doc` paths, init-time log lines) a probe dies of SIGPIPE when the write would
meet `EPIPE` then. Proved by `rust/scripts/stdio_harness.py` (see `crates/gostdio/README.md`).
`doc` and `out -t xlsx` decline while `RLIMIT_FSIZE` is set.
Points for the user:
1. A SIGPIPE raised while fd 1 or 2 is a broken pipe is taken to come from them (a write through
   `std::io` in a driver crate); the kernel does not say which descriptor raised it. Writes to
   files Go opens itself run in a `gostdio::file_writes` scope (`out -o`, `completion -o`,
   `BASH_COMP_DEBUG_FILE`, `doc`'s files), where Go returns `EPIPE` as the write's error even
   when the path reopens a broken fd 1 or 2 (`-o /dev/stderr`; verifier fix 2026-12-11). Sockets
   are not affected (Rust's `std::net` and `UnixStream` send with `MSG_NOSIGNAL`).
2. Transient write errors (a failed write followed by one that succeeds) lose different bytes:
   Go writes each `Fprint`, the port each stream once. Persistent errors are exact.
3. Crates that write to stderr while the command runs use `gostdio::print` (`awscore`'s SDK
   logger since 2026-12-11), never `eprintln!` (it panics, exit 101, when the write fails).
   `drivers-mysql-rs` and `drivers-databricks-rs` still use `eprintln!` (their owners' change).
4. Not reproduced, deliberately: with `RLIMIT_FSIZE` below the size of go-graphviz's WASM cache
   and no cache in `TMPDIR` yet, Go panics at init in every command (`panic: write
   $TMPDIR/go-graphviz/wazero-...tmp: file too large`, exit 2); the Rust build has no WASM
   (ADR-009) and runs. Go's `TMPDIR/go-graphviz` directory itself is not created either.

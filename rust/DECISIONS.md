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
`testdata/testdb.sqlite3`. The reference original is `./tbls` at the repo root (gitignored;
build it before `app record`, `app replay` or running the front door). Since the final
re-recording (2026-12-13, ADR-021/D4) it is the release build of `.goreleaser/linux.yml`:
`CGO_ENABLED=1 go build -a -tags netgo,timetzdata,sqlite_fts5,minicore_disabled -installsuffix
netgo -ldflags "-s -w -X github.com/k1LoW/tbls.commit=$(git rev-parse --short HEAD) -X
github.com/k1LoW/tbls.date=reference -linkmode external -extldflags '-static'" -o tbls .`
(statically linked; scratch `GOCACHE`). Before that: `go build -tags "timetzdata sqlite_fts5
sqlite_json1 minicore_disabled" -o tbls .` (cgo resolver; `rust/scripts/netgo_compare.py`
found 0 recorded cases where the two builds differ). The inputs are generated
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
4. No exception needed (2026-12-13, ADR-030): `tlskit` 0.1.0 (Apache-2.0) in `crates/gohttp`
   for TLS 1.0/1.1 and TLS 1.2 CBC: pure Rust, no dependencies, no build script, `no_std`,
   `unsafe` forbidden. Listed here because it is a new TLS dependency. Since G2 (ADR-031) it is
   vendored with a narrow patch in `rust/vendor/tlskit` (`vendor/PATCHES.md`); also used by
   `drivers-mssql-rs` for the EPA `tls-unique` PRF.
5. No exception needed (2026-12-13, G2): `ml-dsa` 0.1.3 (RustCrypto, Apache-2.0 OR MIT) in
   `crates/gohttp` for ML-DSA client keys; its tree is RustCrypto crates only (no `*-sys`, no
   build script beyond `autocfg` of `num-traits`).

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
(5) 2026-12-13, final re-recording against the netgo reference (ADR-021/D4) with the D14 inputs
(`rust/app-inputs/gen.py`: the reviewed obligation inputs of
`research/obligations-proposed-inputs.jsonl`, 26 `--flag=value` routing inputs `route-eq-*`, 5
wave-6 inputs `w6-*`, 7 group-C obligation inputs, and `app-inputs/kept-traps.jsonl`): 738 cases
(was 545). Acceptance check against commit c04180e: all 545 previous cases are still recorded
with identical stdout, stderr, exit code and files (matched by arguments, environment and input
files; 0 changed, 0 removed). 64 semantic traps the 300-trap sample no longer draws once the new
inputs joined the pool are kept as `kept-trap-*` inputs (all 64 checked against the netgo build
first: 63 identical, 1 differing only in ADR-009/013 SVGs). Replay 738/738, fallback 0.0%.
Against the netgo Go build (`app replay --build ./tbls`) every case is identical except the
approved deviations listed in research/obligations-reconciliation.md: ER image files (ADR-009/
ADR-013) and the two xlsx workbooks (ADR-028, `xlsx_compare`: same).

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
Superseded in part by ADR-028 (D15): the Rust workbook's relationship ids are numbered, so its
bytes are the same on every run and an `out -t xlsx` case can be recorded.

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

### ADR-016 addendum: hot rollback journals are rolled back in memory (approved by the user, 2026-12-11; D10)
Approval qualification: read-only recovery, provided it produces a consistent database snapshot.
go-sqlite3 rolls a hot journal back into the database file (a write) before reading;
`sqlite-catalog` plays it back in memory (`pager_playback`: every page of every journal segment
whose checksum holds, the header's page count, the file truncated or extended to the original
size) and never writes the database, its `-journal` or `-wal`. Proof
(`drivers-sqlite-rs/tests/probes/journal_probe.py`): writers killed with SIGKILL at random times
(multi-page and multi-transaction DDL with cache spills, synchronous OFF/NORMAL/FULL, PERSIST and
TRUNCATE journals, VACUUM with page-size changes, WAL and WAL/DELETE switching) plus damaged
copies (torn at random offsets and inside a page record, bad page checksum, changed nonce, page
data, nRec 0 / 0xffffffff, page size and sector size fields, zeroed first byte, a WAL from another
state next to a hot journal); for each, the Rust front door's output equals Go's (stdout, stderr,
exit code), every file is byte-identical before and after the Rust run, and the in-memory image
(`sqlite_catalog::rolled_back_image`) equals the file Go's rollback left, byte for byte. Run
2026-12-11 (400 kills, seed 20261211): 2,503 states (2,219 with a hot journal, 281 with a WAL;
Go itself fails on 841, e.g. `database disk image is malformed`): 2,501 identical, 2 declined
(corrupted variants, the decline falls back to Go), 0 mismatched; the Rust run wrote nothing in
any state; 1,954 of 1,954 rolled-back images identical to Go's file. Kept as
before: a read-only connection fails with `attempt to write a readonly database`; a hot journal
SQLite could not delete afterwards (directory not writable, sticky directory) still declines (Go
writes the rolled-back pages, then fails with `disk I/O error: ...`; the text needs a non-root
recording, D13).
Adversarial verification (2026-12-11): `journal_probe.py` again with seed 7 (60 kills): 380
states, 380 identical, 0 declined, 297/297 rolled-back images equal to Go's file, nothing
written. Gap found and fixed: a hot journal of a multi-database commit (a super-journal record).
SQLite plays it back only when the super-journal exists (already modelled), and afterwards
(`pager_delsuper`) reads the super-journal's child list and each existing child's super-journal
name before deleting it; a super-journal or a child that is a directory then fails the open with
`disk I/O error: is a directory` (Go exit 1, after the rollback), which the Rust driver answered
with the schema. `drivers-sqlite-rs` (`super_journal_error`) now models those reads read-only
(the journal itself counts as already deleted; a child that names the super-journal keeps it;
the unlink is not done, and a super-journal SQLite could not unlink declines like the journal);
`sqlite_catalog::super_journal_name` is exported for it. Proof:
`drivers-sqlite-rs/tests/probes/superjournal_probe.py` (missing, empty, existing, relative,
badly named and directory super-journals; child lists with a directory, the journal itself, a
child naming it back, a child naming another; 3 journal states each: 39 identical, 0 declined,
the Rust run changed no file, super-journals included) and `tests/superjournal.rs`.

## ADR-017: deterministic names for SQLite's random column-name suffix (approved by the user, 2026-12-11; D2)
Status: implemented (wave 9, 2026-12-11). Approval qualification: the deterministic names must stay
collision-free.
Context: `sqlite3ColumnsFromExprList` names the 2nd..5th result columns of one name `a:1`..`a:4`,
then draws the suffix from `sqlite3_randomness`, a ChaCha20 stream seeded once per process from
`/dev/urandom` (`unixRandomness`). Three runs of the same go-sqlite3 probe named the 6th column
`a:1201448407`, `a:714301139`, `a:456915085`: the Go original's output for such a view is not
reproducible, so no fixed answer can match it.
Decision: `sqlite-catalog` names such columns with a counter, on by default
(`Database::set_deterministic_suffixes`, also set explicitly by `drivers-sqlite-rs`). Where SQLite
draws (the 5th collision of one name), the counter is advanced until `base:N` is none of the names
already given to a column of the result and none of the names the later columns of the result
start from (compared case-insensitively, as SQLite compares column names), so it can neither
collide nor rename a column the user named `a:5` later in the same SELECT; SQLite's own uniqueness
loop then runs unchanged. Every name before the first draw is SQLite's; the result is one of the
answers SQLite can give (the draw happened to return that number), the same on every run. The
`Unsupported` answer for these views is gone from the driver; with the switch off the crate keeps
the exact model of SQLite (a number SQLite can never print, `Unsupported` when a view's own columns
carry it) for the differential tests against go-sqlite3.
Deviation (documented, tested): a view that references such a column by its counter name
(`CREATE VIEW r AS SELECT "a:5" FROM v`) resolves it; in SQLite the name almost never exists, so
the double-quoted identifier falls back to a string literal (column `"a:5"`). Corpus `suffix/`
view `v_ref`; no such reference occurs in the views5/views6 corpora.
Proof: `crates/sqlite-catalog/tests/reference.rs`: `suffix_corpus` and
`deterministic_suffix_names` (13 views written by go-sqlite3: 7 and 20 same-named columns, user
columns `a:5`/`a:6` after and before the draws, `'a:5'` as an expression and as an alias, mixed
case `A`/`a` with `A:5` taken, two interleaved names with `b:5` taken, `x:1` repeated (the 5th
already draws), propagation through `*`, a join of two such views, a subquery, the `v_ref`
reference), `deterministic_suffix_views5` / `deterministic_suffix_views6` (every statement of the
28,505 + 51,622-statement corpora identical to the SQLite model except the views that carried a
random suffix, whose names are unique and differ only in the counter).
Adversarial verification (2026-12-11): the counter loop scanned every assigned and later name
per step (cubic): a view of SQLite's maximum of 2,000 same-named columns took 18.6 s in the
debug front door (Go: 0.07 s). The assigned and later names are now hashed (ASCII case folded,
as `sqlite3StrICmp`): 0.7 s; test `deterministic_suffix_wide` (`suffix/wide.db`, written by C
SQLite: 2,000 `a`, 2,000 alternating `a`/`A`, and `Ä`/`ä`, which SQLite's ASCII-only folding
keeps apart). `drivers-sqlite-rs/tests/probes/suffix_fuzz.py` (random views over 26 kinds of
item: `a`, `A`, `a:5`, `A:5`, `a:`, `:5`, `a:05`, `a:4294967295`, `x:1`, `'a:5'`, nested `*`):
9,509 views (3,841 on the hashed build), every list unique, identical to C SQLite where SQLite
draws nothing, and otherwise an answer SQLite's own loop can give with some draw; 0 failures.

## ADR-018: text that is not valid in the database encoding (option (b) approved by the user, 2026-12-11; D3)
Status: implemented in `sqlite-catalog`, `drivers-sqlite-rs`, `schema-rs` and the output crates
(wave 9, 2026-12-11); switched on per command by `cmd-rs` (patch pending, see Consequences).
Context: SQLite passes such bytes through `sqlite3_column_text` (UTF-16 databases: its own
translation, `sqlite3VdbeMemTranslate`, which writes a lone surrogate as three bytes), and
go-sqlite3 into Go strings; tbls writes them raw or per format.
Decision: carry Go's bytes in Rust `String`s with the convention of `config_rs::argbytes`: each
byte `utf8.DecodeRune` rejects is the character U+10FF00 + byte; a real character of
U+10FF80..=U+10FFFF is escaped byte by byte too, so every escape is one byte (lossless). Valid
UTF-8 is never touched (same speed as before). `sqlite_catalog::text` produces them (UTF-8 bytes,
SQLite's UTF-16 translation, `READ_UTF8` for parameters compared in UTF-16 databases),
`Schema::holds_go_bytes()` marks a schema that has them, and `schema_rs::gostr` holds Go's string
operations on them inside a `Scope` the outputs open for such a schema (outside, the escape range
is plain text, so a real U+10FFxxx from `json://` stays a character). Per format (all checked
against `./tbls`): JSON (`out -t json`, `schema.json`, `Clone`) U+FFFD per invalid byte,
unescaped (Go 1.27's json v1-on-v2); Markdown, DOT, PlantUML, Mermaid, `doc` files and file names,
`diff` texts and labels: raw bytes, with `mdurl.Encode` percent-encoding each byte, Mermaid's
`[^a-zA-Z0-9_\-]` and go-runewidth (`--adjust-table`) reading each invalid byte as one
`utf8.RuneError`; YAML: inside `MarshalYAML` values goccy re-parses, so plain scalars get U+FFFD
per byte and quoted ones (`strconv.Quote`'s `\xNN`) the rune NN; `out -t config`: raw bytes;
xlsx: shared strings raw, `encoding/xml` parts (sheet names, formulas) U+FFFD, rune counts per
Go; `--sort` and wildcard filters compare bytes. Errors carry the escapes and are printed as bytes.
Remaining declines (a schema holding such text): ER images (svg/png/jpg, also `doc` with images:
Go's Graphviz C falls back from the HTML label and fails with `node NAME, port PORT unrecognized`
after writing the image, exit 1; graphviz-pure does not model it); user templates (`len`, `slice`,
`printf` would need Go's bytes in `crates/gotemplate`); `ls`, `lint`, `coverage` (printed by
`cmd-rs`, `config-rs`, `coverage-rs`, which do not use `gostr` yet); YAML text outside a
`MarshalYAML` value or a quoted `out -t config` scalar (never database text for SQLite).
Consequences: the drivers return escaped text only when the command allows it
(`schema_rs::gostr::allow_go_bytes(true)`); otherwise they still decline. `cmd-rs` must set it in
`out`, `doc` and `diff` and print driver errors with `gostr::unescape`
(`research/adr018-cmd-rs.patch`, 3 opt-in lines and the error printing; not applied by this lane,
which does not own `cmd-rs`). Proof: `drivers-sqlite-rs/tests/probes/bytes_probe.py` with that
patch (scratch build) vs `./tbls`: crafted databases (invalid bytes in every kind of name, type,
default, index, view, trigger, foreign key; a real U+10FFFF; UTF-16le/be with lone surrogates,
U+FFFE, odd lengths, malformed-schema errors) and the 45 databases of the mutated, mutated2,
journals and formats corpora whose Go output holds such text: 18 command lines each (every `out`
format, `doc` with and without `--adjust-table`, `doc` with Mermaid ER, `diff`, `ls`, `lint`,
`coverage`): 0 mismatched; declined only as listed above. Adversarial verification (2026-12-11,
`tests/probes/bytes_adversarial.py`, `bytes_fuzz.py`) found two mismatches, both fixed:
`out -t config` sorted `columnComments` keys by their escaped form (Go sorts the map keys as
Go bytes: `x\xc3`, `x\xc3z`, `xé`, ...) and quoted a key that needs quoting (`'lit\xf4...'`,
`` `\xc3` ``, `a\\\xff`) with `\U0010ffNN` instead of `strconv.Quote`'s `\xNN`
(`output-yaml-rs`: such a map is encoded in Go's byte order; quoted scalars outside a
`MarshalYAML` value get `strconv.Quote` of the bytes; test `tests/go_bytes.rs`); `out -t xlsx`
gave `a\xc3`, `a\xff` and `a\u{fffd}` separate sheets, where excl's sheet key
(`strings.ToLower(NFKC(name))`) turns each invalid byte into U+FFFD and reopens one sheet
(`output-xlsx-rs` `Workbook::open_sheet`; test `tests/go_bytes.rs`). After the fixes: 2
adversarial databases x 28 command lines (sorting, wildcards, `--table`, every format): 48
identical, 8 declined (`--table`/`--include` arguments that are themselves not UTF-8, decided
in `cmd-rs`), 0 mismatched; 75 random databases x 12 command lines: 900 identical, 0
mismatched; the original probe (crafted + mutated subset): 108 identical, 36 declined as
listed, 0 mismatched. The claim that YAML quoted scalars outside a `MarshalYAML` value never
hold database text was wrong (`out -t config` keys are column names); `out -t yaml` still
declines them (none found). `sqlite-catalog` reference corpora:
0 mismatches, `Unsupported` for invalid text gone (mutated 147 -> 3, mutated2 730 -> 85, the rest
being CHECK expressions and corrupt cells); `drivers-sqlite-rs` `tests/open.rs`: 16 cases declined
when recorded now identical.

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
- Every command, Snowflake or not (2026-12-11, wave 9): gosnowflake's package init
  (`credentialsStorage = newSecureStorageManager()`) creates `$SF_TEMPORARY_CREDENTIAL_CACHE_DIR`,
  `$XDG_CACHE_HOME/snowflake` or `$HOME/.cache/snowflake` (0700, parents 0755) at start-up of
  every tbls command and logs a `level=WARN` slog line when `SF_TEMPORARY_CREDENTIAL_CACHE_DIR`
  is set but unusable. The Rust tbls does neither outside the Snowflake driver: the directory
  is looked up (and created, as Go does) only when a Snowflake connection uses the credential
  cache (`drivers-snowflake-rs/src/credcache.rs`). Deliberate deviation: an incidental side
  effect of linking the driver, not user-facing functionality.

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
- In-band client identification inside requests that are made anyway (no extra request):
  applied 2026-12-11 (wave 10 package T, standing policy, no further decision needed); see
  the table below. Still sent as Go sends it, in crates outside that package (follow-ups for
  their owners): MySQL connection attributes (`_os`, `_platform`, `_pid`; the port sends
  `_client_name` `tbls-drivers-mysql-rs` where Go sends `Go-MySQL-Driver`), the ClickHouse
  client host name and the `lv:go/1.27.3; os:<GOOS>` comment of its client name (native
  hello, query `ClientInfo` and HTTP `User-Agent`; the user's `client_info_product` stays),
  the MSSQL LOGIN7 host name, and azidentity's `User-Agent` (`azsdk-go-azidentity/v1.14.1
  (go1.27.3; <os>)`).

### In-band client identification (applied 2026-12-11, wave 10 package T)

Rule, field by field: a field stays when the protocol or service requires it for the request
to work, or when it is user-configured (the user's own application name: MongoDB `appName`,
Snowflake `application`, AWS `sdk_ua_app_id`); a static, non-identifying client name and
version stays where one is customary. Everything else that only reports the client's
platform, environment or feature use is dropped. No request is added or removed; only the
listed bytes change. Proof: each crate's differential test removes exactly the dropped
fields from Go's recorded requests (and only Go's), compares everything else byte for byte,
and asserts the port never sends a dropped field (Rust side compared as sent). The same
Go-side-only normalization is in the front-door harnesses (`RUST_ANYTHING_FALLBACK_LOG`
tells the sides apart).

| Field | What Go sends | Why it is not required | What Rust sends |
|---|---|---|---|
| aws-sdk-go-v2 `User-Agent` `os/`, `lang/go#`, `md/GOOS#`, `md/GOARCH#` (DynamoDB, STS, SSO, SSO OIDC, IMDS) | `os/linux lang/go#1.27.3 md/GOOS#linux md/GOARCH#amd64` | SDK usage analytics; the header is optional for every AWS API and not signed by SigV4 | nothing (kept: `aws-sdk-go-v2/1.48.0 ua/2.1 api/<service>#<version>`, IMDS `ft/ec2-imds`) |
| aws-sdk-go-v2 `exec-env/` | `exec-env/<AWS_EXECUTION_ENV>` (e.g. `AWS_ECS_FARGATE`) | execution-environment detection | nothing |
| aws-sdk-go-v2 `m/` business metrics | `m/E,P,g`, `m/n,o`, `m/AC,AD,E,P` (retry mode, account-id endpoint mode, credential source ids, ...) | feature-use analytics | nothing |
| aws-sdk-go-v2 `app/` | `app/<sdk_ua_app_id / AWS_SDK_UA_APP_ID>` | user-configured | kept, unchanged |
| BigQuery `X-Goog-Api-Client` | `gl-go/1.27.3 gccl/1.86.2` | client usage metrics; the API does not require it | nothing (kept: `User-Agent: gcloud-golang-bigquery/1.86.2`); the `GOOGLE_SDK_GO_LOGGING_LEVEL=debug` `api request` line no longer lists it |
| Spanner gRPC `x-goog-api-client` | `gl-go/1.27.3 gccl/1.96.1 gapic/1.96.1 gax/2.27.0 grpc/1.84.0 pb/1.36` | client usage metrics; Spanner and the emulator answer without it | nothing (kept: `user-agent: spanner-go/v1.96.1 grpc-go/1.84.0`, routing/resource/request-id metadata) |
| gcpauth external-account STS `X-Goog-Api-Client` | `gl-go/1.27.3 auth/unknown google-byoid-sdk source/<file\|url> sa-impersonation/<bool> config-lifetime/<bool>` | describes the user's credential configuration; RFC 8693 token exchange does not use it | nothing |
| databricks-sdk-go `User-Agent` `go/`, `os/` | `go/1.27.3 os/linux` | SDK usage analytics; REST and OAuth endpoints do not require them | nothing (kept: `unknown/0.0.0 databricks-sdk-go/0.199.0`) |
| databricks-sdk-go `upstream/`, `upstream-version/` | from `DATABRICKS_SDK_UPSTREAM(_VERSION)` | attribution for tools wrapping the SDK | nothing |
| databricks-sdk-go `auth/` | `auth/pat`, `auth/oauth-m2m`, `auth/azure-msi`, ... | reports the credential type in use | nothing |
| databricks-sdk-go `cicd/` | `cicd/github`, `gitlab`, `jenkins`, ... (CI variables) | CI environment detection | nothing |
| databricks-sdk-go `runtime/` | `runtime/<DATABRICKS_RUNTIME_VERSION>` | runtime detection | nothing |
| databricks-sdk-go / databricks-sql-go `agent/`, `meta-harness/` | `agent/claude-code`, `cursor`, ... (`CLAUDECODE`, `CURSOR_AGENT`, `AGENT`, ...), `meta-harness/omnigent` | AI coding agent detection | nothing (kept: `godatabrickssqlconnector/1.19.0`); Go's panic on an invalid agent value goes with it |
| Snowflake `CLIENT_ENVIRONMENT.OS_DETAILS` | `/etc/os-release` `NAME`, `PRETTY_NAME`, `ID`, `VERSION`, `VERSION_ID`, `BUILD_ID`, `IMAGE_*` | `omitempty`: Go itself omits it off Linux | nothing |
| Snowflake `ISA` | `amd64` | `omitempty` | nothing |
| Snowflake `CORE_VERSION` / `CORE_LOAD_ERROR` / `CORE_FILE_NAME` | `Minicore is disabled at compile time (built with -tags minicore_disabled)` | `omitempty`; describes a library tbls does not ship | nothing |
| Snowflake `CGO_ENABLED` | `true` | `omitempty` | nothing |
| Snowflake `LINKING_MODE` | `dynamic` / `static` (`/proc/self/exe` parsed as ELF) | `omitempty` | nothing (the port no longer reads its own executable at every login) |
| Snowflake `LIBC_FAMILY` / `LIBC_VERSION` | `glibc` / `2.36` (`/proc/self/maps`, libc's ELF version definitions) | `omitempty` | nothing |
| Snowflake `APPLICATION_PATH` | `os.Executable()`: the binary's absolute path (often the user's home directory) | not used by the service, but not `omitempty` | `unknown` (the value Go sends when `os.Executable` fails) |
| Snowflake `OS_VERSION` | the host's kernel or Windows release (`uname` sysname-release, e.g. `Linux-6.8.0-45-generic`; the Windows `CurrentVersion` registry product name and build) | not used by the login, but not `omitempty`; found by the package T verification | `unknown` (no `uname` or registry read) |
| Snowflake kept | `CLIENT_APP_ID` `Go`, `CLIENT_APP_VERSION` `2.4.0`, `APPLICATION` (user), `OS`, `GO_VERSION` (static, not `omitempty`), `OCSP_MODE`, `OAUTH_TYPE`, `CERT_REVOCATION_CHECK_MODE`, `PLATFORM` `["disabled"]`, `User-Agent: Go/2.4.0 (<os>-<arch>) gc/go1.27.3` | service-visible client identity and configuration-derived fields | unchanged |
| MongoDB handshake `client.os.architecture` | `amd64` | optional in the MongoDB handshake specification | nothing |
| MongoDB `client.platform` | `go1.27.3` | optional | nothing |
| MongoDB `client.env` | FaaS `name` (`aws.lambda`, `azure.func`, `gcp.func`, `vercel`) with `memory_mb`, `region`, `timeout_sec`; `container.runtime` `docker` (`/.dockerenv`), `container.orchestrator` `kubernetes` | optional; environment detection | nothing |
| MongoDB kept | `application.name` (user `appName`), `driver.name` `mongo-go-driver`, `driver.version` `1.17.10`, `os.type` | required by the handshake specification whenever `client` is sent (`appName` is user-configured) | unchanged; the document is Go's own fully truncated form, and like Go no `client` when even that exceeds 512 bytes |
| MONGODB-AWS | no SDK `User-Agent` (Go's `net/http` default `Go-http-client/1.1`) | nothing to drop | unchanged |

Kept as operational (not identification): `amz-sdk-invocation-id`, `amz-sdk-request`
(retry correlation), `X-Amzn-Trace-Id` (Lambda recursion detection), Databricks
`traceparent`, Spanner `x-goog-spanner-request-id`, Snowflake request ids. Side effects: the
MongoDB decline for an unknown CPU architecture (`client metadata for arch ...`) is gone;
gcpauth/BigQuery/Spanner debug log lines list only the headers actually sent.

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

### Implemented (wave 10, 2026-12-11)

Every item runs in Rust where Go runs it, and nowhere else; the declines are gone. Processes
are started by `crates/goexec` (`run_spec`: Go's `exec.LookPath`/`exec.Command` path
resolution, argv as given (never a shell, except where the SDK itself documents one),
`dedupEnv`'d `os.Environ()` in Go's order, stdin/stdout/stderr as the Go code wires them,
signal mask and defaults, the context deadline's SIGKILL, `ProcessState` texts).

| item | where | what runs | proof (vs `./tbls`) |
|---|---|---|---|
| 1 Snowflake `externalbrowser` | `drivers-snowflake-rs` `extbrowser.rs`, `browser.rs` | loopback listener (127.0.0.1, free port), IdP URL + proof key from `/session/authenticator-request` (or the console login URL with a fresh proof key), pkg/browser's opener: the first of `xdg-open`, `x-www-browser`, `www-browser` found by `exec.LookPath` (macOS `open`, Windows `ShellExecuteW`), URL as its only argument, its stdout/stderr tbls' own; the `net/http` callback server (Origin/CORS checks against the account URL, GET `/?token=`, POST JSON/form), `externalBrowserTimeout`; ID token cache | `tests/frontdoor/browser_probe.py`: 27 cases identical |
| 1 Snowflake `OAUTH_AUTHORIZATION_CODE` | `oauth.rs`, `browser.rs` | listener on the `oauthRedirectURI` port or a free one, `AuthCodeURL` with state (UUID) and S256 PKCE, the raw callback socket, state check, code exchange (`AuthStyleInHeader`, `code_verifier`), access/refresh token cache, error 260018 and the refresh-token grant | same harness: 18 cases identical |
| 1 Databricks U2M | - | not reachable from tbls: databricks-sdk-go v0.199.0 has no browser strategy (`databricks-cli` is its U2M), and tbls always builds the databricks-sql-go DSN with a token (user `token`) or `authType=OauthM2M` first, so `OauthU2M` cannot be selected; the remaining `oauthu2m` branch in `sqlgo.rs` is unreachable | - |
| 2 AWS `credential_process` | `crates/awscore` `process.rs` | `sh -c <command>` (`cmd.exe /C` on Windows, the documented SDK behaviour), `os.Environ()` with the `aws_*` DSN `os.Setenv`s, stdin and stderr passed through (MFA prompts), 1 min deadline (`credential process timed out: signal: killed`), `CredentialProcessResponse` JSON (first failing member wins, `time.Parse` of `Expiration`), Version/AccessKeyId/SecretAccessKey checks, assume-role on top. MONGODB-AWS (mongo-go-driver's own chain) has no `credential_process` | `crates/awscore/probes/credproc_probe.py`: 62 cases identical (incl. the 70 s timeout case) |
| 3 Databricks `databricks-cli` | `drivers-databricks-rs` `clitoken.rs`, `sdkauth.rs` | `findDatabricksCli`, `databricks version` (semver gates `--profile` >= v0.207.1, `--force-refresh` >= v0.296.0, the SDK's WARN/INFO lines), `databricks auth token --host <host> | --profile <p> [--account-id]`, JSON/expiry parsing, cached token source | `tests/tools/cli_probe.py`: 17 cases identical |
| 3 Databricks `azure-cli` | same | `az account show`, `az account get-access-token --resource <r> [--tenant] [--subscription]` with the service-principal / MSI / subscription fallbacks, `expiresOn` in `time.Local`, the management token header, the `[INFO]` lines | same harness: 19 cases identical |
| 3 Google strategies | - | still declined (`google-credentials`, `google-id`: idtoken / impersonation, no external program) | - |
| 4 keychain token cache | `drivers-snowflake-rs` `keyring.rs`, `credcache.rs` | macOS: generic password, service `snowflake_credential_cache`, account = the v2 key, created with `SecAccessCreate("", [])` (no trusted application, as go-keychain), update on duplicate; Windows: `CredWriteW`/`CredReadW`/`CredDeleteW` on `snowflake_credential_cache:snowflake_credential_cache:<key>` (`CRED_PERSIST_LOCAL_MACHINE`); darwin/windows turn the cache on by default for the browser/OAuth authenticators and the MFA token as Go does | logic: `MemKeyring` unit tests; `cargo clippy --target {aarch64,x86_64}-apple-darwin,x86_64-pc-windows-gnu` clean; needs a live Mac/Windows run (see the crate README) |
| 5 GitHub `gh auth token` | `datasource-github-rs` `auth.rs` | `GH_PATH` or `safeexec.LookPath("gh")`, `exec.Command(gh, "auth", "token", "--secure-storage", "--hostname", <host>).Output()` (stdin /dev/null, stderr captured and dropped), `strings.TrimSpace`; any failure = no token; gh's `config.yml`/`hosts.yml` (default host, `oauth_token`) for the YAML subset gh writes | `tests/probes/gen_cases_ghauth.py`: 70 cases, 67 identical, 3 declined (GitHub App auth, YAML outside the subset) |

Addendum (wave 12 pre-lift audit, 2026-12-13): three more programs run where Go runs them,
user-configured and through `crates/goexec` like the items above (D1: existing
authentication integrations only): azidentity's developer-tool credentials (`az`, `azd`,
`pwsh`/`powershell`, `crates/azidentity/src/devtools.rs`, `azuresql://`); Google
executable-sourced external-account credentials (`credential_source.executable.command`,
only with `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1`, `crates/gcpauth/src/execsubject.rs`);
the enterprise-certificate-proxy signer binary named in `certificate_config.json`
(`crates/gcpauth/src/ecp.rs`, `cert.rs`). Item 3 "Google strategies" is ported (wave 11 P11,
no program). No other crate of the cloud group starts a process.

Correction to the proposal: gosnowflake does **not** print the sign-in URL when the opener
fails; it logs `failed to open a browser. err: ...` (ERROR level) and the login fails with
the opener's error. The port does exactly that.

Trust boundaries kept: the programs are only the ones Go runs (the user's PATH / configured
paths), the callback listeners bind only 127.0.0.1, the OAuth `state` and the PKCE verifier
are checked/sent as in Go, the external-browser callback keeps gosnowflake's Origin rules,
tokens are read from stdout or the callback and only kept in memory or written to the same
cache Go writes (file cache on Linux, keychain on macOS/Windows), never to argv, logs or
other files. No item adds a weaker authentication or TLS path than Go's (D12 audit below).

### Adversarial verification (wave 10, 2026-12-11)

An independent pass re-ran every proof and added adversarial cases to the same harnesses
(Go `./tbls` vs the front door). Results: credential_process 91 + the 70 s timeout case
identical (30 new: secrets in unparsable output, quoting, spaces in the program path, `;`,
`$(...)`, globs, a leading `-`, fake `sh` in relative / `.` / empty / absolute `PATH`
entries, non-executable `sh`, 3 MB valid and 200 KB invalid output, slow, closed stdout, NUL,
BOM, CRLF, duplicate members, SIGTERM, exit 255); browser sign-in 72 identical (27 new:
replayed callbacks, idle pre-connections, POST without / with `null` / two / port-mismatched
Origins, absolute-form request URIs, `BROWSER` set (ignored by both), slow / signalled
openers, openers only in `.` or empty `PATH` entries, `xdg-open` a directory, OAuth replay,
garbage first connection, missing / upper-case / repeated `state`, POSTed code, occupied
redirect ports on 127.0.0.1 and 0.0.0.0; every run also checks from the opener that the
callback port listens only on 127.0.0.1 and that the opener inherits no descriptor beyond
0-2, and that no SAML/ID/access/refresh token or code reaches tbls' output); Databricks CLIs
61 identical (25 new: relative / `.` / empty `PATH` entries, `DATABRICKS_CLI_PATH` relative,
a directory, a bare name, missing, non-executable CLIs, signals, padded / BOM / empty / null
JSON, CRLF and pre-release versions, bad and missing `expiresOn`); gh 70 cases: 66 identical,
1 identical on rerun (a fd listing of the fake `gh` that varies in Go), 3 declined (GitHub App
auth; a `hosts.yml` with a sequence or an anchor).

Found and fixed:

1. **Secrets printed (security).** When `credential_process` output cannot be parsed, Go's
   error (`parse failed of process output: <output>, error: ...`) echoes the whole output,
   `SecretAccessKey` and `SessionToken` included; the port printed it too. Deliberate
   deviation (RULES: never print credentials): `awscore::process::mask_secret_members`
   replaces the string value of every `SecretAccessKey` / `SessionToken` member (matched as
   `encoding/json` folds names; lexically, so cut-off or malformed output is masked to its end)
   with `xxxxx`. The rest of the text is Go's. The probe compares against Go's text with the
   same masking (an independent Python implementation) and fails on any `TOPSECRET` marker in
   the Rust output.
2. `externalbrowser`: an absolute-form callback (`GET http://localhost:<p>/?token=...`) did
   not log gosnowflake's `response is malformed.` ERROR line (`authexternalbrowser.go:196`).
3. `azure-cli`: an `expiresOn` that `time.ParseInLocation` rejects (or a missing one) declined;
   the port now gives Go's `cannot parse expiry: parsing time ...` (Go 1.27's `time.parse` for
   that layout, checked against 3,048 Go answers, 590 kept as
   `drivers-databricks-rs/tests/fixtures/az_expiry_parse.json`).
4. GitHub: any gh `config.yml` / `hosts.yml` declined, i.e. every `gh auth login` user (even
   with `GITHUB_TOKEN` set). go-gh's `config.Read` / `DefaultHost` / `hosts.<host>.oauth_token`
   are now reproduced for the block-mapping YAML subset gh writes (comments, plain and simply
   quoted scalars, empty values, nested mappings; anything else declines, and only when the
   file can matter), 29 new identical cases.
5. OAuth `state`: a failing OS random source would have produced the all-zero UUID (gosnowflake
   `NewUUID` logs and keeps zero bytes, but Go 1.24+ `crypto/rand` never returns an error); the
   port now fails the login instead of sending a predictable state.

### D12 audit (2026-12-11): authentication and TLS fallbacks, Go vs Rust

| driver | Go (this tbls build) | Rust | weaker than Go? |
|---|---|---|---|
| PostgreSQL TLS | lib/pq v1.12.3: `sslmode` unset = TLS required without verification (no fallback); `prefer` retries without TLS on any TLS error, `allow` retries with TLS after a failed plain startup; `verify-ca`/`verify-full` verify; `sslrootcert=system` forces `verify-full`; `sslnegotiation=direct` rejects weak modes | same retries and checks (`pq/conn.rs` open loop, `pq/ssl.rs`); proved in wave 7 (`drivers-postgres-rs` harness) | no |
| PostgreSQL auth | cleartext, MD5, SCRAM-SHA-256(-PLUS not offered), GSS/SSPI: `pq: kerberos error: no GSSAPI provider registered`; `PGGSS*`/`PGKRBSRVNAME` env: not supported error | same texts, no GSS fallback to password (`pq/conn.rs:1300`) | no |
| MySQL | `tls=false` default; `preferred` = fallback to plain only when the server has no TLS; cleartext/old passwords only with `allowCleartextPasswords`/`allowOldPasswords`; caching_sha2 full auth only over TLS/unix socket or RSA-encrypted | same (`proto.rs` 787-830, `tls.rs`) | no |
| SQL Server | `encrypt` default (TLS for login), `strict`, `disable`; NTLM only when the user has a domain or `authenticator=ntlm`; no other integrated-auth provider is registered (`authenticator=krb5` etc.: `provider krb5 not found`) | same (`connect.rs` 800-840); `azuresql://` fedauth flows in `crates/azidentity` | no |
| SQL Server Azure AD | `DefaultAzureCredential`: Environment, WorkloadIdentity, ManagedIdentity, then Azure CLI / azd / PowerShell (external programs); Interactive (browser), DeviceCode | all ported (wave 11 P6: `crates/azidentity` `devtools.rs` runs `az`/`azd`/`pwsh` through goexec where Go runs them; `public.rs` interactive/device code) | no |
| MongoDB | SCRAM negotiation (`saslSupportedMechs`), MONGODB-CR, PLAIN, X509, AWS (own chain: env, web identity, ECS, EC2), OIDC; GSSAPI: `GSSAPI support not enabled during build (-tags gssapi)`; TLS per URI options | same (`auth.rs`, `options.rs:472`, `awscreds.rs`) | no |
| Snowflake | password, MFA (passcode, token cache), OKTA native SAML (URL prefix checks), JWT, OAuth, PAT, OAuth client credentials, WIF, externalbrowser, OAuth authorization code; OCSP fail-open default, CRL modes, `insecureMode` | all ported with the same caches and checks; no authenticator falls back to another | no |
| Databricks | chain pat, basic, oauth-m2m, databricks-cli, metadata-service (localhost only), OIDC x4, azure-msi, azure-client-secret, azure-cli, google x2, in this order; an explicit `auth_type` never falls through | same order (`sdkauth.rs` `STRATEGIES`); google strategies ported (wave 11 P11, `google.rs` on gcpauth, no program) | no |
| DynamoDB (AWS) | env keys, web identity, profile chain (source profile, credential source, web identity, SSO, login, credential_process, container, IMDS), assume role | same order (`credchain.rs`) | no |
| BigQuery / Spanner (GCP ADC) | `GOOGLE_APPLICATION_CREDENTIALS`, gcloud ADC file, metadata server | `crates/gcpauth` (same order; no gcloud program is run by Go either) | no |
| GitHub | `GH_TOKEN`/`GITHUB_TOKEN` (or enterprise), gh config `oauth_token`, `gh auth token`, GitHub App | env and `gh auth token` ported; gh config files and GitHub App decline | no |


## ADR-021: name resolution as in the released `netgo` binaries (approved by the user, 2026-12-11; D4)
Approval qualification: match the officially released netgo binaries; document and verify any
recording differences caused by changing the reference build.

Context: tbls' release builds (`.goreleaser/linux.yml` and `windows.yml`: `-a -tags
netgo,timetzdata,sqlite_fts5,minicore_disabled -installsuffix netgo`, `CGO_ENABLED=1`,
`-extldflags '-static'`, Linux also `-linkmode external`) have no cgo resolver: Go's own
resolver answers every lookup and named ports come from Go's table and `/etc/services`.
`darwin.yml` builds with cgo and without `netgo` (Go prefers libSystem's resolver there,
`goosPrefersCgo`). The reference `./tbls` the cases were recorded with is a plain `go build
-tags timetzdata,sqlite_fts5,sqlite_json1,minicore_disabled` (cgo on, no `netgo`), which sent
some lookups to glibc's `getaddrinfo` (`LOCALDOMAIN`, `RES_OPTIONS`, `HOSTALIASES`, unknown
`resolv.conf` options, `nsswitch.conf` sources other than `files`/`dns`, non-standard
criteria, `myhostname`/`mdns*` for local and `.local` names, `%`/`\` in names,
`GODEBUG=netdns=cgo`) and named ports to libc's service lookup. `crates/gonet` had reproduced
that cgo path without calling libc's resolver (glibc 2.39's `getaddrinfo`, `nss_files`,
`nss_dns`, `myhostname`, nss-mdns, `host.conf`, `gai.conf`) and declined other NSS modules,
a running nscd and a few glibc corner cases.

Decision:
- Linux: `gonet` behaves as the release build: Go's pure resolver for every lookup and Go's
  service table, whatever the environment, `resolv.conf` options or `nsswitch.conf` sources
  say (`conf::lookup_order`: `mustUseGoResolver`). The ported glibc/cgo path stays in the
  crate behind the non-default switch `conf::System::cgo_resolver` (false everywhere in tbls;
  `examples/probe.rs` turns it on with `GONET_CGO=1`), with its unit tests; nothing in the
  front door can reach it, so its declines (NSS modules such as `resolve`/`sss`/`winbind`,
  nscd, `_outbound`, multipath `_gateway`, `host.conf trim`, `no-aaaa`, `gai.conf` without
  `/bits`) are gone from the product. The former open points 1, 3 and 4 of this ADR (NSS
  modules, glibc version drift, the remaining glibc declines) no longer arise.
- darwin: unchanged (ADR-022): libSystem's `getaddrinfo` like the darwin release build.
- windows: the release build is `netgo` like Linux; the Windows dialer still declines
  (ADR-022/D11 lane).
- `GODEBUG` (`netdns=go|cgo|<debug level>`, `netedns0=0`) is not read: ADR-027 (D6).

Reference build used for the comparison (`tbls.netgo`, built from the recording commit
7639f0a with `rust/scripts/netgo_compare.py`): `-a -buildvcs=false -tags
netgo,timetzdata,sqlite_fts5,minicore_disabled -installsuffix netgo`, `CGO_ENABLED=1`,
`-ldflags "-s -w -X github.com/k1LoW/tbls.commit=7639f0a -X github.com/k1LoW/tbls.date=reference
-linkmode external -extldflags '-static'"` (the release `-X` version values replaced by the
recording's, so `tbls version` prints the same). Static glibc is available here (Ubuntu
24.04, glibc 2.39 `libc.a`): the binary is a fully static ELF, as released. The linker warns
that `dlopen` (go-sqlite3's extension loading, unused by tbls) and `os/user`'s
`getpwuid_r`/`getgrgid_r`... need the same glibc at run time, as in every release build.

Tag differences between the two Go builds, checked with `go list -deps -f '{{.GoFiles}}
{{.CgoFiles}}'` for each tag set: `sqlite_json1` changes nothing (go-sqlite3 v1.14.53 has no
file with that tag; SQLite 3.54.1 builds JSON in by default), and `netgo` changes only package
`net` (`cgo_unix*.go` and `netgo_off.go` replaced by `cgo_stub.go` and `netgo_on.go`). Static
linking changes no Go code.

Recording differences caused by changing the reference build (2026-12-11,
`python3 rust/scripts/netgo_compare.py`, databases up, every case of `rust/app-cases` replayed
against both Go builds in scratch copies of the case tree):

| build | identical to the recording | differ | what differs |
|---|---|---|---|
| reference `./tbls` (cgo, no netgo) | 517/545 | 28 | 284 SVG + 22 PNG ER image files |
| `tbls.netgo` (release flags) | 517/545 | 28 | the same 306 files, byte-identical problems |

Cases where the two Go builds differ from each other: **none**. The 28 cases that differ from
the recording under both builds are the `doc` cases that write ER images (`doc-adjust`,
`doc-azuresql`, `doc-clickhouse`, `doc-detect-relations`, `doc-detect-relations-singular`,
`doc-dict`, `doc-dynamodb`, `doc-env-mysql56`, `doc-exclude`, `doc-font`, `doc-hide`,
`doc-hide-not-related-column`, `doc-mariadb`, `doc-mongo`, `doc-mssql`, `doc-mysql`,
`doc-mysql56`, `doc-number`, `doc-png`, `doc-postgres`, `doc-postgres18`, `doc-postgres95`,
`doc-sqlite`, `doc-sqlite-base-url`, `doc-sqlite-dsn-flag`, `doc-sqlite-table-filter`,
`doc-viewpoints`, `trap-273-doc`): their image files were re-recorded from the Rust build
(graphviz-pure, ADR-009/012/013, approved), so Go's go-graphviz images differ from the
recording whatever the build. No DNS-related text changed: the recorded DNS failures
(`example-001-doc`, `example-004-diff`, `example-020-doc`, `trap-238-diff`, `trap-250-doc`, ...)
were recorded on a machine whose `nsswitch.conf` is `hosts: files dns` with no `LOCALDOMAIN`/
`RES_OPTIONS`/`HOSTALIASES`, where the cgo build also used Go's resolver. The two builds
differ only on machines with such settings, which `crates/gonet`'s harness covers below.
Verified again on 2026-12-11 with an independent fresh build (same flags, static): the same
517/545 under both builds, 0 cases where they differ, and the 81 ER image files of `doc-sqlite`,
`doc-png` and `doc-font` byte-identical between the two Go builds. The script takes
`--reference PATH` (the old cgo build) and refuses to compare a build with itself or a
`--netgo` binary without the `netgo` tag, so the re-recording check (HANDOFF step 4) cannot
pass vacuously once `./tbls` is the netgo build.

Proof for `crates/gonet` against the release build (`crates/gonet/tests/probes/`,
2026-12-11; scenarios.py, fakedns.py, goprobe.go.txt, netgo_probe.py; mount + UTS namespaces):
- probe mode (Go 1.27.3 `net` built like the release, `-tags netgo`, static, against
  `examples/probe.rs`): 554 dials/lookups over 141 configurations: 542 identical, 12 approved
  deviations (`GODEBUG=netdns=1|2|go+1|cgo+2`: Go prints `go package net: ...` debug lines to
  stderr, ADR-027), 0 declined, 0 different;
- e2e mode (`tbls.netgo out -t json pg://...` against the front door, every `dial tcp` probe
  with a numeric port): 268 runs: 260 identical, 8 approved deviations (the same GODEBUG debug
  lines), 0 declined, 0 different (`rotate` with two servers: Go races its A/AAAA goroutines
  for the first server; either server is one of Go's outputs).
- Verifier re-run (2026-12-11, a fresh static netgo build) with 26 more `adv-*`
  configurations (173 probes): `resolv.conf` option clamping (`ndots:16|-1`,
  `timeout:0|31`, `attempts:0|9`), CRLF, upper-case keywords, `nameserver` with a port or in
  brackets, seven search domains, `domain`/`search` order, an empty `search`, no nameserver
  line (each under `LOCALDOMAIN` and `RES_OPTIONS`); `nsswitch.conf` case, spacing, CRLF and
  unknown sources; a hosts file without `localhost`, CRLF and IPv4-mapped entries; a name
  only `HOSTALIASES` knows; `/etc/services` case and an out-of-range port. Probe mode: 727
  probes, 715 identical, the same 12 deviations, 0 declined, 0 different; e2e mode: 340 runs,
  332 identical, the same 8 deviations, 0 declined, 0 different.
The scenarios include one or more case for every decline and cgo-only path removed:
`LOCALDOMAIN` (empty, one and two domains), `RES_OPTIONS` (`ndots`, `timeout`/`attempts`,
`rotate`, `inet6 debug`, `no-aaaa`), `HOSTALIASES`, all three together, `RESOLV_HOST_CONF`/
`RESOLV_MULTI`; 16 `resolv.conf` options Go does not know; `sortlist`; 22 `nsswitch.conf`
shapes (`resolve`, `mymachines`, `sss`, `winbind`, `ldap`, `nis`, `myhostname` for
`localhost`/`_gateway`/`_outbound`/the host name, `mdns4_minimal`/`mdns6_minimal`/`mdns` with
`.local` names and `/etc/mdns.allow`, non-standard and lower-case criteria, an empty `hosts:`,
repeated lines, a line without colon); `%` and `\` in names; inet_aton forms (`127.1`,
`0x7f000001`, `1.2.3.04`, `017700000001`); `gai.conf` (with and without `/bits`) and
`host.conf` (`multi off`, `trim`, `reorder`, `spoof`); named ports from `/etc/services`
(aliases, case, hex, udp-only, missing file); each of `resolv.conf`, `nsswitch.conf`,
`hosts`, `services`, `host.conf`, `gai.conf` as a directory; a running nscd
(`/run/nscd/socket`); `GODEBUG=netdns=go|cgo|...|netedns0=0`.

Deliberate deviations: none beyond ADR-027 (GODEBUG). Final re-recording (2026-12-13, done):
`./tbls` rebuilt with the release flags (`go version -m`: `-tags=netgo,timetzdata,sqlite_fts5,
minicore_disabled`, statically linked); `rust/scripts/netgo_compare.py --netgo ./tbls
--reference <old cgo build>`: 0 recorded cases where the two Go builds differ (both 517/545, the
28 others the ADR-013 ER images); re-recorded (ADR-013 log entry 5); `netgo_probe.py --e2e`
against the new `./tbls`: 340 runs, 332 identical, 8 approved deviations, 0 different. No
recorded output changed because of the reference build.

## ADR-022: macOS and Windows targets; one shared `gosys` crate (approved by the user, 2026-12-11; D11)
Approval qualification: preserve all three platforms. Amended by the user on 2026-12-11: no CI; the runs done in this environment (native Linux build and tests, cross-target `cargo check`/`clippy` for macOS and Windows) stand in for CI, and a list of what needs a live Mac or Windows check is kept in `crates/gosys/README.md`.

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

Update 2026-12-11 (wave 9 package B2, D11 qualification): the Windows/macOS declines become
Go's behaviour. No CI (the user's amendment to D11): the runs here stand in for it.
- Build: the front door type-checks and lints for `x86_64-unknown-linux-gnu`,
  `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-pc-windows-gnu` with 0 errors
  (lib/pq's Unix-only code in `drivers-postgres-rs` was the last blocker).
- CI: none. A draft `.github/workflows/rust-port.yml` was written during the package but is
  not part of the port (git-excluded; RULES: no GitHub Actions workflows); the
  `TBLS_RUST_CI` test skip it used was removed again, so gohttp's machine-recorded
  differentials always run. No emulated windows run either: `wine` 9.0 is installed here but
  aborts at start-up. What needs a live Mac/windows run is listed in `crates/gosys/README.md`.
- Errno conditions: driver file reads use `gosys::osfile::read_file` (`open`/`read` texts of
  the running OS, windows directories as Go's `read <path>: Incorrect function.`) and
  `gosys::osfile::is_not_exist`/`is_enoent_or_enotdir`; socket deadlines use
  `gonet::is_deadline_error` (`EAGAIN` per OS, windows `WSAETIMEDOUT`), I/O syscall names
  `gonet::io_syscall` (`wsarecv`/`wsasend` on windows). No raw Linux errno numbers remain as
  conditions in drivers-postgres-rs, drivers-mysql-rs `tls.rs`, drivers-mongodb-rs
  `options.rs`, drivers-mssql-rs `dsn.rs`, gohttp.
- Windows networking (`crates/gonet/src/windows.rs`, tbls' windows releases are `netgo`):
  Go's resolver with windows' inputs (hosts file under `GetSystemDirectory()`, DNS servers
  from `GetAdaptersAddresses` as `dnsReadConfig` does, `files,dns`), Go's Winsock dialer
  (`WSASocketW` flags, wildcard `bind`, `connectex:`/`bind:`/`socket:` texts, UDP
  `SIO_UDP_CONNRESET`/`SIO_UDP_NETRESET` off) and unix sockets (`AF_UNIX`, abstract `@`).
  ConnectEx is emulated by a non-blocking `connect` + `select`, which report the same
  Winsock codes.
- TLS on windows (`crates/gohttp/src/winverify.rs`): Go's `systemVerify` (CryptoAPI chain
  building and SSL policy, Go's error mapping) instead of an empty root pool.
- lib/pq per OS: `GetUserNameExW` user, `%APPDATA%\postgresql`, no permission checks on
  windows; darwin `getpwuid_r` for `user.Current()` (`gosys::user`).
- `os.Rename` of long windows paths (`fixLongPath`: `\\?\` + `GetFullPathNameW`), so the AWS
  SSO cache no longer declines there; awscore's unset home asks the OS on darwin/windows as Go
  does (`getpwuid_r`, `GetUserProfileDirectoryW`); windows file errors accept every code.
- goexec runs external drivers and subcommands on windows (`CreateProcessW` runner);
  `datasource-rs` and `cobra-rs` still decline there (other owners).
- `unsafe` stays confined: `gosys/src/{winapi,darwin}.rs`, `gonet/src/{windows,darwin}.rs`,
  `gohttp/src/winverify.rs` (gohttp's lint moved from `forbid` to `deny` for that module).
  New OS-binding features only (`windows-sys` 0.101 Winsock, IP Helper, CryptoAPI, token,
  userenv; `libc` on darwin for `getpwuid_r`); no new crates.

Points for the user (B2):

4. macOS TLS trust: Go verifies system-root chains with Security.framework
   (`SecTrustEvaluateWithError`). Neither `libc` nor `nix` binds it. The tree already has
   `security-framework-sys`/`core-foundation-sys` (no C compiled; approved under D1/ADR-020
   point 4 for the Snowflake keychain only), so no new crate is needed, but using them for TLS
   trust is a new purpose. Until approved, macOS uses `/etc/ssl/cert.pem` with Go's own
   algorithm: chains to roots only in the keychain (MDM/corporate) fail, and failure texts are
   Go's Linux texts. Proposal: allow gohttp to call `SecTrust` through those bindings, confined
   to one module, mirroring `root_darwin.go`.
5. Deliberate, documented approximations on windows: ConnectEx emulated by `connect` +
   `select` (same error codes; Go binds first, so does this); `IPv6 zone` names map through
   `dtoi` (Go asks `GetAdaptersAddresses`); Go's windows `findExecutable` via `std::fs::metadata`.
6. Still to run live: everything above is type-checked and linted for all four targets and
   has native unit tests for macOS and windows; none of it has run on a Mac or windows machine
   yet (list in `crates/gosys/README.md`, "Needs a real machine").
7. Adversarial verification (2026-12-11): 62 differential cases against `./tbls` on Linux
   (pq unix-socket dials: missing, refused, `ENOTDIR`, 106-109-byte paths, full backlog
   `EAGAIN`, NUL bytes; service, `.pgpass`, root/client certificate and key reads; MySQL and
   SQL Server `dsn.tls`, MongoDB `tlsCAFile`/`tlsCertificateKeyFile`, SQL Server
   `certificate`): 61 identical, 1 declined, now fixed (62/62 identical after the fix): a unix-socket path with a NUL byte
   (`postgres+unix:/%00x/db`) declined, where Go hands the kernel the bytes and the kernel
   stops at the NUL (`dial unix /\x00x/db/.s.PGSQL.5432: connect: connection refused`);
   `gonet::unix` now connects to the path up to the NUL on linux and darwin. Windows
   `AF_UNIX`: a 108-byte name starting with NUL is `EINVAL` as in Go.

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

## ADR-024: Go panics and fatal runtime errors as ordinary Rust error paths (approved by the user, 2026-12-11; D7)

Context: on some inputs Go tbls panics (an index out of range, a nil dereference,
`template.Must`, `strings.Repeat` with a negative count, a slice bound that wrapped) or dies of
a fatal runtime error (unbounded alias recursion in goccy/go-yaml: `runtime: goroutine stack
exceeds 1000000000-byte limit` ... `fatal error: stack overflow`). Go then prints the panic and
a goroutine dump on stderr and exits 2. Until now the port declined these inputs (fallback to
`./tbls`), which cannot remain after `app lift`.

Decision (the user's qualification: preserve the error message and exit code, handle the
condition gracefully, no deliberate panicking):
- The site records the crash with `crates/godiag` (`godiag::crash::{panic, index_out_of_range,
  slice_bounds, nil_dereference, stack_overflow}`) and returns its crate's ordinary "stop"
  error; no Rust `panic!`/`unwrap` is involved. The first crash of the process wins, as in Go.
- The front door (`rust/app/src/units/cmd.rs`) prints what Go printed on stdout before the
  panic (e.g. `doc` paths, a template's partial output), then Go's first stderr line
  (`panic: <value>`, the value formatted as Go's `printpanicval` does, newlines indented by a
  tab; ` [recovered]` forms supported) and exits 2. For a stack overflow it prints Go's first
  line and Go's `fatal error: stack overflow` line.
- Deliberately not printed: the goroutine dump and Go's second line for nil dereferences
  (`[signal SIGSEGV: segmentation violation code=... addr=... pc=...]`) and stack overflows
  (`runtime: sp=... stack=[...]`). They are Go-internal diagnostics holding addresses that
  differ between runs, Go file paths and goroutine ids; no user-facing information is lost.
- A crash recorded on a path Go never reaches (e.g. the port renders before opening `-o`,
  Go opens first) is discarded when the command finishes with its ordinary answer.

Sites converted (2026-12-11): bq/spanner DSN without a path (`datasource-rs`), snowflake DSN
without a schema path (after login and logout, `cmd-rs/src/source.rs`), `AnalyzeJSON` guard,
goccy/go-yaml nil dereferences (`crates/goyaml` parser/decoder/ast, 820 corpus configs),
alias recursion (stack overflow, detected exactly: an alias met again inside its own
expansion), `strings.Repeat` with a negative count, buildkite/interpolate
`${VAR:off:len}` overflow, go-pluralize guards (`config-rs`), `er.distance` nil and viewpoint
schema nil guards and `template.Must` parse errors (`output-rs`, also used by `output-md-rs`),
viewpoint schema nil guard (`cmd-rs`), MySQL constraint of an unlisted table, short handshake
scramble, empty RSA seed and the removed `strict` parameter (`drivers-mysql-rs`), SQL Server empty peer chain guard
(`drivers-mssql-rs`), BigQuery nil response fields (`drivers-bq-rs`, 47 corpus cases),
Databricks agent name guard and `TypeDesc.Types[0]`/`PrimitiveEntry` (`drivers-databricks-rs`),
Spanner `ResultSetMetadata` without `RowType` (`drivers-spanner-rs`), DynamoDB nil string
members (`drivers-dynamo-rs`), a lone-quote shared-config value (`crates/awscore`), MongoDB encrypted-key cipher panics (`drivers-mongodb-rs`).
A short auth-switch scramble (go-sql-driver reads stale bytes of its read buffer past the
slice) is zero-padded instead: deterministic, and the server rejects it either way.

Proof: `cmd-rs/tests/probes/crash_order.py` and `config-rs/tests/probes/panic_corpus.py`
(front door vs `./tbls`: stdout, exit code and first stderr line identical), the bq JSON corpus
and the MongoDB `enckeys` test (crash first line equals Go's recorded panic), the
`datasource-rs` DSN corpus (every Go panic is a recorded crash). Sites still declined and
why: see `research/fallback-audit.md` section 7.1 and the wave-9 B1 report in HANDOFF.

Addendum (verifier, 2026-12-11): `tbls doc` with a template that Go's `template.Must` rejects
(md index/table/viewpoint, dot/puml schema or table templates used for the ER images) no
longer falls back to Go. Go's first `panic:` line and exit 2 are kept; deliberate deviation:
Go has already written the files before the panic (README.md, ER images, with `--rm-dist`
after emptying the doc directory) plus an empty file for the page it was rendering, and
printed their paths; the port checks the templates before its first file operation, so it
writes no half-finished document and prints only the paths of files it actually wrote (a
prefix of Go's stdout; every file it leaves is one Go leaves too). Proof: probe kind
`crashdoc` in `cmd-rs/tests/probes/crash_order.py` (5 cases).

## ADR-025: `DEBUG=1` prints a Rust-native diagnostic instead of Go stack frames (approved by the user, 2026-12-11; D5)

Context: Go's `printError` prints `fmt.Println(err, errors.StackTraces(err))` when `DEBUG`
parses as true (`strconv.ParseBool`: `1 t T TRUE true True`): the error, a space, then
`k1LoW/errors` frames of the Go program (`github.com/k1LoW/tbls/...` / `file.go:123`), all on
stdout. A Rust binary has no Go frames; until now every `DEBUG` run fell back to Go.

Decision (the user's qualification: keep useful debugging, Rust-native diagnostics, never
expose credentials):
- stdout is exactly what the Rust tbls prints without `DEBUG` (Go's error line), so scripts
  that read the error text see the same line; the exit code is unchanged.
- stderr then carries the diagnostic of `godiag::debug::report`: the error chain (outermost
  first, built from the messages recorded where errors were raised: each layer of Go-style
  `fmt.Errorf("...: %w")` wrapping is one link) and a `std::backtrace::Backtrace` captured
  with `force_capture` where the innermost error was raised (`RUST_BACKTRACE` is not needed).
  Raise sites are recorded (only with `DEBUG` on) in `config-rs` (`go_err`), `cmd-rs` (every
  error entering the command layer, `printError` of `out`/`doc`, external drivers), `cobra-rs`
  (`printError`, external subcommand failures); other crates' errors carry the backtrace of the
  point where they enter `cmd-rs`. With `DEBUG` on, a Rust panic (a port bug) also prints a
  redacted message and backtrace.
- Every line of the diagnostic goes through `godiag::redact::redact` (tests in
  `crates/godiag/src/redact.rs`): URL passwords and userinfo (`user:xxxxx@`, a lone userinfo
  `xxxxx@`), go-sql-driver `user:pass@tcp(...)`, secret `key=value` / `key: value` / JSON
  pairs (password, secret, token, API/private/account/access keys, SAS, signatures, AWS secret
  keys and session tokens, passphrases), `Authorization`/`Proxy-Authorization`/`Cookie`/
  `Set-Cookie`/API-key headers, `Bearer`/`Basic` credentials, PEM private keys, JWTs, GitHub /
  Databricks / AWS / Google / Slack token formats, and the value of every environment variable
  whose name marks a secret (`PGPASSWORD`, `MYSQL_PWD`, `*_TOKEN`, `*_SECRET*`, ...).
- Symbols: release builds keep Cargo's default (`debug = 0`, `strip = "none"`), so backtrace
  frames carry function names but no file/line; `strip = true`/`"symbols"` (the benchmark
  variant) leaves frames unnamed, `debug = "line-tables-only"` adds file:line at a size cost.
  The benchmarks report both; the shipped profile is to be chosen with them.

Deviation from Go: the Go frames (and the space before them) are not printed; the Rust
diagnostic is on stderr. Proof: `cmd-rs/tests/probes/crash_order.py` debug cases (stdout and
exit code equal Go's without DEBUG; diagnostic present; no secret from argv or the environment
in it); `godiag` unit tests.

## ADR-026: fixed order where Go's map iteration is random (D8); what compatibility tests normalize (D9) (approved by the user, 2026-12-11)

D8. Where Go ranges over a map and the order reaches the output, the port uses one fixed order
that Go can produce. A Go (1.24+ swiss) map of up to 8 entries iterates its single group from
a random slot, i.e. a rotation of its insertion order, so insertion order (the rotation that
starts at the first slot) is always one of Go's outputs; checked by running Go repeatedly
(`cmd-rs/tests/probes/crash_order.py`, 30 runs per case).
- `lint` `unrelatedTable` with 2+ tables: schema table order (`config-rs/src/lint.rs`).
- missing `columnComments`/`columnLabels`/`indexComments`/`constraintComments`/
  `triggerComments` keys: the first missing key in sorted order (Go starts at a random slot,
  so any missing key can be the one named; the error ends the command, nothing else is
  observable) (`config-rs/src/modify.rs`). A relation that fails part way is now Go's error
  text too (the half-attached relation Go leaves behind is never printed).
- `aws_*` DSN parameters: the first in the URL is set (`datasource-rs`).
- colliding SQL Server keys (`canonicalizeSQLServerKeys`, go-mssqldb
  `splitConnectionStringURL`): URL order (`datasource-rs`, `drivers-mssql-rs`); Go names
  either key (36/4 in 40 runs for `?Database=x&DATABASE=y`).
- ClickHouse `dependencies_table`: server row order (`drivers-clickhouse-rs`).
- Databricks foreign-key relations of one table: query order (already so).
For maps of more than 8 entries the claim rests on Go's random seed and offsets.

D9. The 545-case replay normalizes nothing (no case holds a random id). Crate harnesses may
normalize only values that differ between runs of the same binary: the MongoDB implicit
session id (`lsid`) inside server error texts (the port no longer declines them: it prints the
server's text with its own random id, as Go does) and DynamoDB request ids inside error texts;
and, already in place and listed for the user: ephemeral client ports and `[mysql]` log
timestamps (mysql/mssql probes), `Average RTT` (mongo), Spanner's client `requestID`, JWT
`iat`/`exp` and Snowflake login request fields derived from the clock (snowflake), the current
time in certificate-expiry errors (mssql).

Ordering and diagnostic differences recorded in the pre-lift audit (T3, 2026-12-13; orchestrator
decision under the standing rules: deterministic behaviour, user-facing functionality kept):
- DynamoDB endpoint discovery (`AWS_ENABLE_ENDPOINT_DISCOVERY=true` / `endpoint_discovery_enabled
  = true`): Go's `DiscoverEndpoint` middleware starts `DescribeEndpoints` in a goroutine on a
  cache miss and lets the request continue to the regular endpoint; later requests use a
  discovered address once the goroutine has cached it. The port runs the same
  `DescribeEndpoints` (Go's request shape, the client's retries and signing, error dropped, the
  regular endpoint kept when it fails or returns nothing usable) synchronously right after the
  attempt that started it, and routes later requests through the cached address exactly as Go:
  the first address that has not expired (`CachePeriodInMinutes` from the reply, 0 never used),
  its host replacing the request's only when it ends in the region partition's DNS suffix
  (`.amazonaws.com`, `.api.aws`, ...; a host with a port never does); a cache miss (failure,
  no address, all expired) discovers again on the next operation (`crates/awscore/src/client.rs`
  `discover`, `discovered_host`). Difference: only the order of requests on the wire, which in
  Go is a race (the `DescribeEndpoints` request can reach the server before or after the
  request that started it, and whether a request made while it is still in flight uses its
  result depends on timing). The port's sequence is the one Go produces when the discovery
  finishes before the next request. A discovery started by the last operation also completes
  in the port, where Go may exit first (its request and the SDK `WARN` line about its reply can
  then be missing in Go; stdout, files and exit code are unaffected). Proof: `drivers-dynamo-rs/tests/aws.rs`, 10
  `endpoint_discovery_*` cases (routed through the discovered host, host with port, other
  partition, expired, first valid of several, empty, `DescribeEndpoints` error / no route,
  shared-config switch, `auto`), compared byte for byte (requests incl. SigV4, output, warnings)
  with Go probe runs; the case scripts delay the first `ListTables` reply so that Go's
  goroutine finishes first, and the recorded run is one whose arrival order is Go's invocation
  order (Go needed 1 to 3 runs per case; in 6 unselected runs per case Go's routing was the same
  every time and only the arrival order of `DescribeEndpoints` varied). Front door
  (`drivers-dynamo-rs/tests/frontdoor/run.py --only endpoint_discovery_*`, Go `./tbls` vs
  `rust/app`, 130 steps on the real clock): stdout, files and exit codes identical except the
  known `out-xlsx` deviations every case has; the remaining differences are only the arrival
  order of requests and, in `endpoint_discovery_enabled`, the trailing discovery above.
- Idle-connection log lines (`crates/gohttp/src/http.rs` `log_unsolicited`): when bytes follow
  a response on a keep-alive connection, Go's `persistConn.readLoop` peeks into its 4096-byte
  buffer and logs `Unsolicited response received on idle HTTP channel starting with "<bytes>";
  err=<nil>`; the port logs the same line with the bytes it has already buffered when the
  connection goes idle, which can be fewer than Go quotes (the stray bytes that had not
  arrived yet). Diagnostic text on stderr only: output, files and exit codes are identical, and
  the connection is discarded in both. Accepted known difference.

## ADR-027: `GODEBUG` is ignored (approved by the user, 2026-12-11; D6)

Context: `GODEBUG` holds Go runtime knobs. Before this decision the port either reproduced a
setting or declined (the Go original ran): `cobra-rs` declined every external `tbls-<name>`
subcommand when `GODEBUG` was non-empty and reproduced `execerrdot` in `__complete`;
`datasource-rs` declined external drivers found in a relative `PATH` entry under
`execerrdot`; `crates/gonet` honoured `netdns=go|cgo`, `netedns0=0` and declined
`netdns=<debug level>`; `crates/gohttp` honoured `http2client=0`, `tlsmlkem=0`,
`tlssecpmlkem=0` and declined `http2debug=1|2`; `drivers-mongodb-rs` declined `x509rsacrt`;
`config-rs` declined http(s) DSN hosts with several colons because of `urlstrictcolons`.

Decision: the Rust tbls behaves as Go 1.27.3 does with `GODEBUG` unset (the defaults of this
`go 1.27.3` module). The variable is still passed unchanged to the programs tbls runs
(external subcommands and drivers, authentication helpers), as Go does.
- `execerrdot=0`: ignored; a program found in a relative `PATH` entry is refused with Go's
  default `exec.ErrDot` behaviour (completion gets no candidates from it; an external driver
  fails with `exec: "<name>": cannot run executable found relative to current directory`).
- `netdns=go|cgo`, `netedns0=0`: ignored; the resolver is the release build's (ADR-021), with
  EDNS(0) as by default. `netdns=<debug level>`: Go's `go package net: ...` debug lines on
  stderr are not printed (stdout and exit code unchanged).
- `http2client=0`, `http2debug=1|2`: ignored; HTTP/2 as by default, no x/net/http2 debug log.
- `tlsmlkem=0`, `tlssecpmlkem=0`: ignored; the ClientHello keeps Go's default post-quantum
  hybrids (never weaker than Go's default).
- `x509rsacrt=0`: ignored; RSA client keys are checked as by default.
- `urlstrictcolons=0`: ignored; an http(s) DSN host with several colons is rejected as Go 1.27
  does by default (`parse "http://u:p@h:1:2/": invalid port ":1:2" after host`), no longer a
  decline.

Kept, needs the user's decision: `fips140=on|only|debug` (FIPS 140-3 mode; Go's
`crypto/internal/fips140` enables it for all three values, `debug` also prints its self-test
lines) still declines TLS in `crates/gohttp` (`gohttp::fips140_enabled`). It is a security policy, not a debugging knob: ignoring it would silently
negotiate algorithms the user excluded (X25519, ChaCha20, the ML-KEM hybrids), which the
standing rule "never silently downgrade TLS" forbids. Options: (a) restrict gohttp's TLS
offer to Go's FIPS-approved set under `fips140=on|only` (pure Rust, the rustls provider
already allows choosing suites and groups; to be checked against Go's ClientHello under
`fips140=on`); (b) fail with an error (a deviation, but never weaker); (c) ignore it like the
rest. Proposal: (a), with (b) until it is proven.

Verifier findings on `fips140` (2026-12-11, `rust/scripts/godebug_compare.py` against the
netgo release build), for the same decision:
- `fips140=debug` was ignored (TLS offered non-FIPS algorithms although Go runs in FIPS mode);
  fixed: it declines like `on`/`only` (unit test `fips140_tests::godebug_fips140_parsing`).
- Not covered by the decline: `drivers-mssql-rs`' own rustls setup for go-mssqldb's
  `InsecureSkipVerify` handshakes (`src/tls.rs` `skip_verify_config`: the default login-only
  encryption and `TrustServerCertificate=true`). Under `GODEBUG=fips140=on` the port connects
  to SQL Server with its default (non-FIPS) offer while Go restricts its offer. Fix (outside
  the netgo package's crates, for the crate's owner): return the same `Unsupported` decline
  when `gohttp::fips140_enabled()` before building the config.
- `fips140=only` also restricts non-TLS cryptography: Go panics during database
  authentication (`panic: crypto/hmac: use of keys shorter than 112 bits is not allowed in
  FIPS 140-only mode` in lib/pq's SCRAM and the MongoDB driver's SCRAM with the test
  passwords; `panic: crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode` in
  go-sql-driver's `mysql_native_password`), exit 2; the port connects. Option (a) would have
  to cover these (refuse the non-approved algorithm with an error), (b) covers them.

Deviations from Go (deliberate): every run where a `GODEBUG` setting changes Go's behaviour
(the list above), and these runtime reactions to `GODEBUG` (found by verification, D6 and the
user's "do not reproduce Go-specific crashes or runtime behaviour"): Go 1.27's runtime refuses
to start when a removed setting has its old value (`x509sha1=1`, `tlskyber=0`,
`gotypesalias=0`, `tlsunsafeekm=1`, `tlsrsakex=1`, `tls3des=1`: `fatal error: removed GODEBUG
"<name>" set to old value "<value>" in environment (https://go.dev/doc/godebug#go-1NN)` and a
goroutine dump, exit 2), and an unknown `fips140` value panics at start-up (`panic: fips140:
unknown GODEBUG setting fips140=<value>`, exit 2); the port runs as with `GODEBUG` unset. The
settings that would make Go weaker than its default (`tlssha1=1`, `rsa1024min=0`,
`x509negativeserial=1`, ...) are ignored as well, so the port never goes below Go's default
security. Proof: `cobra-rs` `tests/complete_cases.rs` (126 `GODEBUG` completion cases
answer as Go's twin case without `GODEBUG`, recorded with the netgo build; 0 declined),
`tests/probe_cases.rs` (the external subcommand under `execerrdot=0` is answered);
`crates/gohttp` `tests/kx_parity.rs` `client_hello_ignores_godebug` (24 ClientHellos under
12 values equal Go's with `GODEBUG` unset); `crates/gonet` `tests/probes/netgo_probe.py`
(`godebug-*` scenarios: identical except Go's netdns debug lines, ADR-021);
`config-rs` `tests/differential.rs` (the several-colons DSN now answered and equal to Go);
`cmd-rs/tests/probes/extdriver_e2e.py` case `godebug-execerrdot` (expected: Go with `GODEBUG`
unset); `rust/scripts/godebug_compare.py` (whole front door against the netgo release build,
fresh copies of the case tree, databases up: 145 runs of `out -t json`/`version`/external
commands under 30 `GODEBUG` values, glibc-only resolver variables, named ports and host forms
for SQLite, PostgreSQL 9.5/17, MySQL 5.6/8, SQL Server, MongoDB and ClickHouse; 2026-12-11:
102 identical, 43 approved deviations (the classes above), 0 declined, 0 different).

## ADR-028: deterministic xlsx workbooks (approved by the user, 2026-12-11; D15)
Status: accepted (2026-12-11). Decision D15 ("Make the Rust ids deterministic (a cosmetic
deviation, new ADR) and record an `out -t xlsx -o` case; contents stay proven per ADR-015"),
approved as written.
Context: Go's workbooks differ between two runs: excl makes every relationship id from the
clock and a random number (`"rId" + time.Now().Format("060102030405.000") + base36(rand)`).
Everything else in the container was already fixed: zero DOS times (`zip.Writer.Create`
leaves `Modified` zero), no docProps part, members in excl's `getFiles` order, deflate by
miniz_oxide (deterministic).
Decision (`rust/output-xlsx-rs`):
- Relationship ids are numbered: `rId3` for sharedStrings, then `rId4`, `rId5`, ... for the
  sheets in the order excl adds them, after excl's fixed `rId1` (styles) and `rId2` (theme).
  They appear only in `xl/_rels/workbook.xml.rels` and `xl/workbook.xml`. This is the
  approved cosmetic deviation: two runs (and two machines) write the same bytes; Excel and
  every reader resolve ids by value.
- Every other byte of every part is Go's. Proof: the ADR-015 comparison (`tests/differential.rs`,
  `tests/common/mod.rs`) now numbers the Rust ids into the placeholders it gives Go's ids, and
  checks that the Rust rels hold exactly `rId1`..`rIdN` in order: 7,530 workbooks / 76,345
  parts against Go, 0 mismatches. `tests/deterministic.rs`: two runs (5 ms apart) identical,
  ids and zero header times checked, and the bytes of one workbook pinned
  (`c53bf8a371c3a5a3-23762`, FNV-1a 64), so any change shows.
- Comparing a recorded Go workbook with a Rust one: `cargo run --example xlsx_compare --
  <go.xlsx> <rust.xlsx>` (same comparison, prints `same`).
Declines closed with it (the crate had 8, G107 in `research/fallback-audit.md`), each proved
against Go:
- Sheet-name keys (`strings.ToLower(NFKC(name))`, which decides when excl reopens a sheet):
  the port runs Go's own NFKC algorithm (`src/gonorm.rs`, x/text v0.44.0 `Form.Bytes`:
  quick span, reorder buffer, stream-safe U+034F insertion after 30 non-starters, Hangul)
  on properties derived from `unicode-normalization` (Unicode 18) with every rune Go's
  Unicode 17 tables leave unassigned treated as inert (`fold::GO_UNASSIGNED`, 735 ranges
  dumped from Go). Before, 102 characters were refused and names with more than 30
  non-starters (reachable in 31 runes through U+0344/U+0F73/U+0F75/U+0F81) could get a
  different key. Proof (`tests/fold.rs`): every scalar value's key and class, Go's NFKC
  properties of every rune (6,959 + the Hangul syllables), Go's 961 composition pairs both
  ways, and 5,620 names (fixture) plus 80,620 more (one-off) against Go's keys: 0 differences.
- Zip64: Go switches to Zip64 records at 65,535 entries or 4 GiB - 1; the port writes the same
  records (24-byte data descriptors and version 4.5 past 4 GiB - 1, the Zip64 extra field,
  the Zip64 end record and locator). Proof (`tests/zip64.rs`): 7 archives written by Go's
  `archive/zip` with a stand-in compressor (65,534/65,535/65,536 entries, sizes exactly
  4 GiB - 1, 5 GiB, an offset past 4 GiB) compared byte for byte outside the data runs.
- The temporary directory (`go_temp_files`): a missing `os.TempDir()` gives Go's exact
  `stat <dir>: no such file or directory` (exit 1); another mkdir failure gives Go's
  `mkdir <dir>/excl_<n>: <errno text>` where Go's `excl_<clock><random>` name becomes the
  first free `excl_1`, `excl_2`, ... (deterministic message; the directory is removed again
  at once). A temp copy that cannot be created is Go's nil `*os.File` dereference: the D7
  crash path (ADR-024: `panic: runtime error: invalid memory address or nil pointer
  dereference`, exit 2). A failed write of the copy fails the command: `write
  <dir>/tbls.xlsx<random>: <errno text>`, exit 1, and the partial copy is removed (see the
  verification below; the first version ignored the failure). An errno without a Go text
  gives Rust's text instead of declining (both fail on the same call). The probe directory
  is made with mode 0700 like `os.MkdirTemp`. Tests: `lib.rs` `temp_files_like_go` (missing
  directory, a file as directory, injected create and write failures, an unknown errno, a
  directory named in unclean form).
Superseded (wave 11c, P3, per the user's priority order of 2026-12-11: privacy before
incidental Go behaviour): the copy `$TMPDIR/tbls.xlsx<random>` that Go leaks on every run is
created and written as Go does (0600, random name, so the same failures happen) and removed at
once. A deliberate deviation in the ADR-019 sense (the copy holds the whole schema in a shared
directory and serves no user); output, errors and exit codes are unchanged. Test:
`output-xlsx-rs` `lib::tests::temp_files_like_go`.
Deviations where Go's workbook depends on its temporary directory (excl stages every part
uncompressed in `$TMPDIR/excl_<clock><random>` and zips the directory; the port stages
nothing and its workbook never depends on the directory). Found by the adversarial
verification; they follow the user's 2026-12-11 direction (no reproduction of Go runtime
behaviour, nondeterminism or data-loss bugs; deterministic output and privacy first) and are
listed for the user's review:
- `os.TempDir()` not in clean form (`TMPDIR` = `./tmp`, `.`, `rel//`, `/tmp//`, `/tmp/.`,
  `//tmp`, `/a/../tmp`; a single trailing slash is fine): excl lists the staged files with
  `path.Join` (which cleans) and strips the unclean prefix, so every member of Go's workbook is
  named `<cleaned TMPDIR>/excl_<clock><random>/[Content_Types].xml` and so on: a workbook no
  reader opens, holding the temporary path and a clock value. The port writes the normal
  workbook. Proof: front door vs Go `./tbls` over 10 such forms: Go's members carry the
  prefix, the port's workbook equals Go's normal one (`xlsx_compare` on a clean-TMPDIR run).
- The temporary directory filling up: Go fails while staging (exit 1; the text is wherever
  it ran out: `EOF`, `xml: (*excl.Styles).MarshalXML wrote invalid XML: <cellXfs> not
  closed`, `write <dir>/excl_.../xl/worksheets/sheetN.xml.tmp: no space left on device`);
  only in a narrow band after staging (testdb: 290-310 KiB free) does it print `write
  <copy>: no space left on device` lines on stdout and write a truncated workbook with exit
  0. The port needs room only for its copy: with less room than the workbook it fails (exit
  1, `write <dir>/tbls.xlsx<random>: no space left on device`), a subset of Go's failures;
  with more it writes the whole workbook (exit 0). Proof: a tmpfs `TMPDIR` with go-graphviz's
  cache primed and 0-320 KiB free, Go and the front door side by side (testdb: Go exit 1 up
  to 284 KiB, truncated exit 0 at 292-300 KiB; the port exit 1 up to 20 KiB, whole workbook
  from 24 KiB).
- Too few file descriptors (`ulimit -n` 10 to ~40 for testdb): Go's createZip keeps every
  staged file open (deferred closes), prints `open <dir>/excl_.../xl/...: too many open
  files` on stdout for each part it cannot open and writes a workbook without those parts,
  exit 0. The port opens one file and writes the whole workbook.
Remaining declines in the crate: a temporary-directory error message when the directory name
is not UTF-8 (the message needs Go's bytes, which `schema_rs::Error` cannot carry; `cmd-rs`
would have to pass them as `Fail::GoBytes`). In `cmd-rs` (not this crate): `xlsx with
RLIMIT_FSIZE set` and a failed write of `-o` for xlsx.
Adversarial verification (2026-12-11, package xlsx-ids): re-ran every proof (ADR-015
comparison 7,025 cases / 7,530 workbooks / 76,345 parts, 0 mismatches; `tests/fold.rs`,
`tests/zip64.rs`, `tests/deterministic.rs`) and added: 200,000 random names (non-starter runs,
compatibility characters, Hangul, Go-unassigned runes, cased letters) keyed by Go's
`strings.ToLower(norm.NFKC.Bytes(...))`: 0 differences; 92 front-door cases vs Go `./tbls`
(testdb and 15 adversarial JSON schemas: NFKC/case duplicates, 31-rune truncation collisions,
`Tables` sheet collisions, XML-special and control characters, 250 tables, 40,000-character
cells, non-starter runs, dict translations; `--table/--include/--exclude/--sort/--label`,
viewpoints, `--when`, `-t XLSX`, `-o` errors; 29 TMPDIR forms incl. missing, file, symlinks,
read-only, too long, `/dev/null`; `DEBUG=1`): identical but for the approved deviations
(numbered ids, `excl_1` in mkdir errors, ADR-025 `DEBUG`) and the unclean-TMPDIR one above;
determinism: the same bytes for 24 inputs under three TZ/locale settings, and the leaked copy
equals the output. Fixed: the ignored copy-write failure (Go exit 1 there), the unknown-errno
decline, mkdir mode; `fold::key` no longer lowercases a rune Go's tables leave unassigned
(Rust's tables may be newer); the comparison (`tests/common`, `xlsx_compare`) renumbered any
quoted `"rIdN"`, so a table named `rId3` made it report a difference against Go: it now
renumbers only the ` Id="..."`/` r:id="..."` attributes (`tests/deterministic.rs`
`canon_keeps_id_shaped_names`).
Consequences: an `out -t xlsx -o out.xlsx` case and an `out -t xlsx` (stdout) case are proposed
in `research/obligations-proposed-inputs.jsonl`. Their recorded Go bytes cannot match any
other run (Go's ids), so at re-recording their expected stdout/file come from the Rust build,
after `xlsx_compare` reports `same` against the Go workbook of the same run: they are listed
as approved deviations (D15), like the ER images of ADR-013.

## ADR-029: SQLite names, FTS5 config views, and writes to the user's database (user decisions, 2026-12-11)

1. **Table and index names are escaped (approved security fix).** go-sqlite3/tbls splice table
   and index names into SQL unescaped, so a crafted name makes Go run arbitrary SQL, including
   writes, while reading the schema. Rust escapes names correctly: every legitimate identifier
   (quotes, brackets, spaces, NUL-free Unicode, keywords) reads its real object; SQL carried in
   a name is never executed. For such crafted databases Rust's output is the real schema, Go's
   depends on the injected statement (deliberate deviation).
2. **FTS5 `%_config` that is a view or virtual table: not dropped.** Go evaluates its rows.
   Status (2026-12-13): implemented as a targeted read-only evaluator: `sqlite-catalog`'s
   resolver resolves the view and `src/eval/` evaluates the statement over the b-tree reader
   (SQLite's value semantics, conversions, functions, joins, grouping, windows, compounds,
   CTEs; fts3/fts4/fts5/rtree scans). Proof: `drivers-sqlite-rs`
   `tests/fts5cfg.rs` (215 Go-recorded databases, 207 identical) and a random-expression
   differential. The cases that keep the fallback (never an error) are listed in
   `research/fts5-config-view.md`: rows whose order only SQLite's query planner decides (index
   scans, join loop order, the LIMIT-subquery flattening) when the `version` rows disagree
   (needs the user's decision: model the planner's single-table index choice, ~3-5 days, or
   approve a deterministic order after the lift; a full planner port is not recommended), and
   functions not ported yet (JSON, date/time, `pragma_*` table-valued functions, UTF-16
   databases; ordinary porting work, estimates in the research note).
   Status (P4R, 2026-12-13): the functions, table-valued functions, UTF-16, the LIMIT-subquery
   flattening and the minor table kinds are ported; only the planner-dependent orders (user
   decision pending) remain; fts4aux/fts5vocab rows were ported in the P4R verification.
   Point 1 is implemented in
   drivers-sqlite-rs (`ident` doubles backticks).
3. **Writes to the database file.** Implemented as Go does: writes the user explicitly asks for
   through the DSN (`_journal_mode` conversion, `_auto_vacuum`) and creating a missing database
   file. Not done (approved deviation): incidental housekeeping (WAL checkpoint and removal of
   `-wal`/`-shm` on close, dot-lock files), provided database consistency, concurrent access,
   locking correctness and later usability are unaffected; hot-journal recovery stays
   read-only (D10).
   Status (W1, 2026-12-13): implemented. `sqlite_catalog::write` computes SQLite's pages
   (`newDatabase`, `sqlite3BtreeSetVersion`, `BTREE_INCR_VACUUM`, `autoVacuumCommit` with page
   relocation and the pointer map, the change counter); `drivers-sqlite-rs/src/write.rs` takes
   SQLite's `fcntl` locks with the busy handler, writes and syncs the rollback journal before
   the database file (DELETE/TRUNCATE/PERSIST endings), rolls a hot journal back before a
   write, checkpoints and removes `-wal`/`-shm` when leaving WAL; a WAL-mode write lands in the
   database file when no other connection is attached (the state Go's last close leaves) and
   is appended to the `-wal` with the wal-index updated when one is (`src/walappend.rs`).
   Later database/sql connections' own writes are reproduced (WAL: one commit per connection;
   rollback: the failing second connection deletes the `-journal`). Proof: `tests/writes.rs`
   (195 Go-recorded cases: 185 byte-identical, 10 differing only by the approved housekeeping, files byte-identical; the PERSIST journal's record checksums use a
   fixed nonce, SQLite's is random: class G) and live concurrent-connection runs (Python
   sqlite3 holding read/write transactions: same answers, database identical, the other
   connection and the sqlite3 CLI read the result, `integrity_check` ok; the WAL differs only
   in SQLite's random salts and the read-mark slots). Housekeeping stays not done: the close
   checkpoint of a WAL nothing was written to, stale `-wal` deletion next to an empty database,
   the read-only `-shm`, dot-file lock directories. Windows: whole-file lock instead of
   `LockFileEx` byte ranges (live check list).

## ADR-030: TLS 1.0/1.1 and TLS 1.2 CBC through tlskit, only where the configuration permits TLS 1.0/1.1
Status: implemented (2026-12-13); both remaining gaps closed by ADR-031 (G2, 2026-12-13)
Context: Go 1.27.3 connects with TLS 1.0/1.1 or a TLS 1.2 CBC suite when the server offers
nothing better. It offers TLS 1.0/1.1 only when `MinVersion` is lowered (go-mssqldb `tlsmin`,
lib/pq `ssl_min_protocol_version` / `ssl_max_protocol_version`, S2A), and its four ECDHE CBC
suites in every ClientHello. rustls has neither. The user asked to evaluate existing pure-Rust
crates (purecrypto first, then tlskit) before writing a TLS stack, to keep rustls for modern
connections, and to enable legacy protocols only where the original configuration permits them
([research/legacy-tls.md](research/legacy-tls.md)).
Decision:
- purecrypto 0.10.9 rejected: no TLS 1.2 CBC in its client, no ECDHE-ECDSA CBC, a
  version-spanning ClientHello without 1.0/1.1 in `supported_versions`, `renegotiation_info`
  required.
- tlskit 0.1.0 (Apache-2.0, no dependencies, ADR-011 exception list item 4) adopted in
  `crates/gohttp/src/tls/legacy.rs`. It is used only when Go's `supportedVersions` contains TLS
  1.0 or 1.1 and FIPS 140-3 mode is off, and then for the whole connection (Go's single
  ClientHello; a handshake cannot change engine), with Go's suites, versions and checks.
  Certificates are verified by gohttp's port of Go's verifier, the handshake signature by
  tlskit's `sigverify` / ed25519-dalek. Every other configuration stays on rustls.
- go-mssqldb `tlsmin=1.0|1.1` with `InsecureSkipVerify` goes through gohttp too.
- A TLS 1.0/1.1 server asking for a client certificate that the configuration has: refused
  (`Error::Unsupported`), never answered without it. Superseded by ADR-031 point 2 (G2): the
  vendored tlskit sends it.
Consequences: proved against Go (`crypto/tls` matrix 130/133, lib/pq front door 27/30, SQL
Server 2019 TLS 1.0 front door 13/13; the differences are exactly the gaps below). Not at parity,
for the user to decide:
1. Default configuration against a TLS 1.2 server with only CBC suites (rustls path): accept,
   route all configurations through tlskit, or rustls-then-tlskit with a second connection.
2. TLS 1.0/1.1 with a client certificate: upstream request, a vendored patch, or accept.
Both decided in ADR-031 and implemented in G2 (proof there).


## ADR-031: legacy TLS fallback, vendored tlskit client certificates, FTS5 version-row order (user decisions, 2026-12-13)

1. **rustls first, tlskit only for cipher-suite incompatibility.** rustls stays the default. A
   second connection with tlskit is made only when the rustls handshake failed because no
   cipher suite / protocol version is shared (server alert or missing AEAD suites), never after
   a certificate, hostname, authentication or other security failure. The retry keeps every
   configured setting (minimum and maximum version, roots, server name, client certificate,
   FIPS); TLS 1.0/1.1 are offered only when the configuration permits them, as Go does. Go
   connects to TLS-1.2-CBC-only servers with default settings; this makes Rust do the same.
   Implemented (G2, 2026-12-13): `gohttp::tls::client_redial` / `negotiation_failure` /
   `retry_permitted` / `client_tlskit`. A retry happens only for the server's
   `handshake_failure`, `insufficient_security` or `protocol_version` alert before any
   ServerHello, or a ServerHello with a version or suite rustls did not offer; never after
   certificate, host name, authentication or other failures; not in FIPS 140-3 mode (Go's FIPS
   hello has no CBC suites either). `tls::dial`, the HTTP transport (dial, proxy, tunnel again)
   and drivers-mssql-rs (the whole session again: dial, PRELOGIN, then tlskit, for verifying
   and `trustservercertificate` setups) re-dial; the server sees two connections where Go makes
   one. Proof: `crates/gohttp/tests/tls_fallback.rs` vs Go servers, 182 cases identical with
   connection counts checked (one Rust connection for expired / wrong-host certificates and
   for client-certificate refusals; two only for CBC-only and TLS-1.0-only servers); mssql
   fakes (`g2-*` cases) 8/8 identical. Not wired yet (their owners' crates call
   `tls::client` without a re-dial, listed in HANDOFF): lib/pq (`pq/conn.rs`: front door vs
   Go against a PostgreSQL 15 with `ssl_ciphers=ECDHE-RSA-AES128-SHA`, TLS 1.2 only: Go
   connects, Rust `remote error: tls: handshake failure`), go-sql-driver/mysql, MongoDB,
   Spanner gRPC, S2A.
   Wired (R2, 2026-12-13): lib/pq (`pq/conn.rs`: dial, deadline and SSLRequest again),
   go-sql-driver/mysql (`proto.rs`: dial, the server's handshake packet and the SSL request
   again; the auth response is made for the second connection's scramble) and MongoDB
   (`wire.rs`, TCP and unix sockets; plus one more trigger there: MongoDB's OpenSSL/asio closes
   the connection without an alert when no suite is shared, so an `EOF` before any retry is
   retried once too, never a certificate/host/auth failure). Not wired, by design: the gRPC
   connections (Spanner, S2A, xDS): grpc-go's `credentials.NewTLS` (`applyDefaults`) offers
   only the HTTP/2-permitted suites (RFC 7540 appendix A removes every CBC suite), which is
   rustls' offer, so Go fails against a CBC-only server too and a retry would connect where Go
   refuses (a TLS downgrade); Spanner now dials its TLS itself (`grpc.rs` `dial_grpc_tls`)
   instead of gohttp's `h2::dial_tls`, which retries. S2A's own connection requires TLS 1.3.
   Proof: `scripts/r2_tls_fallback.py` (Go `./tbls` vs the front door; PostgreSQL 15,
   MariaDB 10.5, MongoDB 4.4 limited to TLS 1.2 + ECDHE-RSA-AES128-SHA, and the same servers
   with default suites for wrong-CA / wrong-host certificates: 25/25 identical, Rust making
   one connection per certificate failure as Go; MySQL 8 refuses that suite, hence MariaDB),
   `scripts/r2_spanner_tls.sh` (Spanner through a CONNECT proxy: CBC-only identical
   `DeadlineExceeded`, AEAD identical output), `drivers-spanner-rs` `grpc_tls_as_grpc_go`,
   gcpauth `tests/s2a_tls_r2.rs`.
2. **Vendored tlskit patch for client certificates over TLS 1.0/1.1** (`rust/vendor/tlskit`):
   narrowly scoped, pure Rust, documented, tested against Go (client-certificate
   authentication and certificate validation). No upstream submission as part of the migration.
   Implemented (G2, 2026-12-13): `vendor/PATCHES.md` (about 60 changed lines in five files;
   plus one line letting a TLS 1.3 client key sign with ML-DSA). Go's selection (certificate
   type, acceptable CAs; always with `GetClientCertificate`), Go's signatures (RSA PKCS #1 v1.5
   over `MD5 || SHA-1`, ECDSA over SHA-1) and Go's Ed25519 refusal text. Proof: the Go matrix
   above (Go servers verify the client certificate) and lib/pq `sslcert` front door vs
   `./tbls` against PostgreSQL 15 limited to TLS 1.0 / 1.1 with `clientcert=verify-ca`: 20/20
   identical (RSA, P-256, P-384, Ed25519, no certificate, wrong root, wrong host, default
   configuration, `ssl_max_protocol_version`). Open: a remote RSA key (ECP/S2A signer) over
   TLS 1.0/1.1 needs `gohttp::tls::SignHash::Md5Sha1`, which breaks gcpauth's exhaustive match
   (its owner's change; S2A's own signer refuses `crypto.MD5SHA1` in Go too).
   Closed (R2, 2026-12-13): `SignHash::Md5Sha1` (crypto/tls's `crypto.MD5SHA1` request, the
   36-byte digest), passed by gcpauth's ECP signer as `crypto.Hash(8)`; S2A refuses it with
   Go's `unknown signature algorithm`. Proof: gcpauth `ecp_rsa_key_tls10_tls11_as_go` (Go's
   ECP client and the port with the same signing ECP signer against Go servers limited to
   TLS 1.0 and 1.1 that require a client certificate: identical).
   Extended (T3, 2026-12-13, pre-lift audit): secp521r1 in the TLS 1.0/1.1 engine
   (`vendor/PATCHES.md` tlskit 3: the P-521 ECDHE exchange, P-521 server keys' `ecdsa_sha1`
   signatures; gohttp offers P-521 on the legacy path as Go does and signs a TLS 1.0/1.1
   CertificateVerify with a P-521 client key as Go does). Before, a server limited to TLS 1.0/1.1
   that accepts only P-521, or that has a P-521 certificate, connected in Go and failed in Rust.
   Proof: `crates/gohttp/tests/tls_fallback.rs` `legacy_p521_as_go` vs Go `crypto/tls` servers
   limited to TLS 1.0/1.1 + P-521 (RSA, P-256 and P-521 certificates, client certificates RSA
   and P-521): 56/56 identical, the server reporting group `0x0019`.
3. **FTS5 `%_config` views with conflicting `version` rows whose order SQLite's planner
   decides:** Rust uses a deterministic, documented order (the order of a plain scan of the
   view's rows as the evaluator produces them) instead of modelling the planner. Ordinary,
   unambiguous configurations stay identical to Go and are verified. Deliberate, narrow
   deviation.
   Implemented (S3, 2026-12-13): `sqlite-catalog` no longer answers `Unsupported` for these
   rows; the evaluator's plain nested loops (FROM order, rowid / storage order inside each
   table, no index or reordered join) decide which `version` row is last (`vtab.rs` fts5,
   `lib.rs` `query_table`; the dead join-permutation tracking was removed). Proof:
   `drivers-sqlite-rs/tests/fts5cfg.rs`, 354 Go-recorded databases: every case matches Go
   except the one listed in `tests/fixtures/fts5cfg/deviations.txt` (`pl_index`: SQLite scans
   the DESC index `kv_v` and keeps 4, Rust keeps 9: `invalid fts5 file format (found 9, ...)`,
   exit 1); `s_join_filter_perm`, the other formerly listed case, now matches Go. Random view
   corpora (about 10,000 views compared with go-sqlite3) differ from SQLite only in the order of
   rows of joins the planner reorders, never in values.


## ADR-032: Windows GCE detection from the registry instead of PowerShell (deliberate deviation, R2, 2026-12-13)

Context: on Windows, `cloud.google.com/go/auth/internal/compute.manufacturer()` (and grpc-go's
`googlecloud` copy, used for DirectPath and ALTS) runs `powershell.exe "Get-WmiObject -Class
Win32_BIOS"` and takes the `Manufacturer` line; `metadata.OnGCE`'s `systemInfoSuggestsGCE`
reads `HKLM\SYSTEM\HardwareConfig\Current` `SystemProductName` from the registry. The port ran
PowerShell too, which the rules forbid for built-in features (no external programs).
Decision: `crates/gosys::registry` reads string values under `HKEY_LOCAL_MACHINE` with
`RegGetValueW` (windows-sys, the only `unsafe` in that module), as
`golang.org/x/sys/windows/registry` `GetStringValue` does. The manufacturer is read from
`HKLM\HARDWARE\DESCRIPTION\System\BIOS` `BIOSVendor`, the SMBIOS BIOS-information (type 0)
vendor string that `Win32_BIOS.Manufacturer` reports (not the type 1 `SystemManufacturer`), and tested as Go tests the PowerShell line (spaces, CR and
LF dropped, equal to `Google`); `systemInfoSuggestsGCE` reads `SystemProductName` exactly as Go
(trimmed, prefix `Google`). No process is started.
Consequences: the same answer on GCE and elsewhere. Only failure texts differ: a missing value
reports Go's `cannot determine the machine's manufacturer`, any other registry error the
system's text instead of PowerShell's exec error (`Failed to read manufacturer, vmOnGCE=false:
...`, logged once). Needs a live Windows check (listed in HANDOFF): unit tests cover the
parsing and error mapping on every host and a real `RegGetValueW` round trip under
`cfg(windows)`; wine in this container crashes on start, so that test has not run here.


## ADR-033: credentials masked in the DSN error texts of datasource-rs (deliberate deviation, T4, 2026-12-13)

Context: Go tbls echoes the DSN it could not use. `datasource.Analyze` returns
`invalid DSN: parse <urlstr> -> %#v` of the `*dburl.URL` when the DSN names no database
(`pg://u:pass@h`), and `net/url`'s `parse "<url>": <reason>` for a URL it cannot parse
(`my://u:pass@h:abc/db`). Both print the password: in the URL, and in the `%#v`'s `DSN:` field
in the driver's own syntax (`DSN:"host=h password=pass user=u"`, `DSN:"u:pass@tcp(h)/"`,
`DSN:"sqlserver://h?password=pass"`). The rules put "never print credentials" above incidental
Go behaviour (priority order, 2026-12-11), as for ADR-020's `credential_process` masking and
the DEBUG redaction of ADR-025.

Decision: every error `datasource_rs::analyze*` returns prints the same text with
- the userinfo password (what `net/url` takes for it: after the first `:` of the userinfo,
  which ends at the authority's last `@`; also when the password holds an unescaped `?` or `#`)
  replaced by `***`, the mask Go's own `net/http` writes for URLs in its errors
  (`stripPassword`); the user name stays;
- the values of credential query parameters replaced by `***`: names (lowercased, without
  `_ - . + space`) containing password, passwd, pwd, secret, token, passcode, passphrase,
  signature, privatekey, apikey, accountkey, sharedkey or credentialsjson, or equal to pass,
  key, sig or sas (`ms://h?password=...`, `dynamodb://r?aws_secret_access_key=...`);
- for `invalid DSN`, the `%#v` of the URL dburl parses from the masked string: exactly what Go
  prints for that string, so the driver DSN carries `***` in its own syntax and every other
  field is Go's.
An empty password (`u:@h`) and a user name alone are kept (nothing secret is shown). The
`neturl::parse` / `dburl::parse` library functions keep Go's `url.Error` text (drivers-mssql-rs,
drivers-postgres-rs and drivers-databricks-rs compare them with Go); only `analyze`'s errors
are masked (`src/redact.rs`, `datasource.rs` `analyze_impl`, `invalid_dsn`).

Consequences: exit code (1) and stream (stdout, where Go's tbls prints these errors) unchanged; only the masked characters differ
from Go. Proof: `datasource-rs` DSN corpus vs the Go probe, 0 mismatches with 169 inputs
expected masked (`tests/fixtures/dsn_adr033_expected.jsonl`: 148 `net/url` texts masked, 21
`invalid DSN` texts that are Go's own `datasource.Analyze` output for the masked URL);
`datasource::tests::analyze_errors_mask_credentials` and `redact::tests::*` with passwords
assembled at run time; front door `tbls out "pg://u:<pw>@h"` prints `parse pg://u:***@h ->`
... `DSN:"host=h password=*** user=u"`, identical to Go's `./tbls out "pg://u:***@h"` (and
`DEBUG=1` prints no password).
Recorded cases: no case in `rust/app-cases` expects such an error (none holds an `invalid
DSN` text or a `parse "<url with password>"` text), so the re-record lists none for ADR-033.
(Re-recording of 2026-12-13: `obl-dsn-invalid-short` now records an `invalid DSN` text for
`pg://localhost`, which holds no credential, so it is identical to Go; still no case for
ADR-033.)
(The `out-*-config.stdout` cases print the config's DSN with its password: that is
`out -t config` output, not an error of datasource-rs, and is unchanged.)
Harness rows that now differ from Go by the mask only (approved deviation, not regressions):
`rust/scripts/sql_adv_w12.py` `my_no_db` (out-json, out-md, ls); the historical
`drivers-postgres-rs/tests/probes/adv_result.txt` rows `sslmode-env-dbname`, `url-nodb`,
`url-nodb-noslash`. Not covered here (other crates' own errors, reported): the databricks
driver's `invalid DSN: invalid format: parse "https://token:...@..."` texts
(`drivers-databricks-rs`).


ADR-033 addendum (2026-12-13): the same masking applies to drivers-databricks-rs `invalid DSN: invalid format: parse "https://token:***@..."` errors (the access token is the userinfo password); test `sqlgo::adr033_tests::invalid_dsn_masks_the_token`. gonet `parse_port` now wraps `uint32` multiplication as Go does (no overflow panic in debug builds; `tbls out my://u@h:99999999999/db` matches Go).

## ADR-034: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:cmdutil/when.go#IsAllowedToExecute:return false, fmt.Errorf("expected bool, but got %T", result`
Decision: waived, because UNREACHABLE: expr.Compile with expr.AsBool() (expr v1.17.8) appends a cast to bool, so expr.Run returns a bool or an error and the type assertion at when.go:52-54 never fails (Go probe: '[1,true][0]' fails in Run, '123' in Compile); tbls-expr keeps the same structure (eval.rs final OpCast).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-035: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:config/config.go#New:return nil, err`
Decision: waived, because UNREACHABLE: config.New's only error source is setDefault (config.go:292-305), which has no error return other than nil; Config::new in config-rs is infallible for the same reason.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-036: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/aws.go#AnalyzeDynamodb:return s, err~4`
Decision: waived, because UNREACHABLE: dynamo.New (drivers/dynamo/dynamo.go:44) always returns a nil error, so aws.go:47 never returns; drivers-dynamo-rs Dynamo::new is infallible.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-037: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/azuresql.go#AnalyzeAzureSQL:return nil, err~2`
Decision: waived, because UNREACHABLE: sql.Open("azuresql", ...) at azuresql.go:80 fails only for an unregistered driver name, and go-mssqldb/azuread registers azuresql at init; the DSN is parsed later by the connector (the recorded obl-azuresql-* cases fail at Ping, azuresql.go:85).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-038: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/datasource.go#Analyze:return nil, err`
Decision: waived, because UNREACHABLE (dead code): datasource.go:94-96 tests the same err as line 90, whose branch already returned through AnalyzeWithExtDriver, so err is nil here; datasource-rs has no such branch.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-039: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/datasource.go#Analyze:return nil, err~3`
Decision: waived, because UNREACHABLE: mysql.New / mariadb.New (datasource.go:156-162) fail only when an option fails, and the only options (ShowAutoIcrrement, HideAutoIcrrement, mysql.go:34-52) always return nil.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-040: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/datasource.go#Analyze:return s, fmt.Errorf("unsupported driver '%s'", u.Driver)`
Decision: waived, because UNREACHABLE: line 90 sends every driver outside supportDriversWithDburl to AnalyzeWithExtDriver, and the switch at datasource.go:146-176 has a case for each of the seven listed drivers (postgres, mysql, sqlite3, sqlserver/azuresql, snowflake, clickhouse), so the default never runs.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-041: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/gcp.go#AnalyzeBigquery:return s, err~2`
Decision: waived, because UNREACHABLE: bq.New (drivers/bq/bq.go:24) always returns a nil error, so gcp.go:38 never returns.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-042: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/gcp.go#AnalyzeSpanner:return s, err~2`
Decision: waived, because UNREACHABLE: spanner.New (drivers/spanner/spanner.go:20) always returns a nil error, so gcp.go:110 never returns (the recorded obl-spanner-emulator-analyze-error passes through it to Analyze).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-043: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/gcp.go#NewBigqueryClient:return client, projectID, datasetID, err`
Decision: waived, because NOT AN ERROR PATH (detector false positive): gcp.go:94 is NewBigqueryClient's success return; err is nil there (every failing err returned above it, all six recorded as obl-bq-* cases).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-044: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/mongo.go#AnalyzeMongodb:return s, err~4`
Decision: waived, because UNREACHABLE: mongodb.New (drivers/mongodb/mongodb.go:29) always returns a nil error, so mongo.go:62 never returns.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-045: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:drivers/bq/bq.go#New:func New(ctx context.Context, client *bigquery.Client, datas`
Decision: waived, because NOT AN ERROR PATH (detector false positive): bq.New's signature has an error result but its body only returns nil (bq.go:24-30).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-046: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:drivers/dynamo/dynamo.go#New:func New(ctx context.Context, client *dynamodb.Client) (*Dyn`
Decision: waived, because NOT AN ERROR PATH (detector false positive): dynamo.New's body only returns nil as its error (dynamo.go:44-48).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-047: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:drivers/mariadb/mariadb.go#New:return nil, err`
Decision: waived, because UNREACHABLE: mariadb.New propagates mysql.New's error, which needs a failing option; both options return nil (mysql.go:34-52).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-048: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:drivers/mongodb/mongodb.go#New:func New(ctx context.Context, client *mongo.Client, dbName s`
Decision: waived, because NOT AN ERROR PATH (detector false positive): mongodb.New's body only returns nil as its error (mongodb.go:29-35).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-049: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:drivers/mysql/mysql.go#New:return nil, err`
Decision: waived, because UNREACHABLE: the option loop at mysql.go:59-64 fails only for a failing option, and ShowAutoIcrrement/HideAutoIcrrement always return nil.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-050: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:drivers/spanner/spanner.go#New:func New(ctx context.Context, client *spanner.Client) (*Span`
Decision: waived, because NOT AN ERROR PATH (detector false positive): spanner.New's body only returns nil as its error (spanner.go:20-25).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-051: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `export:datasource/datasource.go#AnalyzeJSONString`
Decision: waived, because IRRELEVANT TO THE CLI (library-only, ADR-001): deprecated Go API (datasource.go:271) with no caller in the tbls binary; the Rust alias analyze_json_string exists anyway (datasource-rs) and its body is AnalyzeJSONStringOrFile, which the obl-out/ls-schema-json-from-docpath cases record.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-052: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/datasource.go#AnalyzeJSONString:func AnalyzeJSONString(str string) (*schema.Schema, error) {`
Decision: waived, because IRRELEVANT TO THE CLI (library-only, ADR-001): the error result of the deprecated AnalyzeJSONString, which the tbls binary never calls; its errors are AnalyzeJSONStringOrFile's, recorded by obl-schemafile-decode-error and obl-schemafile-repair-error.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-053: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `export:testutil/schema.go#NewSchema`
Decision: waived, because IRRELEVANT TO THE CLI (test-only): testutil.NewSchema is a Go test fixture builder (testutil/, out of scope per MAP.md), not linked into the tbls binary.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-054: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/datasource.go#AnalyzeJSONStringOrFile:return nil, err`
Decision: waived, because ENVIRONMENT-ONLY, SIMULATED (D13): os.Open of <docPath>/schema.json failing after os.Stat succeeded cannot be set up by an app case (files are text); rust/scripts/env_faults.py makes schema.json a unix socket (open: no such device or address, Go DEBUG=1 stack datasource.go:287) for out and ls: Go netgo and the front door identical (13/13 of the script).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-055: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:output/gviz/gviz.go#Output:return errors.WithStack(err)`
Decision: waived, because ENVIRONMENT-ONLY, SIMULATED (D13): filepath.Abs fails only when os.Getwd fails; rust/scripts/env_faults.py runs doc with ER images in a removed working directory (getwd: no such file or directory, Go stack gviz.go:105): Go netgo and the front door identical.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-056: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:output/md/md.go#DiffSchemaAndDocs:return "", errors.WithStack(err)`
Decision: waived, because ENVIRONMENT-ONLY, SIMULATED (D13): filepath.Abs in diff fails only when os.Getwd fails; rust/scripts/env_faults.py runs diff with a relative doc path in a removed working directory (Go stack md.go:321): Go netgo and the front door identical.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-057: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:output/md/md.go#Output:return errors.WithStack(err)`
Decision: waived, because ENVIRONMENT-ONLY, SIMULATED (D13): filepath.Abs(docPath) fails only when os.Getwd fails; rust/scripts/env_faults.py runs doc --without-er in a removed working directory (Go stack md.go:138): Go netgo and the front door identical.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-058: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:output/md/md.go#Output:return errors.WithStack(err)~7`
Decision: waived, because ENVIRONMENT-ONLY, FAULT-INJECTED (D13): Close of a table page fails only on an I/O error (NFS, full disk). Rust dropped close errors; now output-md-rs closes through gosys::osfile::close and reports Go's 'close <path>: <errno>'. rust/scripts/env_faults.py injects EIO into close(2) with strace -P (first and last table page): Go netgo and the front door identical (stdout up to the failing page, exit 1).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-059: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:output/md/md.go#Output:return errors.WithStack(err)~10`
Decision: waived, because ENVIRONMENT-ONLY, FAULT-INJECTED (D13): Close of a viewpoint page fails only on an I/O error; output-md-rs now checks it (gosys::osfile::close). rust/scripts/env_faults.py injects EIO into close(2) of viewpoint-0.md with strace: Go netgo and the front door identical (also README.md's deferred close, out -o and completion -o).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-060: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `export:drivers/bq/bq.go#New`
Decision: waived, because ENVIRONMENT-DEPENDENT, SIMULATED (D13): bq.New runs only after NewBigqueryClient succeeds, and the next step is a BigQuery API call (oauth2.googleapis.com / bigquery.googleapis.com; offline it retries or answers through the network), so no deterministic app case reaches it; proven by drivers-bq-rs tests/replay.rs replay_matches_go (65 scenarios recorded from Go against fakebq, 311 API requests identical) and tests/probes/frontdoor.py (2,114 front-door steps vs Go, 0 mismatches).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-061: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/gcp.go#AnalyzeBigquery:return s, err~3`
Decision: waived, because ENVIRONMENT-DEPENDENT, SIMULATED (D13): BigQuery Analyze errors come from the BigQuery API (no emulator variable in cloud.google.com/go/bigquery v1.86.2; a refused proxy retries); proven by drivers-bq-rs replay_matches_go (Go-recorded fakebq scenarios incl. API errors) and the cloud sweep rust/scripts/cloud_adv_w12.py (125 cases, 0 mismatches).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-062: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `export:drivers/databricks/databricks.go#New`
Decision: waived, because ENVIRONMENT-DEPENDENT, SIMULATED (D13): databricks.New runs only after NewWorkspaceClient succeeds, which fetches https://<host>/.well-known/databricks-config (a timestamped WARN and about five minutes of retries offline); proven by drivers-databricks-rs tests/replay.rs and tests/recorded.rs (Go-recorded scripted-server fixtures, mock server) and rust/scripts/cloud_adv_w12.py.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-063: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/databricks.go#AnalyzeDatabricks:return nil, err~3`
Decision: waived, because ENVIRONMENT-DEPENDENT, SIMULATED (D13): sql.Open("databricks") at databricks.go:84 is reached only after NewWorkspaceClient's network fetch (see databricks.New); its DSN errors are proven by drivers-databricks-rs tests (dsn/sqlgo fixtures recorded from Go) and the cloud sweep.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-064: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/databricks.go#AnalyzeDatabricks:return nil, err~4`
Decision: waived, because ENVIRONMENT-DEPENDENT, SIMULATED (D13): Databricks Analyze errors need a workspace (Thrift-over-HTTP and SDK REST); proven by drivers-databricks-rs tests/replay.rs + tests/recorded.rs (Go-recorded server transcripts incl. error responses) and rust/scripts/cloud_adv_w12.py.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-065: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `export:drivers/snowflake/snowflake.go#New`
Decision: waived, because ENVIRONMENT-DEPENDENT, SIMULATED (D13): snowflake.New runs after db.Ping, i.e. after a successful Snowflake login (datasource.go:138), and offline login errors carry random request ids and a timestamped slog line; proven by drivers-snowflake-rs tests/replay.rs (Go-recorded scripted-server cases) and its front-door probes vs Go; the DSN-parse errors before it are recorded (obl-analyze-dburl-open-error*).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-066: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/azuresql.go#AnalyzeAzureSQL:return nil, err~4`
Decision: waived, because ENVIRONMENT-DEPENDENT, SIMULATED (D13): Analyze on azuresql:// runs only after an Azure AD login succeeds (the compose SQL Server rejects the azuread connector's login, recorded as obl-azuresql-login-error); proven by the drivers-mssql-rs fake TDS + fake Entra/IMDS differential vs Go (I4) and the shared mssql Analyze recorded by the ms:// azuresqldb cases.
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-067: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, err~3`
Decision: waived, because ENVIRONMENT-DEPENDENT, SIMULATED (D13): fsys.ReadFile errors need a GitHub API answering the repository; proven by datasource-github-rs tests/probes/e2e.py (scripted fake GitHub API, 167 + 179 + 70 cases vs Go, 0 mismatches).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-068: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, err~4`
Decision: waived, because ENVIRONMENT-DEPENDENT, SIMULATED (D13): the JSON decode of a fetched GitHub file needs the API to serve it; proven by datasource-github-rs tests/probes/e2e.py and tests/json_corpus.rs (encoding/json errors vs Go).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-069: Waive 1 obligation
Status: accepted (2026-12-13)
Context: no recorded case exercises 1 obligation: `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, err~5`
Decision: waived, because ENVIRONMENT-DEPENDENT, SIMULATED (D13): Repair of a fetched GitHub schema needs the API to serve it; proven by datasource-github-rs tests/probes/e2e.py (Repair errors among the fake API cases) and the recorded Repair errors of the same schema-rs code (obl-json-repair-error, obl-schemafile-repair-error).
Consequences: `app lift` no longer stops on it, and nothing proves the lifted program reproduces it; delete the entry from the decisions file to make it block again

## ADR-070: Attest 1 family: export
Status: accepted (2026-12-13)
Context: the ledger cannot prove this family complete (`export`: partial, 67 listed, 0 not listed)
Decision: attested by a person, because D16 attested after D13-D15 landed (2026-12-13): all 67 listed exported functions are reconciled in research/obligations-reconciliation.md (bound to recorded cases or individually waived); methods, types, constants and variables, which the Go scan does not list (schema.Schema, the drivers' Analyze, config.Load/ModifySchema, output writers), are exercised through the 738 recorded CLI cases (replay 738/738, fallback 0.0%; 704 identical to the netgo build, 34 approved ADR-009/013/028 deviations) and the crate differential suites (ADR-008); tbls is ported as a CLI (ADR-001).
Consequences: `app lift` accepts the family as it is listed today; the attestation stops holding as soon as the ledger of the family changes, and a new one is then needed

## ADR-071: Attest 1 family: command
Status: accepted (2026-12-13)
Context: the ledger cannot prove this family complete (`command`: unknown, 9 listed, 0 not listed)
Decision: attested by a person, because D16 attested (2026-12-13): cmd/*.go defines exactly doc, out, lint, diff, ls, coverage, completion and version on the root command; cobra adds help (declared in obligations-source.toml) and the approved external tbls-<name> subcommands (ADR-011 exc. 2). Each is recorded: doc/out/lint/diff/ls/coverage/completion/version cases, help (example-021-help, trap-015-help, kept-trap-251-help), external subcommand (obl-ext-subcommand-nodsn), unknown command (root-unknown-command); all answered by cobra-rs/cmd-rs natively.
Consequences: `app lift` accepts the family as it is listed today; the attestation stops holding as soon as the ledger of the family changes, and a new one is then needed

## ADR-072: Attest 1 family: flag
Status: accepted (2026-12-13)
Context: the ledger cannot prove this family complete (`flag`: unknown, 26 listed, 0 not listed)
Decision: attested by a person, because D16 attested (2026-12-13): a grep of every Flags().*VarP in cmd/*.go yields exactly the 26 declared spellings (plus cobra's --help/-h, recorded); every spelling is recorded at least twice, each command's flags also in the --flag=value and -f=value forms (26 route-eq-* cases incl. bad bool/int values and an empty value), all identical to the netgo build.
Consequences: `app lift` accepts the family as it is listed today; the attestation stops holding as soon as the ledger of the family changes, and a new one is then needed

## ADR-073: Attest 1 family: route
Status: accepted (2026-12-13)
Context: the ledger cannot prove this family complete (`route`: unknown, 0 listed, 0 not listed)
Decision: attested by a person, because D16 attested (2026-12-13): tbls is a command-line program and serves no HTTP routes: cmd/ starts no server; the only listeners in its dependencies are the one-shot loopback OAuth redirect receivers of browser sign-in (Snowflake externalbrowser, Databricks U2M; ADR-020), authentication callbacks of a client, ported with those flows. The route family is empty.
Consequences: `app lift` accepts the family as it is listed today; the attestation stops holding as soon as the ledger of the family changes, and a new one is then needed

## ADR-074: Attest 1 family: env
Status: accepted (2026-12-13)
Context: the ledger cannot prove this family complete (`env`: unknown, 0 listed, 0 not listed)
Decision: attested by a person, because D16 attested (2026-12-13): variables tbls reads and the evidence: TBLS_DSN, TBLS_DOC_PATH, $VAR in --when, ${VAR} in config files (recorded: *-env-*, lint-when-env-*, w6-config-env-expand*); PATH (external drivers/subcommands: obl-ext-*); AWS_* (dynamodb cases, obl-dynamo-*); GOOGLE_APPLICATION_CREDENTIALS(_JSON), GOOGLE_IMPERSONATE_SERVICE_ACCOUNT(_LIFETIME), SPANNER_EMULATOR_HOST (obl-bq-*, obl-spanner-*); DATABRICKS_CONFIG_* (obl-databricks-*); GITHUB_*/GH_* (obl-github-*); RUNEWIDTH_EASTASIAN (w6-ls-long-unicode*); SDK-read variables proven per driver crate; DEBUG per ADR-025 (godiag tests, crash_order probe); GODEBUG ignored per ADR-027; TBLS_SCHEMA/TBLS_CONFIG_PATH/TBLS_DSN passed to tbls-<name> (cobra-rs tests).
Consequences: `app lift` accepts the family as it is listed today; the attestation stops holding as soon as the ledger of the family changes, and a new one is then needed

## ADR-075: Attest 1 family: error-path
Status: accepted (2026-12-13)
Context: the ledger cannot prove this family complete (`error-path`: partial, 118 listed, 0 not listed)
Decision: attested by a person, because D16 attested (2026-12-13): all 118 listed error paths are reconciled (bound to recorded cases or individually waived with D13 reasons; the 6 environment-only ones tested by rust/scripts/env_faults.py, 13/13 identical to the netgo build, which also found and fixed the dropped close errors in output-md-rs, out -o and completion -o); errors raised in methods and called code (config validation, lint, filters, writers, cobra flag errors) are exercised by the 300 traps, 64 kept traps and error cases of the 738-case recording and the crate differential suites.
Consequences: `app lift` accepts the family as it is listed today; the attestation stops holding as soon as the ledger of the family changes, and a new one is then needed

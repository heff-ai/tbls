# Pure-Rust SQLite for `drivers-sqlite-rs` (2026-12-10)

Question (user, 2026-12-10, ADR-011 exception 1): `drivers-sqlite-rs` links C SQLite 3.54.1
through `rusqlite` / `libsqlite3-sys` (bundled, FFI). Before approving that C dependency,
evaluate a pure-Rust engine (Turso/Limbo and any other native option), only for what tbls needs.

Short answer: no pure-Rust **engine** answers tbls' catalog queries the way SQLite does today.
A **minimal read-only reader** of the SQLite file format plus a Rust port of the SQLite code
behind the four pragmas does: the prototype (about 2,300 lines, no dependencies) matched C
SQLite on every query except the 4 backtick-name cases the port already answers `Unsupported`,
across 197 fixture databases. On two held-out corpora (843 more databases) the only differences
were in view columns. Recommendation: build that reader, and keep rusqlite only until the reader
passes `tests/analyze.rs`, then as a test-only oracle if the user approves that.

## 1. What tbls needs from SQLite

Sources: `drivers/sqlite/sqlite.go` and `rust/drivers-sqlite-rs/src/{sqlite.rs,goscan.rs,compat.rs}`.
The driver sends exactly 9 statements. Everything else (CHECK constraints, relations, FTS
type and shadow tables, view references, error texts of its own) is Go/Rust logic applied to
their answers. go-sqlite3 hands every value to `database/sql`, which converts it to `string`,
`sql.NullString` or `int` (`goscan.rs`).

| # | Statement (verbatim) | Columns read | What tbls does with them | Fidelity traps |
| --- | --- | --- | --- | --- |
| 1 | `SELECT sqlite_version();` | `sqlite_version()` | `driver.database_version` (`"3.54.1"`, recorded in 8 app-cases) | Another engine reports its own version (below) |
| 2 | `SELECT name, type, sql FROM sqlite_master WHERE name != 'sqlite_sequence' AND (type = 'table' OR type = 'view');` | name, type, sql (all scanned into `string`) | Table order (rowid order of `sqlite_schema`, no ORDER BY), `table.type`, `table.def`; then on `sql`: `reFTS` `(?i)USING\s+fts([345])` (type becomes `virtual table`, appends `<t>_content/_segdir/_segments[/_stat/_docsize]` or `<t>_data/_idx/_docsize/_config/_content` to the never-reset `shadowTables`), `parseCheckConstraints` (token scan for `CHECK`/`check`), `ddl.ParseReferencedTables` for views | `sql` must be the bytes SQLite stored (it rewrites only the leading `CREATE TABLE`/`CREATE VIEW`, e.g. `create view lower_v as ...` is stored as `CREATE VIEW lower_v as ...`); shadow tables of fts/rtree are ordinary rows |
| 3 | ``PRAGMA table_xinfo(`T`)`` | cid (unused), name, type, notnull, dflt_value (`NullString`), pk, hidden (`int`) | Columns: skip `hidden == 1`, keep 2/3 (generated); `nullable = notnull != "1"`; default; PK column list in row order when `pk != "0"` | Type text as SQLite keeps it (the six standard names upper-cased, quotes stripped, trailing `GENERATED ALWAYS` dropped, otherwise the raw span such as `varchar (255)`); default text as written (`DEFAULT (1 + 2)` gives `1 + 2`, `DEFAULT - 1` gives `- 1`, a trailing comment is kept); PK columns of WITHOUT ROWID and STRICT tables become NOT NULL; `ANY` in STRICT tables; generated columns get `hidden` 2/3 and no default; **views** need SQLite's name resolution (names, declared types, errors); **virtual tables** need each module's declared schema (fts3/4/5, fts5vocab, rtree, rtree_i32) and `no such module: X` otherwise |
| 4 | ``PRAGMA foreign_key_list(`T`)`` | id, seq (unused), table, from, to (`NullString`), on_update, on_delete, match | FKs grouped by id and ordered by id as **strings**; constraint def `FOREIGN KEY (..) REFERENCES p (..) ON UPDATE .. ON DELETE .. MATCH ..`; relations | ids count from the **last** declared FK; `from` is the canonical column name, `to` the name as written (`REFERENCES users(ID)` gives `ID`, then Go's `not found column 'ID'`); `to` NULL without a column list; action names; `match` is always `NONE` |
| 5 | ``PRAGMA index_list(`T`)`` | seq, name, unique, origin, partial (all read, Go uses name and origin) | Indexes; `u` gives a UNIQUE constraint, `pk` a PRIMARY KEY constraint, `c` reads #7 | SQLite's in-memory list order (newest first, `ON CONFLICT REPLACE` ones last); `sqlite_autoindex_<t>_<n>` numbering; a UNIQUE identical to an earlier constraint is absorbed (a PK can take it over); WITHOUT ROWID PK index has no `sqlite_master` row |
| 6 | ``PRAGMA index_info(`I`)`` | seqno, cid (unused), name (`NullString`) | Index/constraint columns (`"columns": null` when all are expressions) | Canonical column names; NULL for expression columns; duplicate columns removed from a WITHOUT ROWID PK |
| 7 | `SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND name = ?;` | sql | Def of `c` indexes | Case-sensitive comparison |
| 8 | `SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ? ORDER BY rowid;` | name, sql | Triggers | Stored text |
| 9 | `SELECT name FROM pragma_table_info(?) WHERE pk > 0 ORDER BY pk;` | name | Parent key of `REFERENCES p` without columns; count mismatch is Go's `can not resolve the parent key ...` | `table_info` leaves out hidden and generated columns; case-insensitive table lookup; a missing table gives 0 rows |

SQLite error messages that reach users (the Go driver returns them as is): in the fixtures
`no such table: main.gone`, `no such function: sqrt` / `soundex` / `nosuchfunc` (math functions
and `soundex()` are compiled out of the Go build), `ambiguous column name: name`,
`no such module: dbstat`, and `near "b": syntax error` for names with a backtick spliced into a
PRAGMA (the port already answers `Unsupported` there). The held-out corpora add
`no such column: ...`, `wrong number of arguments to function abs()`,
`SELECTs to the left and right of UNION ALL do not have the same number of result columns`,
`aggregate functions are not allowed in the GROUP BY clause` and
`misuse of aggregate function max()`. All of them come from `PRAGMA table_xinfo` on a view
or a virtual table. Which functions exist depends on the build options, so an engine that does
have `sqrt()` would analyze successfully where Go fails.

Open behaviour (`Sqlite::open`): `READWRITE|CREATE|URI|FULLMUTEX` and `busy_timeout = 5000`. A
missing file is created (0 bytes) and analyzes as an empty schema.

## 2. Method

- **Reference**: rusqlite 0.43.0 / bundled SQLite 3.54.1 built with the repository's
  `LIBSQLITE3_FLAGS` (the Go build's options; `analyze.rs` already proves it matches Go). The
  reference builds each database and records every one of the 9 statements in the order the
  driver issues them, with the answers (`refdump`). It continues after errors so that later
  statements are compared too.
- **Corpora** (databases built by the reference SQLite in scratch only):
  - *fixtures*: `testdata/testdb.sqlite3` + the 196 `tests/fixtures/sql/*.sql`, 197 databases and
    12,884 statements.
  - *held-out 1*: 373 databases, 20,847 statements. It has 150 schemas from the fixture
    generator with another seed, 150 schemas with random views from a wider SELECT grammar
    (joins, USING, NATURAL, subqueries, CTEs, compounds, CAST/COLLATE/CASE, scalar subqueries,
    aggregates, window functions, rowid, `t.*`, duplicate names, unknown functions), and 100
    table and file-format edge cases: odd DEFAULT/type spellings, ON CONFLICT REPLACE,
    absorbed UNIQUEs, generated columns in WITHOUT ROWID, rowid/expression/partial indexes,
    fts3/fts4/fts5/rtree options, UTF-16le/be databases, 512-byte pages with interior and
    overflow pages, and auto_vacuum. Scripts the reference rejected were skipped.
  - *held-out 2*: 470 databases, 24,126 statements. New seeds for the first two parts (the 100
    edge cases repeat). It was generated **after** the prototype's last change and was not
    used to tune anything.
- **Comparison** per statement: identical error text, or identical rows as Go scans them, with
  the same column count. *driver-visible* compares only what the driver reads, for example
  `hidden == 1` xinfo rows are dropped. *dbs* counts databases where every statement except
  `sqlite_version()` is identical. The driver's output is a function of these answers plus the
  version, so such a database yields the same tbls output apart from `database_version`.
- **Pure-Rust check** of each tree (`purity/check.py`): `cargo tree -e normal,build` and
  `cargo metadata` for `links =`, build scripts, and `cc`/`bindgen`/`*-sys`/C-backed crates. The
  candidate builds also ran with `CC=/bin/false CXX=/bin/false`, so any C compilation would have
  failed the build.

## 3. Candidates

| Candidate | Version (date) | License | Pure Rust (transitive) | Maturity | `sqlite_version()` |
| --- | --- | --- | --- | --- | --- |
| **turso_core** (Turso, ex-Limbo) | 0.8.4 stable; 0.9.0-pre.9 (2026-12-07) + `turso_sqlite` dialect | MIT | Default features **no**: `aegis` and `simsimd` compile C via `cc`. With `default-features = false` + `pure-rust-crypto`, no `simd`: no C compiled (the build passes with `CC=/bin/false`), but `cc` stays in the tree as aegis' build-dependency and `libloading` (dlopen of extensions) stays. 160 crates | Beta rewrite, very active, about 2 M downloads | `3.50.4` |
| `limbo_core` / `limbo` | 0.0.22 (2025-06-19) | MIT | n/a | Superseded by turso_core | n/a |
| **graphitesql** | 0.1.8 (2026-12-08; first release 2026-06-19, 26 releases) | `blessing` (public domain, like SQLite) | **Yes**: zero dependencies, `#![deny(unsafe_code)]` (unsafe only in the opt-in `capi`/`wasm` shims). 7 crates with the harness | Young, one organisation, 128 k lines, "verified differentially against sqlite3" | `3.55.0` (its target) |
| **oxisqlite-core** | 0.4.1 (2026-08-06), fork of limbo | Apache-2.0 | Yes (68 crates, no C) | Small fork of the old limbo | `3.45.1` |
| fsqlite (FrankenSQLite) | 0.6.0 | MIT **plus a rider that grants no rights to OpenAI, Anthropic, or anyone acting for them** | No: `blake3` compiles C/asm via `cc` unless `pure` is forced | Active | not run |
| File-format readers: `sqlite-read`, `sootmark-sqlite`, `sqlite-core`, `sq3-rs`, `sqlite-rs`, `inillucent-sqlite-reader`, ... | various | MIT/Apache | zero-dependency | Small | none |
| SQL parsers: `sqlite3-parser` (lemon-rs), `turso_parser`, `sqlparser` | 0.17 / 0.8.4 / 0.64 | MIT/Apache | `sqlite3-parser` builds the lemon parser generator with `cc`; `sqlparser`'s default `recursive` pulls `stacker`/`psm` (asm via `cc`); `turso_parser` is pure | Mature | none |
| GlueSQL | 0.21 | Apache-2.0 | not checked | Has no SQLite-file storage; it cannot open a SQLite database | none |
| **Minimal reader** (this study's prototype) | scratch | (tbls) | **Yes**, zero dependencies (`serde_json` only in the harness) | Prototype | Reports the constant `3.54.1` (see §6) |

fsqlite was not built or run: the licence rider excludes Anthropic and its agents, and it makes
the licence incompatible with shipping tbls to every user. The file-format readers only replace
`file.rs` of the prototype (the 250 easy lines; reading `sqlite_schema` is not where the
difficulty is), so they were not evaluated further. GlueSQL is not an option.

## 4. Results

Driver-visible counts in brackets where they differ. Raw outputs are in
[pure-rust-sqlite/results/](pure-rust-sqlite/results/).

| Corpus | Candidate | Statements identical | DBs identical (excl. version) |
| --- | --- | ---: | ---: |
| fixtures (197 DBs, 12,884) | minimal reader | **12,880** (99.97 %) | **195** |
|  | graphitesql 0.1.8 | 12,444 (12,472) | 92 (103) |
|  | turso_core 0.8.4 | 6,849 | 19 |
|  | turso_core 0.9.0-pre.9 | 8,837 | 38 |
|  | oxisqlite-core 0.4.1 | 4,900 | 1 |
| held-out 1 (373 DBs, 20,847) | minimal reader, **first run** | 20,776 (99.66 %) | 319 |
|  | minimal reader after one fix round | 20,847 | 373 |
|  | graphitesql | 19,895 (19,915) | 127 (134) |
|  | turso_core 0.8.4 | 12,570 | 5 |
| held-out 2 (470 DBs, 24,126, untouched) | minimal reader | **24,121** (99.98 %) | **466** |
|  | graphitesql | 22,984 (23,006) | 170 (177) |
|  | turso_core 0.8.4 | 14,143 | 9 |

Per statement (fixtures | held-out 2):

| Statement | n | minimal | graphitesql | turso 0.8.4 | turso 0.9-pre | oxisqlite |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| sqlite_version | 197 \| 470 | 197 \| 470 | 0 \| 0 | 0 \| 0 | 0 | 0 |
| sqlite_master tables | 197 \| 470 | 197 \| 470 | 196 \| 470 | 113 \| 343 | 136 | 197 |
| table_xinfo | 2,201 \| 4,457 | 2,200 \| 4,452 | 2,069 \| 3,905 | 243 \| 2,189 | 1,378 | 0 |
| foreign_key_list | 2,201 \| 4,457 | 2,200 \| 4,457 | 2,179 \| 4,428 | 1,609 \| 1,736 | 1,595 | 1,047 |
| index_list | 2,201 \| 4,457 | 2,200 \| 4,457 | 2,162 \| 4,425 | 1,434 \| 3,303 | 1,618 | 548 |
| triggers | 2,201 \| 4,457 | all | all | 1,671 \| 3,606 | 1,618 | 2,201 |
| index_info | 2,770 \| 2,262 | 2,769 \| 2,262 | 2,721 \| 2,203 | 1,407 \| 799 | 1,934 | 0 |
| index sql | 840 \| 973 | all | all | 337 \| 454 | 511 | 840 |
| pragma_table_info pk | 76 \| 2,123 | all | all | 35 \| 1,713 | 47 | 67 |

### turso_core (Turso / ex-Limbo): not usable

- 0.8.4 cannot load the schema of many valid databases: `Parse error: Stored generated columns are
  not supported`, `table 'x' uses generated columns but the generated_columns feature is not
  enabled`, `Internal error: Missing automatic index entry for UNIQUE constraint on table tags`.
  Every statement on such a database fails (84 of 197 fixtures).
- Worse, with fts5/fts3 tables 0.8.4 opens the database but **silently drops tables**: on
  `testdb.sqlite3`, `SELECT count(*) FROM users` gives `no such table: users`, and every pragma
  returns 0 rows. tbls would print an empty schema without an error.
- 0.9.0-pre.9 refuses to open any database with fts5/rtree tables
  (`Virtual table module not found: fts5`). Its optional `fts` feature is a tantivy index, not
  SQLite's FTS5.
- On databases it can read: `SELECT *` views give one column named `*`; expression columns are
  typed `TEXT` (SQLite gives `''`); defaults are re-rendered (`"dq"` becomes `'dq'`, `-1` becomes
  `- 1`); identifier case is normalised (`ID` becomes `id`, `Title` becomes `title`);
  WITHOUT ROWID autoindexes are missing from `index_list`; it raises no view errors.
- It reports `3.50.4`.

### oxisqlite-core: not usable

It has no `table_xinfo` and no `index_info` (`Parse error: Not a valid pragma name`). Every
column and every index answer fails.

### graphitesql: the closest engine, but changes data and fails on common databases

Pure, safe, dependency-free, permissively licensed. The 12,444 identical statements cover all
of `sqlite_master`. The differences that change tbls' output (classes with counts in
`results/classes-*.txt`):

- **Single-quoted column names** in `CREATE TABLE` do not parse (`near "'c0logs'": syntax
  error`, `near "'hyphen-column'": syntax error`). SQLite itself writes every fts3/fts4
  `_content` shadow table that way (`CREATE TABLE 'syslog_content'(docid INTEGER PRIMARY KEY,
  'c0logs')`), and `testdb`'s `hyphen-table` uses one, so `testdb.sqlite3` fails to analyze.
- **No fts3/fts4 module** (`no such module: fts3`, `fts4`).
- **NOT NULL of PRIMARY KEY columns** is missing for STRICT and WITHOUT ROWID tables (29 tables
  in the fixtures, 24 in held-out 2). The `nullable` value changes.
- **Autoindexes** when PK and UNIQUE constraints mix: wrong origin (`pk` vs `u`), duplicate
  names (`sqlite_autoindex_Comments_1` twice), wrong or empty `index_info`. Constraint names,
  types and columns change.
- FK `from` column as written (`USER_ID`) instead of the canonical name (`user_id`).
- **View columns** differ for 31 view statements in the fixtures and 328 in held-out 2
  (159 types only, e.g. `INT`/`TEXT` become `''` over subqueries and compounds; 169 names or
  column lists too). It raises none of SQLite's view errors: compound column counts, `soundex`,
  unknown functions, `ambiguous column name`. Go fails on those; graphitesql would document
  them.
- A 0-byte database file is rejected (`file too small to be a database`). SQLite and Go treat it
  as empty.
- `query_params` takes a type that is not public, so parameters had to be spliced into the SQL.
- fts5 tables do not list the hidden columns (the driver skips them, so tbls' output is not
  affected).
- It reports `3.55.0`.

These are data, structure and error differences, so ADR-003/004 still apply and ADR-011 does
not cover them. Several could be fixed upstream, but adopting it means depending on a
128 k-line general engine that is six months old, for 9 catalog statements.

### Minimal reader: the prototype

[pure-rust-sqlite/mini-probe/](pure-rust-sqlite/mini-probe/) has no dependencies, uses no
unsafe, and is not an SQL engine. It answers the 9 statement shapes above:

| File | Lines | What it is |
| --- | ---: | --- |
| `file.rs` | 248 | Header (page size, reserved bytes, UTF-8/16 encoding), table B-tree walk from page 1, overflow chains, record decoding, committed WAL frames (salt and checksum chain, up to the last commit frame). A 0-byte file is an empty database |
| `tok.rs` | 237 | Port of `sqlite3GetToken` plus SQLite 3.54.1's 147 keywords and the parser's fallback-to-ID set |
| `schema.rs` | 762 | Port of `sqlite3AddColumn` (type normalisation), the DEFAULT span rules, `sqlite3AddPrimaryKey`, `sqlite3CreateIndex` (autoindex names, absorption, REPLACE ordering), `sqlite3CreateForeignKey`, `convertToWithoutRowidTable`, the STRICT rules of `sqlite3EndTable`, `CREATE INDEX` during schema load, and the vtab declarations of fts3/fts4, fts5, fts5vocab and rtree/rtree_i32 (strings taken from their C sources) with `vtabCallConstructor`'s HIDDEN handling |
| `view.rs` | 794 | SELECT parser and the parts of SQLite's resolver that decide view columns: `*`/`t.*` expansion, USING/NATURAL, CTEs, subqueries, `lookupName`, `sqlite3ColumnsFromExprList` names (span text, `:N` de-duplication, `columnN` for true/false), `sqlite3SubqueryColumnTypes` / `columnType` / `sqlite3ExprAffinity` / `sqlite3ExprDataType`, the arity rules of the function registry (the build's `pragma_function_list`, `functions.tsv.txt`), the errors listed in §1, and right-to-left resolution of compounds |
| `main.rs` | 271 | The 9 statements as functions of that schema; pragma.c row layouts |

- Results: all 4 fixture mismatches are the backtick-name statements, which the port already
  answers `Unsupported` (Go splices the name into SQL and go-sqlite3 runs whatever results).
  Every statement other than `table_xinfo` on a view was identical in **all three corpora and
  in every run**: 56,042 of 56,046, the 4 being the backtick statements, across 1,040
  databases. That covers tables, virtual tables, indexes, foreign keys, triggers,
  `sqlite_master` and the parent-key query, on UTF-16 databases, 512-byte pages with interior
  and overflow pages, and auto_vacuum.
- A WAL check: python's C SQLite left table `b` and index `b_a` only in uncheckpointed WAL frames
  plus an uncommitted transaction. The reader saw exactly the committed objects, as C SQLite did.
- The remaining differences are all in **views**. Held-out 1's first run had 71 view statements
  wrong. The fix round covered DQS string literals as column names, the `-3`/`-4` arity codes,
  `TRUE`/`FALSE`, compound column counts, view column lists of the wrong length, aggregates in
  GROUP BY, and right-to-left error order. After it, held-out 2 has 5 left: two
  `misuse of aggregate function` errors not raised, and three types through unary `+` and a
  NATURAL join (`BLOB` vs `REAL`, `VARCHAR(20)` vs `BLOB`).

## 5. Effort and risk of a production minimal reader

- **Size**: the prototype is about 2,300 lines. A production version is estimated at 4–6 k lines
  plus tests:
  - error handling instead of indexing panics on corrupt files, and page-cycle guards;
  - hot-journal detection (SQLite opening READWRITE would roll a hot journal back; the reader
    must do that or answer `Unsupported`);
  - reading without SQLite's file locks, which risks reading a writer's half-written state;
    options are taking a POSIX shared lock in pure Rust (`rustix`) or retrying on a
    changed-counter mismatch;
  - `malformed database schema` errors;
  - the view long tail: aggregate and window misuse checks, RIGHT/FULL join coalescing, JSON
    `->`/`->>`, table-valued functions in views (`json_each`, `pragma_*`), `no such collation
    sequence`, `IN table`, correlated subqueries.
- **Time**: about 2–4 weeks, most of it in the view resolver and hardening. Tables, indexes and
  FKs are already exact.
- **Testing**: keep the differential harness. Either record the reference answers once and
  check them into the repository (the reader's tests then run with no C), or keep C SQLite as a
  test-only oracle (dev-dependency, never shipped; the ADR-012 precedent for C Graphviz), which
  needs the user's approval.
- **Port changes**:
  - `Sqlite::new(rusqlite::Connection)`, the `rusqlite` re-export, `linked_sqlite` and
    `compat.rs` (build-option check) go away; `Sqlite::open` takes a path;
  - `goscan` keeps its conversion rules (the reader yields typed Int/Text/Null exactly like
    SQLite);
  - the open behaviour must be reproduced: create a missing file as 0 bytes as SQLite does, or
    answer `Unsupported`;
  - `.cargo/config.toml` / ADR-010 become unnecessary.
- **Risks**:
  - Arbitrary views are the open-ended part; a residual of about 0.1 % of view statements on
    random views has to be driven down, or answered `Unsupported` when the resolver meets a
    construct it does not model.
  - Semantics are frozen at 3.54.1, which is exactly the Go build's (go-sqlite3 v1.14.53). A Go
    tbls upgrade that bumps SQLite means porting the diff, as for any other unit.
  - The module set equals the Go build's (fts3/4/5, rtree; `dbstat` and others give
    `no such module`), which is easier to match than a general engine.

## 6. Output differences per option

| Option | `database_version` | Other output differences |
| --- | --- | --- |
| Keep rusqlite (exception) | `3.54.1` | none (status quo) |
| Minimal reader | `3.54.1` if it reports the SQLite version it reproduces (prototype). Alternative: the "SQLite version that last wrote the file" from header offset 96, e.g. `3.45.1` for `testdata/testdb.sqlite3`, which would change the 8 app-cases recording `3.54.1` and the field's meaning | none on the fixtures and held-out corpora for tables, indexes, FKs, triggers and definitions; views: the residual edge cases above until fixed (or `Unsupported`); backtick names stay `Unsupported` |
| graphitesql 0.1.8 | `3.55.0` | `testdb`-style databases with fts3/fts4 fail; PK nullability, PK/UNIQUE constraint names and columns, FK column case, and view types change; Go's view errors disappear; empty files fail |
| turso_core 0.8.4 / 0.9-pre | `3.50.4` | Many databases fail to open; with fts tables the schema is silently empty (0.8.4) or open fails (0.9); defaults, case and view columns change |

## 7. Recommendation

1. **Do not adopt Turso, oxisqlite or graphitesql** as the SQLite backend now. Turso and
   oxisqlite cannot answer the pragmas. graphitesql is pure and close, but it changes data and
   fails on common databases (fts3/fts4, and FTS shadow tables in general). Its issues are
   worth reporting upstream; re-run this harness on later releases.
2. **Build the minimal reader** (file format + Rust port of the SQLite catalog logic, about
   4–6 k lines, 2–4 weeks) as `drivers-sqlite-rs`'s backend. It is pure Rust with no
   dependencies and already identical on everything outside views across 1,040 databases.
   Gate it on `tests/analyze.rs` passing byte for byte (all 196 goldens and the `sequences.json`
   runs), plus the held-out harness. Report `database_version` as `3.54.1`: the output stays
   identical and no re-recording is needed.
3. **Until then**, keep rusqlite (bundled C SQLite 3.54.1) as a *temporary* approved exception,
   or keep falling back to Go for SQLite. After the switch, C SQLite should remain only as a
   test oracle for re-recording reference answers, if the user approves that; otherwise the
   recorded answers are enough.

## 8. Rerun

Everything is in [pure-rust-sqlite/](pure-rust-sqlite/), with `.txt` appended to every file name.
In an empty scratch directory `$S`, with `$R=rust/research/pure-rust-sqlite`:

1. Recreate the crates by dropping the `.txt` suffix:
   - `refdump/` from `Cargo.toml.txt`, `src/main.rs` and `.cargo/config.toml` (from
     `cargo-config.toml.txt`);
   - `mini-probe/` from `Cargo.toml.txt` and `src/{main,file,tok,schema,view}.rs`;
   - `turso-probe/`, `turso09-probe/`, `graphite-probe/`, `oxisqlite-probe/` from `Cargo.toml` and
     `src/main.rs`;
   - `compare/*.py`, `heldout/heldout.py`, `purity/check.py`.
2. Run:

```sh
for c in refdump mini-probe turso-probe turso09-probe graphite-probe oxisqlite-probe; do
  (cd $c && CC=/bin/false CXX=/bin/false cargo build --release); done   # refdump needs a C compiler: build it without CC=
F=/path/to/tbls/rust/drivers-sqlite-rs/tests/fixtures
./refdump/target/release/refdump $F/sql /path/to/tbls/testdata/testdb.sqlite3 out          # reference + out/functions.tsv
python3 heldout/heldout.py $F/generator/synth.py.txt heldout/sql 150 20261211 4242
python3 heldout/heldout.py $F/generator/synth.py.txt heldout/sql2 200 20261212 777
./refdump/target/release/refdump heldout/sql  .../testdb.sqlite3 out-heldout
./refdump/target/release/refdump heldout/sql2 .../testdb.sqlite3 out-heldout2
for o in out out-heldout out-heldout2; do
  ./mini-probe/target/release/mini-probe $o/reference.jsonl $o/dbs out/functions.tsv $o/mini.jsonl
  for c in graphite turso; do ./$c-probe/target/release/$c-probe $o/reference.jsonl $o/dbs $o/work-$c $o/$c.jsonl; done
done
./turso09-probe/target/release/turso09-probe out/reference.jsonl out/dbs out/work-turso09 out/turso09.jsonl
./oxisqlite-probe/target/release/oxisqlite-probe out/reference.jsonl out/dbs out/work-oxi out/oxisqlite.jsonl
python3 compare/summary.py out out-heldout out-heldout2
python3 compare/compare.py out/reference.jsonl out/graphite.jsonl [--driver] --examples 5
python3 compare/classes.py out-heldout2 graphite
python3 purity/check.py turso-probe
```

`mini-probe q <db> out/functions.tsv '<statement>'...` answers single statements. The
candidates always work on copies of the databases, because the driver opens READWRITE.

## 9. Results: the production reader (`rust/crates/sqlite-catalog`, 2026-12-10)

Recommendation 2 is done. `drivers-sqlite-rs` now reads SQLite through
`rust/crates/sqlite-catalog` and no longer depends on `rusqlite` / `libsqlite3-sys`.
`cargo tree -e normal,build` of `drivers-sqlite-rs` lists only `regex` (with `aho-corasick`,
`memchr`, `regex-automata`, `regex-syntax`), `schema-rs` and `sqlite-catalog`: no `*-sys`
crate, no `cc`/`bindgen` build script, no `links`. `sqlite-catalog` has no dependencies
(`serde_json` is a dev-dependency of its tests), uses `#![forbid(unsafe_code)]`, and denies
`unwrap`/`expect`/`panic`/indexing in the library (clippy).

### Design

| File | Lines | What it is |
| --- | ---: | --- |
| `file.rs` | 728 | Pager: header checks (`lockBtree`), page sizes 512..65536, reserved bytes, UTF-8/16le/16be text, overflow chains, table/index B-tree walks with SQLite's corruption checks (cell bounds, empty interior children, depth, cycles), records (`OP_Column` size checks), WAL recovery (`walIndexRecover`), journal check, change fingerprint |
| `token.rs` | 924 | `sqlite3GetToken`, the 147 keywords, the fallback-to-ID set, `sqlite3Dequote` |
| `parser.rs` | 2261 | The `parse.y` subset of CREATE TABLE/INDEX/VIEW/TRIGGER/VIRTUAL TABLE and all of SELECT and expressions, including the parser's rewrites (`IN ()`, `IN (x)`, `AND` folding, LIKE/GLOB/`->` as functions) |
| `schema.rs` | 1161 | build.c (`sqlite3AddColumn` ... `sqlite3EndTable`, `sqlite3CreateIndex`, `sqlite3CreateForeignKey`, WITHOUT ROWID, STRICT) and `sqlite3InitCallback`'s schema checks (`malformed database schema`) |
| `vtab.rs` | 851 | xConnect of fts3/fts4/fts4aux, fts5 (reads `%_config`), fts5vocab, rtree/rtree_i32 (checks the node table), fts3tokenize; their declared schemas; `no such module: X` |
| `resolve.rs` | 2901 | View columns: `selectExpander`, `sqlite3ProcessJoin` (NATURAL/USING/ON, RIGHT/FULL with coalesce), CTEs incl. recursive, `resolveSelectStep`/`resolveExprStep`/`lookupName`, aggregates/windows, `sqlite3SelectCheckOnClauses`, `sqlite3ColumnsFromExprList`, `sqlite3SubqueryColumnTypes`; SQLite's walk order and error bookkeeping so that the reported error is SQLite's |
| `functions.rs` | 261 | The Go build's `pragma_function_list` (154 entries) and `sqlite3FindFunction`'s matching |
| `ast.rs`, `lib.rs` | 889 | AST; the `Database` API and the pragma row layouts of pragma.c |

Total 9,976 lines of library code, plus 578 lines of tests (`tests/reference.rs`,
`tests/fuzz.rs`) and 14 unit tests.

API: `Database::open(path)` / `Database::from_bytes(db, wal)`, then `sqlite_version()`
(`"3.54.1"`), `master_tables()`, `table_xinfo(t)`, `table_info(t)`, `foreign_key_list(t)`,
`index_list(t)`, `index_info(i)`, `index_sql(t, i)`, `triggers(t)`, `pk_columns(t)`,
`schema_rows()`, and `query(sql, params)` for the driver's exact statement texts. Results are
`Rows { columns, rows: Vec<Vec<Value>> }`; errors are `Error::Sqlite(msg)` (SQLite's message)
or `Error::Unsupported(reason)` (fall back to Go).

Decisions:

- **Version**: `sqlite_version()` is `3.54.1`, the SQLite of go-sqlite3 v1.14.53 whose answers
  are reproduced, so `driver.database_version` and the app-cases are unchanged.
- **WAL**: a `-wal` file is read with SQLite's recovery rules (committed frames up to the last
  valid commit frame); uncommitted frames are ignored. **Rollback journal**: a `-journal`
  whose first byte is not 0 (hot, or a writer in progress) answers `Unsupported`, because
  SQLite would roll it back first. No locks are taken: the header change counter and the WAL
  size are read again after loading; on a change the load is retried (3 times), then
  `Unsupported`.
- **Open**: `Sqlite::open` creates a missing file empty (0 bytes, mode 0644), as
  `sqlite3_open_v2(READWRITE|CREATE)` does; a 0-byte file is an empty database. `:memory:` and
  `""` are empty. Directories, `file:` URIs and DSN parameters are `Unsupported`.
- **Corrupt or unexpected files** answer `Unsupported` (never a panic, never a different
  answer); `malformed database schema` follows SQLite where the corpora show its message.

### Corpora and results

All databases were written and all reference answers recorded by go-sqlite3 v1.14.53 (the
Go generator in `tests/fixtures/generator/`); the committed corpora are 28 MB of files
(2.4 MB compressed). "Unsupported" counts statements answered `Unsupported`; a mismatch is
any other answer that differs from SQLite's rows or error text.

| Corpus | Databases | Statements | Identical | Unsupported | Mismatches |
| --- | ---: | ---: | ---: | ---: | ---: |
| drivers (196 fixture scripts + `testdb.sqlite3`) | 197 | 23,133 | 23,128 | 5 (backtick names) | 0 |
| formats (page sizes, encodings, WAL, journals, ...) | 29 | 12,156 | 11,863 | 293 (all of `hot_journal.db`) | 0 |
| held-out 1 (evaluation generator, seeds 20261211/4242) | 372 | 32,587 | 32,587 | 0 | 0 |
| held-out 2 (seeds 20261212/777) | 384 | 22,000 | 22,000 | 0 | 0 |
| mutated (corrupted databases) | 400 | 7,363 | 6,079 | 1,284 | 0 |
| views3 (adversarial views, seed 31337) | 400 | 20,003 | 19,908 | 95 (`pragma_table_info` in FROM) | 0 |
| views4 (held out, not committed, seed 4747) | 1,000 | 49,356 | 49,148 | 208 (205 `pragma_*` in FROM, 3 with more than five result columns of one name) | 0 |

- views4 was generated once the resolver passed views3. Its first run had 6 mismatches in
  2 views, both about which error SQLite reports after an earlier one: `resolveExprStep`
  aborts on the `TK_LIMIT` node before resolving a LIMIT once an error is recorded, and
  `resolveFromTermToCte` matches no CTE after an error. Both were ported; RIGHT and FULL JOIN
  (previously `Unsupported`, 573 views3 statements) were ported afterwards from
  `sqlite3ProcessJoin` / `lookupName` / `selectExpander` and checked on views3, views4 and 27
  hand-written joins.
- `tests/fuzz.rs` mutates the fixtures (header fields, cell pointers, varints, page copies,
  truncation, SQL text, WAL frames): 300,000 images per long run (seed 246813579, 86,406 of
  them loadable) with no panic; the default `cargo test` runs 4,000.
- `rust/drivers-sqlite-rs`: `tests/analyze.rs` passes byte for byte (196 scripts, 222 checks,
  0 mismatches; 5 sequences, 22 checks, 0 mismatches), analyzing the committed go-sqlite3
  databases. Its only `Unsupported` cases are the pre-existing `backtick_index` and
  `backtick_table`; no view case became `Unsupported`.

`Unsupported` remains for: views using eponymous `pragma_*` table-valued functions, parenthesized
joins kept as nested FROM terms, multi-row `VALUES`, row-value `IN` lists, compound ORDER BY
terms that are expressions, more than five result columns with one name (SQLite adds a random
suffix), very deep nesting; table/index names with a backtick (driver); corrupt files, hot
journals, text invalid in the database encoding.

### Closing the remaining `Unsupported` paths (2026-12-10, second pass)

| Path | Now |
| --- | --- |
| `pragma_*` in FROM | Ported: the 58 pragmas with result columns, their columns from `pragCName` plus hidden `arg` / `schema` (`pragmaVtabConnect`), checked against `PRAGMA table_xinfo(pragma_<name>)` for all 65 names of `pragma_pragma_list`; `json*_each/tree`, `fts3tokenize`, `fts4aux` (xConnect error) as eponymous tables too |
| Parenthesized joins (SF_NestedFrom) | Ported (`selectExpander`'s nested `*` expansion, `sqlite3MatchEName`, USING terms, ENAME_ROWID, `(join-N)` names) |
| Multi-row VALUES, row-value IN | Ported as the parser builds them while a schema loads (UNION ALL chains of SF_Values SELECTs; `IN(...) element has N terms - expected M`) |
| Compound ORDER BY expressions | Ported (`resolveOrderByTermToExprList` without sub-selects, `sqlite3ExprCompare`) |
| More than five columns of one name | SQLite's suffix is `sqlite3_randomness` (ChaCha20 seeded once per process from `/dev/urandom`): three runs of the same probe gave `a:1201448407`, `a:714301139`, `a:456915085`. Each draw is modelled by a number SQLite cannot print, so names still collide, strip and propagate exactly; a view whose own columns carry one is `Unsupported`, or, with `Database::set_deterministic_suffixes` (proposed in DECISIONS.md, off by default), gets the counter (`a:5`, `a:6`, ...) |
| Deep nesting | The 60/200/400 recursion caps are gone: parsing and resolution run on a 512 MiB-stack thread; `VIEWs and/or subqueries nested too deep` (`nNestSel`) is ported and agrees with SQLite at the 999/1000 boundary (probe of a 1100-view chain). Not modelled: the parser-stack limit (`Recursion limit`, 2500 LALR entries) and `Expression tree is too large` (height 1000), which only a schema SQLite refused to create (written with `writable_schema`) can reach |
| Hot rollback journals | Played back in memory (`hasHotJournal`, `readSuperJournal`, `readJournalHdr`, `pager_playback_one_page`, `pager_truncate`); nothing is written |
| Backtick / NUL names | `gostmt.rs`: the text cut at the NUL, one statement at a time as go-sqlite3 runs it, the PRAGMA grammar and its syntax errors; another statement kind is `Unsupported` |
| Corrupt files | `lockBtree` order and messages, `unsupported file format`, the init scan (`scan.rs`) with SQLite's cursor, cell, record and overflow checks, `sqlite3InitCallback` / `corruptSchema` / build.c messages (C-string argv) |
| Invalid text | Still `Unsupported`: SQLite and Go pass the bytes through (Go's JSON output turns each invalid byte into U+FFFD, Markdown writes it raw); reproducing it needs byte strings from this crate through `schema-rs` to every output |

| Corpus | Databases | Statements | Identical | Unsupported | Mismatches |
| --- | ---: | ---: | ---: | ---: | ---: |
| drivers | 197 | 23,133 | 23,133 | 0 | 0 |
| formats | 29 | 12,156 | 12,156 | 0 | 0 |
| held-out 1 / 2 | 372 / 384 | 32,587 / 22,000 | all | 0 | 0 |
| mutated | 400 | 7,363 | 7,216 | 147 (invalid text, 1 build error) | 0 |
| mutated2 (held out, seed 77001) | 1,500 | 28,810 | 28,080 | 730 (invalid text in 134 databases, 4 past-the-page cells, 2 CHECKs) | 0 |
| views3 | 400 | 20,003 | 20,003 | 0 | 0 |
| views4 (held out) | 1,000 | 49,356 | 49,356 | 0 | 0 |
| views5 | 500 | 28,505 | 28,493 | 12 (random suffix) | 0 |
| views6 (held out, seed 6666) | 1,000 | 51,622 | 51,613 | 9 (random suffix) | 0 |
| names | 23 | 1,048 | 1,033 | 15 (EXPLAIN, `journal_mode`, temp schema) | 0 |
| journals | 125 | 9,195 | 8,861 | 334 (invalid text in torn pages) | 0 |

`tests/fuzz.rs` also mutates hot journals; 60,000 mutated images (seed 97531) and 10,000
mutated journals ran without a panic.

### Build configuration

Nothing in the repository links `libsqlite3-sys` any more (`rust/app/Cargo.lock` and
`rust/cmd-rs/Cargo.lock` no longer list it), so the root `.cargo/config.toml`, whose only
content is `LIBSQLITE3_FLAGS`, can be removed and ADR-010 superseded; the crate-local
`rust/drivers-sqlite-rs/.cargo/config.toml` is already gone.

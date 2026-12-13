# FTS5 `%_config` as a view or virtual table (ADR-029 point 2)

Status (2026-12-13, P4R): implemented by a read-only statement evaluator in
`crates/sqlite-catalog/src/eval/` for every shape probed except the planner-dependent row
orders (section 4, awaiting the user's decision), which keep the fallback (the Go original)
until the lift. fts4aux and fts5vocab rows are decoded from the index since the P4R
verification (`eval/fts3aux.rs`, `eval/fts5vocab.rs`; fts5cfg `w11v_aux_*`, `w11v_vocab_*`,
46 Go-recorded databases, all identical).

## 1. What go-sqlite3 does

`PRAGMA table_xinfo` on an fts5 table connects it (`fts5InitVtab`, sqlite3-binding.c of
go-sqlite3 v1.14.53 / SQLite 3.54.1). After parsing the arguments, opening the index and
storage and declaring the table, it calls `sqlite3Fts5ConfigLoad`:

- it prepares `SELECT k, v FROM 'main'.'<table>_config'` and steps through every row;
- for each row, `sqlite3_column_text(p, 0)` is compared with `version` by `sqlite3_stricmp`
  (a C string: the key ends at its first NUL; INTEGER/REAL keys are their text; BLOB keys their
  bytes). The *last* such row sets `iVersion = sqlite3_value_int(v)`: `sqlite3VdbeIntValue`
  truncated to 32 bits (REAL through `sqlite3RealToI64`, TEXT/BLOB through `sqlite3Atoi64`,
  i.e. only the leading integer: `'4e1'` is 4, `'4.9'` is 4, `4294967300` is 4, `1e300` is -1).
  Other keys go to `sqlite3Fts5ConfigSetValue`, whose result is ignored;
- a statement that fails to prepare (no column `k`, an unknown function or table, a circular
  view, the fts5 table itself referenced while it is being connected) or fails while it runs
  (`integer overflow` from `abs()`/`sum()`, `datatype mismatch` for a LIMIT, malformed JSON,
  `ESCAPE expression must be a single character`, `ntile`/`nth_value` arguments, RAISE, MATCH
  outside FTS, `string or blob too big`, ...) fails the constructor without a message:
  `vtable constructor failed: <table>`;
- then `iVersion` must be 4 or 5, else `invalid fts5 file format (found N, expected 4 or 5) -
  run 'rebuild'`.

So the outcome depends only on whether the statement prepares and runs, and on the last
`version` row. Probed with `./tbls out -t json` on scratch databases (215 fixtures,
`rust/drivers-sqlite-rs/tests/fixtures/fts5cfg/`).

## 2. Which shapes reach it

Any statement a view can hold, and any virtual table with columns `k` and `v`:

- constant SELECTs and VALUES, compounds (UNION [ALL], INTERSECT, EXCEPT), ORDER BY, LIMIT /
  OFFSET (incl. non-integer values), DISTINCT, CASE/CAST/IN/BETWEEN/LIKE/GLOB, scalar, EXISTS
  and IN subqueries (correlated too), row values;
- SELECTs over real tables (rowid, INTEGER PRIMARY KEY, WITHOUT ROWID, STRICT, generated STORED
  columns, column affinities and collations), `sqlite_schema`, views over views, CTEs incl.
  recursive ones (also endless ones cut by an outer LIMIT), joins of every kind (inner, cross,
  NATURAL/USING, LEFT, RIGHT, FULL, parenthesized), GROUP BY / HAVING with bare columns,
  aggregates with FILTER/DISTINCT/ORDER BY, window functions with all frame kinds;
- virtual tables as `%_config` (fts3/fts4 incl. `content=`, `languageid=`, fts5, rtree with
  auxiliary columns or coordinates; fts5vocab and fts3tokenize fail to prepare) and views over
  fts3/fts4/fts5 tables;
- table-valued functions (`json_each`, `pragma_*`, `fts3tokenize(...)`) and every SQL function
  of the build.

## 3. What is implemented

`crates/sqlite-catalog/src/eval/` (pure Rust, no new dependency):

- the view is resolved by the existing resolver (`resolve::resolve_view`, the same code that
  computes view columns and reports SQLite's prepare errors), then evaluated over the existing
  b-tree reader;
- `value.rs`: SQLite's storage classes and conversions (`sqlite3AtoF`, `sqlite3Atoi64`,
  numeric/text affinity, `sqlite3VdbeMemCast`, `sqlite3MemCompare` with BINARY/NOCASE/RTRIM,
  comparison affinity, the VDBE arithmetic incl. overflow to REAL);
- `fp.rs`: SQLite's own `powerOfTen` / `sqlite3Fp2Convert10` / `sqlite3Fp10Convert2` (their
  96-bit approximations differ from correctly rounded conversions in the last digit, e.g.
  `9223372036854775807 * 123456789012` renders as `1.1386878955331607e+30`); `text::real_text`
  now uses them too;
- `func.rs`: the scalar functions of the build except those listed below (printf/format with
  all conversions and flags, `round`, `substr`, `instr`, `trim`, `quote`, `hex`, `unhex`,
  `char`, `unicode`, `replace`, `like`/`glob` (`patternCompare`), `concat[_ws]`, `iif`/`if`,
  `sign`, `zeroblob`, `randomblob`, ...) and the aggregates count/sum/total/avg/min/max/
  group_concat/string_agg (Kahan-Babuska-Neumaier sums, `integer overflow`);
- `mod.rs`: FROM/WHERE (nested loops, ON terms of outer joins, RIGHT/FULL unmatched rows),
  GROUP BY (sorter order, bare columns from the first row or the last min()/max() "magnet"),
  HAVING, window functions (ROWS/RANGE/GROUPS, offsets, EXCLUDE, all eleven built-ins and
  aggregates as windows), DISTINCT, compounds (ephemeral-index order), ORDER BY (stable, NULLS
  FIRST/LAST), LIMIT/OFFSET (`OP_MustBeInt`), recursive CTEs (queue, UNION de-duplication,
  LIMIT, a growing cap for an outer LIMIT), SQLite's evaluation order where it decides which
  error is raised (value-context AND/OR compute both operands unless one has a subquery or is
  constant; WHERE/CASE/FILTER short-circuit; BETWEEN), `SQLITE_OmitOrderBy` (a FROM subquery's
  ORDER BY is dropped when the outer query is a join or has its own ORDER BY);
- full scans of fts3/fts4 (`%_content` or `content=` table), fts5 (`%_content`) and
  single-node rtree tables (cells in order, auxiliary columns from `%_rowid`);
- planner-dependence: every row set carries whether its order is the one SQLite must produce
  (single table without indexes: rowid order; stable sorter; compounds sorted). For inner
  joins of such sources the evaluator enumerates every loop nesting (an automatic index keeps
  rowid order among equal keys); FTS5's answer is accepted when every possible order gives the
  same last `version` row. Operations that pick rows by order (LIMIT, scalar subqueries, bare
  columns, group_concat, window functions over ties) over rows of uncertain order make the
  answer `Unsupported`, never a guess.

Proof: `cargo test -p drivers-sqlite-rs --test fts5cfg`: 215 databases analyzed by Go's
`./tbls`, 207 identical (errors and JSON hashes), 8 `Unsupported` (listed in
`unsupported.txt`, section 4); `w11` `exp/f5cfgview` now identical; ~33,000 random expressions
(seeds of `rnd.py`, a grammar over literals of every class, operators, CAST, CASE, BETWEEN, IN
and 35 functions) compared with SQLite 3.53.1 through Python with 0 differences, except where
3.53 and 3.54 differ (`substr` without a length uses LARGEST_INT64 in 3.54; checked against Go);
the front door answers `f5cfgview` like Go; replay 545/545.

## 3a. P4R additions (2026-12-13)

Ported since: JSON (`eval/json.rs`: json.c over JSONB, JSON5 parser, canonical/pretty text,
paths with insert/replace/set/remove/array_insert edits, merge patch, `json_each`/`json_tree`,
`json_group_array`/`object`, the `JSON` subtype), date and time (`eval/date.rs`: date.c with
every modifier; `localtime`/`utc` through `eval/localtime.rs`, glibc's `localtime_r` rules:
`TZ`, `/etc/localtime`, TZif v1-v4 with the POSIX footer), `pragma_*` table-valued functions
(the pragma answers incl. `foreign_key_check`, `table_list` and `module_list` in SQLite's hash
order, `index_xinfo` of WITHOUT ROWID tables, the temp schema), UTF-16 databases (TEXT bytes,
BINARY comparison, casts in the database encoding), deep rtree scans (`rtreeStepToLeaf`'s
priority queue) and `rtreecheck`/`rtreenode`/`rtreedepth`, fts4/fts5 `content=` (through the
statement SQLite runs) and contentless tables, fts4 `languageid`, VIRTUAL generated columns,
ALTER TABLE ADD COLUMN defaults, recursive CTEs with ORDER BY, row-value BETWEEN, RIGHT JOIN of
a table-valued function, the LIMIT-subquery flattening, `printf` `%r`/`%#Q`/`%j`/`%J`/`%T`/`%S`,
`unistr`, `unistr_quote`, `sqlite_compileoption_*`, go-sqlite3's `auth_*` callbacks,
`fts3_tokenizer`, `subtype`. Proof: `tests/fts5cfg.rs` 268 Go-recorded databases (53 new
`p4r_*`), 266 identical, 2 listed; differential corpora against go-sqlite3 v1.14.53 (SQLite
3.54.1): ~10,600 JSON, 3,316 date/time (also under five `TZ` settings), 62 pragma, 54 UTF-16
(le and be), rtree/fts/generated/flattening sets, 0 unexplained differences. Known residue
(not failures): a lone surrogate kept raw in UTF-16 text, `module_list`/`table_list` details
that depend on what the connection used before, subtypes through materialized subqueries,
`integrity_check` answers `ok`, Windows `localtime` without `TZ` reads UTC.

## 3b. S3 additions (2026-12-13)

Closed since: planner-dependent `version` row orders (ADR-031 point 3: plain scan order, the
one deviation `pl_index`); subtypes across subqueries (`eval/flatten.rs` simulates
`flattenSubquery` and the `sqlite3Select` loop around it: a `json_each` value keeps its
subtype through flattened subqueries and views as a bare column, scalar subqueries keep it
unless their expression can produce one, sorters, co-routines and materialized subqueries clear
it; `nullif`, scalar and aggregate `min`/`max` and `CAST AS TEXT` pass it on, window results
do not); `UNION ... LIMIT 1` and scalar `UNION` subqueries (`unionWithLimitOne`); `sub-select
returns N columns - expected 1` at prepare time; `PRAGMA integrity_check` / `quick_check`
(`integrity.rs`: `sqlite3BtreeIntegrityCheck`, entry counts, NOT NULL / STRICT / affinity
checks with the VDBE's row-header cache, CHECK constraints unless read-only, index lookups
through an emulated index cursor, UNIQUE, WITHOUT ROWID key order, rtree `xIntegrity`, the
recursion of a constructor checking its own table); Windows `localtime` (C runtime rules,
`gosys::wintz`); a column `PRIMARY KEY DESC` of a WITHOUT ROWID table keeps DESC in its index
(`index_xinfo`, integrity checks). Residue: integrity checks of tables whose b-tree pages are
damaged so that SQLite reads garbage cells (Rust reports `database disk image is malformed`
for the statement), fts3/fts4/fts5 `xIntegrity` (a consistent full-text index reports nothing,
as in SQLite; a damaged one is not detected), a lone surrogate in UTF-16 text,
`module_list`/`table_list` details that depend on the connection's history.

## 4. What still needs SQLite's machinery, and alternatives

| Residue | Why | Alternatives (effort) |
|---|---|---|
| Rows whose order the query planner chooses when `version` rows disagree: a table with an index (index or covering-index scan), a join whose loop orders give different last rows, MIN/MAX and other optimizations; fixtures `pl_index`, `s_join_filter_perm` | the order is decided by where.c's cost model (row estimates, `sqlite_stat1`, index shapes); reproducing it means porting the query planner (~25k lines of where*.c/select.c, with ANALYZE statistics) | (a) keep the Go fallback until the lift; (b) port the planner's choice for single-table scans with indexes (the common case: index on the WHERE/ORDER BY column, covering index for `SELECT k, v`), ~3-5 days, still not the whole planner; (c) after the lift, answer with a deterministic Rust order (e.g. rowid order) as an approved deviation; (d) full planner port, several weeks |
| Query rewrites that change results: `sqlite3FlattenSubquery` moves a subquery's LIMIT after the outer ORDER BY (`SELECT * FROM (... LIMIT 2) ORDER BY v` keeps the top two by `v`); fixture `s_limit_subq` | the result depends on the flattener's ~25 restrictions | model the flattener's restrictions for LIMIT subqueries, ~1-2 days |
| UTF-16 databases (fixture `u16_view`) | SQLite compares BINARY text as UTF-16 bytes and `hex()`/`CAST(t AS BLOB)` see UTF-16; the evaluator works in UTF-8 | encode per database, ~1 day |
| JSON functions and `json_each`/`json_tree` (fixtures `c_jsonerr`, `vw_json_each`) | not ported yet (SQLite's JSON5 parser, JSONB, canonical output) | port json.c, ~3-4 days |
| Date and time functions (fixture `s_date`) | not ported yet; `localtime` needs the zone database | port date.c, ~1-2 days (drivers-sqlite-rs already reads Go's zone files) |
| `pragma_*` table-valued functions (fixture `vw_pragma`), `fts3tokenize`, fts4aux/fts5vocab rows | ported (P4R; fts4aux/fts5vocab in the P4R verification) | reuse the crate's PRAGMA answers, ~1 day; tokenizers ~1 day |
| fts5 `content=`/contentless and fts4 contentless tables read by the view, rtree deeper than one node, VIRTUAL generated columns and ALTER TABLE ADD COLUMN defaults in tables the view reads, `sqlite_compileoption_*`, rtree/auth functions | not ported yet | ~1-2 days together |

All of these answer `Unsupported` (the Go original runs them until the lift); none becomes an
error. Only the first two need SQLite's query optimizer; the rest are ordinary porting work.

Recommendation: keep the fallback for the residue for now; before the lift, port the
remaining functions (JSON, date/time, pragma TVFs, UTF-16), model the LIMIT-subquery
flattening, and either port the single-table index choice (b) or approve a deterministic
order (c) for planner-dependent `version` rows. A full SQL planner port is not recommended:
it only matters for databases whose fts5 config view yields several `version` rows with
different values in a planner-chosen order.

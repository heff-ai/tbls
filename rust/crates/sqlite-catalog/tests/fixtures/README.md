# Fixtures

Every database here was written by the real SQLite of tbls' Go build (mattn/go-sqlite3
v1.14.53 = SQLite 3.54.1, tags `sqlite_fts5 sqlite_json1`), and every reference answer was
recorded through go-sqlite3. No C is built on the Rust side: `tests/reference.rs` only reads
these files.

| corpus | databases | statements | what |
| --- | --- | --- | --- |
| `drivers/` | 197 | 23133 | the 196 scripts of `rust/drivers-sqlite-rs/tests/fixtures/sql` (`<case>.db`, which that crate's `tests/analyze.rs` analyzes) and `testdb.sqlite3` (a snapshot of `testdata/testdb.sqlite3`) |
| `heldout1/` | 372 | 32587 | held-out corpus 1 (`heldout.py`, the research evaluation generator: N=150, seeds 20261211 / 4242, with the `hdb_` table and format edge cases) |
| `heldout2/` | 384 | 22000 | held-out corpus 2 (N=200, seeds 20261212 / 777, without `hdb_`) |
| `formats/` | 29 | 12156 | page sizes 512..65536, UTF-8/16le/16be, auto-vacuum full/incremental, reserved bytes, 300 tables, rowid reuse, ALTER TABLE, `sqlite_stat1`/`sqlite_sequence`, VACUUM, long SQL on overflow pages, a header-only file, WAL files (committed, uncommitted, restarted, checkpointed, 0-byte main file), a hot and a cold rollback journal |
| `mutated/` | 400 | 7363 | small databases with corrupted bytes, headers, cells, record headers and schema SQL; SQLite's answer (often `database disk image is malformed`) is recorded |
| `views3/` | 400 | 20003 | adversarial random views (`views3.py`, seed 31337) for view-column resolution |
| `views5/` | 500 | 28505 | `views5.py` (seed 5555): the views3 grammar plus eponymous table-valued functions (`pragma_*`, `json*_each/tree`, `fts3tokenize`, `fts4aux`), parenthesized joins kept as nested FROM terms, multi-row VALUES, row-value IN lists, compound ORDER BY expressions, more than five result columns of one name, deep nesting (expressions 1000 deep, 250 nested subqueries, chains of 200 views, 1500 parentheses) |
| `names/` | 23 | 1048 | `names.py`: table, index and view names with a backtick or a NUL (written with `writable_schema`), which the driver splices into ``PRAGMA ...(`name`)``: syntax errors, illegal tokens, comments, several statements, other pragmas |
| `suffix/` | 1 | 89 | 13 views with more than five result columns of one name (ADR-017): user columns `a:5`/`a:6` before and after the draws, `'a:5'`, mixed case, `x:1` repeated, propagation through `*`, joins, subqueries, a reference to a counter name; built with `gen build`, answered with `gen dump`; `wide.db` (written by C SQLite with Python's `sqlite3`): 2,000 same-named columns, `a`/`A` alternating, `Ä`/`ä` (ASCII-only folding), for `deterministic_suffix_wide` |
| `journals/` | 125 | 9195 | hot rollback journals (`corpus_journals`): three real ones (the database grew, shrank, was altered) and variants (truncated, bad checksums and headers, nRec 0 / 1 / 0xffffffff, page size 0, other sector sizes, database size 0 / 2 / 400, a super-journal that does not exist, zeroed journals, random bytes) |

`functions.tsv`: `pragma_function_list` of the Go build (`gen funcs`), from which the
`FUNCTIONS` table of `src/functions.rs` is generated (`genfuncs.py.txt`).

Three corpora are held out and not committed: `views4` (1000 databases, 49356 statements,
seed 4747), `views6` (the views5 grammar, 1000 databases, 51622 statements, seed 6666) and
`mutated2` (1500 corrupted databases, 28810 statements, seed 77001). Generate them with
`corpora.py ... views4 views6 mutated2` into `$SQLITE_CATALOG_EXTRA_FIXTURES` and run
`SQLITE_CATALOG_EXTRA_FIXTURES=... cargo test --release --test reference -- --ignored`.

## Reference format

`<corpus>.jsonl` has one line per database:
`{"db": name, "cols": {kind: column names}, "q": [entry...]}`, each entry
`{"k": kind, "a": arguments, "r": rows, "e": error text or null}` plus `"d": 0` for probes
the driver does not send, `"at": "next"` when the error came from `rows.Err()` (after the
first row) rather than from `Query`, and `"c"` (the columns) when a statement answered with
other columns than its kind's usual ones (a name spliced into a PRAGMA can make it another
statement). Kinds: `v` `sqlite_version()`, `m` the `sqlite_master`
table/view query, `x` `PRAGMA table_xinfo`, `p` `pragma_table_info(?) WHERE pk > 0`, `f`
`PRAGMA foreign_key_list`, `l` `PRAGMA index_list`, `i` `PRAGMA index_info`, `s` the index
SQL query, `t` the trigger query (see `kindSQL` in `main.go.txt`). Databases with `-wal` or
`-journal` files are dumped from a copy, since go-sqlite3 checkpoints or rolls them back.

## Regenerating

The generator sources are in `generator/` as `.txt` files so that neither the tbls Go module
nor cargo sees them. Copy them to a scratch directory outside the repository:

    main.go  go.mod  go.sum              (from main.go.txt, go.mod.txt, go.sum.txt)
    corpora.py  heldout.py  views3.py  views5.py  names.py  genfuncs.py

then

    GOFLAGS=-mod=mod go build -tags "sqlite_fts5 sqlite_json1" -o gen .
    python3 corpora.py ./gen /path/to/tbls [drivers heldout1 heldout2 formats mutated views3 views5 names journals]

`corpora.py` rewrites `tests/fixtures/<corpus>/` and `<corpus>.jsonl` (work files go to
`work/` next to it). Databases use 512-byte pages unless a script sets its own: the page size
changes no catalog answer and keeps the files small. Regenerating reproduces every `.jsonl`
byte for byte except `drivers.jsonl`'s `testdb` line (`testdata/testdb.sqlite3` is rebuilt
by the repository's session hook, which changes its `sqlite_master` order); `.db` files
differ only where a script stores `datetime('now')`, and `-wal` / `-journal` files in their
random salts and nonces. After regenerating `drivers`, run `rust/drivers-sqlite-rs`'s tests:
they analyze these databases.

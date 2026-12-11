# drivers-sqlite-rs

Rust port of tbls `drivers/sqlite` (`sqlite.go`): reads a SQLite database's schema into a
`schema_rs::Schema` exactly as the Go driver does (tables, views and their referenced tables
through `ddl_rs::port::parse_referenced_tables`, columns, defaults, indexes, UNIQUE / PRIMARY
KEY / FOREIGN KEY / CHECK constraints, triggers, relations, FTS virtual tables and their
hidden shadow tables, `driver.name` / `driver.database_version`).

```rust
use drivers_sqlite_rs::Sqlite;
let driver = Sqlite::open("/path/to/testdb.sqlite3")?; // sql.Open + Ping (go-sqlite3)
let mut s = schema_rs::Schema::new();
s.name = "testdb.sqlite3".to_string();                  // datasource sets the name
driver.analyze(&mut s)?;
```

## Public API

- `Sqlite::open(dsn)`: what `sql.Open("sqlite3", dsn)` + `db.Ping()` do with go-sqlite3
  v1.14.53 and SQLite 3.54.1's unix VFS (`src/open.rs`):
  - go-sqlite3's DSN parameters after the first `?` (when it is not the first byte): every
    parameter it parses is validated with its exact error text (`Invalid _loc: x: unknown
    time zone x` through Go's `time.LoadLocation` with the embedded tzdata, `Invalid
    _foreign_keys: ...`, `strconv.ParseInt: parsing "x": invalid syntax`, ...; Go's
    `ParseUint` reports an overflow before a later non-digit, `99999999999999999999x` is
    `value out of range`; values quoted with Go's `strconv.Quote` tables), aliases
    (`_fk`, `_timeout`, `_journal`, `_vacuum`, ...) and their precedence, Go's case folding,
    `url.ParseQuery` errors (`invalid semicolon separator in query`, `invalid URL escape
    "%zz"`), the `_auth*` checks. Parameters that only configure the connection (`_loc`,
    `_fk`, `_busy_timeout`, `_mutex`, `_txlock`, `_sync`, `_cache_size`, `_cslike`,
    `_defer_fk`, `_rt`, `_query_only`, `_secure_delete`, `_ignore_check_constraints`,
    `_writable_schema`, `_stmt_cache_size`, `_auth*`, `vfs`) are answered.
  - `file:` URIs (`sqlite3ParseUri`): authority (`invalid uri authority: host`), `%HH`
    decoding (`%00`, empty names, `#`), `mode=ro|rw|rwc|memory`, `cache=shared|private`,
    `vfs=` (`unix`, `unix-none`, `unix-excl`, `memdb`; `no such vfs: x`), `immutable=1`
    (the file alone: no `-wal`, no `-journal`, no create), `nolock=1`, `psow`. URI booleans
    are SQLite 3.54.1's `sqlite3GetBoolean`: a value starting with a digit is
    `sqlite3Atoi(z) != 0` (decimal or `0x` hexadecimal, so `256` and `0x100` are true,
    `4294967296` and `0x80000000` false), else `on`/`yes`/`true`. A later `mode=` may not
    widen an earlier one (`mode=ro&mode=rw`: `access mode not allowed: rw`). `vfs=` given
    as a go-sqlite3 parameter is cut at its first NUL (`C.CString`).
  - The path as `unixFullPathname` resolves it (symbolic links, `..`) and `unixOpen`'s
    read/write then read-only retry: `unable to open database file: <errno>` (no such file
    or directory, not a directory, is a directory, permission denied), `disk I/O error: is
    a directory` for a read-only open of a directory. A missing file is created (0 bytes,
    mode 0644 before the umask) when the mode allows it; it analyzes as an empty schema.
  - In-memory and temporary databases (`""`, `:memory:`, `file::memory:`, `mode=memory`,
    `vfs=memdb`) are empty.
  - A read-only connection (`mode=ro`, or a file the process may not write) with a hot
    journal fails with `attempt to write a readonly database`; a journal SQLite cannot
    open at all counts as hot (`hasHotJournal`: `SQLITE_CANTOPEN` is taken as hot), so an
    unreadable non-empty journal gives that error, or `unable to open database file:
    permission denied` on a read/write connection; a hot journal the process
    may only read fails with `unable to open database file: permission denied`.
  - Another process holding SQLite's locks (`F_GETLK` on the lock bytes and the `-shm`):
    `Unsupported` (Go waits for the busy timeout and then prints `database is locked`, or
    reads another state of the files).
- `Sqlite::analyze(&mut Schema)` (Go `Analyze`, with the process-wide shadow-table list),
  `Sqlite::analyze_with_shadow_tables(&mut Schema, &mut Vec<String>)` (same with an explicit
  list), `Sqlite::info()` (Go `Info`), `shadow_tables()` (snapshot of the process-wide list).
- `GO_SQLITE_VERSION` (`3.54.1`).
- Re-exports `schema_rs::{Error, Result}`. `Error::Go(msg)` displays exactly the Go
  `err.Error()`; `Error::Unsupported(reason)` means: fall back to the Go original.

Each `analyze`/`info` call reads the file afresh (one consistent snapshot per call, like
one go-sqlite3 connection). The files are never written: see "Files Go writes" below.

## SQLite

No C SQLite is linked. The database is read by `rust/crates/sqlite-catalog`, a pure-Rust,
read-only reader of the SQLite file format that answers exactly the statements this driver
sends (`sqlite_version()`, the `sqlite_master` queries, `PRAGMA table_xinfo` /
`foreign_key_list` / `index_list` / `index_info`, `pragma_table_info(?)`) the way SQLite
3.54.1 does with the Go build's compile options (go-sqlite3 v1.14.53, tags
`sqlite_fts5 sqlite_json1`): `driver.database_version` is `3.54.1`, a view using
`soundex()` fails with `no such function: soundex`, a `dbstat` table with
`no such module: dbstat`, and so on. Where that crate cannot be sure to answer like SQLite
it answers `Unsupported`, which this driver passes on. See
`rust/crates/sqlite-catalog/src/lib.rs` and `rust/research/pure-rust-sqlite.md`.

## Faithfulness notes (all kept from Go)

- Go's `shadowTables` is a package variable never reset: FTS shadow-table names found by one
  `Analyze` hide same-named tables in every later `Analyze` of the process (e.g. `tbls diff`
  of two SQLite DSNs). `analyze` keeps that with a process-wide list.
- `reFTS` (`(?i)USING\s+fts([345])`) is matched against any table or view SQL: a view whose
  text contains `USING fts5` becomes a `virtual table`, `fts5vocab` counts as FTS5, and Go's
  case folding makes `uſing ftſ5` match. Go's `\s` is ASCII (`[\t\n\f\r ]`); the regexes
  spell that out (Rust's `\s` is Unicode, and its ASCII form adds `\v`).
- FOREIGN KEY IDs are ordered as strings (`10` before `2`). A FK without parent columns is
  resolved to the parent's primary key (`pragma_table_info ... ORDER BY pk`); a count
  mismatch is an error. FK parent names are re-parsed from the def with `reFK`: a parent
  table with a space fails (`can not parse foreign key: ...`); `REFERENCES users(ID)` fails
  with `not found column 'ID' ...` (SQLite reports the name as written).
- CHECK constraints come from the token scan of `parseCheckConstraints`: only `CHECK` /
  `check` (not `Check`), also inside comments and string literals; columns are matched by
  substring counts.
- An index with no named column (expression index) has `"columns": null`.
- go-sqlite3 takes the first `sqlite3_step` inside `Query`, so an error there is the query
  error (e.g. `no such table: main.gone` for a broken view); later step errors silently end
  the `rows.Next()` loop (only `primaryKeyColumns` checks `rows.Err()`). The port reads rows
  the same way.

## Files Go writes and this port does not (pending the user's decision)

The answers are identical, but go-sqlite3 changes the files and this port only reads them
(the same choice as for hot journals, `research/decisions-pending.md` D10):

- A WAL database (`-wal` file): Go checkpoints it into the database file when its last
  connection closes and deletes the `-wal` and `-shm` files; a read-only connection
  (`mode=ro`, a read-only file) creates a `-shm` file and leaves it. This port reads the
  committed frames of the `-wal` (as `walIndexRecover` does) and leaves the files alone.
- A hot rollback journal: Go rolls it back into the database file and deletes it; a
  journal SQLite finds not hot (bad header, empty database) is deleted too. This port plays
  it back in memory.

## Unsupported

- Everything that would make go-sqlite3 write to the database or wait: `_journal_mode`
  that changes the file's journal mode (`WAL` on a rollback database or an empty file,
  another mode on a WAL database) or meets a journal, `_auto_vacuum=1|2` on a read-only,
  empty, auto-vacuum, WAL or journaled database, `_locking_mode=EXCLUSIVE` on a WAL
  database or with a journal (tbls' second connection waits: `database is locked` after
  5 s), `vfs=unix-dotfile` (same), another process holding a lock on the database or its
  `-shm`.
- A hot journal SQLite would play back but could not delete afterwards (its directory not
  writable, or a sticky directory owned by someone else): Go writes the rolled-back pages,
  then fails with `disk I/O error: permission denied` / `operation not permitted`.
- `nolock=1` with a `-journal` while another process holds the RESERVED lock
  (`unixCheckReservedLock` still runs: the journal is not hot).
- Open paths whose errno SQLite does not set (a stale `errno` ends up in Go's message):
  the root directory, more than 200 symbolic links (`SQLITE_MAX_SYMLINK`, loops), paths
  longer than 504 bytes (`nPathname + 8 > 512`), a WAL database
  without locking (`nolock=1`, `vfs=unix-none`), a WAL database whose `-wal`/`-shm` SQLite
  could not create or use (read-only directory, unwritable `-shm`, unreadable `-wal`).
- `modeof=` and `readonly_shm=` URI parameters,
  FIFOs and devices, a `-wal` or `-journal` that is not a regular file, NUL in the DSN.
- Text that is not valid UTF-8 (names, SQL, defaults, errors) when the command has not called
  `schema_rs::gostr::allow_go_bytes(true)`: since ADR-018 (approved, wave 9) such text is carried
  as escapes (U+10FF00 + byte, `schema_rs::gostr`) and the schema is marked
  (`Schema::holds_go_bytes`); `out`, `doc` and `diff` print Go's bytes per format once `cmd-rs`
  opts in (`rust/research/adr018-cmd-rs.patch`); `ls`, `lint`, `coverage`, ER images and user
  templates still decline on such a schema.
- Scans Go would do differently from this port: a REAL into a Go `string`
  (`strconv.FormatFloat`), a non-integer into `int`.
- Non-unix platforms: only a plain path to an existing file without parameters that need
  the VFS (`winOpen`, `winFullPathname` and Windows locking are not ported).
- What `sqlite-catalog` answers `Unsupported` (see its crate documentation).

Table and index names containing a backtick or NUL are answered: Go splices them into
``PRAGMA ...(`name`)`` and go-sqlite3 runs whatever text that makes (cut at the NUL, one
statement after the other); `sqlite-catalog` reproduces that (syntax errors such as
`near "b": syntax error`, `unrecognized token: "`a"`, `incomplete input`, comments, other
pragmas). A name that makes a statement other than a PRAGMA (which could write) is
`Unsupported`. The sixth and later view columns of one name get counter suffixes (`a:5`, `a:6`,
..., collision-free; ADR-017) instead of SQLite's random ones. Hot rollback journals are rolled
back in memory, read-only (D10, ADR-016 addendum; `tests/probes/journal_probe.py`). Corrupt files, `pragma_*` table-valued functions in
views, nested joins, multi-row VALUES and the other view constructs are answered as SQLite
answers them.

## Proof

`tests/analyze.rs` analyzes, for each `tests/fixtures/sql/*.sql`, the database go-sqlite3
built from that script (committed as
`rust/crates/sqlite-catalog/tests/fixtures/drivers/<case>.db`, copied to a temporary file
first) and compares `to_json_output(false/true)` byte for byte with what the Go probe printed, or the
exact Go error text. See `tests/fixtures/README.md`.

### Open, DSN parameters, URIs, WAL and locks (`tests/fixtures/open/`)

A differential harness (`generator/harness.py.txt`) runs the Go probe (`main.go.txt`:
`sql.Open`, `Ping`, `drivers/sqlite` `Analyze`, `output/json`) and this crate's probe
(`examples/dsnprobe.rs`) on the same DSN, each in a fresh copy of the fixture files, and
compares the answer (JSON or error text) and the files left behind (names, sizes, modes,
contents). Cases needing another user run as `nobody` (`setpriv`); lock cases hold POSIX
locks (`holder.py.txt`) or keep a WAL database open (`walconn.py.txt`) in another process.

| corpus | cases | identical | identical answer, Go wrote files | declined | mismatched |
| --- | --- | --- | --- | --- | --- |
| `gen_cases.py.txt`: parameters, URIs, open errors, permissions, pragmas, and the drivers / formats / journals / mutated / names corpora under `?_fk=1`, `mode=ro`, `immutable=1`, `_writable_schema=1` | 2312 | 1927 | 261 | 124 | 0 |
| `schema_gen.py.txt`: generated columns, STRICT, WITHOUT ROWID, fts3/fts4/fts5/rtree options, views | 15 | 14 | 0 | 1 | 0 |
| `lock_cases.json.txt`: PENDING / EXCLUSIVE / SHARED / RESERVED locks held, unix-excl, nolock, immutable, WAL open elsewhere | 9 | 4 | 0 | 5 | 0 |
| front door vs `./tbls` (`out`, `ls`, `doc`, `lint` on `sq://`, `sq:file:` URLs through dburl) | 32 | 30 | (3 of the 30) | 2 | 0 |
| adversarial re-check (2026-12-11), `adv_nosetup.json.txt`: strconv overflow before a non-digit, URI booleans (`256`, `0x100`, `0x80000000`, ...), widening `mode=`, `vfs=` with NUL, four vtab schemas | 172 | 154 | 18 | 0 | 0 |
| `adv_cases.json.txt` (as `nobody`): hot journal 000/200/444/666 x database 444/644/666 x mode, journal in a 555 / sticky / 333 directory, WAL x `-wal` x `-shm` permissions, empty or foreign `-wal`/`-journal`, garbage `-shm`, symlinks across directories, chains of 99..203 links | 144 | 56 | 34 | 54 | 0 |
| `adv_lock_cases.json.txt`, `adv_lock_nolock.json.txt`: the lock cases plus byte-0 / whole-file / read-PENDING locks, `-shm` locks, RESERVED + journal under `nolock=1` / `unix-none` / `unix-excl` | 23 | 7 | 4 | 12 | 0 |
| `adv_fuzz_gen.py.txt`: 480 mutated `-wal` files (4 WAL fixtures, read/write and `mode=ro`), 200 mutated hot journals | 680 | 0 | 680 | 0 | 0 |
| `vtab_diff.py.txt` on `adv_vtab_fts34.json.txt` / `adv_vtab_more.json.txt`: fts3/fts4 tokenizer and option variants, fts5 tokenizers and options, rtree / rtree_i32 column lists | 341 | 337 | 0 | 4 | 0 |
| front door, `adv_frontdoor.json.txt` (`frontdoor.py.txt`): `sq:`/`sqlite:`/`sqlite3:`/`file:` URL forms, the cases above through `out`/`ls`/`doc`/`lint`/`diff` | 62 | 60 | (2 of the 60) | 2 | 0 |

The "Go wrote files" column is the WAL checkpoint / `-shm` / hot-journal group above. The
declined cases are the "Unsupported" list (124 in the main corpus: `_auto_vacuum` 39,
`_journal_mode` 44, invalid UTF-8 in corrupt files 20, `_locking_mode` 5, the stale-errno
paths 9, the rest one to three each; in the adversarial corpora mostly WAL files SQLite
cannot use, locks, and hot journals it cannot delete). `tests/open.rs` replays the 2361
cases that need no shell setup and no other user from `expected.jsonl` (Go's error text or
the FNV-1a hash of Go's JSON; 2263 identical, 16 declined when recorded and identical now
(text that is not UTF-8, with `allow_go_bytes`), 82 declined) on every `cargo test`;
regenerate with `generator/export.py.txt` after a harness run.

The adversarial re-check found and fixed nine differences, each now in the corpora above:
`strconv` overflow reported as a syntax error; URI booleans truncated to a byte
(`immutable=256` was false; SQLite 3.54.1 compares the `int`), hexadecimal booleans
declined; `mode=ro&mode=rw` accepted (`access mode not allowed`); a go-sqlite3 `vfs=` with
a NUL not cut there; an unreadable hot journal treated as absent; a hot journal SQLite
cannot delete (now declined); `nolock=1` ignoring another process's RESERVED lock (now
declined); `SQLITE_MAX_SYMLINK` taken as 100 (it is 200; 101..200 links were declined);
`sqlite-catalog`: fts4 `notindexed=` reported the first unmatched column (SQLite reports the
last), and duplicate declared vtab columns were declined (`vtable constructor failed: t`,
rtree `duplicate column name: A`).

## Probes (wave 9, D3 and D10)

- `tests/probes/bytes_dbs.py` builds databases whose text is not UTF-8 (UTF-8 bytes rejected by
  `utf8.DecodeRune`, a real U+10FFFF, UTF-16le/be with lone surrogates, U+FFFE, odd lengths,
  malformed-schema errors); `tests/probes/bytes_probe.py` compares Go `./tbls` with a front door
  built with `rust/research/adr018-cmd-rs.patch` for every `out` format, `doc`, `diff`, `ls`,
  `lint` and `coverage` (stdout, stderr, exit code, every file written; xlsx parts without
  Go's random ids). Result 2026-12-11: crafted 4 databases + 45 corpus databases, 0 mismatched;
  declined: ER images, `ls`/`lint`/`coverage` (see ADR-018).
- `tests/probes/journal_probe.py` (with `journal_writer.py`): writers killed mid-transaction and
  damaged journals; Go vs Rust output, files unchanged by Rust, in-memory rollback image equal to
  the file Go rolled back. Result 2026-12-11 (400 kills): 2,503 states, 2,501 identical, 2
  declined, 0 mismatched, 0 writes by Rust, 1,954/1,954 images identical (ADR-016 addendum).
- Adversarial verification (2026-12-11): `tests/probes/superjournal_probe.py` (hot journals
  of multi-database commits: `pager_delsuper` reads, now modelled read-only by
  `super_journal_error`; 39 identical, files unchanged; `tests/superjournal.rs`),
  `tests/probes/suffix_fuzz.py` (D2 names vs C SQLite's loop, 9,509 random views, 0 failures),
  `tests/probes/bytes_adversarial.py` and `tests/probes/bytes_fuzz.py` (D3 orderings,
  wildcards, quoting, sheet names, random bytes: 948 identical, 0 mismatched after the
  `out -t config` and xlsx fixes of ADR-018), `journal_probe.py` seed 7 (380 states identical,
  297/297 images equal).

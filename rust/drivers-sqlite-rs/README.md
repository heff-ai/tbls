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
    _foreign_keys: ...`, `strconv.ParseInt: parsing "x": invalid syntax`, ...), aliases
    (`_fk`, `_timeout`, `_journal`, `_vacuum`, ...) and their precedence, Go's case folding,
    `url.ParseQuery` errors (`invalid semicolon separator in query`, `invalid URL escape
    "%zz"`), the `_auth*` checks. Parameters that only configure the connection (`_loc`,
    `_fk`, `_busy_timeout`, `_mutex`, `_txlock`, `_sync`, `_cache_size`, `_cslike`,
    `_defer_fk`, `_rt`, `_query_only`, `_secure_delete`, `_ignore_check_constraints`,
    `_writable_schema`, `_stmt_cache_size`, `_auth*`, `vfs`) are answered.
  - `file:` URIs (`sqlite3ParseUri`): authority (`invalid uri authority: host`), `%HH`
    decoding (`%00`, empty names, `#`), `mode=ro|rw|rwc|memory`, `cache=shared|private`,
    `vfs=` (`unix`, `unix-none`, `unix-excl`, `memdb`; `no such vfs: x`), `immutable=1`
    (the file alone: no `-wal`, no `-journal`, no create), `nolock=1`, `psow`.
  - The path as `unixFullPathname` resolves it (symbolic links, `..`) and `unixOpen`'s
    read/write then read-only retry: `unable to open database file: <errno>` (no such file
    or directory, not a directory, is a directory, permission denied), `disk I/O error: is
    a directory` for a read-only open of a directory. A missing file is created (0 bytes,
    mode 0644 before the umask) when the mode allows it; it analyzes as an empty schema.
  - In-memory and temporary databases (`""`, `:memory:`, `file::memory:`, `mode=memory`,
    `vfs=memdb`) are empty.
  - A read-only connection (`mode=ro`, or a file the process may not write) with a hot
    journal fails with `attempt to write a readonly database`; a hot journal the process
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
- Open paths whose errno SQLite does not set (a stale `errno` ends up in Go's message):
  the root directory, symbolic-link loops, paths longer than 512 bytes, a WAL database
  without locking (`nolock=1`, `vfs=unix-none`), a WAL database whose `-wal`/`-shm` SQLite
  could not create or use (read-only directory, unwritable `-shm`, unreadable `-wal`).
- `modeof=` and `readonly_shm=` URI parameters, hexadecimal URI booleans (`immutable=0x1`),
  FIFOs and devices, a `-wal` or `-journal` that is not a regular file, NUL in the DSN.
- Text that is not valid UTF-8 (names, SQL, defaults): Go passes the bytes on (its JSON output
  replaces each with U+FFFD, the other formats write them raw); `schema_rs` holds Rust strings
  (ADR-018, pending).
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
`Unsupported`. Corrupt files, hot rollback journals, `pragma_*` table-valued functions in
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
| `gen_cases.py.txt`: parameters, URIs, open errors, permissions, pragmas, and the drivers / formats / journals / mutated / names corpora under `?_fk=1`, `mode=ro`, `immutable=1`, `_writable_schema=1` | 2312 | 1920 | 261 | 131 | 0 |
| `schema_gen.py.txt`: generated columns, STRICT, WITHOUT ROWID, fts3/fts4/fts5/rtree options, views | 15 | 14 | 0 | 1 | 0 |
| `lock_cases.json.txt`: PENDING / EXCLUSIVE / SHARED / RESERVED locks held, unix-excl, nolock, immutable, WAL open elsewhere | 9 | 4 | 0 | 5 | 0 |
| front door vs `./tbls` (`out`, `ls`, `doc`, `lint` on `sq://`, `sq:file:` URLs through dburl) | 32 | 30 | (3 of the 30) | 2 | 0 |

The "Go wrote files" column is the WAL checkpoint / `-shm` / hot-journal group above. The
declined cases are the "Unsupported" list (131: `_auto_vacuum` 39, `_journal_mode` 48,
invalid UTF-8 in corrupt files 20, `_locking_mode` 6, the stale-errno paths 9, the rest one
to three each). `tests/open.rs` replays the 2187 cases that need no shell setup and no other
user from `expected.jsonl` (Go's error text or the FNV-1a hash of Go's JSON) on every
`cargo test`; regenerate with `generator/export.py.txt` after a harness run.

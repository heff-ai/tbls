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

- `Sqlite::open(dsn)`: what `sql.Open` + `Ping` do with go-sqlite3
  (`sqlite3_open_v2(FULLMUTEX|READWRITE|CREATE|URI)`): an existing regular file is used as is,
  a missing file is created empty (0 bytes, mode 0644 before the umask; it analyzes as an
  empty schema), `""` and `:memory:` are an empty database. The file is never written
  otherwise and no lock is taken.
- `Sqlite::analyze(&mut Schema)` (Go `Analyze`, with the process-wide shadow-table list),
  `Sqlite::analyze_with_shadow_tables(&mut Schema, &mut Vec<String>)` (same with an explicit
  list), `Sqlite::info()` (Go `Info`), `shadow_tables()` (snapshot of the process-wide list).
- `GO_SQLITE_VERSION` (`3.54.1`).
- Re-exports `schema_rs::{Error, Result}`. `Error::Go(msg)` displays exactly the Go
  `err.Error()`; `Error::Unsupported(reason)` means: fall back to the Go original.

Each `analyze`/`info` call reads the file afresh (one consistent snapshot per call, like
one go-sqlite3 connection).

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

## Unsupported

- Text that is not valid UTF-8 (names, SQL, defaults): Go passes the bytes on (its JSON output
  replaces each with U+FFFD, the other formats write them raw); `schema_rs` holds Rust strings.
- Scans Go would do differently from this port: a REAL into a Go `string`
  (`strconv.FormatFloat`), a non-integer into `int`.
- Every open error and every read error (go-sqlite3 appends the OS errno to those
  messages), a DSN that is a directory, `file:` URIs and go-sqlite3 DSN parameters
  (`?_foreign_keys=1`, ...).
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

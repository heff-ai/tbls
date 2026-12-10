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

- `Sqlite::new(rusqlite::Connection)` (Go `New`), `Sqlite::open(dsn)` (what `sql.Open` +
  `Ping` do with go-sqlite3: `sqlite3_open_v2(FULLMUTEX|READWRITE|CREATE|URI)`, then
  `PRAGMA busy_timeout = 5000`), `Sqlite::connection()`.
- `Sqlite::analyze(&mut Schema)` (Go `Analyze`, with the process-wide shadow-table list),
  `Sqlite::analyze_with_shadow_tables(&mut Schema, &mut Vec<String>)` (same with an explicit
  list), `Sqlite::info()` (Go `Info`), `shadow_tables()` (snapshot of the process-wide list).
- `GO_SQLITE_VERSION`, `GO_COMPILE_OPTIONS`, `linked_sqlite(&Connection)`.
- Re-exports `rusqlite`, `schema_rs::{Error, Result}`. `Error::Go(msg)` displays exactly the
  Go `err.Error()`; `Error::Unsupported(reason)` means: fall back to the Go original.

## SQLite build

go-sqlite3 v1.14.53 (tbls' `go.mod`) bundles **SQLite 3.54.1**; rusqlite 0.43.0 /
libsqlite3-sys 0.40.0 (`bundled`) bundle the same 3.54.1, so `driver.database_version` and
every PRAGMA answer are the same. The two builds differ in compile options by default
(libsqlite3-sys adds `dbstat`, `soundex()`, STAT4, foreign keys on by default, ... and lacks
`SQLITE_ENABLE_UPDATE_DELETE_LIMIT`, `SQLITE_OMIT_DEPRECATED`, ...). Output does depend on
that: a view using `soundex()` or a `dbstat` virtual table analyzes fine with the default
libsqlite3-sys build but fails in Go (`no such function: soundex`, `no such module: dbstat`;
both are fixtures). So:

- `.cargo/config.toml` sets `LIBSQLITE3_FLAGS` so the bundled build has exactly the Go
  build's `PRAGMA compile_options` (tags `sqlite_fts5 sqlite_json1`: FTS3/FTS3_PARENTHESIS,
  FTS5, RTREE, UPDATE_DELETE_LIMIT, OMIT_DEPRECATED, ...; JSON is built in). The
  `linked_sqlite_is_the_go_build` test checks it.
- `analyze`/`info` check the linked library at runtime (version and compile options, except
  `COMPILER=`) and return `Unsupported` if it differs. **A crate that links this one (e.g.
  `rust/app`) must set the same `LIBSQLITE3_FLAGS`** (cargo reads `.cargo/config.toml` from
  the directory it is run in), otherwise every SQLite analysis falls back to Go.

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

- Table or index names containing a backtick or NUL (Go splices them into
  ``PRAGMA ...(`name`)`` and go-sqlite3 would run every statement the result contains).
- Text that is not valid UTF-8 (names, SQL, defaults).
- Scans Go would do differently from this port: a REAL into a Go `string`
  (`strconv.FormatFloat`), a non-integer into `int`.
- SQLite errors carrying an OS errno (`SQLITE_CANTOPEN`, `SQLITE_IOERR`: go-sqlite3 appends
  `": " + errno`), errors rusqlite raises on its own, and every open error.
- go-sqlite3 DSN parameters (`?_foreign_keys=1`, ...).
- A linked SQLite that is not the Go build (see above).

## Proof

`tests/analyze.rs` builds each `tests/fixtures/sql/*.sql` with rusqlite, analyzes it and
compares `to_json_output(false/true)` byte for byte with what the Go probe printed, or the
exact Go error text. See `tests/fixtures/README.md`.

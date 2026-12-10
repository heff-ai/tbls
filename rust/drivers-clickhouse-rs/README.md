# drivers-clickhouse-rs

Rust port of tbls `drivers/clickhouse` (`clickhouse.go`): reads a ClickHouse database's schema
into a `schema_rs::Schema` exactly as the Go driver does (tables of every engine with their
`create_table_query` and comment, materialized-view inner tables `.inner_id.*` hidden,
referenced tables from `dependencies_table`, columns with `<default_kind> <expression>`
defaults, the partition / sorting / primary / sampling keys as constraints, data skipping
indices, SQL user-defined functions, `driver.database_version` and the `Functions` dict
entry).

The connection is a pure-Rust port of the parts of clickhouse-go v2.51.0 (tbls' `go.mod`)
that `database/sql` + tbls use, on `std::net` (synchronous, no async runtime, no
dependencies besides `schema-rs` and `datasource-rs`): DSN parsing (`src/dsn.rs`), dial,
hello, addendum, ping, query packets and the Native block format at protocol revision
54460 (`src/native.rs`, `src/wire.rs`, `src/column.rs`), and client-side `?` binding
(`src/bind.rs`). The bytes it sends are the bytes clickhouse-go sends (checked against
recorded transcripts, see Proof).

```rust
use drivers_clickhouse_rs::ClickHouse;
// What datasource.Analyze does for clickhouse:// / ch:// URLs: dburl.Open + Ping, New, Analyze.
let target = match datasource_rs::analyze(&datasource_rs::Dsn::new(url))? {
    datasource_rs::Analysis::Sql(t) => t,
    _ => unreachable!(),
};
let driver = ClickHouse::open_target(&target)?;
let mut s = schema_rs::Schema::new();
s.name = target.schema_name.clone();
driver.analyze(&mut s)?;
```

## Public API

- `ClickHouse::open(driver_dsn) -> Result<ClickHouse>`: `sql.Open("clickhouse", dsn)` +
  `db.Ping()` (DSN as `SqlTarget::driver_dsn` holds it, e.g.
  `clickhouse://default@localhost:9000/testdb`), then `New`.
- `ClickHouse::open_target(&datasource_rs::SqlTarget) -> Result<ClickHouse>`: the same for
  `DriverKind::Clickhouse`.
- `ClickHouse::new(Conn)` (Go `New`), `ClickHouse::analyze(&self, &mut Schema) -> Result<()>`
  (Go `Analyze`), `ClickHouse::info(&self) -> Result<schema_rs::Driver>` (Go `Info`).
- `dsn::parse(dsn) -> Result<dsn::Options>`, `Conn::open(&Options)`, `Conn::ping()`,
  `Conn::query(sql, &[args]) -> Result<QueryResult>` (`string_column`, `block_rows`),
  `Conn::exec(sql)`, `Conn::server()`, `Conn::revision()`.
- Re-exports `schema_rs::{Error, Result}`. `Error::Go(msg)` displays exactly the Go
  `err.Error()`; `Error::Unsupported(reason)` means: fall back to the Go original.

## Go behavior kept

- Queries exactly as Go sends them: `?` bound client-side by clickhouse-go
  (`'` + `\`→`\\`, `'`→`\'`, NUL→`\0` + `'`), so database names with quotes or backslashes
  work as in Go. Results in server order; no sorting is added.
- `.inner_id.*` tables are dropped with their columns and indices; old-style `.inner.*`
  tables (Ordinary databases) and a user table named `x.inner_id.y` are kept.
- A view fed by a table is looked up **by name in the analyzed database only**: a
  materialized view in another database fed by a table of this one makes Go fail with
  `not found table '<view>'`, and a same-named table of this database receives the
  reference (fixtures `08_cross_db`).
- Every column is `nullable: false`; a default is `<default_kind> <default_expression>` only
  when both are set (`EPHEMERAL` without an expression has none). Index `columns` is the
  whole expression as one element.
- Constraints come in the order partition, sorting, primary, sampling key (Go ranges over
  four maps, but each table has at most one entry in each).
- Errors: server exceptions as `code: <code>, message: <message>` (first exception of the
  chain, `<name>:` prefix removed, trimmed); dial errors as Go's `net.OpError` texts (DNS
  failures, refused connections, ...) through `crates/gonet` (Go's resolver and dialer); `clickhouse [dsn parse]: https without TLS` for
  `ch+https://` without `secure`; `not found table '<name>'`.

## Unsupported (falls back to Go)

- **TLS**: `ch+https://` / `secure=true` (no TLS stack here; a `https://` DSN without
  `secure` is Go's own error, which is reproduced). No TLS or crypto crate is linked.
- **HTTP protocol** (`ch+http://`): clickhouse-go's HTTP transport is not ported.
- DSN parameters (settings, `compress`, timeouts, `secure`, ...), several hosts, fragments,
  native addresses without a port. Compression is therefore never used (clickhouse-go's
  native default is none; no LZ4/ZSTD/CityHash is needed).
- Exceptions in answer to the ping, e.g. a missing database (`Database x does not exist`,
  which ClickHouse 24 sends after the addendum and then closes): Go races it with
  `stdDriver.Ping`'s health check and prints either the exception or, after database/sql's
  retries, `driver: bad connection` (both seen; fixture `01_empty.1`).
- Results whose Go output depends on Go's map order in the referenced-tables loop: a table
  referenced from two different tables (e.g. same-named views in two other databases), or
  several entries failing on different missing names (fixtures `09_cross_db_random`).
- An exception after the first result block (Go's `rows.Next` then picks at random between
  the error and the buffered blocks), totals/extremes, I/O errors and timeouts (Go's texts
  carry connection ids and addresses), connection errors gonet declines (Go's cgo resolver, ...), non-UTF-8 strings, column types `src/column.rs` does not know.

## Proof

- `tests/replay.rs` (offline, always runs): a fake server replays what ClickHouse 24.4 sent
  to the Go probe for `testdb`, a database of unicode/quoted identifiers and a failed login
  (`tests/fixtures/transcripts`); the analysis must equal the Go output, and the bytes the
  port sends must equal the bytes clickhouse-go sent (after putting in the per-run local
  address, `$USER` and host name).
- `tests/live.rs` (only with `TBLS_LIVE_DB=1`, needs the compose ClickHouse on
  `localhost:9000`): builds every `tests/fixtures/sql/*.sql` case on the server, analyzes each
  `-- dsn:` URL and compares `to_json_output(false/true)` byte for byte with what the Go
  probe printed, or the exact Go error text, or `Unsupported` for the cases in
  `unsupported.txt`. It creates and drops `tblsch*` databases and functions only; while
  `12_functions` runs, its functions also appear in other databases' analyses (UDFs are
  global), so do not run it during an `app replay`. Optional `TBLS_CASES=a,b` filter.
- Unit tests for DSN parsing, binding/quoting, varints, type parsing, block decoding, UUID
  text, exception text and the referenced-tables determinism rules.

See `tests/fixtures/README.md` to regenerate the expected outputs.

# drivers-postgres-rs

Rust port of tbls `drivers/postgres` (`postgres.go`) and `drivers/redshift` (`redshift.go`):
reads a PostgreSQL (or Amazon Redshift) database's schema into a `schema_rs::Schema` exactly
as the Go driver does (tables, views and materialized views with their definitions and
referenced tables through `ddl_rs::port::parse_referenced_tables`, columns with defaults and
`GENERATED ... STORED`, constraints of every `contype`, triggers, indexes, relations,
functions and procedures, enums, `driver.meta` current schema / search paths / dict).

The connection is a pure-Rust port of the parts of `github.com/lib/pq` v1.12.3 that tbls
uses (`src/pq/`), on `std::net` (synchronous, no async runtime): DSN parsing and environment
(`connector.go`), dial, SSL negotiation, startup and authentication (`conn.go`), the simple
and extended query protocols with text-format results, error texts (`error.go`), and
`pq.Array` (`array.go`). Only the SCRAM-SHA-256 client and the MD5 password hash come from
the `postgres-protocol` crate (RustCrypto `sha2`/`hmac`/`md-5`, `base64`, `rand`;
pure Rust).

```rust
use drivers_postgres_rs::Postgres;
// What datasource.Analyze does for pg:// / rs:// URLs: dburl.Open + Ping, then New + Analyze.
let target = match datasource_rs::analyze(&datasource_rs::Dsn::new(url))? {
    datasource_rs::Analysis::Sql(t) => t,
    _ => unreachable!(),
};
let driver = Postgres::open_target(&target)?;   // postgres.New or redshift.New
let mut s = schema_rs::Schema::new();
s.name = target.schema_name.clone();
driver.analyze(&mut s)?;
```

## Public API

- `Postgres::open(driver_dsn)`: `sql.Open("postgres", dsn)` + `db.Ping()` with lib/pq
  (key=value or `postgres://` DSN, as `SqlTarget::driver_dsn` holds it), then `New`.
- `Postgres::open_target(&datasource_rs::SqlTarget)`: the same, and Redshift mode for
  `DriverKind::Redshift` (`rs://`, `redshift://`).
- `Postgres::new(Conn)` (Go `New`), `new_redshift(Conn)` / `redshift::new(Conn)` (Go
  `redshift.New`), `enable_rs_mode()` (Go `EnableRsMode`), `rs_mode()`.
- `Postgres::analyze(&mut Schema)` (Go `Analyze`), `Postgres::info()` (Go `Info`).
- `Conn::open(dsn)`, `Conn::open_with_env(dsn, &pq::config::Env)`, `Conn::query(sql, args)`
  (lib/pq `conn.query`: simple protocol without arguments, extended protocol with them).
- Re-exports `schema_rs::{Error, Result}`. `Error::Go(msg)` displays exactly the Go
  `err.Error()`; `Error::Unsupported(reason)` means: fall back to the Go original.

## lib/pq behavior kept

- Startup parameters exactly as lib/pq sends them: `user`, `database`, `options`,
  `application_name`, `client_encoding=UTF8`, `datestyle=ISO, MDY`, and every unknown DSN key
  as a run-time parameter. `tz` and `geqo` are parsed but never sent (as in lib/pq). The
  session settings decide how the server deparses defaults and view definitions (dates,
  `timestamptz`), so they must match.
- `sslmode`: default (empty) and `require`/`verify-*` send an SSLRequest; a server without
  SSL gives `pq: SSL is not enabled on the server`; `prefer` falls back to a plain connection
  (a new dial); `allow` retries with `require` after a failed startup.
- Text-format results for every query; `$1::oid` arguments in text; `pq.Array` parsing of
  `name[]` (`GenericArray` into `[]sql.NullString`, `StringArray` for enum labels), with the
  Go error texts wrapped as database/sql does (`sql: Scan error on column index N, name "x":
  ...`).
- Errors: `pq: <message> (<SQLSTATE>)`, with ` at column C` / ` at position L:C` when the
  error came through `handleError(err, query)` (query errors, not errors after the first row).
- A server error after the first row ends `rows.Next()` silently: tbls never checks
  `rows.Err()`, so the rest of the result is dropped without an error (e.g. a SQL_ASCII
  database with a non-UTF-8 table name loses that table and every later one; fixture
  `*__sql_ascii_mid_stream_error`). `QueryRow` (`version()`) does report it.
- `.pgpass` (or `passfile`) when no password is given; `$USER`, else the uid's
  `/etc/passwd` name, when no user is given.
- Connect errors: TCP dials go through `crates/gonet` (Go's resolver: `/etc/hosts`,
  `resolv.conf`, `nsswitch.conf`, DNS over UDP/TCP; Go's address order and dialer), so DNS
  failures (`dial tcp: lookup <host> on <server>:53: no such host`), refused connections
  (`dial tcp <ip>:<port>: connect: connection refused`), several addresses and `socket:`
  errors print Go's text; `dial unix <path>/.s.PGSQL.<port>: connect: ...` for UNIX sockets.

## Go behavior kept (driver)

- `SHOW search_path` is split on `", "` only: a search path set through the DSN
  (`search_path=a,b`) comes back as `a,b` and every unqualified foreign key fails with
  `can not detect table name: <t>`; only the quoted `"$user"` is replaced (Redshift's
  `$user, public` keeps a literal `$user`); duplicate paths also fail.
- `reFK` cannot parse a referenced table whose (quoted) name holds a space or `)`
  (`can not parse foreign key: ...`); quotes are stripped, so `"a.b"` is looked up as schema
  `a`, table `b` (`not found table 'a.b'`).
- PostgreSQL 18 virtual generated columns fail (`unsupported pg_attribute.attrgenerated 'v'`);
  PostgreSQL 18 NOT NULL constraints appear with type `n`.
- The pre-12 column query is chosen from `version()` with `aquasecurity/go-version`
  (Redshift's `PostgreSQL 8.0.2 ... Redshift 1.0.x` takes it).
- Redshift mode: simplified constraint and index queries (no column lists: `[]`), no
  triggers, functions or enums (the `prokind` probe still runs first), driver name `redshift`.

## Unsupported (falls back to Go)

- TLS (lib/pq `ssl.go`, on `crates/gohttp`'s Go `crypto/tls`/`crypto/x509`, 2026-12-10):
  `sslmode` require/prefer/verify-ca/verify-full, `sslrootcert` (file or `system`),
  `sslcert`/`sslkey` (key permission check, intermediates appended from `sslrootcert`),
  `~/.postgresql/root.crt|postgresql.crt|postgresql.key`, `sslinline`, `sslsni`,
  `ssl_min/max_protocol_version`, and tbls' `dsn.tls` rewrite are ported; proof: 79 cases
  against Go on throwaway TLS servers, 0 mismatches (`datasource-http-rs/README.md`).
  Still Unsupported: `sslnegotiation=direct`, server renegotiation (lib/pq allows it; PostgreSQL
  9.5+ never asks), whatever gohttp declines (TLS below 1.2, ...), TLS I/O errors after
  startup.
- Multiple hosts or ports, `hostaddr`, service files (`service`, `PGSERVICE`), abstract UNIX
  sockets, `target_session_attrs` other than `any`, `binary_parameters`, protocol 3.2.
- Kerberos/GSS is answered with lib/pq's error; SSPI, crypt and other auth methods are
  Unsupported; SCRAM with a password that SASLprep would change (lib/pq does not SASLprep).
- A `.pgpass` with group/world permissions (lib/pq prints a warning), a missing `$HOME`
  where lib/pq needs it, a uid not in `/etc/passwd`.
- Connect errors gonet declines (Go's cgo resolver, named ports, ...: see its docs), I/O
  errors, FATAL errors after connecting (database/sql
  would retry on a new connection), protocol surprises.
- Values lib/pq would decode as non-text types into string destinations, non-UTF-8 text.

Not modeled: Go runs the per-table queries on a second pooled connection while the table
list is still open; this port reads the table list first and uses one connection. The
server answers are the same.

## Proof

- `tests/live.rs` (needs the compose databases; run with `TBLS_LIVE_DB=1 cargo test`):
  117 cases in `tests/fixtures/cases.json` against PostgreSQL 9.5 (55432), 15 (55413) and 18
  (55418): `testdb` (read only) and databases built from `tests/fixtures/sql/*.sql`
  (created and dropped by the test), through `pg://`, `postgres://`, `cr://`, `rs://`,
  `redshift://` URLs, search-path variants, roles with quoted / Unicode / NFKC passwords
  (created and dropped), LATIN1 and SQL_ASCII databases, and lib/pq connection errors.
  Output must equal `tests/fixtures/expected/` byte for byte (`output/json`, indented and
  inline) or the Go error text.
- `tests/redshift_offline.rs` (always): Redshift mode against the scripted Redshift-like
  server in `tests/fake_redshift/server.rs`, with Go expectations recorded from the same
  server (`expected/fake__*`), including error positions, mid-stream errors, scan errors.
- `tests/tls_offline.rs` (always): certificate files are read before the SSLRequest, with
  Go's texts; a server that closes during the handshake fails.
- Unit tests (always): DSN parsing and errors, `strconv`, arrays, error texts, version
  check, `reFK`, `detectFullTableName`, and that every SQL text equals a raw string literal
  of `drivers/postgres/postgres.go`.

See `tests/fixtures/README.md` to regenerate the expectations.

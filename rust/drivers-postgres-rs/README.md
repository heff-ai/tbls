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
`pq.Array` (`array.go`). lib/pq's SCRAM-SHA-256 client (`scram/scram.go`, no SASLprep) and
MD5 password hash are in `src/pq/scram.rs` on RustCrypto `hmac`/`sha2`/`md-5`, `base64` and
`getrandom`; TLS is `crates/gohttp` (rustls + rustls-rustcrypto). Pure Rust throughout
(`cargo tree -e normal,build --target all`: no `-sys` crate but `windows-sys`).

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
  (lib/pq `conn.query`: simple protocol without arguments, extended protocol with them),
  `Conn::reprint_open_warnings()` (database/sql's second pooled connection).
- `pq::conn::defer_warnings()` / `take_warnings()`: collect lib/pq's stderr warnings instead
  of printing them (for a caller that may still decline).
- Re-exports `schema_rs::{Error, Result}`. `Error::Go(msg)` displays exactly the Go
  `err.Error()`; `Error::Unsupported(reason)` means: fall back to the Go original.

## lib/pq behavior kept

- Startup parameters exactly as lib/pq sends them: `user`, `database`, `options`,
  `application_name`, `client_encoding=UTF8`, `datestyle=ISO, MDY`, and every unknown DSN key
  as a run-time parameter. `tz` and `geqo` are parsed but never sent (as in lib/pq). The
  session settings decide how the server deparses defaults and view definitions (dates,
  `timestamptz`), so they must match.
- `sslmode`: default (empty, lib/pq's `require`) and `require`/`verify-*` send an
  SSLRequest; a server without SSL gives `pq: SSL is not enabled on the server`; `prefer`
  falls back to a plain connection (a new dial); `allow` retries with `require` after a failed
  startup. `sslnegotiation=direct` skips the SSLRequest (and, like lib/pq v1.12.3, sends no
  ALPN, so PostgreSQL 17+ closes the connection: `EOF`).
- TLS (lib/pq `ssl.go`): `sslrootcert` (file or `system`, which makes `verify-full` the
  default and rejects weaker modes), `sslcert`/`sslkey` (key permission check, intermediates
  appended from `sslrootcert`), `~/.postgresql/root.crt|postgresql.crt|postgresql.key`,
  `sslinline`, `sslsni`, `ssl_min/max_protocol_version`, and tbls' `dsn.tls` rewrite.
- `NewConfig` in full: defaults, every `PG*` variable lib/pq reads (and its errors for the
  ones it rejects), the DSN, then the service file (`service` / `$PGSERVICE`,
  `$PGSERVICEFILE` or `~/.pg_service.conf`; applied after the DSN, as lib/pq does), with
  lib/pq's error texts (`service file "..." not found`, `line N: missing '=' ...`, `unknown
  setting ...`). Several hosts and ports (`host=a,b`, `port=1,2`, `pg://h1:1,h2:2/db`),
  `hostaddr` (Go `netip.ParseAddr`, with its errors), `connect_timeout` (dial timeout and a
  deadline over SSL and startup, Go's `i/o timeout` texts), `target_session_attrs` (all six;
  `in_hot_standby` / `default_transaction_read_only` from ParameterStatus, else lib/pq's
  queries), `min/max_protocol_version` (3.2 startup, NegotiateProtocolVersion),
  `binary_parameters` (lib/pq's one-round-trip extended query), abstract UNIX sockets
  (`host=@name`, Linux). Several hosts fail with `pq: could not connect to any of the
  hosts:` and one `connecting to host:port: ...` line per attempt.
- Authentication: trust, cleartext, MD5, SCRAM-SHA-256 exactly as lib/pq (the password is
  not SASLprep'ed, so a password NFKC changes fails like Go), and lib/pq's texts for the
  others (`pq: unsupported authentication method: SSPI (9)`, `pq: unknown authentication
  response: <unknown> (6)`, Kerberos/GSS).
- `.pgpass` (or `passfile` / `$PGPASSFILE`): a file with group or world access prints
  lib/pq's `WARNING: password file "..." has group or world access; ...` to stderr on every
  connection attempt, and again where database/sql opens its second pooled connection (at
  the first per-table query, when the schema has a table). `$HOME`, else the home directory
  of the uid in `/etc/passwd` (`pqutil.Home`); `$USER`, else the uid's name.
- Connection errors while connecting: `EOF` / `unexpected EOF`, `read tcp L->R: i/o timeout`,
  `read tcp L->R: read: connection reset by peer`, TLS alerts, `pq: server error: ...` (a
  plain-text `E` such as "could not fork"), `pq: unknown response for startup: "(D)
  DataRow"`, `pq: cancellation key longer than 256 bytes`, protocol version mismatch.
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

- Whatever `crates/gohttp` declines: notably the error text of an encrypted client key
  (`tls: failed to parse private key: asn1: structure error: ...`; lib/pq has no
  `sslpassword`, so Go fails too, with `encoding/asn1`'s text), TLS below 1.2, server
  renegotiation (PostgreSQL 9.5+ never asks).
- `load_balance_hosts=random` with several hosts (Go shuffles them at random); several
  unknown settings in one service file (Go names one picked by map order); a service file
  line of 64 KiB or more, or one that is not UTF-8; `hostaddr` with an IPv6 zone.
- `$HOME` unset and the uid not in `/etc/passwd` (Go's cgo `os/user` asks NSS).
- After connecting: I/O errors and FATAL errors (lib/pq returns `driver.ErrBadConn` and
  database/sql retries on new connections), a failing `Ping`, a `target_session_attrs` query
  that fails; protocol surprises (malformed messages, a message longer than 64 MiB that
  arrives whole, multiple result sets).
- GSSAPI/SSPI (lib/pq's own errors are reproduced; tbls does not register a GSS provider).
- Values lib/pq would decode as non-text types into string destinations, non-UTF-8 text.

stderr: the `.pgpass` warning is printed when lib/pq prints it. If cmd-rs declines after
the analysis (an output it does not port), the Go original prints it again. `pq::conn::
defer_warnings()` / `take_warnings()` let a caller collect the warnings and print them only
when it answers (not wired in cmd-rs yet).

Not modeled: Go runs the per-table queries on a second pooled connection while the table
list is still open; this port reads the table list first and uses one connection. The
server answers are the same.

## Proof

- Differential against Go `./tbls` through the front door (2026-12-10), `tests/probes/`:
  `run.py.txt` runs both binaries with a clean environment and a fresh `$HOME` per case and
  compares stdout, stderr and exit code (ephemeral ports and the random SCRAM nonce
  normalized); `pg_cases.py.txt` lists the cases; `containers.sh.txt`, `pg-start.sh.txt`,
  `setup.sql.txt` start the throwaway servers (PostgreSQL 15 and 18 with `ssl=on` and a
  CA-signed certificate, 18 with a self-signed one, 15 without SSL, a 15 hot standby; roles
  for cert, scram, md5, password and trust authentication and a read-only role);
  `fakesrv.py.txt` serves misbehaving servers (close, garbage, plain-text error, silent,
  `S` then close or silence, unknown auth codes, FATAL at startup, broken SASL, protocol
  negotiation, long cancellation key, abstract UNIX socket). Results: `result_pg.txt`.

| cases | total | identical | declined | mismatched |
|---|---:|---:|---:|---:|
| sslmode / sslrootcert / `system` / `~/.postgresql` / client certificates / direct; `rs://`, `postgres(ql)://` | 76 | 74 | 2 | 0 |
| authentication (scram incl. NFKC passwords, md5, cleartext, trust, wrong user/db) | 17 | 17 | 0 | 0 |
| `.pgpass` (warning, passfile, `$PGPASSFILE`, `$HOME` unset) and service files | 24 | 24 | 0 | 0 |
| `PG*` variables | 16 | 16 | 0 | 0 |
| several hosts, `hostaddr`, `target_session_attrs`, `load_balance_hosts` | 32 | 32 | 0 | 0 |
| protocol 3.2, `binary_parameters`, startup parameters, `connect_timeout` | 13 | 13 | 0 | 0 |
| connection errors (refused, DNS, UNIX sockets, timeouts, fake servers) | 36 | 35 | 1 | 0 |
| `dsn.tls` | 10 | 10 | 0 | 0 |
| **all** | **224** | **221** | **3** | **0** |

  Declined: the two encrypted client keys (gohttp's asn1 error text) and a fake server that
  closes after a successful startup (database/sql's `driver: bad connection` retries).
- `tests/live.rs` (needs the compose databases; run with `TBLS_LIVE_DB=1 cargo test`):
  117 cases in `tests/fixtures/cases.json` against PostgreSQL 9.5 (55432), 15 (55413) and 18
  (55418): `testdb` (read only) and databases built from `tests/fixtures/sql/*.sql`
  (created and dropped by the test), through `pg://`, `postgres://`, `cr://`, `rs://`,
  `redshift://` URLs, search-path variants, roles with quoted / Unicode / NFKC passwords
  (created and dropped), LATIN1 and SQL_ASCII databases, and lib/pq connection errors.
  Output must equal `tests/fixtures/expected/` byte for byte (`output/json`, indented and
  inline) or the Go error text; no case declines any more.
- `tests/redshift_offline.rs` (always): Redshift mode against the scripted Redshift-like
  server in `tests/fake_redshift/server.rs`, with Go expectations recorded from the same
  server (`expected/fake__*`), including error positions, mid-stream errors, scan errors.
- `tests/tls_offline.rs` (always): certificate files are read before the SSLRequest, with
  Go's texts; a server that closes during the handshake fails.
- Unit tests (always): DSN parsing and errors, multi-host / `hostaddr` / service files,
  `netip.ParseAddr`, the SCRAM client (RFC 7677 exchange, lib/pq's errors), `strconv`,
  arrays, error texts, version check, `reFK`, `detectFullTableName`, and that every SQL text
  equals a raw string literal of `drivers/postgres/postgres.go`.
- `cargo run --example why -- '<pg:// url>'` prints what the port answers or why it declines.

See `tests/fixtures/README.md` to regenerate the expectations.

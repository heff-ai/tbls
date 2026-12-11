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
  `Conn::open_another()` (database/sql's second pooled connection: `Connector.Connect`
  again with the same configuration, without a Ping).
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
  connection attempt, including those of database/sql's second pooled connection (at
  the first per-table query, when the schema has a table). `$HOME`, else the home directory
  of the uid in `/etc/passwd` (`pqutil.Home`); `$USER`, else the uid's name.
- Connection errors while connecting: `EOF` / `unexpected EOF`, `read tcp L->R: i/o timeout`,
  `read tcp L->R: read: connection reset by peer`, TLS alerts, `pq: server error: ...` (a
  plain-text `E` such as "could not fork"), `pq: unknown response for startup: "(D)
  DataRow"`, `pq: cancellation key longer than 256 bytes`, protocol version mismatch.
- Text-format results for every query; `$1::oid` arguments in text; `pq.Array` parsing of
  `name[]` (`GenericArray` into `[]sql.NullString`, `StringArray` for enum labels), with the
  Go error texts wrapped as database/sql does (`sql: Scan error on column index N, name "x":
  ...`), including `convertAssign`'s for a table oid that is not a `uint64` (`converting
  driver.Value type []uint8 ("abc") to a uint64: invalid syntax`, `string` for a
  text/varchar/"char" column, `value out of range` as `strconv.ParseUint` decides).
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

## Platforms (D11, ADR-022; 2026-12-11)

lib/pq's per-OS code (`internal/pqutil`) is reproduced for linux, darwin and windows:

- `pqutil.User()`: windows `GetUserNameExW(NameSamCompatible)` without the domain
  (`gosys::user`); elsewhere `$USER`, then `user.Current().Username` (linux `/etc/passwd`,
  darwin libSystem's `getpwuid_r` with Go's `user: unknown userid N` error).
- `pqutil.Home()`: windows `%APPDATA%\postgresql` (for `.pgpass`, `.pg_service.conf` and the
  SSL files alike); elsewhere `$HOME`, then `user.Current().HomeDir` (empty when that fails,
  as lib/pq ignores the error), `.postgresql` for the SSL files.
- `.pgpass`: the `0x77` permission warning only off windows; `pqutil.SSLKeyPermissions` is a
  no-op on windows (`perm_unsupported.go`).
- Paths are the running OS's `filepath.Join`/`IsAbs` (`gosys::filepath`): a host such as
  `C:\pg` is a unix-socket directory on windows, `/tmp` is not.
- Unix sockets: `gonet::unix` (linux and windows `@` abstract names, darwin `@` as a file
  name, Go's `EINVAL` for names too long for `sun_path`, `socket:`/`connect:` texts);
  windows dials `AF_UNIX` through Winsock as Go does.
- File errors: `gosys::osfile` (`open`/`read`/`stat` texts of the running OS); socket errors
  name `wsarecv`/`wsasend` on windows.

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
- Values lib/pq would decode as non-text types into string destinations, non-UTF-8 text; an
  empty `bool` value (lib/pq's `textDecode` reads `s[0]` in `rows.Next` and Go panics).
- database/sql's second pooled connection reaching another server than the first (see below).
- Server error texts that are not UTF-8 (a server whose `lc_messages` is in a legacy encoding
  before `client_encoding` applies): Go prints the raw bytes.
- Two or more run-time parameters (unknown DSN keys) when the startup fails: Go sends them in
  map order, so the parameter the server rejects first is random (`pq: unrecognized
  configuration parameter "..."`); two run-time parameters whose names differ only in case
  (the server keeps the last, at random).
- `target_session_attrs=prefer-standby` when no host connects: lib/pq's `goto restartAll`
  checks the configured value, not the reset one, so Go retries every host forever.

stderr: the `.pgpass` warning is printed when lib/pq prints it, except that the warnings of a
connection attempt that declines are dropped (the Go original prints its own). If cmd-rs
declines after the analysis (an output it does not port), the Go original prints them again
(verified: `doc` with an ER diagram graphviz-pure rejects prints 4 warnings, Go 2). `pq::conn::
defer_warnings()` / `take_warnings()` let a caller collect the warnings and print them only
when it answers (not wired in cmd-rs yet).

database/sql's pool: Go runs the per-table queries on a second pooled connection while the
table list is still open. The port opens that connection where Go does (the first table) and
keeps it open, so its `.pgpass` warnings and its errors are Go's (a role with
`CONNECTION LIMIT 1` fails with `pq: too many connections for role "..." (53300)`), but it
reads every result on the first connection (the server answers are the same). With several
hosts that second connection can reach another server (lib/pq moves on when the first host
admits one connection of the role, or fails over): Go then asks the other server with the
first one's table oids. The port declines when the second connection's host (index in the
host list, peer address or socket path) differs from the first's.

Not modeled: which pooled connection runs which query. A server that ends an idle
connection while Go's pool holds it (`idle_session_timeout`) makes Go reconnect (and print
the `.pgpass` warning once more) where the port's busy connection never idles.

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
- Adversarial verification (2026-12-11, `tests/probes/adv_*.txt`): the 224 cases above
  re-run unchanged (221 / 3 / 0), then 642 new cases against throwaway `w7v-*` servers
  (`adv_containers.sh.txt`: PostgreSQL 15 and 18 with expired, chain, leaf-only, no-SAN,
  wildcard, Ed25519, P-384 and RSA certificates, TLS 1.3-only and TLS 1.2 CBC-only servers,
  a UNIX-socket server; `adv_schema.sql.txt`; roles with `CONNECTION LIMIT`, `debug5`
  messages, odd database settings) and two more fake servers (`adv_fakesrv2.py.txt`: SCRAM
  edge cases, startup errors; `adv_fakesrv3.py.txt`: odd `version()` strings and catalog
  values). `run.py.txt` now also reports a decline whose output through the fallback
  differs.

| verifier cases | total | identical | declined | mismatched |
|---|---:|---:|---:|---:|
| TLS certificates/versions, sslrootcert/sslcert/sslkey files, `sslinline`, `PG*`, DSN/URL oddities, `.pgpass`, service files (`adv_cases.py.txt`) | 372 | 355 | 15 | 2 * |
| schemas (`adv_schema.sql.txt`, base.sql with odd settings), every output format, roles and databases that refuse logins | 108 | 108 | 0 | 0 |
| fake servers: SCRAM, startup errors, `version()`, oid scans | 82 | 75 | 7 | 0 |
| regressions of the fixes below, UNIX sockets, `dsn.tls`, warnings around declines | 80 | 65 | 15 | 0 |
| **all** | **642** | **603** | **37** | **2 *** |

  \* Not this crate: `out -t xlsx` (zip bytes, ADR-015) and `out -t svg` (graphviz-pure,
  ADR-009). Fixed by the verifier (each was a mismatch first): the second pooled
  connection (a `CONNECTION LIMIT 1` role succeeded instead of Go's `too many connections`),
  run-time parameters in Go's random order, `prefer-standby` retrying forever, non-UTF-8
  server error texts, `uint64` scan errors (were declines), and `.pgpass` warnings printed
  before a decline in the connection phase (Go then printed them again). Declines that
  remain: TLS handshakes the server rejects (`crates/gohttp`), dburl's `%#v` dump with a
  pointer (`datasource-rs`), a `.pgpass` line over 64 KiB, `replication=true`, a startup
  packet with an empty key, a truncated `R` message (Go panics), an unexpected Bind response
  (`pq: unexpected Bind response`, protocol surprise), and the declines listed above.
- Second adversarial verification (2026-12-11, `tests/probes/adv2_*.txt`, results in
  `adv2_result.txt`): the 224 cases above (221 / 3 / 0) and the first verifier's fake-server
  suites (fake2 37 / 3 / 0, fake3 24 / 4 / 0, fake3b 14 / 0 / 0) re-run unchanged, then 2,328
  new cases against throwaway `w7x-*` servers (`adv2_containers.sh.txt`): PostgreSQL 10, 11,
  12, 13, 14, 16, 17 (alpine) and 15, 18 with `testdata/ddl` and `adv2_schema.sql.txt`
  (inheritance, foreign tables, identity / stored / virtual generated columns, dropped
  columns, extension types, overloaded / aggregate / window functions, constraint triggers,
  hash and default partitions, temporal foreign keys, every `can not parse foreign key` /
  `not found` / `can not detect table name` path), role settings (`statement_timeout`,
  `transaction_timeout`, `idle_session_timeout`, `search_path`, `role`, read-only,
  `debug_print_parse`), catalogs whose deparse fails in the middle of a result, every
  pg_hba method (ident, LDAP, RADIUS, PAM, GSS, reject, cert, no entry), certificates Go
  rejects or accepts in odd ways (P-521, SHA-1, EKU/KU, critical extension, URI SANs,
  negative serial, RSA-PSS, RSA 1024 / 8200, NotBefore in the future, non-CA, name-constrained
  and pathlen intermediates) and TLS parameters (CBC, ChaCha20, CCM, P-384 / P-521 / X448 /
  FFDHE groups), two scripted servers (`adv2_fakesrv4.py.txt`: odd values in every catalog
  column; `adv2_fakesrv5.py.txt`: SSLRequest answers and malformed
  startup messages), and a sweep of every lib/pq key and `PG*` variable with 15 odd values.

| second verifier cases | total | identical | declined | mismatched |
|---|---:|---:|---:|---:|
| PostgreSQL 10-18 × testdata / `adv2_schema`: json, md, yaml, dot, mermaid, plantuml, config, `ls`, `lint`, `doc` files | 152 | 152 | 0 | 0 |
| role settings and privileges | 66 | 62 | 4 | 0 |
| certificates and TLS parameters | 211 | 113 | 98 † | 0 |
| pg_hba methods, `.pgpass` warnings with `idle_session_timeout` | 84 | 81 | 3 | 0 |
| catalogs that fail to deparse mid-result | 36 | 36 | 0 | 0 |
| `target_session_attrs` on 10-17, read-only roles, `TimeZone` | 161 | 161 | 0 | 0 |
| multi-host: the second pooled connection on another server | 22 | 18 | 4 ‡ | 0 |
| SCRAM iteration counts, odd role / database names, passwords, `.pgpass` | 68 | 67 | 1 | 0 |
| fake catalog values (`adv2_fakesrv4`) | 104 | 82 | 22 | 0 |
| fake SSLRequest answers, malformed startup messages | 74 | 39 | 35 | 0 |
| every lib/pq key and `PG*` variable × 15 values | 1,350 | 1,350 | 0 | 0 |
| **all** | **2,328** | **2,161** | **167** | **0** |

  Fixed by this verifier (each was a mismatch first): ‡ database/sql's second pooled
  connection reaching another host of a multi-host DSN (a role with `CONNECTION LIMIT 1` on
  the first host: Go asked the second server with the first one's table oids and printed
  tables without columns; the port answered from the first server) now declines; an empty
  `bool` value (Go panics in lib/pq's `textDecode`) and an ErrorResponse without its NUL
  terminators while connecting (Go panics in `readBuf`) decline instead of answering. Also
  lib/pq's PBKDF2 now keys HMAC once (a 20,000-byte password took 3 s in a debug build,
  enough to trip a `connect_timeout` Go meets). † Declines that belong to `crates/gohttp`:
  P-521 server certificates, an unknown critical extension or URI-only SANs, a negative
  serial, a name-constrained intermediate, RSA-PSS and RSA > 8192-bit keys, CBC-only and CCM-
  only servers, X448 / FFDHE-only groups, a handshake the server rejects. The other declines:
  Go's own non-determinism (`idle_session_timeout=1`, `transaction_timeout=1`: Go fails with
  `driver: bad connection` or not), Go panics on fake servers, `binary_parameters` against
  the scripted server, a text-typed `is_nullable`, dburl's `%#v` dump (`datasource-rs`).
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

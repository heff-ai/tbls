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
  (lib/pq `conn.query`: simple protocol without arguments, extended protocol with them).
- `pq::conn::Db`: database/sql's pool (`from_conn`, `query`, `query_held`, `release`).
- `pq::conn::defer_warnings()` / `take_warnings()`: collect lib/pq's stderr warnings instead
  of printing them.
- Re-exports `schema_rs::{Error, Result}`. `Error::Go(msg)` displays exactly the Go
  `err.Error()`; `Error::Unsupported(reason)` only carries a recorded Go panic (ADR-024) or
  another crate's own `Unsupported`.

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

## No fallback to Go (wave 11, P7)

Nothing declines to the Go original any more. What used to (and what happens now):

- After the connection is established, lib/pq's `handleError` and database/sql's pool are
  modelled (`pq::conn::Db`): `EOF` / `unexpected EOF`, a write that sent nothing
  (`safeRetryError`) and FATAL server errors are `driver.ErrBadConn`, and `db.Query` retries
  (two attempts on the most recently used idle connection or a new one, then one on a new
  connection; `driver: bad connection` when all fail); other I/O errors are Go's
  `net.OpError` texts (`read tcp L->R: read: connection reset by peer`, `read unix
  @->/path: ...`) and the connection is dropped. `db.Ping` is not retried (any failure of
  lib/pq's `Ping` is `driver: bad connection`). At most two idle connections, the most
  recently returned first; the per-table queries run on the pool's second connection while
  the table list holds the first, as in Go (with several hosts it may be another server,
  which then answers them, as Go asks it).
- Result values are decoded as lib/pq's `decode` does (`pq::value`): text and binary
  formats (lib/pq asks for `bytea`, `int2/4/8` and `uuid` in binary in prepared statements,
  `disable_prepared_binary_result` turns that off), `bool`, integers, floats, `bytea`
  (hex/escape), `timestamp[tz]`/`date` (`pqtime.Parse`, the session `TimeZone` through
  `tbls_expr::gotime`), `time`/`timetz`, then database/sql's `convertAssign` into `string`,
  `sql.NullString`, `uint64`, `bool` and `pq.Array` with Go's texts. A decode error ends the
  rows (`rows.Next` returns it; tbls never checks `rows.Err()`); a value lib/pq panics on (an
  empty `bool`, a binary integer shorter than its width) is Go's panic where Go's loop
  reaches it (`Rows::end`, ADR-024).
- Malformed messages: lib/pq's `readBuf` is reproduced (`pq::buf`, the 512-byte scratch
  capacity included), so a short message is Go's panic text (`runtime error: index out of
  range [3] with length 1`, `pq: invalid message format; expected string terminator`,
  slice bounds), exit 2; unexpected messages have lib/pq's texts (`pq: unexpected Bind
  response "(D) DataRow"`, ...); a message longer than 64 MiB is read like any other;
  multiple result sets end the rows and are drained.
- Text that is not UTF-8 (server messages in a legacy encoding, catalog values, `.pgpass`,
  service files, `PG*` variables) is carried as Go's bytes (ADR-018, `schema_rs::gostr`);
  the driver hands such answers out when the command prints Go's bytes
  (`allow_go_bytes`, set by cmd-rs: the same gate as `drivers-sqlite-rs`). `.pgpass` lines
  are read as lib/pq's `splitFields` sees them (U+FFFD per invalid byte).
- Fixed orders where Go's map order is random (ADR-026, D8): run-time parameters in the
  startup packet in byte order; the first unknown service-file setting in byte order.
  `load_balance_hosts=random` shuffles the hosts at random (the documented behaviour).
- `target_session_attrs=prefer-standby` with no host reachable: Go retries for ever; the
  port stops after the second round and reports its errors (deterministic).
- `hostaddr` with an IPv6 zone is dialed (`[fe80::1%eth0]:5432`, gonet); TLS over a UNIX
  socket when the server answers `S`; a `.pgpass` or service-file line of 64 KiB or more
  ends the scan as `bufio.Scanner` does (`.pgpass`: no password; service file:
  `pq: bufio.Scanner: token too long` unless the service was complete before it).
- User lookups: the reference build has cgo, so `user.Current()` is `getpwuid_r` (NSS) on
  linux too (`pq::passwd`, Go's buffer sizes and `user: unknown userid N`).
- `GODEBUG=fips140=only`: lib/pq's MD5 password hash and SCRAM with a password shorter
  than 14 bytes panic as in Go (`panic: crypto/md5: use of MD5 is not allowed in FIPS
  140-only mode`, `panic: crypto/hmac: use of keys shorter than 112 bits is not allowed in
  FIPS 140-only mode`, exit 2). TLS under `fips140` is `crates/gohttp`'s.
- GSSAPI/SSPI: lib/pq's own errors (tbls registers no GSS provider in the reference build).
- `.pgpass` warnings go to stderr through `gostdio` when lib/pq prints them (every
  connection, the pool's new ones included).
- `Unsupported` is only returned for a recorded Go panic (ADR-024) or when `gohttp`,
  `gonet`, `gosys` or `datasource-rs` answers `Unsupported` themselves (their own sites).

Known difference: Go's `read unix` texts name the peer as the server bound its socket
(`getpeername`); the port names the path it dialed (the same for PostgreSQL, whose socket
paths are absolute). A shared-crate change would make it exact (`gonet::unix::UnixStream`
exposing the peer name).

## Proof

- Wave 11 (2026-12-11, `tests/probes/w11_*.txt`): Go `./tbls` vs the front door through
  fault-injecting proxies in front of PostgreSQL 15 (`w11_proxy.py.txt`, `w11_cmp.sh.txt`:
  connections closed, reset or answered with FATAL at chosen queries; RowDescription types
  rewritten so lib/pq decodes ints, floats, bool, bytea, uuid, timestamps, times and reads
  binary formats): 25 cases identical in stdout, stderr (a panic's first line), exit code and
  number of connections, 0 fallbacks; environment and file cases (`w11_cmp2.sh.txt`: `.pgpass`
  and service files with long lines or bytes that are not UTF-8, several unknown service
  settings, `hostaddr` with zones, `load_balance_hosts=random`, uid not in `/etc/passwd`
  with `setpriv`): identical; TLS over a UNIX socket (`w11_unix_tls.py.txt`): identical but
  for the peer name noted above. `tests/live.rs` (117 cases) and the offline suites
  unchanged.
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

## Integration pass (wave 11, 2026-12-13)

- lib/pq scans the key=value DSN by runes: a byte that is not UTF-8 (`%FF` in the URL) is
  U+FFFD on the wire, as in Go (`pq: database "testdb\uFFFD" does not exist`). Test
  `dsn_bytes_are_runes`.
- `go_bytes_gate` no longer stops: the front door enables Go bytes for every command.

## TLS 1.2 servers with only CBC suites (R2, 2026-12-13, ADR-031)

lib/pq's `ssl` upgrade calls `gohttp::tls::client_redial`: when the server refuses rustls' offer
for lack of a shared suite (Go's ClientHello also offers four ECDHE CBC suites), a second
connection is dialed (same address and `connect_timeout` deadline, the SSLRequest again unless
`sslnegotiation=direct`) and Go's ClientHello is sent through tlskit with every setting kept;
certificate and host name failures are never retried. The CBC-only "declines that belong to
`crates/gohttp`" above now connect as Go does. Proof: `rust/scripts/r2_tls_fallback.py`
(PostgreSQL 15 with `ssl_ciphers=ECDHE-RSA-AES128-SHA`, TLS 1.2 only: `require`, `verify-ca`,
`verify-full`, `prefer` identical to Go; wrong CA / wrong host identical, and against a default
server one connection as Go).

# drivers-mysql-rs

Rust port of tbls `drivers/mysql` (`mysql.go`, with the `show_auto_increment` /
`hide_auto_increment` options) and `drivers/mariadb` (`mariadb.go`): reads a MySQL or
MariaDB database's schema into a `schema_rs::Schema` exactly as the Go driver does (tables,
views and their referenced tables through `ddl_rs::port::parse_referenced_tables`, columns
with generation expressions, indexes, PRIMARY KEY / UNIQUE / FOREIGN KEY / CHECK
constraints, triggers, relations including foreign keys to other databases, stored
procedures and functions, `driver.name` / `driver.database_version` / `driver.meta.dict`).

It talks to the server with its own pure-Rust MySQL protocol client (`proto`), written after
go-sql-driver/mysql v1.10.1 so the server sees the same session: no C, no FFI; TLS and
X.509 come from `crates/gohttp` (rustls + RustCrypto), Ed25519 from `curve25519-dalek`,
zlib from `miniz_oxide`.

```rust
use drivers_mysql_rs::{Mysql, Options};
// datasource_rs::analyze(&Dsn::new("my://root:mypass@localhost:33308/testdb?hide_auto_increment"))
// gives SqlTarget { kind: Mysql, schema_name: "testdb",
//                   driver_dsn: "root:mypass@tcp(localhost:33308)/testdb",
//                   hide_auto_increment: true, .. }
let opts = Options { show_auto_increment: false, hide_auto_increment: true };
let driver = Mysql::open("root:mypass@tcp(localhost:33308)/testdb", opts)?; // dburl.Open + Ping
let mut s = schema_rs::Schema::new();
s.name = "testdb".to_string();
driver.analyze(&mut s)?;
```

## Public API

- `Mysql::open(driver_dsn, Options)` / `Mysql::open_mariadb(driver_dsn, Options)`: what
  `datasource.Analyze` does for the `mysql` dburl driver (`dburl.Open` = go-sql-driver
  `ParseDSN` of the driver DSN, then `db.Ping()`), then `mysql.New` / `mariadb.New`.
  `Mysql::new(Conn, Options)`, `Mysql::new_mariadb(Conn, Options)` (the connection seeds
  the pool as `db.Ping()` leaves it), `enable_maria_mode()`.
- `Mysql::analyze(&self, &mut Schema)` (Go `Analyze`, with the process-wide support flags),
  `Mysql::analyze_with_support(&self, &mut Schema, &mut Support)` (explicit flags),
  `Mysql::info()` (Go `Info`), `support()` (snapshot of the process-wide flags).
- `Options { show_auto_increment, hide_auto_increment }` (`mysql.ShowAutoIcrrement()`,
  `mysql.HideAutoIcrrement()`; both set: show wins, as in Go's `switch`).
- `dsn::parse_dsn`, `dsn::Config`, `dsn::parse_duration`, `dsn::load_location`,
  `proto::Conn` (`connect`, `ping`, `exec`), `tls::register_dsn_tls`.
- Re-exports `schema_rs::{Error, Result}`. `Error::Go(msg)` displays exactly the Go
  `err.Error()`; `Error::Unsupported(reason)` only carries a recorded Go panic (ADR-024) or
  another crate's own `Unsupported` (`gohttp`, `gonet`).

## Connection (go-sql-driver/mysql v1.10.1)

- DSN: `dsn::parse_dsn` is go-sql-driver's `ParseDSN` + `Config.normalize` with every
  parameter and every error text (`invalid DSN: ...`, `invalid bool value: x`,
  `time: invalid duration "x"`, `strconv.Atoi: parsing "x": invalid syntax`,
  `invalid dbname "..."`, `unknown time zone X`, `default addr for network 'x' unknown`,
  `invalid value / unknown config name: x`, `invalid value / unknown server pub key name: x`,
  `invalid DSN: interpolateParams can not be used with unsafe collations`, ...). `loc` is
  checked like `time.LoadLocation` (system zoneinfo directories, then the zone list of Go
  1.27.3's embedded tzdata, `src/tznames.txt`, as in the `timetzdata` builds).
- Networks: `tcp` (`tcp4`, `tcp6`) through `crates/gonet` (Go's resolver and dial texts,
  `timeout` as the dial deadline), `unix` sockets (`my+unix://`, Go's `dial unix ...`
  texts, abstract `@names`), unknown networks (`dial foo: unknown network foo`).
- Handshake v10 with go-sql-driver's capability flags (`clientFoundRows`, `compress`,
  `multiStatements` add theirs), the `collation` id (`unknown collation: "x"` when a
  charset is set too), the database, connection attributes (plus `connectionAttributes`),
  TLS after the SSL request (`src/tls.rs`: `tls=true|false|skip-verify|preferred|<name>`,
  `allowFallbackToPlaintext`, tbls' `dsn.tls`, TLS over unix sockets).
- Authentication (`mc.auth` / `handleAuthResult`): `mysql_native_password`
  (`allowNativePasswords=false` gives Go's error), `caching_sha2_password` (fast path; full
  path in clear text over TLS or a unix socket, otherwise with the server's RSA public key,
  RSA-OAEP(SHA-1), RustCrypto `rsa`), `sha256_password` (clear text over TLS, else the
  server's key), `mysql_clear_password` (`allowCleartextPasswords`), `mysql_old_password` /
  the old auth-switch request (`allowOldPasswords`, pre-4.1 scramble), MariaDB
  `client_ed25519` (`curve25519-dalek`), unknown plugins and initial plugins that fail
  (go-sql-driver's `[mysql] <date> <time> ...` log lines on stderr, in Go's local time), the
  auth-switch request, a second switch (`malformed packet`), `no pem data found, ...`.
- After authentication: zlib compression (`compress=true`, `miniz_oxide`), `maxAllowedPacket`
  (`0` or negative: `SELECT @@max_allowed_packet`; a query larger than it:
  `packet for query is too large...`, a prepared statement: the three logged attempts and
  `driver: bad connection` of `database/sql`'s retries), `SET NAMES <charset> [COLLATE
  <collation>]` for each `charset` until one works, the other parameters as one
  `SET k = v, ...` (system variables), then `COM_PING` (`db.Ping()`).
- `readTimeout` / `writeTimeout` become socket timeouts; `rejectReadOnly`,
  `checkConnLiveness`, `allowAllFiles`, `parseTime`, `loc`, `timeTruncate` change nothing
  tbls can observe (no read-only errors, no LOCAL INFILE, no temporal values scanned).
- Queries with arguments go through `COM_STMT_PREPARE` / `COM_STMT_EXECUTE` (binary result
  sets) and `COM_STMT_CLOSE`, as `database/sql` does; with `interpolateParams=true` the
  arguments are interpolated client-side (`mc.interpolateParams`, backslash or quote
  escaping per the server's `NO_BACKSLASH_ESCAPES` status) into a `COM_QUERY`. Queries
  without arguments use `COM_QUERY` (text result sets). `columnsWithAlias` names columns
  `table.column`. Values convert to Go strings as `convertAssign` does.
- Server errors print as `MySQLError.Error()` (`Error 1045 (28000): Access denied ...`,
  `Error 1049 (42000): Unknown database ...`, `Error 1040 (08004): Too many connections`);
  a server that closes or resets the connection (also a TLS alert after the handshake, e.g.
  a client certificate the server rejects) gives Go's `[mysql] ... packets.go:58 <error>`
  log line and `invalid connection`; `unsupported protocol version N...`,
  `MySQL server does not support required protocol 41+`.
- go-sql-driver's log lines are kept until the operation ends, then printed (`gostdio`).
- The SQL is `mysql.go`'s byte for byte (`queries.rs`; a unit test checks each string against
  `drivers/mysql/mysql.go`).
- `database/sql`'s pool is modelled (`Pool` in `mysql.rs`; tbls sets no limits, so at most
  `defaultMaxIdleConns` = 2 idle connections): each query takes the most recently released
  idle connection or opens a new one (a full go-sql-driver connect, its log lines and errors
  included, e.g. `max_user_connections`). The tables query's rows stay open on their
  connection until the loop ends, so `SHOW CREATE TABLE` / the view definition query run on
  a second connection, as in Go. A reused connection first gets `ResetSession`'s liveness
  check (`checkConnLiveness`, a non-blocking read on the raw socket, under TLS too).
  `driver.ErrBadConn` (a prepared statement larger than `maxAllowedPacket`, a failed
  liveness check, a write that sent nothing, `rejectReadOnly`) closes the connection and
  retries like `db.retry`: twice from the pool, then on a new connection.
- Rows are read eagerly and processed in the same order. A read error in the middle of a
  result set (the server or a proxy closes the connection) ends the rows like `rows.Next()`:
  the Go driver never checks `rows.Err()`, so the analysis goes on with the rows read so far,
  the connection is discarded and the next query runs on another one; the
  `packets.go:... unexpected EOF` log line is printed when processing reaches it (not when
  processing an earlier row fails first). `QueryRow(SELECT version())` returns such an error
  (`Row.Scan` closes the rows). With two or more system variables Go builds the `SET` in random map order:
  the port uses the names' byte order (ADR-026), one of Go's orders.
- go-sql-driver requests MariaDB's `CACHE_METADATA` extended capability when the server has
  it (MariaDB 10.6+); this client does not (metadata is then always sent): no visible effect.
  The connection attribute `_client_name` is `tbls-drivers-mysql-rs` (Go:
  `Go-MySQL-Driver`), `_os`/`_platform` are Rust's names: only visible server-side in
  `performance_schema`.

## Faithfulness notes (all kept from Go)

- `supportGeneratedColumn` / `supportCheckConstraint` are package variables that `Analyze`
  only ever sets to `false`: after a MySQL < 5.7.6 (MariaDB < 10.2) analysis, every later
  analysis in the process drops generation expressions (the `extra` is printed as
  `VIRTUAL GENERATED`); after MySQL < 8.0.16 (MariaDB < 10.2.1), it skips CHECK constraints.
  `analyze` keeps that with a process-wide `Support`; MySQL 5.7 never gets CHECK constraints.
- MySQL version parsing is aquasecurity/go-version's (`malformed version: ...` is a Go error);
  in maria mode only the part before the first `-` is parsed.
- The functions query reads every non-system database, not only the analyzed one.
- Index columns come from `GROUP_CONCAT` joined to `information_schema.columns`: functional
  key parts disappear (an index made only of them is dropped), and lists longer than
  `group_concat_max_len` are truncated.
- MariaDB CHECK constraints are joined on schema + name only: two tables with a CHECK of the
  same name each get both (duplicated) constraints.
- `SHOW CREATE TABLE` splices the table name unescaped: a name with a backtick is a server
  syntax error, returned as Go does.
- `parseFK` re-parses the relation def: a parent table with a space fails
  (`can not parse foreign key: ...`), a column named `a, b` fails
  (`not found column 'a' on table ...`), a parent named `"q"` loses its quotes and becomes an
  external table, a parent in another database becomes an external table with placeholder
  columns (a local table literally named `otherdb.t` is used instead).
- The relation def is taken before `ON UPDATE` / `ON DELETE` are appended to the constraint
  def; RESTRICT and NO ACTION are omitted.
- `reAI` / `reFK` use Go's ASCII `\d` / `\s`.

## No fallback to Go (wave 11, P7)

Nothing declines to the Go original any more. What used to (and what happens now):

- `strict` in the DSN, a short handshake scramble, an empty RSA seed, a constraint of a
  table `information_schema.tables` did not list, a server key that is not RSA (`panic:
  interface conversion: interface {} is *ecdsa.PublicKey, not *rsa.PublicKey`, and the
  ed25519/ecdh/dsa variants), a packet shorter than what go-sql-driver slices from it: Go's
  panic (ADR-024: first line, exit 2).
- Timeouts: a deadline that passes is Go's `read tcp L->R: i/o timeout` (logged,
  `invalid connection`); a `readTimeout`/`writeTimeout` below 1 µs fails at once (Go's
  deadline has passed before its read or write starts).
- Write errors as `writePacket`: nothing written yet is logged (`packets.go:155 ...`) and
  `driver.ErrBadConn` for commands (`bad connection` while connecting); a partial write is
  Go's `net.OpError` text; writes after the connection was closed are `use of closed network
  connection`. `rejectReadOnly` errors close the connection (COM_QUIT) and are
  `driver.ErrBadConn`.
- database/sql's pool: an idle connection that fails `ResetSession`'s liveness check is logged
  (`connection.go:803 closing bad idle connection: EOF`) and the query retried on another
  connection (two attempts on idle or new connections, then a new one).
- Packets out of sequence: `[warn] unexpected sequence nr` logged, then `commands out of
  sync` errors as go-sql-driver; zlib errors with Go's texts; `LOCAL INFILE` requests
  answered as go-sql-driver does (a file is sent only with `allowAllFiles=true`; otherwise
  `local file 'x' is not registered`); further result sets (`multiStatements`) drained.
- Values: floats (`strconv.FormatFloat` 'g' for float32/float64), `time.Time` with
  `parseTime=true` (`loc` through `tbls_expr::gotime`, RFC 3339 into strings), binary
  temporal values formatted as go-sql-driver does, conversion errors (`strconv.ParseInt:
  ...`) ending the rows as `rows.Next` does, unknown field types (`unknown field type N`).
- `SELECT @@max_allowed_packet` read as bytes (`EOF` without a row); `maxAllowedPacket` as
  Go's `int` (a server value of 0 makes every packet too large, as in Go).
- `SET NAMES` tries every charset in turn whatever the error; the DSN's system variables
  are set in byte order of their names (ADR-026, D8: Go's map order is random).
- Text that is not UTF-8 (values, column and table names, error messages, plugin names,
  server key data) is carried as Go's bytes (ADR-018); the driver hands such answers out
  when the command prints Go's bytes (`allow_go_bytes`, the same gate as
  `drivers-sqlite-rs`). `tests/live.rs` checks `maria_binary` against Go's output this way.
- `loc`: `time.LoadLocation` as Go (`ZONEINFO`, system zone directories, the tzdata the
  reference build embeds), via `tbls_expr::gotime`.
- Networks `udp*`, `ip*`, `unixgram`, `unixpacket`: Go dials them and then waits for a
  handshake that never comes (or fails at the first read); the port answers at once with
  `dial <net> <addr>: the MySQL protocol needs a stream network (tcp or unix)` (exit 1).
- Unix sockets through `gonet::unix` on every platform (abstract `@` names, NUL bytes and
  long names as Go reports them).
- go-version pre-release comparison (`aquasecurity/go-version`: parts, `x` wildcard) and
  segment overflow errors (`error parsing version: strconv.ParseUint: ...`).
- `GODEBUG=fips140=only`: `mysql_native_password` panics as Go (`panic: crypto/sha1: use of
  SHA-1 is not allowed in FIPS 140-only mode`); RSA-OAEP with SHA-1 fails with Go's
  `crypto/rsa: use of hash functions other than SHA-2 or SHA-3 is not allowed in FIPS
  140-only mode`. TLS under `fips140` is `crates/gohttp`'s.
- go-sql-driver's log lines go to stderr through `gostdio` (a failing stderr is dropped as
  Go's logger drops it).

## Proof

- Wave 11 (2026-12-11): `tests/live.rs` 142 checks (`maria_binary` now compared with Go's
  output under `allow_go_bytes`); Go `./tbls` vs `examples/analyze` through a fault-injecting
  proxy in front of MySQL 8 (closes, resets, FIN after an answer, `rejectReadOnly` errors at
  chosen commands): identical errors, log lines and connection counts (one reset case raced
  FIN against RST in the proxy itself); `readTimeout`/`writeTimeout` 1 ns..2 ms and
  `maxAllowedPacket` 200/1100 (with and without `compress`): identical.
Differential against Go `./tbls` (2026-12-10), probe sources in `tests/probes/`:

- `dsnprobe.go.txt` (go-sql-driver `ParseDSN` per line, a scratch module with
  `github.com/go-sql-driver/mysql v1.10.1`) vs `cargo run --example dsnprobe`, on the corpus
  of `dsncorpus.py.txt` (every parameter with valid and invalid values, malformed DSNs,
  4,000 random combinations) and on every zone name of `/usr/share/zoneinfo` and Go's
  tzdata plus junk names.
- `run.py.txt my_cases.py.txt`: Go `./tbls` and the front door (`RUST_ANYTHING_FALLBACK_LOG`
  counts declines) on the same config, comparing stdout, stderr and exit code (go-sql-driver
  log timestamps and ephemeral ports normalized). Servers: `start-servers.sh.txt`
  (throwaway MySQL 8.4.13, MySQL 5.7.44 and MariaDB 10.5.29, all with TLS, unix sockets
  bind-mounted, users for every plugin, `auth_ed25519` on MariaDB), `fakemy.py.txt`
  (scripted servers for mysql_clear_password, mysql_old_password, unknown plugins, closed /
  reset connections, malformed handshakes, bad public keys), the shared compose servers
  (connect only).
- The wave-4 TLS list (`rust/datasource-http-rs/tests/probes/my_cases.py.txt`) rerun on
  these servers (ports mapped, the other-CA server dropped).
- Results: `result_dsn.txt`, `result_my_cases.txt`, `result_wave4_cases.txt`.

| cases | total | identical | declined | mismatched |
|---|---:|---:|---:|---:|
| `ParseDSN` corpus (`dsncorpus.py.txt`) | 4,756 | 4,756 | 0 | 0 |
| `loc` zone names | 638 | 638 | 0 | 0 |
| `my_cases.py.txt` (front door) | 276 | 262 | 14 | 0 |
| wave-4 TLS cases on the w7 servers | 61 | 61 | 0 | 0 |

Declines in `my_cases.py.txt`: `strict=true` (Go panics, 3), MySQL 5.7 over TLS (Go
and rustls both get a `handshake_failure` alert, gohttp declines it, 8), `readTimeout` /
`writeTimeout=1ns` (2), the `udp` transport (Go hangs, 1).

### Adversarial verification (2026-12-11)

`tests/probes/verify/`, run with the same `run.py.txt` (Go `./tbls` vs the front door):
throwaway servers `verify-servers.sh.txt` (`w7v-*`: MySQL 8.4.13, 8.0.46, 9.7.4, 5.6.51,
MariaDB 10.5.29, 11.4.14, all with TLS and unix sockets; the testdata DDLs, every
`tests/fixtures/sql` script, `adv_my8.sql.txt` / `adv_maria.sql.txt` (invisible and
functional indexes, spatial / fulltext indexes, generated columns, CHECK constraints,
partitions, composite and cross-database foreign keys, emoji names, odd defaults), users
for every auth plugin, account limits (`MAX_USER_CONNECTIONS 1/2`, `MAX_QUERIES_PER_HOUR`),
`REQUIRE SSL` / `X509`, expired and locked accounts, column-only grants); `proxy2.py.txt`
(started per case by `px.sh.txt`, TCP or unix) truncates a chosen connection after N bytes
in either direction, refuses the N-th connection, or closes a connection while it is idle in
the pool after its k-th command; `proxy.py`-style plugin rewriting (every connect logs).

| suite | cases | identical | declined | mismatched |
|---|---:|---:|---:|---:|
| `v1`: 6 servers x fixture/adv/system schemas, TLS, auth, limits, unix, params | 408 | 404 | 4 | 0 |
| `v2`: server closes a pooled connection while idle (after the k-th command) | 45 | 24 | 21 | 0 |
| `v3`: truncation of connection 1 / 2 after N bytes (TCP) | 322 | 320 | 2 | 0 |
| `v4`: truncation with compress / interpolateParams / TLS / MariaDB, connection 3, client side, refused N-th connection, `checkConnLiveness=false` | 402 | 399 | 3 | 0 |
| `v5`: `maxAllowedPacket` sweep (ErrBadConn retries) with logging connects | 171 | 171 | 0 | 0 |
| `v6`: unix-socket idle close / truncation, non-UTF-8 charsets, server `max_allowed_packet=1024` | 118 | 101 | 17 | 0 |
| `v7`: 17 MB view definitions and rows of exactly 0xffffff bytes (text, binary, compress, TLS) | 32 | 32 | 0 | 0 |
| `v8`: 50 session variables in the DSN on 6 servers (`lc_messages`, `sql_select_limit`, `max_join_size`, `resultset_metadata`, ...) | 318 | 314 | 4 | 0 |
| `my_cases.py.txt` rerun on the w7v servers (5.7 cases on 5.6) | 276 | 270 | 6 | 0 |

Found and fixed: (1) a server closing an idle pooled connection: Go's `ResetSession` notices
it and retries on another connection (exit 0 plus a `closing bad idle connection: EOF` log
line), the port failed with `invalid connection` (12 of 45 `v2` cases; now detected and
declined: whether the close arrives before the next query is timing, Go itself answers
either way); (2) a connection lost in the middle of a result set: Go silently keeps the rows
read so far (`rows.Err()` is never checked) and continues on a new connection, possibly
exiting 0 with a partial schema or failing later; the port failed at once (61 of 322 `v3`
cases); (3) `driver.ErrBadConn` retries took new connections instead of the pool's idle
ones (visible as extra connect log lines). Declines: `maria_binary` (non-UTF-8, 4),
non-UTF-8 charsets (`sjis`, `latin1` with emoji names, 10), Go panics (nil table after a
truncated or limited tables query, 8), the timing-dependent idle close (all `v2` cases that
detect it, 7 unix ones in `v6`), a write error after the server closed (`v4`, Go retries).

`tests/live.rs` (needs the compose databases, `make db`, and `TBLS_LIVE_DB=1`):

    TBLS_LIVE_DB=1 cargo test --test live            # TBLS_LIVE_CASE=<prefix> to filter

For every case of `tests/fixtures/cases.json` it creates the case's databases from
`tests/fixtures/sql`, runs the real DSN layer (`datasource_rs::analyze`) and this driver, and
compares `to_json_output(false/true)` byte for byte with what the Go probe printed, or the
exact Go error text, then drops the databases (the cases without setup only read). The
`charset`, `tls=skip-verify`, `interpolateParams` and `sql_mode` URLs are no longer
expected to decline (2026-12-10: `my8_testdb`, `my56_testdb`, `maria_testdb` 30 checks,
0 mismatches; the cases with setup scripts were not rerun, they write to the shared
servers). Without `TBLS_LIVE_DB=1` the live tests are skipped; the unit tests (DSN parsing
and error texts, durations, scrambles incl. go-sql-driver's old-password and ed25519
vectors, packet helpers, version comparison, regexes, query texts) and the fixture-index
check always run. See `tests/fixtures/README.md`.

`cargo run --example analyze -- [--maria] [--show|--hide] <driver dsn> <schema name>` prints
the JSON (or the error) for one database.

## Wave 9 (2026-12-11): Go panics (ADR-024)

A constraint of a table `information_schema.tables` does not list (`tableMap[name]` nil), a
short handshake scramble (`authData[:20]` of the 8-byte copy: `slice bounds out of range
[:20] with capacity 8`) and an empty RSA seed (`integer divide by zero`) are recorded crashes.
A short auth-switch scramble is zero-padded (Go reads stale read-buffer bytes; the server
rejects it either way). A server key that is not RSA is Go's `interface conversion` panic
(wave 11).

## Integration pass (wave 11, 2026-12-13)

- Go's bytes on the wire for DSN parts and queries holding bytes that are not UTF-8
  (`gobytes::wire`: user, password hashes, database, connection attributes, `COM_QUERY`,
  prepared arguments, interpolation); `%XX` in the database name and parameter values keeps the
  bytes (`dsn::go_unescape`). `my://.../testdb%FF` now succeeds as in Go. Test
  `percent_bytes_stay_go_bytes`; front door `w11_int_probe.py --live`.
- `go_bytes_gate` no longer stops: the front door enables Go bytes for every command.

## TLS 1.2 servers with only CBC suites (R2, 2026-12-13, ADR-031)

`Conn::start_tls` calls `gohttp::tls::client_redial`: when the server refuses rustls' offer for
lack of a shared suite (Go's ClientHello also offers four ECDHE CBC suites), a second connection
is dialed with the same settings, the server's handshake packet read and the same SSL request
sent, then Go's ClientHello goes through tlskit; the auth response is made again for that
connection's scramble (`write_handshake_response` returns it to `handle_auth_result`).
Certificate and host name failures are never retried. Proof: `rust/scripts/r2_tls_fallback.py`
(MariaDB 10.5 with `--ssl-cipher=ECDHE-RSA-AES128-SHA --tls-version=TLSv1.2`: `tls=skip-verify`,
`tls=true`, `tls=preferred`, wrong password identical to Go; wrong CA / wrong host identical,
and against a default server one connection as Go). MySQL 8 refuses that suite (blocked cipher).

# drivers-clickhouse-rs

Rust port of tbls `drivers/clickhouse` (`clickhouse.go`): reads a ClickHouse database's schema
into a `schema_rs::Schema` exactly as the Go driver does (tables of every engine with their
`create_table_query` and comment, materialized-view inner tables `.inner_id.*` hidden,
referenced tables from `dependencies_table`, columns with `<default_kind> <expression>`
defaults, the partition / sorting / primary / sampling keys as constraints, data skipping
indices, SQL user-defined functions, `driver.database_version` and the `Functions` dict
entry).

The connection is a pure-Rust port of the parts of clickhouse-go v2.51.0 (tbls' `go.mod`)
that `database/sql` + tbls use, synchronous (no async runtime): DSN parsing
(`src/dsn.rs`, every parameter `Options.fromDSN` reads), the connection strategies of
`stdConnOpener.Connect`, the native protocol at revision 54460 (`src/native.rs`,
`src/wire.rs`, `src/column.rs`: dial, optional TLS, hello, addendum, ping, settings, query
packets, LZ4-compressed blocks, the Native block format), the HTTP protocol (`src/http.rs`),
and client-side `?` binding (`src/bind.rs`). TLS and HTTP are `crates/gohttp` (Go's
`crypto/tls` / `crypto/x509` / `net/http` on rustls + RustCrypto); dial and DNS texts are
`crates/gonet`. Other dependencies: `cityhash-rs` (CityHash v1.0.2, the checksum of
compressed blocks; `no_std`, no dependencies) and `miniz_oxide` (zlib, already in gohttp's
tree). `cargo tree -e normal,build --target all`: no `*-sys` crate besides `windows-sys`, no
`cc`, `ring`, `aws-lc`, OpenSSL or WASM.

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
- `ClickHouse::new(Transport)` (Go `New`), `ClickHouse::analyze(&self, &mut Schema) ->
  Result<()>` (Go `Analyze`), `ClickHouse::info(&self) -> Result<schema_rs::Driver>` (Go
  `Info`).
- `dsn::parse(dsn) -> Result<dsn::Options>` (`fromDSN` + `setDefaults`),
  `connect(&Options) -> Result<Transport>` (`stdConnOpener.Connect`: the addresses in the
  strategy's order), `Transport::{Native, Http}`.
- `Conn::open(&Options, addr, conn_id)` (native `dial`), `Conn::ping()`, `Conn::query(sql,
  &[args]) -> Result<QueryResult>` (`string_column`, `block_rows`), `Conn::exec(sql)`,
  `Conn::server()`, `Conn::revision()`; `http::HttpConn::open(&Options, addr)`
  (`dialHttp`), `ping()`, `query(sql, &[args])`.
- Re-exports `schema_rs::{Error, Result}`. `Error::Go(msg)` displays exactly the Go
  `err.Error()`; `Error::Unsupported(reason)` means: fall back to the Go original.

## DSN parameters (clickhouse-go `fromDSN`)

All of them, with Go's error texts (`clickhouse [dsn parse]: dial timeout: time: missing unit
in duration "5"`, `strconv.ParseUint: parsing "x": invalid syntax`, `block_buffer_size must
be greater than 0`, `compress_level invalid value: ...`, `http_proxy` parse errors with
clickhouse-go's credential redaction, `tls_server_name requires secure=true`, `http with TLS
specify`, `https without TLS`, ...):

- `hosts`, `alt_hosts` and several hosts in the URL (`h1:9000,h2:9000`, also for
  `ch+http(s)://`, which Go 1.27's `net/url` would reject but clickhouse-go's `churl` accepts);
  `connection_open_strategy=in_order|round_robin` (tbls' only connection has `connID` 1, so
  round robin starts at the second address); the last address's error is reported.
- `secure`, `skip_verify`, `tls_server_name`: `tls.DialWithDialer` / the HTTPS transport
  with `InsecureSkipVerify` and `ServerName` (system roots, `SSL_CERT_FILE` /
  `SSL_CERT_DIR`, Go's verifier and error texts).
- `username`, `password`, `database`, `client_info_product` (client name in the hello, the
  query packets and the HTTP `User-Agent`), `dial_timeout`, `read_timeout` (socket
  deadlines), `compress` (`true`/`lz4`/`lz4hc`/`zstd`/`none`; `gzip`/`deflate`/`br` on native
  are Go's `unsupported compression method for native protocol`), `compress_level`,
  `block_buffer_size`, `max_compression_buffer`, `max_open_conns`, `max_idle_conns`,
  `conn_max_lifetime`, `http_proxy`, `http_path`, `debug=false`.
- Any other parameter is a server setting (`true`/`false` as 1/0, integers as integers,
  else the text): sent in every native query packet as an "important" setting, or as URL
  parameters over HTTP (`max_execution_time`, `readonly`, `max_block_size`,
  `send_logs_level`, unknown settings and their exceptions, ...).
- Go ranges over the parameters in map order; everything order-independent is reproduced.

## Native protocol extras

- Compression (`compress=lz4|lz4hc|zstd|true`): the query packet's compression flag, the
  client's empty data block in a compressed frame, and Data/Totals/Extremes blocks read
  through ClickHouse's frames (CityHash128 v1.0.2 checksum verified, LZ4 decoded; the server
  answers in LZ4 unless the user sets `network_compression_method`). The port writes LZ4
  blocks as one run of literals: valid LZ4 the server decodes like pierrec/lz4's output,
  but other bytes than Go's (only the empty block is ever compressed).
- `Log` (`send_logs_level`) and `ProfileEvents` blocks (uncompressed) are read and dropped.
- `handshake: failed to read packet from <addr> (conn_id=1, auth_db=<db>): read: EOF` (a
  server that closes before its hello, e.g. a PostgreSQL, SQL Server or MongoDB port; ch-go's
  reader wraps `io.EOF` as `read: EOF`), `[handshake] unexpected packet [<n>] from server`
  (an HTTP, TLS or MySQL port), and `clickhouse: unsupported server revision`.
- An end-of-stream packet instead of the server's hello: Go returns from the handshake
  without an error and without the revision check, and the connection goes on at revision
  54460 (reproduced).
- The server's time zone (native hello, HTTP hello query) is checked as clickhouse-go's
  `timezone.Load` does: `UTC`, `Local`, the empty name, `Fixed/UTC±HH:MM:SS` and the zones
  of Go 1.27.3's embedded tzdata (`src/tznames.txt`) are accepted; any other name declines
  (Go fails with `could not load time location: ...`, depending on the system's zoneinfo).

## HTTP protocol (`ch+http://`, `ch+https://`)

`dialHttp` + `queryHello` (`SELECT displayName(), version(), revision(), timezone()`), the
`SELECT 1` ping and the driver's queries as POSTs with `default_format=Native` and
`client_protocol_version=54460`; basic authentication from the URL over HTTP,
`X-ClickHouse-User` / `-Key` / `-SSL-Certificate-Auth` over HTTPS; `User-Agent`; settings,
`database` and `http_path` in the URL; `Accept-Encoding: gzip|deflate` and the decoding of
`Content-Encoding`; `compress=lz4|zstd` (`compress=1`, `network_compression_method`) with
native compressed frames; HTTP/1.1 only (Go's transport has a custom dialer and TLS config);
`http_proxy` or `ProxyFromEnvironment`. Errors: `sendQuery: Post "<url with ***>": <net/http
error>`, `sendQuery: [HTTP <status>] code: <code>, message: <text>` (clickhouse-go's
`parseHTTPException`, `X-ClickHouse-Exception-Code`, `__exception__` blocks, raw-body
fallback `response body: "<...>"`), `readData: code: ...` for an exception block in the
first result block, the hello and ping texts (`failed to query server hello: ...`,
`no rows returned for server hello query`, `clickhouse [ping]:: cannot ping clickhouse`),
`gzip: invalid compression level: N` / `zlib: ...`. The requests are byte for byte Go's
(`tests/http_replay.rs`).

## Column types

The driver scans only `system.*` columns (`String`, `UInt8`, `UUID`, `Array(String)`, and
`UInt32` for the HTTP hello); a table's column types reach the schema as the server's type
text. Every type checked through the front door, on ClickHouse 24.4 and 25.8 (the minimum
clickhouse-go 2.51 supports): `Variant`, `Dynamic`, `Dynamic(max_types=4)`, `JSON`,
`JSON(max_dynamic_paths=10, \`a.b\` UInt32, SKIP c)`, `Object('json')`, `Nested` (as
`n.x Array(...)`), `LowCardinality(Nullable(String))`, `Map(String, Array(Tuple(a UInt8, b
String)))`, named `Tuple`, `Enum16`, `DateTime64(6, 'Asia/Tokyo')`, `Decimal256`, `IPv4`,
`IPv6`, `Point`, `Ring`, `LineString`, `MultiLineString`, `Polygon`, `MultiPolygon`,
`FixedString`, `UUID`, `Int256`, `Bool`, `Array(Nullable(Float64))`, `Time`, `Time64(3)`,
`BFloat16`, `MATERIALIZED` / `ALIAS` columns (`tests/probes/types24.sql.txt`,
`types25.sql.txt`). Blocks the server sends with other column types (`Log`, `ProfileEvents`,
`LowCardinality`, `Nullable`, `Tuple`, `Map`, fixed-width types) are decoded and dropped.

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

Each is `Error::Unsupported`, because Go's output is not determined or not reproduced:

- `debug=true` (any true `strconv.ParseBool` value): clickhouse-go's slog debug log on
  stdout (`time=... level=DEBUG msg=...` for every packet, and `level=ERROR msg="connection
  error"` for every address that fails to connect, so this declines before dialing) is not
  ported (user-configurable logging, ADR-019: to do before `app lift`).
- Go's map order decides: two parameters failing with different errors; several settings
  with a native query exception (Go sends the settings in map order and the server reports
  the first it rejects); `connection_open_strategy=random` with several hosts.
- Exceptions in answer to the ping on ClickHouse 24 (`Database x does not exist`, sent after
  the addendum, then the server closes): Go races it with `stdDriver.Ping`'s health check
  and prints either the exception or `driver: bad connection` (fixture `01_empty.1`). On
  25.8 the exception comes in the handshake and is reproduced.
- On the native protocol, a connection that succeeded with `conn_max_lifetime` under one
  second (Go's health check at `Ping` and at each query races with it; dial and handshake
  errors are still reproduced; the HTTP transport has no such check and runs in Rust), a
  negative `dial_timeout` (native and HTTP: the dial deadline is already past), and a
  negative `read_timeout` once the handshake succeeded (the ping's read deadline is past;
  dial, TLS and handshake errors are reproduced; over HTTP net/http ignores a non-positive
  `ResponseHeaderTimeout` and the run is in Rust).
- Over HTTP, a response that fails to parse (`net/http: HTTP/1.x transport connection
  broken: ...`), except a TLS alert record (`malformed HTTP response "\x15\x03..."`, a TLS
  port answering the request): from a server that speaks first (a MySQL port, ...) Go's
  `readLoop` can parse the greeting before `writeLoop` writes the request, and then prints
  the bare error, a write error or `Unsolicited response received on idle HTTP channel` at
  random (seen 10/8/2 in 20 runs of Go `./tbls` against a MySQL port).
- A server time zone outside Go's embedded tzdata (see above).
- ZSTD-compressed frames (native with `network_compression_method=ZSTD` and compression
  on: no pure-Rust zstd decoder is linked) and `compress=br` over HTTP (no brotli decoder).
- Results whose Go output depends on Go's map order in the referenced-tables loop: a table
  referenced from two different tables (e.g. same-named views in two other databases), or
  several entries failing on different missing names (fixtures `09_cross_db_random`).
- An exception after the first result block (Go's `rows.Next` then picks at random between
  the error and the buffered blocks; e.g. `max_result_rows=1` on native, a mid-stream HTTP
  exception), totals/extremes, I/O errors and timeouts after the dial (Go's texts carry
  connection ids, addresses and the local port), connection errors gonet or gohttp decline
  (Go's cgo resolver; TLS servers with a P-521 key, only CBC, RSA key exchange or DHE suites,
  or requesting a client certificate, ...), a first HTTP block that fails to decode without an exception
  block, settings for servers older than revision 54429, non-UTF-8 strings, column types
  `src/column.rs` does not know in a block.

## Proof

Front door (`rust/app/target/debug/tbls`) against Go `./tbls`, with
`tests/probes/run.py.txt` on throwaway servers (`tests/probes/start-server.sh.txt`: ClickHouse
24.4 and 25.8, each with native TLS and HTTPS on a test CA, a user with a password); stdout,
stderr, exit code and written files compared byte for byte; a fallback counts as declined:

| corpus | cases | identical | declined | mismatched |
|---|---|---|---|---|
| `cases.py.txt` (24.4: 130 DSNs × `out -t json`, 5 DSNs × md/yaml/dot/mermaid/plantuml/config/ls/doc) | 170 | 158 | 12 | 0 |
| `cases25.py.txt` (25.8: new column types, TLS, HTTP(S), compression, errors) | 51 | 50 | 1 | 0 |
| total | 221 | 208 | 13 | 0 |

The 13 declines are the cases listed above (debug, map order, the 24.4 ping race,
`conn_max_lifetime=1ns`, negative `dial_timeout`, `compress=br`, `max_result_rows=1` on
native, a timeout message with the elapsed time, native ZSTD frames) plus two DSNs that
datasource-rs declines before this crate runs (`dburl` `%#v` with a heap pointer). Results:
`tests/probes/result_cases.txt`, `result_cases25.txt`.

Adversarial verification (2026-12-11, a second agent; re-ran both corpora above with the
same results, then wrote new cases against Go `./tbls`; results in
`tests/probes/result_adversarial.txt`):

| corpus | cases | identical | declined | mismatched |
|---|---|---|---|---|
| `adv1.py.txt` (24.4: odd DSN values, credentials, database names, schemes, hosts, settings, HTTP paths/proxies/compression, wrong-protocol ports) | 204 | 184 | 20 | 0 |
| `adv2.py.txt` (TLS terminators `tlsterm.py.txt` with `tlscerts.py.txt` certificates: expired, future, CN only, self-signed, other CA, wrong host, IP only, SHA-1, P-256/384/521, clientAuth EKU, chains, wildcard, client cert required (TLS 1.2/1.3), TLS 1.0, CBC/DHE/RSA-kx/ChaCha suites, close after handshake; `SSL_CERT_FILE`/`SSL_CERT_DIR`; scripted fake native server `fakenative.py.txt`) | 135 | 98 | 36 | 1* |
| `adv3.py.txt` (24.4: `advschema.py.txt`, 1,229 tables: every simple engine, Buffer, Merge, Distributed, Dictionary, MV with TO and inner, codecs, TTL, projections, ephemeral, 2,000 columns, 1.2 MB comments, unicode/quoted names; all output formats, `ls`, `doc`, `lint`; native, LZ4/ZSTD, HTTP gzip/deflate/LZ4/ZSTD, TLS) | 43 | 43 | 0 | 0 |
| `adv4.py.txt` (24.4: users from `advusers.sql.txt`: readonly, constraints, missing grants, host restriction, no_password, sha256/double_sha1/bcrypt, non-ASCII names, `VALID UNTIL`, ssl_certificate, settings limits) | 98 | 94 | 2 | 2* |
| `adv5.py.txt` (25.8: native-format settings, session time zones, analyzer, logs, `w7adv`, `system`, `INFORMATION_SCHEMA`, wrong ports) | 78 | 74 | 4 | 0 |
| `adv6.py.txt` (`HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` and `http_proxy=` through the logging proxy `proxy.py.txt`; proxied request heads equal Go's) | 21 | 20 | 1 | 0 |
| `adv7.py.txt` (parameter parsing: 13 parameters × 32 values, 22 `http_proxy` URLs raw and escaped, parameter pairs) | 458 | 443 | 15 | 0 |
| `adv8.py.txt` (negative and sub-second timeouts and lifetimes, `debug` with failing dials) | 24 | 15 | 9 | 0 |
| `adv9.py.txt` (control characters and non-ASCII in `client_info_product`, users, passwords, headers, `http_path`) | 54 | 51 | 3 | 0 |
| total | 1,115 | 1,022 | 90 | 3* |

\* Not reproducible by Go either: the wall-clock second in `x509: certificate has expired
... current time <t>` (the two runs straddled a second) and the server-measured `elapsed`
seconds in a `Timeout exceeded` exception (HTTP, a user with `max_execution_time=0.000001`);
the Rust output is the server's/clock's value as Go prints it.

Found and fixed by this verification (each was a mismatch first): the handshake EOF text
(`read: EOF`, 3 cases), `debug=true` with an address that fails to connect (Go logs it on
stdout), an end-of-stream packet instead of the hello (Go skips the revision check), a
server time zone Go cannot load (Go fails), a broken HTTP response from a server that
speaks first (Go is random). Made to run in Rust instead of declining: HTTP with a negative
`read_timeout` or a sub-second / negative `conn_max_lifetime`, and native dial/handshake
errors with a negative `read_timeout` or sub-second `conn_max_lifetime`.

- `tests/handshake.rs` (offline): a scripted fake native server (the `fakenative.py.txt`
  scripts) with the texts Go printed: the server closing before its hello, an end-of-stream
  hello, revisions 54000-54460, time zones, nested and padded exceptions, an unexpected
  ping answer, and `debug=true` declining before dialing.
- `tests/replay.rs` (offline, always runs): a fake server replays what ClickHouse 24.4 sent
  to the Go probe for `testdb`, a database of unicode/quoted identifiers and a failed login
  (`tests/fixtures/transcripts`); the analysis must equal the Go output, and the bytes the
  port sends must equal the bytes clickhouse-go sent (after putting in the per-run local
  address, `$USER` and host name).
- `tests/http_replay.rs` (offline): a fake HTTP server replays what ClickHouse 24.4 sent
  Go `./tbls` (plain, `compress=lz4`, `compress=gzip`, a missing database;
  `tests/fixtures/http/`, recorded with `generator/httprecord.py.txt`); every request the
  port sends must be Go's request byte for byte, and the output Go's.
- `tests/live.rs` (only with `TBLS_LIVE_DB=1`; the compose ClickHouse on `localhost:9000`,
  or `TBLS_CH_PORT=19000` for the throwaway `w7-ch` server of the same version, which is what
  this wave used so the shared server stays untouched): builds every `tests/fixtures/sql/*.sql` case on the server, analyzes each
  `-- dsn:` URL and compares `to_json_output(false/true)` byte for byte with what the Go
  probe printed, or the exact Go error text, or `Unsupported` for the cases in
  `unsupported.txt`. It creates and drops `tblsch*` databases and functions only; while
  `12_functions` runs, its functions also appear in other databases' analyses (UDFs are
  global), so do not run it during an `app replay`. Optional `TBLS_CASES=a,b` filter.
- Unit tests for DSN parsing and errors, `strconv` / `time.ParseDuration` texts, credential
  redaction, LZ4 frames, HTTP exception parsing, binding/quoting, varints, type parsing,
  block decoding, UUID text, exception text and the referenced-tables determinism rules.

See `tests/fixtures/README.md` to regenerate the expected outputs.

## Wave 9 (2026-12-11): map order (ADR-026)

The referenced-tables loop ranges over the dependencies in the server's row order (one of
Go's map orders): no decline for several referencing tables or several missing dependencies
any more (unit tests in `src/clickhouse.rs`). Still declined: `connection_open_strategy=random`
with several hosts (a user-chosen random host, not map order), `debug=true`.

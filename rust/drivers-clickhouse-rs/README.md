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
- `handshake: failed to read packet from <addr> (conn_id=1, auth_db=<db>): EOF` (a server
  that closes before its hello, e.g. a plain connection to the TLS port), and
  `clickhouse: unsupported server revision`.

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

- `debug=true`: clickhouse-go's slog debug log on stdout (`time=... level=DEBUG msg=...` for
  every packet) is not ported (user-configurable logging, ADR-019: to do before `app lift`).
- Go's map order decides: two parameters failing with different errors; several settings
  with a native query exception (Go sends the settings in map order and the server reports
  the first it rejects); `connection_open_strategy=random` with several hosts.
- Exceptions in answer to the ping on ClickHouse 24 (`Database x does not exist`, sent after
  the addendum, then the server closes): Go races it with `stdDriver.Ping`'s health check
  and prints either the exception or `driver: bad connection` (fixture `01_empty.1`). On
  25.8 the exception comes in the handshake and is reproduced.
- `conn_max_lifetime` under one second (Go's health check at `Ping` races with it) and
  negative `dial_timeout` / `read_timeout` (deadlines already past).
- ZSTD-compressed frames (native with `network_compression_method=ZSTD` and compression
  on: no pure-Rust zstd decoder is linked) and `compress=br` over HTTP (no brotli decoder).
- Results whose Go output depends on Go's map order in the referenced-tables loop: a table
  referenced from two different tables (e.g. same-named views in two other databases), or
  several entries failing on different missing names (fixtures `09_cross_db_random`).
- An exception after the first result block (Go's `rows.Next` then picks at random between
  the error and the buffered blocks; e.g. `max_result_rows=1` on native, a mid-stream HTTP
  exception), totals/extremes, I/O errors and timeouts after the dial (Go's texts carry
  connection ids, addresses and the local port), connection errors gonet or gohttp decline
  (Go's cgo resolver, ...), a first HTTP block that fails to decode without an exception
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

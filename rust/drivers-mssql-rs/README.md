# drivers-mssql-rs

Rust port of tbls `drivers/mssql` (`mssql.go`), used for `ms://`, `sqlserver://`, `mssql://`
(dburl's `sqlserver` driver). It reads a SQL Server database's schema into a
`schema_rs::Schema` exactly as the Go driver does: tables and views listed by object id,
schema-qualified names outside `dbo`, view definitions (normalized to end with `;`) and
their referenced tables through `ddl_rs::port::parse_referenced_tables`, columns (alias
types, defaults, `MS_Description` comments), PRIMARY KEY / UNIQUE / FOREIGN KEY / CHECK
constraints with system-generated names shortened to `*`, triggers, indexes, relations,
functions and procedures, `driver.name` / `driver.database_version` / `driver.meta.dict`.

It talks to the server with its own pure-Rust TDS 7.4 client (`tds`), written after
go-mssqldb v1.11.2 so the server sees the same session, and TLS from rustls on the
pure-Rust RustCrypto provider (`rustls-rustcrypto`): no C, no FFI, no ring / aws-lc.

```rust
use drivers_mssql_rs::Mssql;
// datasource_rs::analyze(&Dsn::new("ms://SA:pass@localhost:11433/testdb")) gives
// SqlTarget { kind: Mssql, schema_name: "testdb", sql_driver: "sqlserver",
//   driver_dsn: "sqlserver://SA:pass@localhost:11433/testdb?database=testdb", .. }
let driver = Mssql::open_sql("sqlserver", "sqlserver://SA:pass@localhost:11433/testdb?database=testdb")?;
let mut s = schema_rs::Schema::new();
s.name = "testdb".to_string();
driver.analyze(&mut s)?;
```

## Public API

- `Mssql::open(driver_dsn)`: what `datasource.Analyze` does for the `sqlserver` dburl driver
  (`dburl.Open` = go-mssqldb `msdsn.Parse` of the driver DSN, then `db.Ping()`), then
  `mssql.New`. `Mssql::open_sql(sql_driver, driver_dsn)` takes `SqlTarget.sql_driver` too
  (`azuresql`, i.e. a `fedauth` parameter: `Unsupported`). `Mssql::open_azuresql(url)` is
  `datasource.AnalyzeAzureSQL` (`azuresql://`): always `Unsupported` (Azure AD).
  `Mssql::new(Conn)`, `connection()`.
- `Mssql::analyze(&self, &mut Schema)` (Go `Analyze`), `Mssql::info()` (Go `Info`).
- `dsn::parse` / `dsn::Config` (msdsn), `tds::Conn` (`connect`, `query`, `exec`,
  `negotiated()` -> `Negotiated::{None, LoginOnly, Full}`).
- Re-exports `schema_rs::{Error, Result}`. `Error::Go(msg)` displays exactly the Go
  `err.Error()`; `Error::Unsupported(reason)` means: fall back to the Go original.

## Connection (go-mssqldb v1.11.2)

- PRELOGIN with go-mssqldb's fields (driver version 1.11.2, the instance name from the URL
  path, thread id, MARS off, a TRACEID unless `notraceid`).
- TLS, exactly where go-mssqldb uses it: `encrypt` not given (tbls' usual DSNs) means
  `EncryptionOff` with `TrustServerCertificate` implied: the TLS handshake runs inside TDS
  PRELOGIN packets and only the LOGIN7 packet is encrypted, the rest of the session is plain
  (the server answers `ENCRYPT_OFF`); `encrypt=true&TrustServerCertificate=true` encrypts the
  whole session; `encrypt=disable` never negotiates TLS. As with Go's `InsecureSkipVerify`
  the certificate chain and name are not checked, but the handshake signature is verified
  against the certificate's key. TLS 1.2 and 1.3 (`tlsmin=1.3`: 1.3 only).
- LOGIN7 as go-mssqldb builds it (TDS 7.4, `fUseDB | fSetLang`, `fODBC`, app name
  `go-mssqldb`, server name `host\instance`, the workstation from `/proc/sys/kernel/hostname`,
  read-only intent), SQL Server authentication.
- `db.Ping()` is `select 1;`. Queries without arguments are SQL batches; queries with
  arguments are `sp_executesql` RPCs with `@p1 nvarchar(n)` (the object id as a string, as Go
  scans and passes it). Every request after the first carries RESETCONNECTION (database/sql's
  `ResetSession` on the pooled connection).
- Responses are interpreted like go-mssqldb's token reader and `Rows`: ERROR tokens are
  collected until a DONE / DONEPROC with an error, the error prints as `mssql.Error.Error()`
  (`mssql: <message> (<number>)`, one line per collected error; the `login error: ` prefix
  go-mssqldb adds is lost because `Error()` prints the copy in `All`), DONEINPROC is not
  checked, `doneSrvError` is `SQL Server had internal error`. Values convert as
  `convertAssign` does (`int64` into `string`, NULL into `string` / `int` / `bool` is
  `sql: Scan error on column index N, name "x": converting NULL to string is unsupported`).
- The SQL is `mssql.go`'s byte for byte (`queries.rs`; a unit test checks each text against
  `drivers/mssql/mssql.go`).
- One connection serves the whole analysis, like Go's pool does here.

## Faithfulness notes (all kept from Go)

- `ms://host:port/db` becomes `sqlserver://host:port/db?database=db`: msdsn reads the path as
  an instance name (`host\db`), which the port number makes irrelevant except in PRELOGIN
  and LOGIN7. Without a port Go asks SQL Server Browser for the instance (`Unsupported`).
- A database with compatibility level 100 fails with `mssql: Incorrect syntax near '('.
  (102)` (`STRING_AGG ... WITHIN GROUP`).
- `convertSystemNamed` replaces the last `_suffix` (`PK__users__3213E83F...` -> `PK__users_*`).
- Index columns are ordered by `key_ordinal`: included columns (ordinal 0) come first, and
  partition / columnstore columns appear; a column whose name contains `, ` breaks the
  `strings.Split` (`not found column 'a' on table 'child'`).
- View definitions get a `;` appended, so `ParseReferencedTables` returns `dbo.users;`; and
  `dbo.`-qualified references never match the unqualified `dbo` table names: they become
  external tables. An encrypted view has an empty definition; an encrypted trigger (NULL
  definition) fails the Scan, as does a FK whose parent the login cannot see (NULL
  `OBJECT_NAME`).
- Relations have no `def`, and the cardinality stays unset.

## Unsupported (falls back to Go)

- (Ported 2026-12-10: TLS that verifies the server certificate, `TrustServerCertificate=false`
  with system roots or `certificate=*.pem|*.der`, through `crates/gohttp`'s Go `crypto/tls`
  inside PRELOGIN packets; errors `TLS Handshake failed: ...`, `failed to setup TLS: ...`;
  proof: 39 cases against Go, 36 identical, 3 declined, 0 mismatches, see
  `datasource-http-rs/README.md`.) Still Unsupported: `encrypt=strict` (TDS 8),
  `servercertificate`, `hostnameincertificate`, verification against an IPv6 host
  (`setupTLSCommonName`), `.der` files Go rejects (asn1 texts), handshake I/O failures; a TLS handshake with `packet size` below
  4096 (go-mssqldb fails nondeterministically: `invalid packet size` or `EOF`); every TLS
  error (Go prints `crypto/tls` texts).
- Azure AD (`azuresql://`, `fedauth`), NTLM (`DOMAIN\user`), `authenticator`, a server
  asking for federated authentication.
- Instance names without a port (SQL Server Browser), `protocol` other than `tcp`, failover
  partners, routing ENVCHANGEs, `log` other than `0`, `timezone`, `columnencryption`,
  `change password`, `packet size` not in plain decimal, ADO / ODBC connection strings,
  connection-string keys that differ only in case or several duplicate keys (Go reports one
  at random).
- Dial errors gonet declines (Go's cgo resolver, ...; others print go-mssqldb's
  `unable to open tcp connection with host '<host>:<port>': <net.OpError>` or the bare
  `lookup ...` DNS error through `crates/gonet`), parallel `multiSubnetFailover` dials that
  fail with different texts (Go reports the last to arrive), I/O errors, malformed or unexpected TDS streams,
  RETURNVALUE / SSPI tokens, non-ASCII `varchar` values (go-mssqldb decodes them with the
  collation's code page), `text` / `ntext` / `image` / `sql_variant` result columns (none of
  `drivers/mssql`'s queries returns them), login strings outside the BMP (go-mssqldb writes
  rune counts as UTF-16 lengths).
- `keepAlive` is parsed but not applied to the socket (no effect on output).

## Proof

`tests/live.rs` (needs the compose SQL Server, `make db`, and `TBLS_LIVE_DB=1`):

    TBLS_LIVE_DB=1 cargo test --test live            # TBLS_LIVE_CASE=<prefix> to filter

For every case of `tests/fixtures/cases.json` it creates the case's databases and logins
from `tests/fixtures/sql`, runs the real DSN layer (`datasource_rs::analyze`) and this
driver, and compares `to_json_output(false/true)` byte for byte with what the Go probe
printed, or the exact Go error text, or expects `Unsupported`, then drops what it created.
`live_tls_modes` checks the TLS mode negotiated for each `encrypt` setting. Without
`TBLS_LIVE_DB=1` the live tests are skipped; the unit tests (msdsn parsing and its error
texts, LOGIN7 / PRELOGIN encoding, UCS-2, Scan errors, the converters, query texts) and the
fixture-index check always run. See `tests/fixtures/README.md`.

`cargo run --example analyze -- <tbls dsn> [--inline]` prints the JSON (or the error) for one
DSN.

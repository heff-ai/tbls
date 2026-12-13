# drivers-mssql-rs

Rust port of tbls `drivers/mssql` (`mssql.go`), used for `ms://`, `sqlserver://`, `mssql://`
(dburl's `sqlserver` driver). It reads a SQL Server database's schema into a
`schema_rs::Schema` exactly as the Go driver does: tables and views listed by object id,
schema-qualified names outside `dbo`, view definitions (normalized to end with `;`) and
their referenced tables through `ddl_rs::port::parse_referenced_tables`, columns (alias
types, defaults, `MS_Description` comments), PRIMARY KEY / UNIQUE / FOREIGN KEY / CHECK
constraints with system-generated names shortened to `*`, triggers, indexes, relations,
functions and procedures, `driver.name` / `driver.database_version` / `driver.meta.dict`.

It talks to the server with its own pure-Rust TDS 7.4 / 8.0 client (`tds`, `connect`),
written after go-mssqldb v1.11.2 so the server sees the same session, with TLS from
`crates/gohttp` (Go's `crypto/tls` / `crypto/x509` on rustls + RustCrypto) and rustls
directly for `InsecureSkipVerify` setups; NTLM on RustCrypto (MD4, MD5, HMAC, DES); Azure AD
(`azuresql://`, `fedauth=`) on `crates/azidentity`. No C, no FFI, no ring / aws-lc, no
external programs.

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
  `mssql.New`. `Mssql::open_sql(sql_driver, driver_dsn)` / `open_sql_env(.., env)` also take
  the `azuresql` driver (a `fedauth` parameter); `Mssql::open_azuresql(url)` /
  `open_azuresql_env(url, env)` is `datasource.AnalyzeAzureSQL` after `prepareAzureSQLURL`
  (the rewritten `sqlserver://` URL). `env` is Go's view of `os.Getenv` (`GoEnv`).
  `Mssql::new(Conn)`, `connection()`.
- `Mssql::analyze(&self, &mut Schema)` (Go `Analyze`), `Mssql::info()` (Go `Info`).
- `dsn::parse` / `dsn::Config` (msdsn), `tds::Conn` (`connect`, `connect_with(cfg,
  Some(&mut FedAuth))`, `query`, `exec`, `negotiated()`), `azuread::validate` (the connector's
  `validateParameters`).
- Re-exports `schema_rs::{Error, Result}`. `Error::Go(msg)` displays exactly the Go
  `err.Error()`; `Error::Unsupported` only carries a recorded Go crash or another crate's
  refusal (see "No Go fallback").

## Connection (go-mssqldb v1.11.2)

- `msdsn.Parse` in Go's order with Go's texts: `log` (`ParseUint`; it only selects what the
  driver logs and tbls sets no logger), `timezone` (`time.LoadLocation` with the embedded
  tzdata, `crates/tbls-expr`), `port`, `packet size` and `failoverport` (`ParseUint` base 0:
  `0x`, `0o`, `0b`, leading `0`, underscores), timeouts, `applicationintent`, `disableretry`,
  `protocol` (`tcp`, `admin`; others `No protocol handler is available for protocol: '..'`),
  `hostnameincertificate`, `encrypt` / `trustservercertificate` / `certificate` /
  `servercertificate` / `tlsmin` (`parseTLS`, `SetupTLS`, their conflicts and file errors),
  `columnencryption`, `multisubnetfailover`, `notraceid`, `guid conversion`, `epa enabled` /
  `MSSQL_USE_EPA`, `change password`, `workstation id`, `app name`, `serverspn`.
- Case handling as Go's: connection-string keys and `encrypt` values go through
  `strings.ToLower`, file extensions through `filepath.Ext` + `strings.ToLower`, instance names
  and NTLM user / LM password through `strings.ToUpper` (Go's simple per-rune mappings: `İ`
  lowers to `i`, `Σ` always to `σ`, `ß` and the ligatures stay as they are, the Greek with
  ypogegrammeni upper-case to their title-case forms), `yes` / `no` / `Enabled` / `Disabled`
  and the `fedauth` workflow names through `strings.EqualFold` (KELVIN SIGN folds to `k`,
  LONG S to `s`); `%q` texts (`strconv.Quote`) with Go's printability tables
  (`crates/azidentity/src/gostr.rs`).
- Dialing: SQL Server Browser for `host\instance` without a port (`getInstances` over UDP
  1434: `CLNT_UCAST_INST`, or `CLNT_UCAST_DAC` with `protocol=admin`; failures only lead to
  `no instance matching '..' returned from host '..'`; instance names compared as
  `stringForInstanceNameComparison` does and upper-cased; ports parsed base 0), then
  `tcpDialer.DialSqlConnection` (gonet: Go's resolver, dialer and `wrapConnErr` texts,
  `multiSubnetFailover`), all within the dial timeout; the failover partner when the primary
  fails (`failoverpartner`, `failoverport`, same TLS config).
- PRELOGIN with go-mssqldb's fields (driver version 1.11.2, instance, thread id, MARS off,
  TRACEID unless `notraceid`, FEDAUTHREQUIRED with federated authentication) and
  `readPrelogin` / `interpretPreloginResponse` errors.
- TLS exactly where go-mssqldb uses it: inside PRELOGIN packets (`tlsHandshakeConn`, one TDS
  message per server flight: rustls' early writes are held until the flight is read, as Go
  buffers them), for the login packet only (`ENCRYPT_OFF`) or the whole session; with
  `encrypt=strict` first on TCP with ALPN `tds/8.0` and TDS 8.0 in LOGIN7. Verifying setups
  (`TrustServerCertificate=false`, `certificate`, system roots incl. `SSL_CERT_FILE`,
  `hostnameincertificate`, a server requiring TLS with `encrypt=disable`) use `gohttp`'s Go
  `crypto/tls`; `InsecureSkipVerify` setups (the default, `trustservercertificate=true`,
  `servercertificate`'s byte comparison) use rustls with a verifier that still checks the
  handshake signature against the certificate key, also for SQL Server's self-generated v1
  certificates. Errors: `TLS Handshake failed: <crypto/tls error>`, `server certificate
  doesn't match the provided certificate`, `failed to setup TLS: ...`.
- LOGIN7 as `prepareLogin` / `sendLogin` build it (TDS 7.4 or 8.0, `fUseDB | fSetLang`,
  `fODBC`, app name, `host\instance`, workstation from `/proc/sys/kernel/hostname`, read-only
  intent, change password, rune counts as lengths as Go writes them), with SQL Server
  authentication, NTLM (`DOMAIN\user` or `authenticator=ntlm`: `integratedauth/ntlm` NEGOTIATE,
  then AUTHENTICATE with NTLMv2 / NTLM2 session response / NTLMv1 as the server's flags ask;
  Go's errors; `authenticator=krb5` and others: `provider .. not found`), or federated
  authentication (FEDAUTH feature extension; security token in LOGIN7, or the ADAL workflow:
  FEDAUTHINFO, then the token from `azuread.rs` in a FEDAUTH token packet).
- Routing ENVCHANGE: the session reconnects to the routed `host[\instance]` and port, with
  the TLS server name updated unless `hostnameincertificate` was given.
- `db.Ping()` is `select 1;`. Queries without arguments are SQL batches; queries with
  arguments are `sp_executesql` RPCs with `@p1 nvarchar(n)` (the object id as a string, as Go
  scans and passes it). Every request after the first carries RESETCONNECTION (database/sql's
  `ResetSession` on the pooled connection).
- Responses are interpreted like go-mssqldb's token reader and `Rows`: ERROR tokens are
  collected until a DONE / DONEPROC with an error, the error prints as `mssql.Error.Error()`
  (`mssql: <message> (<number>)`, one line per collected error; the `login error: ` prefix
  go-mssqldb adds is lost because `Error()` prints the copy in `All`), DONEINPROC is not
  checked, `doneSrvError` is `SQL Server had internal error`. `char`/`varchar` values are
  decoded with their collation's code page (`internal/cp`: cp437, 850, 874, 932, 936, 949,
  950, 1250-1258; tables generated from go-mssqldb by `src/cp/gen_cp.py.txt`; UTF-8 and
  Unicode-only collations as bytes). Values convert as `convertAssign` does.
- The SQL is `mssql.go`'s byte for byte (`queries.rs`; a unit test checks each text against
  `drivers/mssql/mssql.go`).
- One connection serves the whole analysis, like Go's pool does here.

## Azure AD (`azuresql://`, `fedauth=`; go-mssqldb `azuread`)

`azuread.rs` ports `validateParameters` (every workflow's parameter checks and texts,
`splitTenantAndClientID`, common credential options) and `provideActiveDirectoryToken`
(tenant from the server's STS URL or `client@tenant`, scope `<spn>/.default`, the
credential per workflow, matched case-sensitively as Go's `switch` does: other spellings get
`DefaultAzureCredential`). Credentials come from `crates/azidentity` (see its README):
service principal with secret or PEM certificate, managed identity (IMDS, App Service;
`user id` = client ID, `resource id`), workload identity, client assertion, username/password
(`applicationclientid`), environment, default chain, `ActiveDirectoryServicePrincipalAccessToken`
(security token library), and since wave 11 also `ActiveDirectoryInteractive` (browser
sign-in on the authority of the server's STS URL, ADR-020), `ActiveDirectoryDeviceCode`,
`ActiveDirectoryAzCli` / `ActiveDirectoryAzureDeveloperCli` (the `az` / `azd` CLIs, ADR-020;
the connection's tenant), `ActiveDirectoryAzurePipelines` (service connection, system token)
and `ActiveDirectoryOnBehalfOf` (secret, PEM/PKCS#12 certificate or client assertion), each
as azidentity builds it. An STS URL without `/` is go-mssqldb's `[:-1]` slice panic (D7).

## Faithfulness notes (all kept from Go)

- `ms://host:port/db` becomes `sqlserver://host:port/db?database=db`: msdsn reads the path as
  an instance name (`host\db`), which the port number makes irrelevant except in PRELOGIN
  and LOGIN7. Without a port Go asks SQL Server Browser for the instance (so
  `ms://host/db` needs a Browser that knows an instance named like the database).
- The NTLMv2 blob's timestamp is `time.Now().UnixNano()` written big-endian (go-mssqldb's,
  not the FILETIME the spec asks for), and LM / NTLMv1 hashes upper-case the password with
  Go's `strings.ToUpper`.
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

## No Go fallback (wave 11, 2026-12-11)

Nothing in this crate hands a run back to Go any more (ledger section P8 in
`rust/research/feature-parity-ledger.md`):

- Connection strings: ADO (`key=value;...`, `"`-quoted values, ADO synonyms, `server=tcp:h,port`)
  and ODBC (`odbc:`, braced values, Go's error texts with byte indexes) besides the URL form;
  values whose percent-decoding is not UTF-8 are kept as go-mssqldb's `[]rune` sees them.
- Always Encrypted (`columnencryption=true`): COLUMNENCRYPTION in LOGIN7, the server's
  acknowledgement, CEK tables and crypto metadata in COLMETADATA / RETURNVALUE, and before
  each query with arguments the `sp_describe_parameter_encryption` RPC (`@tsql`, `@params`)
  that go-mssqldb's `encryptArgs` sends (it takes the pending session reset). Catalog-view
  parameters need no encryption; a parameter that would (none in tbls' queries) fails as Go
  without a key provider: `no provider found for key store <name>`; an encrypted result
  column likewise (`decryptColumn`). Proved live against SQL Server 2019 (identical output).
- Result types `text`, `ntext`, `image`, `sql_variant` (`readLongLenType`,
  `readVariantType`) and RETURNVALUE tokens (read and dropped, as tbls asks for no output
  parameters); `varchar` bytes that are not UTF-8 in a Unicode-only collation as Go's bytes
  (ADR-018).
- TLS: `setupTLSCommonName` (a server name with `:` and a `certificate`: InsecureSkipVerify
  plus the common-name check and verification with the file as intermediates); the
  `InsecureSkipVerify` rustls config offers Go's key exchanges and, under
  `GODEBUG=fips140=on|only|debug` (`gohttp::fips140_mode`), Go's FIPS 140-3 set only (no
  X25519, AES-GCM suites); rustls failures as crypto/tls texts (`remote error: tls: ...`);
  a TLS handshake with `packet size` below 4096 prints Go's usual outcome (`... invalid
  packet size, it is longer than buffer size`; Go sometimes prints `... EOF` instead).
- `time.Duration` overflows of huge timeouts wrap as in Go (a negative dial timeout means no
  dial deadline, a non-positive connection timeout none); `timezone` with `ZONEINFO` loads as
  `time.LoadLocation`; SQL Browser for a zoned IPv6 host; non-UTF-8 Browser data
  (`strings.ToUpper` per Go: U+FFFD per invalid byte); parallel `multiSubnetFailover` dials
  report the last address's error (deterministic, one of Go's outcomes).
- Errors: socket I/O after the dial as Go's `net.OpError` texts (`read tcp L->R: read:
  connection reset by peer`, `i/o timeout`, `EOF`), malformed streams as go-mssqldb's
  `Invalid TDS stream: ...`, `convertAssign` texts for scans of other types, `sql: unknown
  driver` for an unknown database/sql driver name; Go's panics (an empty ENCRYPTION option,
  an SSPI token without integrated auth, an empty peer certificate list, an STS URL without
  `/`) are recorded crashes (D7, `godiag`).
- `epa enabled` with NTLM: over TLS 1.2 the NTLMv2 response carries go-mssqldb's
  `tls-unique` channel binding (`src/cbt.rs`: the client Finished `verify_data`, computed
  from the master secret of rustls' key log and the handshake records `TdsSock` carries;
  proof: `cbt::tests::tls_unique_like_go_probe` against crypto/tls' `TLSUnique` with
  `tests/probes/tls_unique.go.txt`, SHA-256 and SHA-384 suites, and the `ntlm-epa-tls12*`
  cases, where `fakesql.py` checks the binding against Python's `tls-unique`: Go and Rust
  both `cbt match`); over TLS 1.3 or without TLS nothing is bound, as in go-mssqldb. The
  handshakes that run in gohttp (certificate verification, `tlsmin=1.0|1.1`, the ADR-031
  second session) give the master secret through gohttp's `KeyLogWriter` and the version and
  suite through `Conn::version()` / `cipher_suite()`: `cbt::tls_unique_of` (TLS 1.0/1.1 and
  1.2 Finished PRFs of the vendored tlskit; G2). Proof: `g2-epa-*` cases of
  `tests/probes/ms_cases.py.txt` (verifying TLS 1.2, `tlsmin=1.0`, TLS 1.2 CBC-only front with
  and without verification, TLS 1.0 front): Go and Rust identical, `fakesql.py` logs `cbt
  match` for both programs; `cbt::tests::tls_unique_of_gohttp_connections_matches_the_rustls_computation`.
- TLS 1.2 servers with only CBC suites (ADR-031 point 1, G2): Go's ClientHello offers CBC
  suites, rustls' does not. When the server refuses rustls' offer (`handshake_failure`,
  `insufficient_security` or `protocol_version` before any ServerHello: `gohttp::tls::negotiation_failure`),
  the session is opened again (dial, PRELOGIN) and the handshake made with Go's ClientHello
  through gohttp's tlskit engine (`client_tlskit`), for the verifying and the
  `trustservercertificate` setups alike; every other TLS failure is returned at once. The
  server sees two connections where Go makes one. Proof: `g2-epa-verify-cbc`,
  `g2-epa-trust-cbc`, `g2-cbc-default`, `g2-verify-tls10-default` (Go and Rust identical).
- Always Encrypted values without a key store provider: go-mssqldb's recovered panic texts
  (`Unable to find provider <store> to decrypt CEK`, the index error of its
  `cekValues[ordinal]` lookup, `invalid ordinal, cekTable only has N entries`).

`Unsupported` is only passed on from `gonet` / `gohttp` / `azidentity` (recorded Go crashes;
gohttp's TLS client no longer returns it).
`tlsmin=1.0|1.1` runs on gohttp's legacy TLS path (tlskit, ADR-030), also with
`TrustServerCertificate` / `encrypt=false` (proof: SQL Server 2019 with `tlsprotocols = 1.0`,
13/13 identical to Go, [research/legacy-tls.md](../research/legacy-tls.md)).

## Needs other crates (not changed here)

- `crates/gohttp`: (1) with `insecure_skip_verify` its handshake signature check goes through
  webpki, which rejects v1 certificates (`UnsupportedCertVersion`); SQL Server's
  self-generated certificate is v1, so this crate keeps its own rustls verifier for those
  setups (`tls.rs`). (2) `net_op_error` ignores a `GoIoError` returned by a custom `Socket`
  (it formats every read error as a `net.OpError` from the addresses), so Go texts such as
  `cannot read handshake packet: EOF` from the PRELOGIN wrapper were declined in verifying
  setups (before wave 11; the GoIoError text is now passed through, `Transport::io_error`).

## Needs live verification

No Azure account or Windows domain here; everything below was proved against scripted
servers only: Entra ID token, OpenID configuration and instance discovery responses of real
tenants (shapes beyond those scripted fail with azidentity's texts), IMDS and App Service on real Azure
resources, workload identity on AKS, the FEDAUTH exchange with Azure SQL Database / Fabric
(FEDAUTHINFO from a real gateway, the redirect connection policy's routing ENVCHANGE), NTLM
against a real domain controller-backed SQL Server, SQL Server Browser on Windows, and
`encrypt=strict` against SQL Server 2022 (the fake is a TDS 8 front with a Go-compatible TLS
server).

## Proof

Differential runs against Go `./tbls` (output, stderr, exit status), harness in
`tests/probes/` (copy to a scratch directory; `README.md` there lists the setup):

| suite | cases | identical | declined | mismatched |
|---|---:|---:|---:|---:|
| `ms_cases.py.txt` (front door vs Go: TLS verification, `hostnameincertificate`, `servercertificate`, `encrypt=strict`, dsn.tls, NTLMv2 / NTLM2 / NTLMv1 / `authenticator`, SQL Browser incl. DAC, routing, collations, msdsn parameters, failover, protocol errors) | 81 | 80 | 1 | 0 |
| `az_cases.py.txt` (driver vs Go, request for request: every request's method, target, headers in order and form body, plus output: secret / certificate / assertion / workload / password / managed identity (IMDS, App Service) / environment / default chain, retries, `Retry-After`, OpenID and discovery errors, custom authority hosts, token response errors, validation errors) | 76 | 75 | 1 | 0 |
| `az_cases.py.txt` through the front door (`FRONT=1`) | 76 | 75 | 1 | 0 |
| Adversarial verification (second agent), all through the front door: | | | | |
| `verify_adv1.py.txt` (msdsn parameters, odd hosts, ports, schemes, duplicate keys, certificate files, dsn.tls; no server) | 105 | 97 | 8 | 0 |
| `verify_adv2.py.txt` (`verify_adv.sql.txt`: every column type, sparse / computed / temporal / partitioned / XML / spatial / columnstore / filtered indexes, schema-bound and encrypted views, synonyms, INSTEAD OF and disabled triggers, TVF / MTVF / TVP procedures, Unicode and bracketed names; json, yaml, md, ls, dot, plantuml, lint) | 8 | 8 | 0 | 0 |
| `verify_adv3.py.txt` (`verify_adv3.sql.txt`: ', ' in an index column, encrypted trigger, invisible FK parent, compatibility level 100, cp1252 data, logins without database / disabled / must-change, long login fields, packet sizes, encrypt modes, doc / diff / coverage) | 44 | 36 | 8 | 0 |
| `verify_adv4.py.txt` (change password on a MUST_CHANGE login, reset before each run) | 6 | 6 | 0 | 0 |
| `verify_adv5.py.txt` (TLS: wrong host, CN only, wildcard, IP only, SHA-1, RSA 1024, expired, not yet valid, ECDSA P-256 / P-384, Ed25519, RSA-PSS, v1 and self-signed, intermediate with and without chain, TLS 1.3 only / 1.2 only, `encrypt=strict` with these, `servercertificate`, `hostnameincertificate`, dsn.tls) | 192 | 177 | 15 | 0 |
| `verify_adv6.py.txt` (Unicode case mapping and folding in keys, values, `fedauth`, extensions, `%q`) | 30 | 28 | 2 | 0 |
| `verify_adv7.py.txt` (SQL Browser instance names and NTLM v1 / v2 with `ß`, `ſ`, Greek) | 11 | 11 | 0 | 0 |
| `verify_az_adv.py.txt` (azuresql URL shapes, tenant / client id edges, token / OIDC / discovery response shapes, proxy / DNS / TLS failures, authority hosts, managed identity, environment and default chain extras, every validation error; MSAL `WithTenantID`, instance discovery off, empty bodies, `url.PathEscape`) | 138 | 119 | 19 | 0 |

The declines are the expected ones: `tlsmin=1.3` against a TLS 1.2 server (gohttp, see
above) and the default chain reaching the Azure CLI (ADR-020). Servers: a throwaway SQL
Server 2019 (`w7-ms`, TLS certificate from a scratch CA, databases with Japanese, Latin1,
Cyrillic and UTF-8 collations) and scripted fronts (`fakesql.py.txt`: PRELOGIN, TLS inside
PRELOGIN or TDS 8 strict TLS, NTLM challenge with NTLMv2 verification, FEDAUTHINFO /
security token, routing; then it logs in to the real server and relays the session),
`fakebrowser.py.txt` (UDP 1434), `fakeentra.py.txt` (Entra ID, IMDS, App Service, and a
CONNECT/HTTP proxy so the real host names are used).

`tests/live.rs` (needs the compose SQL Server, `make db`, and `TBLS_LIVE_DB=1`; the
`ms_testdb` cases only read): for every case of `tests/fixtures/cases.json` it creates the
case's databases and logins from `tests/fixtures/sql`, runs the real DSN layer and this
driver, and compares `to_json_output(false/true)` byte for byte with what the Go probe
printed, or the exact Go error text. `ms_testdb-no-port`'s text depends on whether a SQL
Browser answers on localhost:1434 (`testdb` without one, `TESTDB` with one, as in Go).
The unit tests (msdsn parsing and its error texts incl. base-0 `ParseUint`, LOGIN7 /
PRELOGIN encoding, NTLM against MS-NLMP's test vectors, code pages, UCS-2, Scan errors,
the converters, query texts) always run.

`cargo run --example analyze -- <tbls dsn> [--inline]` prints the JSON (or the error) for one
DSN.

## Wave 11 proof (2026-12-11)

`tests/probes/w11_p8_ms.py.txt` (Go `./tbls` vs the front door with
`TBLS_RUST_NO_FALLBACK=1`, compose SQL Server 2019): Always Encrypted on (twice), packet size
512 with and without TLS, `GODEBUG=fips140=on` with and without `encrypt=true`, wrapping
dial / connection timeouts, `timezone` with `ZONEINFO`, `hostnameincertificate` with `:`,
`multisubnetfailover`, a non-UTF-8 `app name`: 15 cases, 15 identical. `tests/live.rs`
(`TBLS_LIVE_DB=1`): every case identical to Go's recorded outputs (`ms_testdb-packet-512`
now expects the deterministic text). Unit tests: ADO / ODBC strings against go-mssqldb's
`msdsn.Parse` results, non-UTF-8 query values, timeout wrapping, text / ntext / image /
sql_variant / RETURNVALUE parsing, Always Encrypted metadata, `strings.ToUpper` of bytes,
scans.

## Wave 9 (2026-12-11)

Duplicate connection-string keys (`splitConnectionStringURL`) are checked in URL order, one
of Go's random map orders (ADR-026; front-door probe in `rust/cmd-rs/tests/probes/
crash_order.py`). The empty peer-certificate guard of `VerifyConnection` is a recorded crash
(ADR-024; crypto/tls rejects an empty chain first).

## Integration pass (wave 11, 2026-12-13)

- DSN parts holding bytes that are not UTF-8 are encoded as go-mssqldb does
  (`utf16.Encode([]rune(s))`: one U+FFFD per invalid byte) in the login packet, NTLM and RPC
  strings (`tds::go_utf16`). Test `ucs2_of_go_bytes`; `ms://.../testdb%FF` identical to Go.

# drivers-mongodb-rs

Rust port of tbls `drivers/mongodb` (`mongodb.go`) together with the client part of
`datasource/mongo.go` (`mongo.Connect` + `Ping` + deferred `Disconnect`): reads a MongoDB
database into a `schema_rs::Schema` exactly as the Go driver does (one table per
`listCollections` entry named `<db>.<collection>`, its type, `Count of documents is N` from the
`count` command, the `listIndexes` specifications with `bson.Raw.String()` definitions and
`Unique`/`Non-unique, Version N` comments, and the columns inferred from a `$sample` of
`sampleSize` documents with Go's type names, occurrences and percents).

Underneath is a pure-Rust port of the parts of mongo-go-driver v1.17.10 tbls uses: the
connection string, client options, server discovery and monitoring, server selection, TLS,
authentication, sessions and the wire protocol, with Go's error texts.

## API and glue

```rust
// datasource-rs: Analysis::Mongodb { uri, db_name, sample_size, multiple_field_type }
let s = drivers_mongodb_rs::analyze_mongodb(&uri, &db_name, sample_size, multiple_field_type)?;
```

That is the whole glue for `datasource.AnalyzeMongodb` (datasource-rs already did its URL
checks; `mongodb+srv://` never reaches it through tbls, see below). Errors are
`schema_rs::Error`: `Go(msg)` is exactly Go's `err.Error()`, `Unsupported(reason)` means the
port declines (fall back to the Go original until the lift; afterwards report it).

- `analyze_mongodb(uri, db_name, sample_size, multiple_field_type) -> Result<Schema>`: connect,
  ping, analyze, disconnect (`endSessions`, as Go's deferred `Disconnect`).
- `Mongodb::open(uri, ..)`, `Mongodb::open_client(client, ..)`, `Mongodb::analyze(&self, &mut
  Schema)`, `Mongodb::close()`, `Mongodb::info()`, `info()`.
- `client::Client::connect(uri)` / `connect_with(uri, &srv::Resolver)` (`mongo.Connect`; the
  resolver lets tests give `mongodb+srv` lookups and dialing a scripted DNS server),
  `Client::ping()`, `run(Op)`, `cursor(Op)`, `disconnect()`.
- Modules: `uri` (connstring parse/validate), `options` (ApplyURI, TLS files, authenticator
  creation), `readpref`, `topology` (server descriptions, SDAM state machine, selectors,
  monitors, `ServerSelectionError` text), `wire` (dial, legacy `OP_QUERY` handshake with the
  client metadata document, `OP_MSG`), `auth` (all authenticators), `srv` (`mongodb+srv`
  seed list and TXT options), `scram`, `bson`, `gostr` (Go `%q`, `Atoi`, URL unescape texts).
- `infer_columns(&[bson::Document], multiple_field_type)`: the column inference.

## What is ported (all proved against Go, see Proof)

- Connection strings: `mongodb://` and `mongodb+srv://` (DNS SRV seed list with
  `srvServiceName`, `srvMaxHosts` random subset, TXT options `authSource`/`replicaSet`/
  `loadBalanced`, TLS on by default, Go's suffix and TXT rules, the second parse topology.New
  does), every option the driver knows with Go's validation errors (`error parsing uri: ...`,
  `error validating uri: ...`), unknown options ignored, `ApplyURI` errors (read preference,
  TLS files) and `NewClient`'s order of errors (`error creating authenticator: ...` first).
- Topologies: standalone, replica sets (discovery from any member, `replicaSet`, primary /
  secondary / arbiter / hidden members, set name mismatches, stale primaries), mongos
  (sharded), `directConnection` / `connect=direct`, several seeds. The SDAM state machine of
  `fsm.go`, the wire-version compatibility error, the 30 s (`serverSelectionTimeoutMS`)
  server selection with Go's
  `server selection error: server selection timeout, current topology: { ... }` text (server
  kinds, tags, `Average RTT`, last errors: Go's dial texts through `gonet`, TLS texts through
  `gohttp`, `context deadline exceeded` for `connectTimeoutMS`).
- Read preferences: all modes, tag sets, `maxStalenessSeconds` (with its errors), the latency
  window, which operations select with them and which only send them (`listCollections`
  selects the primary but sends the client's `$readPreference`; `listIndexes` neither; `count`
  and `aggregate` both), `$readPreference` rules per topology (primaryPreferred for direct
  connections to members), `readConcernLevel` on `count` and `aggregate`.
- Sessions and gossip: the implicit session's `lsid` on every command (also `ping`), the
  highest `$clusterTime` seen (monitors and replies), `endSessions` at disconnect.
- Handshake: the legacy `OP_QUERY` `isMaster` (SecondaryOK) with Go's client metadata
  (`driver` mongo-go-driver 1.17.10, `os` type and architecture, `platform` go1.27.3, FaaS /
  container `env`, the 512-byte truncation steps), `saslSupportedMechs` only for the default
  mechanism, `speculativeAuthenticate`, `compression` list.
- TLS (`tls`/`ssl`, `tlsCAFile`, `tlsCertificateKeyFile` / `sslClientCertificateKeyFile`,
  `tlsCertificateFile` + `tlsPrivateKeyFile`, `tlsInsecure`; `tlsAllowInvalidHostnames` /
  `tlsAllowInvalidCertificates` are unknown to the Go driver and ignored as there) over
  `gohttp` (rustls + RustCrypto): ServerName from the address, Go's verification texts, client
  certificates (RSA, EC), the CA and key file errors (`open ...`, `read ...: is a directory`,
  `the specified CA file does not contain any valid certificates`, `failed to find
  CERTIFICATE`, `failed to find PRIVATE KEY`, `no password provided to decrypt private key`,
  `tls: private key does not match public key`).
- Authentication: SCRAM-SHA-256 (speculative) with negotiation down to SCRAM-SHA-1, explicit
  SCRAM-SHA-1/256 (SASLprep for printable ASCII and Latin letters), MONGODB-CR, PLAIN,
  MONGODB-X509 (speculative), MONGODB-AWS (SigV4 of `GetCallerIdentity` as the driver's
  `internal/aws/signer/v4`; credentials from the driver's own provider chain, see below),
  MONGODB-OIDC (`ENVIRONMENT:azure` and `gcp`
  through `gohttp`'s client with Go's proxy rules, the other environments' and callbacks'
  errors), GSSAPI's `GSSAPI support not enabled during build (-tags gssapi)` (tbls is built
  without it), arbiters not authenticated. Go's exact wrapping
  (`connection() error occurred during connection handshake: auth error: [sasl conversation
  error: ]unable to authenticate using mechanism "M": ...`, `round trip error: ...`).
- Server errors `(<codeName>) <errmsg>`; NamespaceNotFound from `listIndexes` gives no
  indexes; `mongo://` URLs fail as in Go.

## MONGODB-AWS credentials (`src/awscreds.rs`)

mongo-go-driver has its own chain (`x/mongo/driver/auth/creds`, `internal/credproviders`,
`internal/aws/credentials`), not the AWS SDK's; it is ported as such, reusing `crates/awscore`
(the `Env` view, `os.ReadFile` texts, RFC 3339 parsing), `gohttp` (Go's `net/http` client) and
`gcpauth`'s Go `encoding/json` texts:

1. the URI's user name / password / `AWS_SESSION_TOKEN` property; 2. `AWS_ACCESS_KEY_ID` /
`AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`; 3. web identity: `AWS_WEB_IDENTITY_TOKEN_FILE`
+ `AWS_ROLE_ARN` (+ `AWS_ROLE_SESSION_NAME`, else a random UUID), a POST to the fixed
`https://sts.amazonaws.com/?Action=AssumeRoleWithWebIdentity&...` (values not escaped, as
Go) with `Accept: application/json`; 4. ECS: `http://169.254.170.2/` +
`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`; 5. EC2: IMDSv2 token (`PUT`, TTL 30), role name and
credentials at `http://169.254.169.254/`. Each request has Go's 10 s context deadline
(`<Op> "<url>": context deadline exceeded`) on a clone of `http.DefaultTransport`
(`HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`, system roots with `SSL_CERT_FILE` /
`SSL_CERT_DIR`). All failing: `NoCredentialProviders: no valid providers in chain` with every
provider's error. The credentials are fetched again by the signer (Go's `Sign` calls
`GetWithContext` a second time): when they already count as expired (expiration minus 5 minutes
is past, or no `Expiration`), the provider is asked again and the signature uses the second
answer, the `t` field the first. The chain is built per authentication (every new
connection), as in Go. The environment is `Env` (`analyze_mongodb_env`): the process
environment plus what earlier `datasource` calls `os.Setenv` (cmd-rs passes that overlay).
The HTTP keep-alive pool is per client (Go: process-wide `httputil.DefaultHTTPClient`):
the same requests, possibly a different number of proxy `CONNECT`s across several MongoDB
DSNs in one `tbls diff`. No telemetry is involved (ADR-019: nothing dropped).

## Unsupported (declined, never a silent difference)

- OCSP: a server certificate that names an OCSP responder or carries Must-Staple. Go checks a
  stapled response and contacts responders; `gohttp` does not expose the staple or the verified
  chain yet (asked of its owner). Certificates without responders (private CAs, current Let's
  Encrypt) are fine.
- Encrypted client keys with a password (`tlsCertificateKeyFilePassword`: legacy `DEK-Info`
  PEM and PKCS#8 PBES2 decryption not ported); without a password Go's error is reproduced.
- Wire compression (a compressor in `compressors` that the server also supports).
- `loadBalanced=true`, `timeoutMS` (client-side operation timeouts), `MONGODB_LOG_*` turning a
  logger level on (Go writes JSON events from its monitoring goroutines: topology,
  heartbeats, pool, commands with timings; their order and values are not reproduced), or a
  component variable set together with a `MONGODB_LOG_PATH` that names a file (Go opens or
  creates it). Supported (nothing is logged, as in Go): no component variable set (then
  `MONGODB_LOG_PATH` / `MONGODB_LOG_MAX_DOCUMENT_LENGTH` do nothing), and component values
  that `logger.ParseLevel` maps to off (`off`, unknown words; `MONGODB_LOG_ALL` overrides the
  others) with the path empty, `stderr` or `stdout`, Unix domain socket addresses (tbls' URL parsing never yields one), TLS to an
  IPv6 literal.
- MONGODB-AWS: a non-number `Expiration` in the STS reply (Go's float64 type error with the
  JSON path as sent), a non-string ECS / EC2 `Expiration`; a credential response body that
  fails to read, or whose read hits the 10 s deadline (also a `Content-Length` longer than the
  JSON object: Go's decoder stops at the object's end, the port reads the whole body first);
  `SSL_CERT_FILE` / `SSL_CERT_DIR` from the environment overlay that fail to load (Go reports
  that only when a TLS handshake verifies). A string ECS / EC2 `Expiration` follows Go 1.27's
  `Time.UnmarshalText` (RFC 3339 fast path, else `time.Parse`, strict checks disabled), with
  its `parsing time` texts (gcpauth's `gotime`).
- SCRAM-SHA-256 / default passwords outside printable ASCII and Latin-1 / Latin Extended-A
  letters (full SASLprep).
- Errors whose Go text holds per-process values: network errors after a connection is up
  (`connection(host[-N]) ...`), server errors echoing the command with its random `lsid`
  (every database with a view hits this in Go: `count` on `system.views`), monitor read
  errors (`socket was unexpectedly closed`).
- Retryable read errors (NotWritablePrimary and the other `RetryableCodes`) with
  `retryReads` on: Go retries on a newly selected server.
- A topology where every server's last check was declined fails fast instead of waiting for
  the selection timeout.
- Names or index specifications Go's decoder would reject, non-UTF-8 names, CodeWithScope in
  an index key.

Behavior that is random in Go is random here too: which suitable server serves each
operation, the `srvMaxHosts` subset, SRV weight shuffling, tag order of a set with several
tags (Go map order; a server with several tags in an error text is declined), `$sample`.
Topology changes during a run (re-checks every `heartbeatFrequencyMS`, SRV polling every 60
s) are not modeled: a run checks each server until it is known.

## Reachability through tbls

`datasource.Analyze` sends only `mongodb://` and `mongo://` to the MongoDB driver, so
`mongodb+srv://` cannot be reached through the tbls CLI (it goes to dburl / external drivers);
the port supports it at the crate API for completeness (`Client::connect`).

## Pure Rust

No `*-sys`, `cc`, `cmake`, `bindgen`, `links =`, ring, aws-lc, openssl, native-tls or WASM in
`cargo tree -e normal,build` (96 crates); build scripts only probe the compiler (`libc`,
`generic-array`, `num-traits`, `curve25519-dalek`, `rustls`, `getrandom`, `serde_json`, ...).
TLS is `gohttp` (rustls 0.23 + rustls-rustcrypto, rustls-webpki without ring), DNS and dialing
`gonet`. The test-only TLS server uses the same rustls and RustCrypto provider.

## Proof

Go side: the probe of `tests/fixtures/generator/main.go.txt` (`datasource.Analyze`, mode
`analyze`) and, for `mongodb+srv`, `srv_main.go.txt` (`AnalyzeMongodb`'s body), both built
outside the repository with tbls' go.mod (mongo-go-driver v1.17.10, Go 1.27.3).

| Suite | How | Result |
| --- | --- | --- |
| `tests/mock.rs` (offline) | 50 DSNs against scripted servers (`tests/support/mock.rs`: replica set, mongos, standalones, TLS with client certificates); error/output **and every request** the Go driver sent, normalized | 46 identical, 4 declined (retryable read, `connection(...)` text, encrypted key with password, OCSP), 2 AWS signatures equal to Go's |
| `tests/aws.rs` (offline) | 131 MONGODB-AWS cases (53, plus 78 `adv_*` cases of an independent verification: unescaped URL building, status lines and reasons, redirects, odd JSON, RFC 3339 edge cases, proxy variants, refresh after expiry) (`tests/fixtures/aws/cases.json`): every provider, their errors, expiry and re-fetch, proxies, TLS trust, the 10 s deadline (2 cases wait 10 s); scripted STS / ECS / EC2 endpoints behind a proxy (`tests/support/aws.rs`) and the mock mongod; error/output, MongoDB requests, **every AWS request byte for byte**, and the final payloads' token and signature | 128 identical, 3 declined, 0 different; Go re-recorded twice, identical up to nonces and dates (the 53) |
| `tests/srv.rs` (offline) | 19 `mongodb+srv` DSNs, scripted DNS server (`tests/support/dns.rs`; Go ran in a mount namespace whose resolv.conf names it) | 19 identical (errors, output, requests) |
| `tests/uri.rs` (offline) | 129 connection strings / options | 128 identical, 1 declined |
| `tests/analyze.rs` (`TBLS_LIVE_DB=1`) | compose mongo 4.4.18, 39 DSNs over 9 setups | 37 identical, 2 declined (lsid echo) |
| `tests/live.rs` (`TBLS_LIVE_TOPOLOGY=1`, `sh tests/fixtures/live/setup.sh`) | TLS-only mongod, X.509 users, 3-member replica set | 18 identical |
| `tests/frontdoor/run.py` (`sh tests/frontdoor/setup.sh`) | the tbls front door (`rust/app/target/debug/tbls`) vs Go `./tbls` on the same TLS-only mongod (password, X.509 RSA and EC, SCRAM-SHA-1, `tlsInsecure`, wrong / missing CA and client files) and replica set (secondaries, arbiter, tags, read concern, wrong set name, mixed seeds): 22 DSNs x the command matrix of `rust/scripts/frontdoor_matrix.py` (doc with ER images, out json/yaml/md/dot/plantuml/mermaid/config/xlsx, lint, diff, ls; png, coverage and config variants for 5 DSNs); stdout, stderr, exit code, files | 356 steps: 340 identical, 16 declined (`lint -c` with `unrelatedTable` over two or more collections: Go prints them in random map order, a cmd-level decline), 0 different |

Requests were also compared through a recording proxy against the real mongod (SCRAM default
and SHA-1, PLAIN, MONGODB-CR, AWS, readPreference/readConcern): identical up to random values.

    cd rust/drivers-mongodb-rs && cargo test                       # offline
    TBLS_LIVE_DB=1 cargo test --test analyze                       # compose mongo
    sh tests/fixtures/live/setup.sh && TBLS_LIVE_TOPOLOGY=1 cargo test --test live
    sh tests/frontdoor/setup.sh && python3 tests/frontdoor/run.py [results.json] -j 2; sh tests/frontdoor/setup.sh stop

Requires live-account verification: MongoDB Atlas (SRV with real DNS, TLS with public CAs and
OCSP-less certificates), MONGODB-AWS against real STS, MONGODB-OIDC on Azure / GCP.

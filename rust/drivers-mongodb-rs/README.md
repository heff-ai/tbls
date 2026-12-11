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
  (sharded), `directConnection` / `connect=direct`, several seeds, `loadBalanced=true` (one
  LoadBalancer server, never monitored and always selectable; the `hello` handshake over
  `OP_MSG` with `loadBalanced: true`, `$db` and the primaryPreferred read preference of a
  single-connection deployment; Go's `driver attempted to initialize in load balancing mode,
  but the server does not support this mode` without a `serviceId`; commands described by
  their connection). The SDAM state machine of
  `fsm.go`, the wire-version compatibility error, the 30 s (`serverSelectionTimeoutMS`)
  server selection with Go's
  `server selection error: server selection timeout, current topology: { ... }` text (server
  kinds, tags, `Average RTT`, last errors: Go's dial texts through `gonet`, TLS texts through
  `gohttp`, `context deadline exceeded` for `connectTimeoutMS`).
- Addresses: TCP through `gonet`, and Unix domain sockets for every address ending in `sock`
  (`mongodb://mongod.sock/db`, `mongodb://db.sock,othersock/db`: files relative to the working
  directory, as Go's `address.Network()`; an upper-case `SOCK` is TCP as in Go) with Go's
  `dial unix <path>: connect: <errno>` texts (`gosys` errno table; names longer than
  `sun_path` give `invalid argument`), TLS over them too. TLS to an IPv6 literal sets the
  bracketed host as ServerName as Go does (no SNI, IP SANs matched; proved with IPv4-mapped
  literals such as `[::ffff:127.0.0.1]`, which Go and the port dial over IPv4).
- Server error handling and retryable reads (`Operation.Execute`, `Server.ProcessError`):
  "not primary" / "node is recovering" errors (codes and the legacy messages) mark the server
  Unknown with the error, ask for an immediate check and, for "node is shutting down" or a
  server older than 4.2, clear its pool; with `retryReads` (default on), `listCollections`,
  `listIndexes`, `count` and `aggregate` are sent once more on a newly selected server for a
  retryable code or a `NetworkError` label, a failed reselection gives back the previous error,
  a `NoWritesPerformed` label the first one. `errorLabels`, `code` (Int32 only) and the
  last-wins element rules of `ExtractErrorFromServerResponse`.
- `timeoutMS` (client-side operation timeouts): each operation's deadline from its start
  (selection, connection, round trip), `maxTimeMS` = the remaining time rounded up to the
  millisecond on ping / listCollections / listIndexes / count / aggregate (not getMore,
  authentication or endSessions), the selection racing the deadline (`server selection
  error: context deadline exceeded, ...`) against `serverSelectionTimeoutMS`, retryable reads
  retried until the deadline (`timeoutMS=0`: no deadline, retried without end, as Go), each
  retry waiting for the server's re-check on Go's `minHeartbeatInterval` ticker (500 ms ticks
  from the monitor's start, a tick passed since the last check taken at once), so as many
  attempts fit in the deadline as in Go.
- Read preferences: all modes, tag sets, `maxStalenessSeconds` (with its errors), the latency
  window, which operations select with them and which only send them (`listCollections`
  selects the primary but sends the client's `$readPreference`; `listIndexes` neither; `count`
  and `aggregate` both), `$readPreference` rules per topology (primaryPreferred for direct
  connections to members), `readConcernLevel` on `count` and `aggregate`.
- Sessions and gossip: the implicit session's `lsid` on every command (also `ping`), the
  highest `$clusterTime` seen (monitors and replies), `endSessions` at disconnect.
- Handshake: the legacy `OP_QUERY` `isMaster` (SecondaryOK) with the client metadata ADR-019
  keeps (`application` name, `driver` mongo-go-driver 1.17.10, `os.type`; no `client` above
  512 bytes, as Go), `saslSupportedMechs` only for the default
  mechanism, `speculativeAuthenticate`, `compression` list.
- Wire compression (`compressors=zlib,snappy,zstd`, `zlibCompressionLevel`): the first of the
  client's compressors the server's hello lists, `OP_COMPRESSED` for every command after the
  handshake except hello and authentication, compressed replies of any compressor
  (`src/compress.rs`; pure Rust `miniz_oxide`, `snap`, `ruzstd`; the compressed bytes differ
  from Go's encoders, the commands the server decompresses are the same).
- TLS (`tls`/`ssl`, `tlsCAFile`, `tlsCertificateKeyFile` / `sslClientCertificateKeyFile`,
  `tlsCertificateFile` + `tlsPrivateKeyFile`, `tlsInsecure`; `tlsAllowInvalidHostnames` /
  `tlsAllowInvalidCertificates` are unknown to the Go driver and ignored as there) over
  `gohttp` (rustls + RustCrypto): ServerName from the address, Go's verification texts, client
  certificates (RSA, EC), the CA and key file errors (`open ...`, `read ...: is a directory`,
  `the specified CA file does not contain any valid certificates`, `failed to find
  CERTIFICATE`, `failed to find PRIVATE KEY`, `no password provided to decrypt private key`,
  `tls: private key does not match public key`). Encrypted client keys with
  `tlsCertificateKeyFilePassword` (`src/pemkey.rs`): legacy PEM `DEK-Info` blocks as Go's
  `x509.DecryptPEMBlock` (DES-CBC, DES-EDE3-CBC, AES-128/192/256-CBC, the MD5 key derivation,
  padding check, `x509: decryption password incorrect`, hex errors) and `ENCRYPTED PRIVATE KEY`
  blocks as `github.com/youmark/pkcs8` (PBES2 with PBKDF2 HMAC-SHA1/SHA256 or scrypt,
  DES-EDE3-CBC and AES-CBC, the AES-GCM OIDs it decrypts as CBC, `pkcs8: incorrect password`
  and its other texts), then Go's key parsing and re-marshaling (RSA, EC P-256/384/521,
  Ed25519); all RustCrypto. OCSP (`src/ocsp.rs`, mongo-go-driver's `ocsp` package on
  `gohttp`'s `golang.org/x/crypto/ocsp` port): after every verified handshake, Must-Staple,
  the stapled response (its parse and validation texts, delegated responders and the signing
  EKU), the client's response cache, and unless `tlsDisableOCSPEndpointCheck` a `POST` to the
  leaf's responders within 5 s (any failure: no verdict); `OCSP verification failed:
  certificate is revoked`. The responder request is the verification itself (operational,
  kept under ADR-019).
- Authentication: SCRAM-SHA-256 (speculative) with negotiation down to SCRAM-SHA-1, explicit
  SCRAM-SHA-1/256 (full SASLprep, `src/saslprep.rs`: RFC 4013 tables, NFKC through
  `unicode-normalization`, bidi rules and xdg-go/stringprep v1.0.4's texts), MONGODB-CR, PLAIN,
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
DSNs in one `tbls diff`. No telemetry is involved (ADR-019: no request dropped).

## Client identification (ADR-019, applied 2026-12-11)

| Field | What Go sends | Why it is not required | What Rust sends |
|---|---|---|---|
| `client.os.architecture` | `amd64` | optional in the MongoDB handshake specification | nothing |
| `client.platform` | `go1.27.3` | optional | nothing |
| `client.env` | FaaS `name` (`aws.lambda`, `azure.func`, `gcp.func`, `vercel`), `memory_mb`, `region`, `timeout_sec`; `container.runtime` `docker` (`/.dockerenv`), `container.orchestrator` `kubernetes` | optional; environment detection | nothing |
| `client.application.name` | the user's `appName` | user-configured (server logs, `currentOp`) | kept |
| `client.driver.name` / `.version`, `client.os.type` | `mongo-go-driver`, `1.17.10`, `linux` | required whenever `client` is sent | kept |

The result equals Go's own document after all four size-limit truncation steps. The decline
for an unknown CPU architecture is gone. MONGODB-AWS requests carry no SDK user agent (Go's
`net/http` default), nothing to drop. Proof: `tests/mock.rs` (143 cases), `tests/aws.rs` (128),
`tests/srv.rs` (19) remove exactly these fields from the `client` documents of Go's recorded
requests (`tests/support/mock.rs` `adr019_go_log`) and compare everything else; `mock.rs`
also asserts the port sends none; `tests/frontdoor/mock_e2e.py` normalizes Go's side only.

## Unsupported (declined, never a silent difference)

- OCSP texts that print the current time (a staple outside its validity window: Go's
  `reported thisUpdate time ... is after current time <now>`), TLS Feature extensions Go's
  `encoding/asn1` rejects, several responders of one certificate answering conclusively and
  differently (Go takes whichever answers first), staples or responses `gohttp`'s OCSP parser
  cannot judge as Go does (a response whose first byte is not a SEQUENCE is exact: its
  `asn1: ...` text, or no verdict for a responder).
- Encrypted keys: inputs on which Go panics (a PBES2 IV of the wrong size, ciphertext that is
  not a whole number of blocks), P-224 and X25519 keys, multi-prime RSA keys and RSA keys
  without CRT values, a legacy block whose padding bytes are mixed and a garbage plaintext
  (Go's parse order there is not reproduced): 5 of the 151 corpus inputs, plus 2 Go panics.
- SASLprep of characters whose NFKC differs between Go's Unicode tables and
  `unicode-normalization`'s (assigned by only one of them).
- `MONGODB_LOG_*` turning a logger level on (Go writes JSON events from its monitoring
  goroutines: topology, heartbeats, pool, commands with timings; their order and values are
  not reproduced), or a `MONGODB_LOG_PATH` that names a file, with or without a component
  variable (the topology's logger is created on every connect: Go opens or creates the file,
  or fails with `error creating logger: unable to open log file: ...`; found by the
  2026-12-11 verification). Supported (nothing is logged, as in Go): no component variable
  set (then `MONGODB_LOG_MAX_DOCUMENT_LENGTH` does nothing), and component values that
  `logger.ParseLevel` maps to off (`off`, unknown words; `MONGODB_LOG_ALL` overrides the
  others), with the path empty, `stderr` or `stdout` in either case.
- Retryable reads in a sharded cluster with several routers (Go deprioritizes the failed
  router by `description.Server.Equal` between the connection's and the monitor's
  descriptions), "not primary" / "node is recovering" errors carrying a `topologyVersion`
  when the server's description has one too (Go compares them; real servers 4.4+ send both),
  `ReauthenticationRequired` (391) with credentials (Go reauthenticates), a
  `NoWritesPerformed` label on a first, not retried error (Go goes on with a nil error).
- `timeoutMS`: anything that happens once the deadline has passed (Go's text then depends on
  where it expired: maxTimeMS calculation, socket deadline, handshake), the deadline and
  `serverSelectionTimeoutMS` expiring within 100 ms of each other (Go races them). The
  `maxTimeMS` values themselves are timing (Go's differ from run to run); the port does not
  subtract the RTT monitor's 90th percentile, which Go measures only for streaming monitors.
- Unix sockets: names of exactly 108 bytes (Go connects, Rust's std refuses), abstract names
  (`@...`), non-Unix platforms.
- MONGODB-AWS: a non-number `Expiration` in the STS reply (Go's float64 type error with the
  JSON path as sent), a non-string ECS / EC2 `Expiration`; a credential response body that
  fails to read, or whose read hits the 10 s deadline (also a `Content-Length` longer than the
  JSON object: Go's decoder stops at the object's end, the port reads the whole body first);
  `SSL_CERT_FILE` / `SSL_CERT_DIR` from the environment overlay that fail to load (Go reports
  that only when a TLS handshake verifies). A string ECS / EC2 `Expiration` follows Go 1.27's
  `Time.UnmarshalText` (RFC 3339 fast path, else `time.Parse`, strict checks disabled), with
  its `parsing time` texts (gcpauth's `gotime`).
- Errors whose Go text holds per-process values: network errors after a connection is up
  (`connection(host[-N]) ...`), server errors echoing the command with its random `lsid`
  (every database with a view hits this in Go: `count` on `system.views`), monitor read
  errors (`socket was unexpectedly closed`).
- A topology where every server's last check was declined fails fast instead of waiting for
  the selection timeout.
- Names or index specifications Go's decoder would reject, non-UTF-8 names, CodeWithScope in
  an index key, hello replies whose fields have types Go's `description.NewServer` rejects.

Behavior that is random in Go is random here too: which suitable server serves each
operation, the `srvMaxHosts` subset, SRV weight shuffling, tag order of a set with several
tags (Go map order; a server with several tags in an error text is declined), `$sample`.
Topology changes during a run (re-checks every `heartbeatFrequencyMS`, SRV polling every 60
s) are not modeled: a run checks each server until it is known, and again after an error
marked it Unknown. Each check opens a new connection with the legacy `OP_QUERY` handshake;
Go's monitor keeps its connection and sends later checks as `OP_MSG` hellos on it (monitor
traffic only, which the scripted servers do not record; no output depends on it).

## Reachability through tbls

`datasource.Analyze` sends only `mongodb://` and `mongo://` to the MongoDB driver:
`mongodb+srv://...` goes to dburl, which fails with `unsupported driver 'mongodb+srv'` in Go and
in the front door alike (checked through `rust/app/target/debug/tbls` vs `./tbls`; no SRV
feature is added to tbls). The port supports `mongodb+srv` at the crate API for completeness
(`Client::connect`). Unix sockets are reachable through tbls only by host names ending in
`sock` (`mongodb://mongod.sock/db`): a `%2F`-escaped path fails Go's `url.Parse` first
(`invalid URL escape "%2F"`, reproduced by datasource-rs).

## Pure Rust

No `*-sys` (other than the `windows-sys` OS bindings), `cc`, `cmake`, `bindgen`, `links =`,
ring, aws-lc, openssl, native-tls or WASM in `cargo tree -e normal,build --target all` (131
crates, 2026-12-11; added for wave 8: `des`, `aes`, `crypto-bigint`, `p256`/`p384`/`p521`,
`miniz_oxide`, `snap`, `ruzstd`, `unicode-normalization`, `gosys`); build scripts only probe the compiler (`libc`,
`generic-array`, `num-traits`, `curve25519-dalek`, `rustls`, `getrandom`, `serde_json`, ...).
TLS is `gohttp` (rustls 0.23 + rustls-rustcrypto, rustls-webpki without ring), DNS and dialing
`gonet`. The test-only TLS server uses the same rustls and RustCrypto provider.

## Proof

Go side: the probe of `tests/fixtures/generator/main.go.txt` (`datasource.Analyze`, mode
`analyze`) and, for `mongodb+srv`, `srv_main.go.txt` (`AnalyzeMongodb`'s body), both built
outside the repository with tbls' go.mod (mongo-go-driver v1.17.10, Go 1.27.3).

| Suite | How | Result |
| --- | --- | --- |
| `tests/mock.rs` (offline) | 143 DSNs against scripted servers (`tests/support/mock.rs`: replica set, mongos, standalones, TLS with client certificates and encrypted keys, compression, OCSP responder and staples (`tests/fixtures/tls/ocsp`, `generator/gen_ocsp.py.txt`), retryable and SDAM errors, load balancer, `timeoutMS`, Unix sockets, IPv4-mapped IPv6 literals); error/output **and every request** the Go driver sent (OCSP responder requests included), normalized (CSOT `maxTimeMS` values, concurrent OCSP requests sorted) | 141 identical, 2 declined (`connection(...)` text, a staple text with the current time), 2 AWS signatures equal to Go's |
| `tests/enckeys.rs` (offline) | 151 certificate/key files (`generator/gen_enckeys.py.txt`): every DEK-Info cipher, PBES2 PBKDF2/scrypt and cipher, malformed headers, parameters, paddings, plaintext keys | 144 identical, 5 declined, 2 Go panics declined |
| `tests/saslprep.rs` (offline) | 4,344 strings vs xdg-go/stringprep v1.0.4 (`generator/saslprep.go.txt`; sampled from a sweep of every scalar value and 200,000 random strings) | 4,343 identical, 1 declined |
| `tests/ocsp_outer.rs` (offline) | 6,656 responses that do not start with a SEQUENCE vs `ocsp.ParseResponseForCert` (`generator/ocsp_outer.go.txt`) | 6,656 identical |
| `tests/aws.rs` (offline) | 131 MONGODB-AWS cases (53, plus 78 `adv_*` cases of an independent verification: unescaped URL building, status lines and reasons, redirects, odd JSON, RFC 3339 edge cases, proxy variants, refresh after expiry) (`tests/fixtures/aws/cases.json`): every provider, their errors, expiry and re-fetch, proxies, TLS trust, the 10 s deadline (2 cases wait 10 s); scripted STS / ECS / EC2 endpoints behind a proxy (`tests/support/aws.rs`) and the mock mongod; error/output, MongoDB requests, **every AWS request byte for byte**, and the final payloads' token and signature | 128 identical, 3 declined, 0 different; Go re-recorded twice, identical up to nonces and dates (the 53) |
| `tests/srv.rs` (offline) | 19 `mongodb+srv` DSNs, scripted DNS server (`tests/support/dns.rs`; Go ran in a mount namespace whose resolv.conf names it) | 19 identical (errors, output, requests) |
| `tests/uri.rs` (offline) | 138 connection strings / options | 138 identical |
| `tests/analyze.rs` (`TBLS_LIVE_DB=1`) | compose mongo 4.4.18, 39 DSNs over 9 setups | 37 identical, 2 declined (lsid echo) |
| `tests/live.rs` (`TBLS_LIVE_TOPOLOGY=1`, `sh tests/fixtures/live/setup.sh`) | TLS-only mongod, X.509 users, 3-member replica set | 18 identical |
| `tests/frontdoor/run.py` (`sh tests/frontdoor/setup.sh`) | the tbls front door (`rust/app/target/debug/tbls`) vs Go `./tbls` on the same TLS-only mongod (password, X.509 RSA and EC, SCRAM-SHA-1, `tlsInsecure`, wrong / missing CA and client files) and replica set (secondaries, arbiter, tags, read concern, wrong set name, mixed seeds): 22 DSNs x the command matrix of `rust/scripts/frontdoor_matrix.py` (doc with ER images, out json/yaml/md/dot/plantuml/mermaid/config/xlsx, lint, diff, ls; png, coverage and config variants for 5 DSNs); stdout, stderr, exit code, files | 356 steps: 340 identical, 16 declined (`lint -c` with `unrelatedTable` over two or more collections: Go prints them in random map order, a cmd-level decline), 0 different |

| `tests/frontdoor/mock_e2e.py` (`cargo build --examples`) | the tbls front door vs Go `./tbls` on the scripted servers (a fresh `mockmongo` per command, in the command's directory): compression, OCSP, encrypted keys, IPv6-literal TLS, retryable reads, load balancer, `timeoutMS`, Unix sockets (31 DSNs; out json/md/dot, doc, lint, ls for the ones that succeed, out json and ls for errors); stdout, stderr, exit code, files, every request | 142 steps: 142 identical, 0 declined, 0 different |

Requests were also compared through a recording proxy against the real mongod (SCRAM default
and SHA-1, PLAIN, MONGODB-CR, AWS, readPreference/readConcern): identical up to random values.

    cd rust/drivers-mongodb-rs && cargo test                       # offline
    TBLS_LIVE_DB=1 cargo test --test analyze                       # compose mongo
    sh tests/fixtures/live/setup.sh && TBLS_LIVE_TOPOLOGY=1 cargo test --test live
    sh tests/frontdoor/setup.sh && python3 tests/frontdoor/run.py [results.json] -j 2; sh tests/frontdoor/setup.sh stop
    cargo build --examples && python3 tests/frontdoor/mock_e2e.py [results.json]
    # TBLS_FRONT_DOOR=<copy of rust/app/target/debug/tbls> for both harnesses while others rebuild it

Requires live-account verification: MongoDB Atlas (SRV with real DNS, TLS with public CAs, OCSP
against public responders, a real load balancer such as Atlas serverless / Data Federation
behind `loadBalanced=true`), MONGODB-AWS against real STS, MONGODB-OIDC on Azure / GCP; IPv6
networking (this container has no IPv6: native `[::1]` TLS was proved with IPv4-mapped
literals only).

## Wave 9 (2026-12-11): lsid echo, encrypted-key panics

- A server error that echoes the command with the implicit session's random `lsid` is printed
  as received (D9, ADR-026), not declined: Go prints its own random id the same way. Checked
  on a throwaway mongod 4.4.18 with a role-less user: `(Unauthorized) not authorized on
  testdb to execute command { listCollections: 1, ..., lsid: { id: UUID("...") }, ... }`,
  Go and the front door identical but for the UUID, no fallback. Harnesses normalize only that
  id (and `Average RTT`).
- Encrypted keys Go panics on (PBES2 IV size, partial blocks) record Go's panic
  (`tests/enckeys.rs` checks the first line against the probe's: 2/2).

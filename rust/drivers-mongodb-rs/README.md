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
`schema_rs::Error`: `Go(msg)` is exactly Go's `err.Error()`; `Unsupported(..)` only carries a
recorded Go crash (D7: the front door prints Go's `panic:` line, exit 2), never a fallback.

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

## TLS to servers with only CBC suites (R2, 2026-12-13, ADR-031)

Go's ClientHello offers four ECDHE CBC suites; rustls does not. `wire::dial` (TCP and unix
sockets) uses `gohttp::tls::client_redial`: when the server refuses rustls' offer for lack of a
shared suite, a second connection (same address, same `connectTimeoutMS` deadline) carries Go's
ClientHello through tlskit, with every setting kept (CA, client certificate, `tlsInsecure`,
OCSP after the handshake). mongod's OpenSSL/asio answers such a ClientHello by closing the
connection without an alert, so an `EOF` before any retry is retried once too
(`tls_handshake`); certificate, host name and other failures are never retried. Proof:
`rust/scripts/r2_tls_fallback.py` (mongo 4.4 with only ECDHE-RSA-AES128-SHA: Go and the front
door print the same documents; wrong CA / wrong host against a default mongod: same errors,
one connection per attempt). Each heartbeat to a CBC-only server costs two connections where Go
makes one.

## Formerly declined: what happens now (wave 11, 2026-12-13)

No path of this crate declines to Go. `Error::Unsupported` only carries a Go crash recorded
with `godiag` (Go's `panic:` first line, exit 2: encrypted keys Go panics on, SCRAM / MD5 /
HMAC under `GODEBUG=fips140=only`, malformed compressed frames Go indexes out of range) or
another crate's answer passed on unchanged. What used to decline:

- `MONGODB_LOG_*` / `MONGODB_LOG_PATH` (`src/mlog.rs`): mongo-go-driver's logger with every
  topology, server selection, connection-pool and command message, its JSON lines (keys
  sorted, HTML escaping), `MONGODB_LOG_MAX_DOCUMENT_LENGTH` truncation, sinks `stderr`,
  `stdout` (any case) or a file opened `O_APPEND|O_CREATE|O_RDWR` 0666 (the topology logger
  opens it on every connect: `error creating logger: unable to open log file: ...`).
  Every failed heartbeat or SDAM error clears the pool (`Connection pool cleared`,
  `serviceId`), a paused pool is logged ready again, the wait for a suitable server is
  logged once per selection, monitor connection ids start at `[-2]` as Go's
  `globalConnectionID` does. Logged `operationId` / `requestId` values follow Go's shared
  request id counter (a legacy handshake takes two ids, the start of streaming three more:
  the awaited hello and the RTT monitor's handshake), and the URI's `serverMonitoringMode`
  is validated but ignored as v1.17.10's ApplyURI ignores it. Go's goroutines race some lines (a heartbeat start against the
  selection start); the port's order is fixed (one of Go's orders). Proof: `./tbls` vs the
  probe with `MONGODB_LOG_ALL=debug` on the compose mongod and on a refused port: identical
  messages and keys, values equal up to clocks, durations, random ids and lsids;
  `tests/mlog.rs`, `mlog::tests`.
- Encrypted client keys: X25519 and seed-only ML-DSA PKCS#8 keys, P-224, multi-prime RSA and
  RSA keys without CRT values are re-marshaled as Go does (`pemkey::tests`,
  `tests/enckeys.rs`: 149 of 151 identical, 2 Go panics recorded; the X25519 case fails in
  both with gohttp's `X509KeyPair` text, which still differs from Go's
  `tls: found unknown private key type in PKCS#8 wrapping`). Open in gohttp: an ML-DSA key
  is decrypted and re-marshaled here, but gohttp's `x509_key_pair` does not accept ML-DSA key
  pairs yet, so a connection Go 1.27 makes with one fails in Rust (ledger, gohttp row).
- MONGODB-OIDC: Azure replies decoded as Go 1.27's `json.Decoder` with
  `expires_on,string` (`strconv.ParseInt` semantics, Go's type-error texts, a read error only
  when the decoder needs more bytes); GCP tokens kept as bytes, read errors as
  `failed parsing reading response from GCP Identity Provider: ...`.
- MONGODB-AWS: the server message decoded as `bson.Unmarshal` into `serverMessage` (key
  lower-casing, null / undefined / symbol / binary hosts, Go's type-error texts), STS hosts
  that are not UTF-8 hashed with their bytes, a clock before 1970; credential bodies read
  as Go's decoder reads them (`Content-Length` longer than the object no longer waits),
  the 10 s deadline while reading the body is `context deadline exceeded`, non-number /
  non-string `Expiration` type errors, out-of-range float `Expiration` as Go's `int64(f)`,
  web identity tokens / IMDS role names that are not UTF-8 put into URLs as `%XX`, roots
  from an overlay `SSL_CERT_FILE` that fail to load reported at verification as Go does
  (`tests/aws.rs`: 131 of 131 identical).
- Deadline races, retryable-read deprioritization, state-change topology versions,
  reauthentication, OCSP responder races, unix sockets (108-byte names, abstract names,
  macOS, Windows `AF_UNIX`), SASLprep tables, non-ASCII option keys, CodeWithScope in index
  keys, lsid echoes: implemented in waves 9-11 (see the sections above and the ledger).
- Server errors echoing the command with its random `lsid` are printed as received (D9;
  `tests/analyze.rs` compares them with the UUID masked).
- IMDS tokens that are not UTF-8 are sent as U+FFFD (gohttp's headers are text).

Behavior that is random in Go is random here too: which suitable server serves each
operation, the `srvMaxHosts` subset, SRV weight shuffling, tag order of a set with several
tags (Go map order), `$sample`.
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
| `tests/mock.rs` (offline) | 143 DSNs against scripted servers (`tests/support/mock.rs`: replica set, mongos, standalones, TLS with client certificates and encrypted keys, compression, OCSP responder and staples (`tests/fixtures/tls/ocsp`, `generator/gen_ocsp.py.txt`), retryable and SDAM errors, load balancer, `timeoutMS`, Unix sockets, IPv4-mapped IPv6 literals); error/output **and every request** the Go driver sent (OCSP responder requests included), normalized (CSOT `maxTimeMS` values, concurrent OCSP requests sorted) | 143 identical, 0 declined (2026-12-13), 2 AWS signatures equal to Go's |
| `tests/enckeys.rs` (offline) | 151 certificate/key files (`generator/gen_enckeys.py.txt`): every DEK-Info cipher, PBES2 PBKDF2/scrypt and cipher, malformed headers, parameters, paddings, plaintext keys | 149 identical (one X25519 case with gohttp's text, both fail), 2 Go panics recorded (first line), 0 declined (2026-12-13) |
| `tests/saslprep.rs` (offline) | 4,344 strings vs xdg-go/stringprep v1.0.4 (`generator/saslprep.go.txt`; sampled from a sweep of every scalar value and 200,000 random strings) | 4,344 identical, 0 declined |
| `tests/ocsp_outer.rs` (offline) | 6,656 responses that do not start with a SEQUENCE vs `ocsp.ParseResponseForCert` (`generator/ocsp_outer.go.txt`) | 6,656 identical |
| `tests/aws.rs` (offline) | 131 MONGODB-AWS cases (53, plus 78 `adv_*` cases of an independent verification: unescaped URL building, status lines and reasons, redirects, odd JSON, RFC 3339 edge cases, proxy variants, refresh after expiry) (`tests/fixtures/aws/cases.json`): every provider, their errors, expiry and re-fetch, proxies, TLS trust, the 10 s deadline (2 cases wait 10 s); scripted STS / ECS / EC2 endpoints behind a proxy (`tests/support/aws.rs`) and the mock mongod; error/output, MongoDB requests, **every AWS request byte for byte**, and the final payloads' token and signature | 131 identical, 0 declined (2026-12-13), 0 different; Go re-recorded twice, identical up to nonces and dates (the 53) |
| `tests/srv.rs` (offline) | 19 `mongodb+srv` DSNs, scripted DNS server (`tests/support/dns.rs`; Go ran in a mount namespace whose resolv.conf names it) | 19 identical (errors, output, requests) |
| `tests/uri.rs` (offline) | 138 connection strings / options | 138 identical |
| `tests/analyze.rs` (`TBLS_LIVE_DB=1`) | compose mongo 4.4.18, 39 DSNs over 9 setups | 39 identical (lsid echoes compared with the UUID masked, 2026-12-13) |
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

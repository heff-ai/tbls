# drivers-mongodb-rs

Rust port of tbls `drivers/mongodb` (`mongodb.go`) together with the client part of
`datasource/mongo.go` (`mongo.Connect` + `Ping`): reads a MongoDB database into a
`schema_rs::Schema` exactly as the Go driver does (one table per `listCollections` entry named
`<db>.<collection>`, its type, `Count of documents is N` from the `count` command, the
`listIndexes` specifications with `bson.Raw.String()` definitions and `Unique`/`Non-unique,
Version N` comments, and the columns inferred from a `$sample` of `sampleSize` documents with
Go's type names, occurrences and percents).

```rust
// Analysis::Mongodb { uri, db_name, sample_size, multiple_field_type } from datasource-rs
let s = drivers_mongodb_rs::analyze_mongodb(&uri, &db_name, sample_size, multiple_field_type)?;
```

## Public API

- `analyze_mongodb(uri, db_name, sample_size, multiple_field_type) -> Result<Schema>`: what
  `datasource.AnalyzeMongodb` does after its URL checks (those are in datasource-rs).
- `Mongodb::open(uri, db_name, sample_size, multiple_field_type) -> Result<Mongodb>`
  (`mongo.Connect(options.Client().ApplyURI(uri))` + `Ping(readpref.Primary())` +
  `mongodb.New`), `Mongodb::analyze(&self, &mut Schema) -> Result<()>` (Go `Analyze`),
  `Mongodb::info() -> Result<Driver>` and `info() -> Driver` (Go `Info`).
- `infer_columns(&[bson::Document], multiple_field_type)`: the column inference of
  `listFields` over documents in server order.
- `bson`, `scram`, `uri`, `wire`: the minimal client.
- Re-exports `schema_rs::{Error, Result}`: `Error::Go(msg)` is exactly Go's `err.Error()`,
  `Error::Unsupported(reason)` means: fall back to the Go original.

## Pure Rust

The official `mongodb` crate (3.10.2) cannot be built without a TLS backend
(`compile_error!` unless `rustls-tls` (ring, `cc`), `rustls-tls-aws-lc` (aws-lc-sys, C) or
`openssl-tls` is on). This crate is instead a small synchronous client written here
(`std::net::TcpStream`, OP_MSG, `getMore` cursors, SCRAM-SHA-1/256 on RustCrypto `sha1`,
`sha2`, `hmac`, `md-5` with their `asm` features off, PBKDF2 written in `src/scram.rs`,
`base64`, `getrandom` for nonces). `cargo tree -e normal,build` has no `*-sys`, `cc`, `cmake`,
`bindgen`, `ring`, `aws-lc`, `openssl` or `links =`; the only build scripts are
`generic-array`'s (`version_check`) and `libc`'s (rustc version probe).

## What Go does (and this crate keeps)

- Handshake like mongo-go-driver v1.17.10: `isMaster` with `saslSupportedMechs` and a
  speculative SCRAM-SHA-256 `saslStart` (or the URI's mechanism); when the server answers the
  speculative attempt the conversation is finished there, else the mechanism is chosen from
  `saslSupportedMechs` (SCRAM-SHA-256 if listed, else SCRAM-SHA-1). Authentication failures
  are Go errors with Go's exact wrapping, which differs by path:
  `connection() error occurred during connection handshake: auth error: [sasl conversation
  error: ]unable to authenticate using mechanism "<M>": (AuthenticationFailed) Authentication
  failed.` (the `sasl conversation error: ` part only when the speculative attempt was not
  answered, e.g. an unknown user or a SCRAM-SHA-1-only user).
- Every command after the handshake carries an implicit-session `lsid` (as Go's do); server
  errors are `(<codeName>) <errmsg>`.
- `mongo://` URLs (accepted by tbls) always fail in the Go driver:
  `error parsing uri: scheme must be "mongodb" or "mongodb+srv"`.
- An empty database name (`mongodb://h/?...`) fails with `database name cannot be empty`.
- `listIndexes` answering NamespaceNotFound gives no indexes.
- Collections come in `listCollections` order (MongoDB 4.4: catalog order = order of the
  collections' random UUIDs, so it changes when a database is re-created; it is stable for
  one database). Columns are sorted by name.
- Without `multipleFieldType`, a column's type is the type of the field in the first sampled
  document that has it. `$sample` returns documents in random order (and with
  `sampleSize` < 5% of a collection over 100 documents, a random subset that may repeat
  documents), so for a field whose type varies between documents Go's output varies from run
  to run. The port processes the server's order exactly like Go (`infer_columns`), so it
  shows the same distribution; such outputs cannot be byte-compared (no fixture has one; the
  unit tests cover both orders).
- Index definitions are `bsoncore.Document.String()`: keys written raw (not escaped), values
  in canonical extended JSON (`{"$numberDouble":"1.0"}` for the shell's `1`, `1E+21.0` for
  `1e21`, `{"$numberDecimal":"1.50"}`, strings JSON-escaped with HTML escaping).
- Index options are decoded with Go's default BSON decoders (`unique: 1` is unique,
  `unique: null` is not, a fractional `expireAfterSeconds` fails decoding).

## Unsupported (falls back to Go)

- TLS (`tls`/`ssl` options), `mongodb+srv://`, several hosts, IPv6 host literals, every
  connection string option the driver knows other than `authSource`, `authMechanism` and
  `appName` (unknown options such as `sampleSize` are ignored, as in Go), auth mechanisms
  other than SCRAM-SHA-1/256, credentials without a password, URL escape errors.
- SCRAM-SHA-256 with a password that is not printable ASCII (SASLprep).
- Network errors, servers older than 3.6, replica-set secondaries (Go would discover the
  primary), handshake or ping failures, client-side SCRAM failures.
- Server errors whose message echoes the command (they contain the random `lsid`, e.g.
  `(Unauthorized) not authorized on test to execute command { listCollections: 1, ..., lsid:
  { id: UUID("...") }, $db: "test" }`). Note: every database with a view hits this in Go
  (`count` on `system.views` is not authorized even for `root`).
- Names or index specifications Go's decoder would reject, non-UTF-8 names, CodeWithScope in
  an index key.

## Proof

`tests/analyze.rs` (live part gated by `TBLS_LIVE_DB=1`, needs the compose `mongo:4.4.18` on
`localhost:27017` and `docker`): see `tests/fixtures/README.md`. 39 DSNs over 9 setup
scripts: 36 byte-identical to Go (`output/json` indented and inline, plus occurrences and
percents bit for bit), 3 Unsupported as listed. Offline unit tests cover BSON decoding,
`formatDouble`, `escapeString`, `Decimal128.String` (values checked against Go), SCRAM (RFC
7677 vector), the URI subset and the column inference.

    cd rust/drivers-mongodb-rs && TBLS_LIVE_DB=1 cargo test

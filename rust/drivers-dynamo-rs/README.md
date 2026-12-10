# drivers-dynamo-rs

Rust port of tbls `drivers/dynamo` (`dynamo.go`) together with the client set-up of
`datasource/aws.go` (`config.LoadDefaultConfig(ctx, config.WithRegion(region))`,
`cfg.BaseEndpoint = AWS_ENDPOINT_URL`, `dynamodb.NewFromConfig`): reads every table of a
DynamoDB endpoint into a `schema_rs::Schema` exactly as the Go driver does (`ListTables`
pages, then `DescribeTable` per name: columns from `AttributeDefinitions`, the `Primary Key`
constraint from `KeySchema`, `LocalSecondaryIndex { ... }` / `GlobalSecondaryIndex { ... }`
index definitions, type `BASIC TABLE`, Go's dictionary).

```rust
// Analysis::Dynamodb { region, schema_name, env } from datasource-rs
let s = drivers_dynamo_rs::analyze_dynamodb(&region, &schema_name, &env)?;
```

## Public API

- `analyze_dynamodb(region, schema_name, env) -> Result<Schema>`: what
  `datasource.AnalyzeDynamodb` does after its URL handling (in datasource-rs); `env` is the
  `aws_*` DSN parameter Go `os.Setenv`s, applied over the process environment.
- `Dynamodb::new(region, &Env) -> Result<Dynamodb>` (config loading + `dynamo.New`),
  `Dynamodb::with_config(Config)`, `Dynamodb::analyze(&self, &mut Schema) -> Result<()>` (Go
  `Analyze`), `Dynamodb::info() -> Result<Driver>` / `info() -> Driver` (Go `Info`).
- `Env::process(overlay)`, `Env::with_base(vars, overlay)`, `config::load(region, &Env)`.
- `format_key_schema`, `format_projection` (Go's helpers), `sigv4`, `http` (the client).
- Re-exports `schema_rs::{Error, Result}`: `Error::Go(msg)` is exactly Go's `err.Error()`,
  `Error::Unsupported(reason)` means: fall back to the Go original.

## Pure Rust

`aws-sdk-dynamodb` (1.143.0) defaults to `aws-lc-rs` (`aws-lc-sys`, built with `cc` and
`cmake`). With `default-features = false` (and `aws-config` without defaults) the tree has no
C, but also no HTTP client: one would have to be written and plugged in anyway, and the
SDK's credential chain is not Go's. tbls needs two JSON calls, so this crate makes them
itself: a small synchronous HTTP/1.1 client on `std::net::TcpStream`, SigV4 on RustCrypto
`sha2` + `hmac` (no `asm`), `serde_json`. `cargo tree -e normal,build` has no `*-sys`, `cc`,
`cmake`, `bindgen`, `ring`, `aws-lc`, `openssl` or `links =`; the build scripts are rustc
version probes (`generic-array`, `serde_core`, `serde_json`, `zmij`). No TLS: `https://`
endpoints are Unsupported (see below), so no TLS stack is linked.

## What Go does (and this crate keeps)

- Tables in `ListTables` order, page by page (`ExclusiveStartTableName` =
  `LastEvaluatedTableName` until it is absent; DynamoDB Local pages by 100); columns,
  key schema elements and indexes in response order, LSIs before GSIs.
- A key schema of one element is `Partition key`, of two `Partition key and sort key`, any
  other length gives no constraint. Missing enum values print as `""`; a missing
  `Projection` prints `{ ProjectionType: "" }`. Attribute names are written into `def`
  unescaped (`AttributeName: "quote"d"`).
- `s.Name` is `Amazon DynamoDB (<region>)` (the DSN host, port included if any).
- Signing: the `Authorization` header equals aws-sdk-go-v2's `v4.Signer` output for the same
  request (unit test against values printed by Go, `tests/fixtures/generator/sigv4.go.txt`).
  The response `X-Amz-Crc32` is checked like the Go client does.
- `AWS_PROFILE` naming a profile in neither shared file: Go error
  `failed to get shared config profile, <name>`.
- `AWS_CA_BUNDLE` without any certificate block of X.509 shape: Go error
  `failed to load custom CA bundle PEM file` (a readable bundle is otherwise irrelevant to an
  `http://` endpoint).

## Configuration the port accepts (everything else is Unsupported)

- Region: the DSN host, non-empty.
- Credentials: `AWS_ACCESS_KEY_ID` (or `AWS_ACCESS_KEY`) and `AWS_SECRET_ACCESS_KEY` (or
  `AWS_SECRET_KEY`), optional `AWS_SESSION_TOKEN` (environment credentials come first in Go's
  chain). Without them Go would try shared files, SSO, web identity, ECS and IMDS:
  Unsupported.
- Endpoint: `AWS_ENDPOINT_URL` = `http://host[:port][/]`. No endpoint means
  `https://dynamodb.<region>.amazonaws.com`: TLS is not ported (Unsupported). `https://`
  endpoints, paths, `AWS_ENDPOINT_URL_DYNAMODB`, `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS`, and a
  non-loopback endpoint with `HTTP_PROXY`/`http_proxy` set: Unsupported.
- Environment: any other variable aws-sdk-go-v2's `NewEnvConfig` reads (FIPS, dual stack,
  endpoint discovery, retry, checksum, defaults mode, `AWS_DEFAULT_PROFILE`, ...) set:
  Unsupported. `AWS_PROFILE` naming an existing profile: Unsupported.
- Shared files (`AWS_CONFIG_FILE` / `~/.aws/config`, `AWS_SHARED_CREDENTIALS_FILE` /
  `~/.aws/credentials`, parsed with a port of the SDK's INI tokenizer): the `default` profile
  may only hold `region`, `output`, `s3` (with sub-properties), `cli_*` and complete static
  credentials; any other key (e.g. `endpoint_url`, `services`, `ca_bundle`,
  `credential_process`, `role_arn`) or partial credentials: Unsupported.
- `AWS_CA_BUNDLE`: must be readable (else Unsupported) and hold a certificate. The check is
  structural (PEM block, base64, DER `SEQUENCE { SEQUENCE, SEQUENCE, BIT STRING }`); a bundle
  whose every certificate has that shape but is still rejected by Go's `x509` parser would
  make Go fail while the port goes on (approximation, flagged).
- Every API or transport failure (HTTP status other than 200, connection errors, CRC
  mismatch, unexpected JSON types, missing names Go would dereference): Unsupported. Go's
  texts hold the random `RequestID` or retry details.

## Proof

`tests/analyze.rs` (live part gated by `TBLS_LIVE_DB=1`, needs the compose DynamoDB Local on
`localhost:18000`): see `tests/fixtures/README.md`. 17 DSNs over 4 cases: 14 byte-identical
to Go (`output/json` indented and inline), 3 Unsupported as listed. Offline unit tests cover
SigV4 (against Go), the date formatting, the INI port, the configuration rules, the HTTP
response parser, CRC-32 and the formatting helpers.

    cd rust/drivers-dynamo-rs && TBLS_LIVE_DB=1 cargo test

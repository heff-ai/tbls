# awscore

Pure-Rust port of the parts of aws-sdk-go-v2 (v1.48.0; config v1.33.18, credentials
v1.21.0, feature/ec2/imds v1.20.9, service/sts v1.52.0, service/sso v1.39.5, service/ssooidc
v1.44.5, service/dynamodb v1.74.0) that tbls runs, with Go's exact error texts, over
`crates/gohttp` (Go's net/http and crypto/tls in pure Rust). Extracted from
`drivers-dynamo-rs` (2026-12-10), which re-exports every module under its old path; the
MONGODB-AWS credential providers of `drivers-mongodb-rs` reuse its environment view, file
and time helpers.

Errors are `schema_rs::Error`: `Go(msg)` is exactly Go's `err.Error()`, `Unsupported(reason)`
means the caller declines (never a guessed text).

## Modules

- `env` (`Env`: `os.Getenv` over the process environment or a fixed one, plus the `os.Setenv`
  overlay tbls' `datasource` applies), `rt` (`Runtime`: clock, random reader, sleeping and the
  SDK logger, deterministic in tests), `ini` (the SDK's INI parser).
- `awscfg`: `config.LoadDefaultConfig` (`NewEnvConfig`, shared config / credentials files,
  profiles, `sso-session`, `services`, region, endpoint URLs, retry / defaults modes, CA
  bundle, account id endpoint mode, auth scheme preference); `awscfg::read_file` is
  `os.ReadFile` with Go's `*PathError` texts.
- `credchain` + `creds`: `resolveCredentialChain` (environment, shared keys, AssumeRole with
  `source_profile` / `credential_source`, web identity, SSO and its token cache / OIDC
  refresh, login sessions, `credential_process` declined) and `aws.CredentialsCache`;
  `endpointcreds` (container credentials, `parse_rfc3339`), `imds` (IMDSv2 / v1 fallback with
  the client's 250 ms dial and 500 ms `ResponseHeaderTimeout`), `sso`, `sts`.
- `client`, `retry`, `goerr`, `sigv4`, `http`: the smithy middleware stack (invocation id,
  User-Agent, retryer, clock skew, SigV4, error wrapping) on `awshttp.BuildableClient`.
- `endpoints`, `proto`, `sjson`, `xml`, `schema` (`src/data/schemas.json`): endpoint rules and
  the awsJson1.0, restJson1 and awsQuery codecs of DynamoDB, STS, SSO and SSO OIDC.

## Unsupported

See `drivers-dynamo-rs/README.md` ("Unsupported"): `credential_process` (runs an external
program; needs the user's approval, ADR-011), endpoint discovery, login-session refresh, IMDS
bodies slower than 2 s (Go's 5 s operation timeout may apply), and the listed text cases.
Timestamps (`xml::parse_date_time`, `endpointcreds::parse_rfc3339`) are Unix nanoseconds in an
`i64`: a date outside 1677-09-21..2262-04-11 (e.g. a `0001-01-01T00:00:00Z` expiration) is
declined rather than overflowing.

## Pure Rust

No AWS SDK crate (they default to `aws-lc-rs`); TLS and HTTP from `crates/gohttp` (rustls +
RustCrypto), SigV4 / SHA-1 / SHA-256 from RustCrypto, JSON from `serde_json` and
`crates/gcpauth`'s Go `encoding/json` port. `cargo tree -e normal,build --target all` has no
`*-sys`, `cc`, `cmake`, `bindgen`, `links =`, ring, aws-lc, openssl, native-tls or WASM. Nothing
launches an executable. No background telemetry (ADR-019). Open question for the user: the
`User-Agent` is reproduced as Go sends it, including the SDK's feature ids (`m/E,P,...`,
"business metrics" naming SDK features in use); dropping them would be an ADR-019 deviation
that changes every request's bytes (not done without approval).

## Proof

The differential proofs run in `drivers-dynamo-rs` (`tests/aws.rs`: 157 cases against the
Go SDK on scripted endpoints, 154 identical, 3 declined, 0 different; `tests/analyze.rs`
against DynamoDB Local). The unit tests here (`cargo test`) cover SigV4 vectors from Go, the
INI parser, endpoint rules, retries and the JSON / XML deserializers.

Request URL (`client.rs`): as aws-sdk-go-v2's `resolveEndpointV2Middleware`, only the
endpoint's scheme, host, path (`smithyhttp.JoinPath`) and raw path go into the operation's
empty request URL; an endpoint Go parses as opaque (`AWS_ENDPOINT_URL=localhost:8000`) gives
`localhost:///` in Go's error text. Found and proved through the front door by
`drivers-dynamo-rs/tests/frontdoor/adversarial.py` (2026-12-10).

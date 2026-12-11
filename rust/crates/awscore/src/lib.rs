//! Pure-Rust port of the parts of aws-sdk-go-v2 (v1.48.0, config v1.33.18, credentials
//! v1.21.0, feature/ec2/imds v1.20.9, service/sts v1.52.0, service/sso v1.39.5,
//! service/ssooidc v1.44.5, service/dynamodb v1.74.0) that tbls runs, over crates/gohttp (Go's
//! net/http and crypto/tls in pure Rust), with Go's exact error texts:
//!
//! - `awscfg`: `config.LoadDefaultConfig` (environment, shared config / credentials files,
//!   region, endpoints, retry and defaults modes, CA bundle);
//! - `credchain` + `creds`: the SDK credential chain (environment, shared static keys,
//!   AssumeRole, web identity, SSO, login sessions, container credentials in
//!   `endpointcreds`, IMDS in `imds`) and `aws.CredentialsCache`;
//! - `client`, `retry`, `goerr`, `sigv4`, `http`: the smithy middleware stack (retries, clock
//!   skew, SigV4, User-Agent, error wrapping) on `awshttp.BuildableClient`;
//! - `endpoints`, `proto`, `sjson`, `xml`, `schema`: endpoint rules and the awsJson1.0,
//!   restJson1 and awsQuery codecs of the services tbls talks to (DynamoDB, STS, SSO, SSO OIDC);
//! - `env`, `rt`, `ini`: the environment, the runtime hooks (clock, random reader, sleeping,
//!   logging) and the SDK's INI parser.
//!
//! Errors are [`schema_rs::Error`]: `Go(msg)` is Go's `err.Error()` (or, for Go-internal
//! diagnostics, a meaningful text); `Unsupported` only carries a recorded Go crash (D7,
//! `godiag::crash`). No path declines to Go.
//!
//! Extracted from drivers-dynamo-rs (which re-exports every module); the differential proofs
//! live there (`tests/aws.rs`).

#![forbid(unsafe_code)]

pub mod awscfg;
pub mod client;
pub mod credchain;
pub mod creds;
pub mod endpointcreds;
pub mod endpoints;
pub mod env;
pub mod goerr;
pub mod http;
pub mod imds;
pub mod ini;
pub mod login;
pub mod process;
pub mod proto;
pub mod retry;
pub mod rt;
pub mod schema;
pub mod sigv4;
pub mod sjson;
pub mod sso;
pub mod sts;
pub mod xml;

pub use env::Env;
pub use rt::Runtime;
pub use schema_rs::{Error, Result};

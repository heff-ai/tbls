//! Rust port of tbls `drivers/dynamo` (`dynamo.go`, with `datasource/aws.go`): read the tables
//! of a DynamoDB endpoint into a [`schema_rs::Schema`] exactly as the Go driver does, with a
//! pure-Rust port of the parts of aws-sdk-go-v2 the Go code runs (config loading and the
//! credential chain, endpoint rules, the retrying, signing client and its error texts) over
//! crates/gohttp (Go's net/http and crypto/tls in pure Rust).
//!
//! ```no_run
//! // Analysis::Dynamodb { region, schema_name, env } from datasource-rs
//! let s = drivers_dynamo_rs::analyze_dynamodb(
//!     "ap-northeast-1",
//!     "Amazon DynamoDB (ap-northeast-1)",
//!     &[],
//! )?;
//! print!("{}", String::from_utf8_lossy(&s.to_json_output(false)));
//! # Ok::<(), schema_rs::Error>(())
//! ```
//!
//! Errors are [`schema_rs::Error`]: `Go(msg)` is exactly the Go `err.Error()`;
//! `Unsupported(..)` only carries a Go crash recorded with `godiag` (the front door prints
//! Go's `panic:` line and exits 2, D7), never a fallback to the Go original.

#![forbid(unsafe_code)]

// The SDK modules live in crates/awscore (shared with drivers-mongodb-rs); re-exported under
// their old paths.
pub use awscore::{
    awscfg, client, credchain, creds, endpointcreds, endpoints, env, goerr, http, imds, ini, proto,
    retry, rt, schema, sigv4, sjson, sso, sts, xml,
};
mod dynamo;

pub use dynamo::{
    Dynamodb, analyze_dynamodb, analyze_dynamodb_with, format_key_schema, format_projection, info,
};
pub use env::Env;
pub use rt::Runtime;
pub use schema_rs::{Error, Result};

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
//! Errors are [`schema_rs::Error`]: `Go(msg)` is exactly the Go `err.Error()`, and
//! `Unsupported(reason)` means the caller must fall back to the Go original.

#![forbid(unsafe_code)]

pub mod awscfg;
pub mod client;
pub mod credchain;
pub mod creds;
mod dynamo;
pub mod endpointcreds;
pub mod endpoints;
pub mod env;
pub mod goerr;
pub mod http;
pub mod imds;
pub mod ini;
pub mod proto;
pub mod retry;
pub mod rt;
pub mod schema;
pub mod sigv4;
pub mod sjson;
pub mod sso;
pub mod sts;
pub mod xml;

pub use dynamo::{
    Dynamodb, analyze_dynamodb, analyze_dynamodb_with, format_key_schema, format_projection, info,
};
pub use env::Env;
pub use rt::Runtime;
pub use schema_rs::{Error, Result};

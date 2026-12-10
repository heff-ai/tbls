//! Rust port of tbls `drivers/dynamo` (`dynamo.go`, with `datasource/aws.go`): read the tables
//! of a DynamoDB endpoint into a [`schema_rs::Schema`] exactly as the Go driver does, calling
//! `ListTables` and `DescribeTable` over a small pure-Rust HTTP/1.1 client with SigV4
//! signing (RustCrypto `sha2` + `hmac`) instead of the AWS SDK.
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

pub mod config;
mod dynamo;
pub mod http;
pub mod sigv4;

pub use config::{Config, Env};
pub use dynamo::{Dynamodb, analyze_dynamodb, format_key_schema, format_projection, info};
pub use schema_rs::{Error, Result};

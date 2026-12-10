//! Rust port of tbls `drivers/mongodb` (`mongodb.go`, with `datasource/mongo.go`): read a
//! MongoDB database into a [`schema_rs::Schema`] exactly as the Go driver does, over a small
//! pure-Rust MongoDB client (OP_MSG wire protocol, SCRAM-SHA-1/256 on RustCrypto, no TLS).
//!
//! ```no_run
//! let s = drivers_mongodb_rs::analyze_mongodb(
//!     "mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin",
//!     "test", // db name from datasource-rs `Analysis::Mongodb`
//!     1000,   // sampleSize
//!     false,  // multipleFieldType
//! )?;
//! print!("{}", String::from_utf8_lossy(&s.to_json_output(false)));
//! # Ok::<(), schema_rs::Error>(())
//! ```
//!
//! Errors are [`schema_rs::Error`]: `Go(msg)` is exactly the Go `err.Error()`, and
//! `Unsupported(reason)` means the caller must fall back to the Go original.

#![forbid(unsafe_code)]

pub mod bson;
mod mongodb;
pub mod scram;
pub mod uri;
pub mod wire;

pub use mongodb::{Mongodb, analyze_mongodb, infer_columns, info};
pub use schema_rs::{Error, Result};

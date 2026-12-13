//! Rust port of tbls `drivers/mongodb` (`mongodb.go`, with `datasource/mongo.go`): read a
//! MongoDB database into a [`schema_rs::Schema`] exactly as the Go driver does, over a
//! pure-Rust port of the parts of mongo-go-driver v1.17.10 tbls uses: the connection string
//! (`mongodb://` and `mongodb+srv://`), client options and their errors, server discovery
//! and monitoring (standalone, replica sets, sharded clusters, direct connections), server
//! selection with read preferences and its timeout errors, TLS (through `gohttp`), the
//! SCRAM-SHA-1/256, MONGODB-CR, PLAIN, MONGODB-X509, MONGODB-AWS and MONGODB-OIDC (Azure,
//! GCP) authenticators, implicit sessions and cluster time gossip.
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
//! Errors are [`schema_rs::Error`]: `Go(msg)` is exactly the Go `err.Error()`;
//! `Unsupported(..)` only carries a Go crash recorded with `godiag` (first line, exit 2) or
//! another crate's `Unsupported` answer passed on unchanged.

#![forbid(unsafe_code)]

pub mod auth;
pub mod awscreds;
pub mod bson;
pub mod client;
pub mod compress;
pub mod fips;
pub mod goasn1;
pub mod gob64;
pub mod gonorm;
pub mod gostr;
pub mod mlog;
mod mongodb;
pub mod ocsp;
pub mod options;
pub mod pemkey;
pub mod readpref;
pub mod saslprep;
mod saslprep_tables;
pub mod scram;
pub mod srv;
pub mod topology;
pub mod uri;
pub mod wire;

pub use awscore::env::Env;
pub use mongodb::{Mongodb, analyze_mongodb, analyze_mongodb_env, infer_columns, info};
pub use schema_rs::{Error, Result};

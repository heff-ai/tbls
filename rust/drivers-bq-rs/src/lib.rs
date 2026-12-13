//! Rust port of tbls `drivers/bq` (`bq.go`) and the BigQuery half of `datasource/gcp.go`:
//! read a BigQuery dataset's tables, columns (nested `RECORD` fields flattened as
//! `parent.child`), descriptions, labels and view definitions into a [`schema_rs::Schema`]
//! exactly as tbls built with `cloud.google.com/go/bigquery` v1.86.2 does.
//!
//! The client speaks the BigQuery REST API v2 (`datasets.get`, `tables.list`, `tables.get`)
//! over `crates/gohttp` (Go's `net/http`/`crypto/tls` port) with credentials from
//! `crates/gcpauth` (ADC, `creds=` files, `GOOGLE_APPLICATION_CREDENTIALS_JSON`,
//! impersonation). No C, FFI or WASM.
//!
//! ```no_run
//! let s = drivers_bq_rs::analyze_bigquery("my-project", "my_dataset", "my-project:my_dataset", &[])?;
//! print!("{}", String::from_utf8_lossy(&s.to_json_output(false)));
//! # Ok::<(), schema_rs::Error>(())
//! ```
//!
//! Errors are [`schema_rs::Error`]: `Go(msg)` is exactly the text tbls prints, and
//! `Unsupported(first_line)` is a recorded Go crash (ADR-024: the front door prints Go's
//! first panic line and exits 2); nothing declines to Go.

#![forbid(unsafe_code)]

pub mod api;
mod bq;
/// The `ddl/` port (`rust/ddl-rs/src/port.rs`), compiled here rather than linked through the
/// ddl-rs bridge crate, whose generated FFI symbols would clash with other bridges in one binary.
#[path = "../../ddl-rs/src/port.rs"]
#[allow(dead_code, clippy::unwrap_used)]
mod ddl;
pub mod gojson;
mod gotypes;
pub mod logging;
pub mod model;

pub use bq::{Bigquery, Options, analyze_bigquery, analyze_bigquery_with, info, process_ctx};
pub use schema_rs::{Error, Result};

/// Test support: `json.Unmarshal` into the response types and the client's conversions.
pub mod testing {
    use crate::gojson::{self, DecodeError};
    use crate::gotypes;

    /// Root types.
    pub const DATASET: usize = gotypes::ROOT_DATASET;
    pub const TABLE: usize = gotypes::ROOT_TABLE;
    pub const TABLE_LIST: usize = gotypes::ROOT_TABLELIST;

    pub fn unmarshal(data: &[u8], root: usize) -> Result<gojson::Val, DecodeError> {
        gojson::unmarshal(data, root)
    }
}

//! Rust port of tbls `output/yaml` (`tbls out -t yaml`, with the `MarshalYAML` methods
//! of `schema/yaml.go`) and `output/config` (`tbls out -t config`, with `DSN`/`Format`
//! `MarshalYAML` of `config/yaml.go`), byte for byte with goccy/go-yaml v1.19.2.
//!
//! goccy/go-yaml re-parses the bytes every `BytesMarshaler` returns and splices the
//! parsed AST into the outer document, so a faithful port needs the encoder, the AST
//! printer, the scanner, the parser and the syntax-error formatter: see [`goyaml`].
//! Errors are `Error::Go(msg)` with Go's exact `err.Error()` (tbls prints it and exits 1)
//! or `Error::Unsupported(reason)` (fall back to the Go original).

pub mod config_yaml;
pub mod error;
pub mod goyaml;
pub mod schema_yaml;

pub use config_yaml::{NO_COLUMN_COMMENT, NO_TABLE_COMMENT, fill_comments, output_config};
pub use error::{Error, Result};
pub use schema_yaml::{output_schema, output_table};

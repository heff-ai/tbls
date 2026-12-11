//! A port of the parts of goccy/go-yaml v1.19.2 that tbls runs: `yaml.Marshal` /
//! `Encoder.Encode` (the encoder, the AST printer, and — because `BytesMarshaler` output
//! is re-parsed and spliced into the outer document — the scanner, the parser and the
//! syntax error formatter), and `yaml.Unmarshal` ([`decode`]: `nodeToValue`,
//! `decodeValue` with go-yaml's conversion rules and error texts, and
//! [`format::format_node_with_resolved_alias`] for `BytesUnmarshaler` types). Shared by
//! `output-yaml-rs` (`tbls out -t yaml/config`) and `config-rs` (`.tbls.yml` loading).

pub mod ast;
pub mod decode;
pub mod encoder;
pub mod format;
pub mod gostr;
mod isprint_tables;
pub mod parser;
pub mod printer;
pub mod scanner;
pub mod stack;
pub mod token;

pub use encoder::{GoValue, marshal};
pub use stack::set_stack_budget;

/// Errors: the same type as `schema-rs` / `config-rs` (`Go(msg)` is exactly Go's
/// `err.Error()`, `Unsupported(reason)` asks the caller to fall back to the Go original).
pub use schema_rs::{Error, Result};

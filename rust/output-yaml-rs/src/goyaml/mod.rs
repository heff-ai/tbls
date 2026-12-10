//! A port of the parts of goccy/go-yaml v1.19.2 that `yaml.Marshal` / `Encoder.Encode`
//! run for tbls' values: the encoder, the AST printer, and — because `BytesMarshaler`
//! output (`MarshalYAML() ([]byte, error)`) is re-parsed and spliced into the outer
//! document — the scanner, the parser and the syntax error formatter.

pub mod ast;
pub mod encoder;
pub mod gostr;
mod isprint_tables;
pub mod parser;
pub mod printer;
pub mod scanner;
pub mod token;

pub use encoder::{GoValue, marshal};

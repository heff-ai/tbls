//! YAML loading of tbls configs: the `k1LoW/expand` pre-pass ([`expand`]) and the
//! goccy/go-yaml decoding of the result ([`decode`]) over a subset of YAML ([`parse`]).

pub(crate) mod decode;
pub(crate) mod expand;
pub mod interpolate;
pub(crate) mod parse;
pub(crate) mod scalar;

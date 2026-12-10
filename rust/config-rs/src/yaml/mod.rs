//! YAML loading of tbls configs: the `k1LoW/expand` pre-pass ([`expand`], with
//! `buildkite/interpolate` in [`interpolate`]) and the goccy/go-yaml decoding of the result
//! into [`crate::Config`] ([`decode`], on the `goyaml` crate).

pub(crate) mod decode;
pub(crate) mod expand;
pub mod interpolate;
mod unicode_tables;

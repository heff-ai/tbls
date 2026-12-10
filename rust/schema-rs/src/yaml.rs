//! `schema/yaml.go` (goccy/go-yaml `MarshalYAML`/`UnmarshalYAML`) is not ported: matching
//! goccy/go-yaml's emitter byte for byte (quoting rules, block scalars, indentation of
//! sequences) is out of scope for this crate. Both directions return
//! [`Error::Unsupported`] so the front door falls back to the Go original.

use crate::error::{Error, Result};
use crate::model::{Schema, TableId};

impl Schema {
    /// `output/yaml` `OutputSchema` (goccy/go-yaml): unsupported.
    pub fn to_yaml_output(&self) -> Result<Vec<u8>> {
        Err(Error::unsupported(
            "YAML output (goccy/go-yaml) is not ported byte-exact",
        ))
    }

    /// `output/yaml` `OutputTable` (goccy/go-yaml): unsupported.
    pub fn table_to_yaml_output(&self, _t: TableId) -> Result<Vec<u8>> {
        Err(Error::unsupported(
            "YAML output (goccy/go-yaml) is not ported byte-exact",
        ))
    }

    /// `yaml.Unmarshal` into a schema (`UnmarshalYAML`): unsupported.
    pub fn unmarshal_yaml(_input: &[u8]) -> Result<Schema> {
        Err(Error::unsupported(
            "YAML input (goccy/go-yaml) is not ported",
        ))
    }
}

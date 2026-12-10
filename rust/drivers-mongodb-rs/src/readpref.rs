//! `mongo/readpref`: read preference modes, tag sets and max staleness, and the
//! `$readPreference` document `Operation.createReadPref` sends with OP_MSG.

use std::time::Duration;

use schema_rs::{Error, Result};

use crate::bson::{Bson, Document};

/// `readpref.Mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Primary,
    PrimaryPreferred,
    Secondary,
    SecondaryPreferred,
    Nearest,
}

impl Mode {
    /// `ModeFromString`.
    pub fn from_str(s: &str) -> Result<Mode> {
        if !s.is_ascii() {
            return Err(Error::Unsupported(
                "a non-ASCII read preference (Unicode lower-casing)".into(),
            ));
        }
        match s.to_ascii_lowercase().as_str() {
            "primary" => Ok(Mode::Primary),
            "primarypreferred" => Ok(Mode::PrimaryPreferred),
            "secondary" => Ok(Mode::Secondary),
            "secondarypreferred" => Ok(Mode::SecondaryPreferred),
            "nearest" => Ok(Mode::Nearest),
            _ => Err(Error::Go(format!("unknown read preference {s}"))),
        }
    }

    /// `Mode.String`.
    pub fn name(self) -> &'static str {
        match self {
            Mode::Primary => "primary",
            Mode::PrimaryPreferred => "primaryPreferred",
            Mode::Secondary => "secondary",
            Mode::SecondaryPreferred => "secondaryPreferred",
            Mode::Nearest => "nearest",
        }
    }
}

/// `readpref.ReadPref`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadPref {
    pub mode: Mode,
    /// Tag sets in order; tags in a set in first-seen order (Go keeps them in a map, so with
    /// several tags in one set Go's order varies from run to run).
    pub tag_sets: Vec<Vec<(String, String)>>,
    pub max_staleness: Option<Duration>,
}

impl ReadPref {
    /// `readpref.Primary()`.
    pub fn primary() -> ReadPref {
        ReadPref {
            mode: Mode::Primary,
            tag_sets: Vec::new(),
            max_staleness: None,
        }
    }

    /// `readpref.PrimaryPreferred()`.
    pub fn primary_preferred() -> ReadPref {
        ReadPref {
            mode: Mode::PrimaryPreferred,
            ..ReadPref::primary()
        }
    }

    /// The fields after `mode` of the `$readPreference` document (`createReadPref`).
    pub fn append_options(&self, doc: &mut Document) {
        if !self.tag_sets.is_empty() {
            let mut arr = Document::new();
            for (i, set) in self.tag_sets.iter().enumerate() {
                let mut d = Document::new();
                for (k, v) in set {
                    d.push(k, Bson::String(v.as_bytes().to_vec()));
                }
                arr.push(&i.to_string(), Bson::Document(d));
            }
            doc.push("tags", Bson::Array(arr));
        }
        if let Some(ms) = self.max_staleness {
            // int32(maxStaleness.Seconds())
            let secs = i32::try_from(ms.as_secs()).unwrap_or(i32::MAX);
            doc.push("maxStalenessSeconds", Bson::Int32(secs));
        }
    }
}

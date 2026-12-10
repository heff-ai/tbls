//! Port of `schema/cardinality.go`.

use crate::error::{Error, Result};
use std::fmt;

/// Relation cardinality (Go `schema.Cardinality`, a string type).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Cardinality {
    /// `zero_or_one`
    ZeroOrOne,
    /// `exactly_one`
    ExactlyOne,
    /// `zero_or_more`
    ZeroOrMore,
    /// `one_or_more`
    OneOrMore,
    /// `""`
    #[default]
    Unknown,
}

impl Cardinality {
    /// Go `Cardinality.String()`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Cardinality::ZeroOrOne => "zero_or_one",
            Cardinality::ExactlyOne => "exactly_one",
            Cardinality::ZeroOrMore => "zero_or_more",
            Cardinality::OneOrMore => "one_or_more",
            Cardinality::Unknown => "",
        }
    }
}

impl fmt::Display for Cardinality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Go `strings.ToLower`, restricted to what can matter for an ASCII alias table:
/// ASCII letters plus the two non-ASCII runes Go lowercases into ASCII
/// (U+0130 -> 'i', U+212A KELVIN SIGN -> 'k'). Other runes never match an alias either way.
fn go_to_lower_for_ascii_match(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\u{0130}' => 'i',
            '\u{212A}' => 'k',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// Go `schema.ToCardinality`.
pub fn to_cardinality(input: &str) -> Result<Cardinality> {
    use Cardinality::*;
    let c = match go_to_lower_for_ascii_match(input).as_str() {
        "zero or one" | "one or zero" | "zero_or_one" | "one_or_zero" | "0..1" => ZeroOrOne,
        "exactly one" | "exactly_one" | "1" => ExactlyOne,
        "zero or more" | "zero or many" | "zero_or_more" | "zero_or_many" | "many(0)" | "0+"
        | "*" | "0..*" => ZeroOrMore,
        "one or more" | "one or many" | "one_or_more" | "one_or_many" | "many(1)" | "1+"
        | "1..*" => OneOrMore,
        "" => Unknown,
        _ => return Err(Error::go(format!("invalid cardinality: {input}"))),
    };
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Port of schema/cardinality_test.go TestToCardinality.
    #[test]
    fn test_to_cardinality() {
        assert_eq!(to_cardinality("zero or one"), Ok(Cardinality::ZeroOrOne));
        assert_eq!(to_cardinality("Zero or One"), Ok(Cardinality::ZeroOrOne));
        assert_eq!(
            to_cardinality("0"),
            Err(Error::Go("invalid cardinality: 0".into()))
        );
    }
}

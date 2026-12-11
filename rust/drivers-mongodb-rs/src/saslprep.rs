//! SASLprep (RFC 4013) as `github.com/xdg-go/stringprep` v1.0.4 `SASLprep.Prepare` does it for
//! mongo-go-driver's SCRAM-SHA-256 passwords: Table B.1 (mapped to nothing) then the
//! non-ASCII spaces of C.1.2 (to U+0020), NFKC (`golang.org/x/text` v0.44.0, Unicode 17.0.0),
//! the A.1 / C.1.2 / C.2.1 / C.2.2 / C.3-C.9 prohibitions, the bidi rules (C.8, D.1, D.2), and
//! its error texts (`prohibited character (rune: '\u0007')`, ...).
//!
//! NFKC is `unicode-normalization` (pure Rust), whose tables follow another Unicode version
//! than Go's; normalization stability makes them agree on every character both assign. The
//! characters where they differ (assigned by only one side; the same list `output-xlsx-rs`
//! checks against a dump of Go's tables) are declined.

use unicode_normalization::UnicodeNormalization;

use crate::saslprep_tables::*;

/// A SASLprep failure: Go's `stringprep.Error` text, or a decline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    Go(String),
    Unsupported(String),
}

/// xdg-go's `Set.Contains`: `sort.Search` over the ranges as listed.
fn contains(set: Set, r: u32) -> bool {
    // sort.Search(len(s), func(i) bool { s[i].Contains(r) || s[i].isAbove(r) })
    let (mut lo, mut hi) = (0usize, set.len());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (a, b) = set[mid];
        if (a <= r && r <= b) || r <= a {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    set.get(lo).is_some_and(|&(a, b)| a <= r && r <= b)
}

const NON_ASCII_SPACE: &[u32] = &[
    0x00A0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009,
    0x200A, 0x200B, 0x202F, 0x205F, 0x3000,
];

/// Code points whose NFKC (or combining class) under `unicode-normalization`'s tables differs
/// from Go's x/text 17.0.0 (output-xlsx-rs `fold::DISAGREE`, checked there against Go).
const NFKC_DISAGREE: &[(u32, u32)] = &[
    (0x558, 0x558),
    (0x58B, 0x58C),
    (0x5C8, 0x5C9),
    (0x1ADE, 0x1ADF),
    (0x1AEC, 0x1AF0),
    (0x209D, 0x209F),
    (0x107BB, 0x107BF),
    (0x10ECB, 0x10ECF),
    (0x10EF0, 0x10EF9),
    (0x1B123, 0x1B126),
    (0x1D127, 0x1D128),
    (0x1D250, 0x1D252),
    (0x1D25B, 0x1D25C),
    (0x1D25F, 0x1D25F),
    (0x1D280, 0x1D281),
    (0x1D6A6, 0x1D6A6),
    (0x1DF95, 0x1DF95),
    (0x1DFCD, 0x1DFFF),
];

fn err(msg: &str, r: char) -> Failure {
    Failure::Go(format!("{msg} (rune: '\\u{:04x}')", u32::from(r)))
}

/// `stringprep.SASLprep.Prepare(s)`.
pub fn prepare(s: &str) -> Result<String, Failure> {
    // Printable ASCII and the Latin letters SASLprep keeps as they are: no table needed.
    if s.chars().all(crate::scram::saslprep_identity) {
        return Ok(s.to_string());
    }
    if unicode_normalization::UNICODE_VERSION != (18, 0, 0) {
        return Err(Failure::Unsupported(
            "unicode-normalization tables of an unreviewed Unicode version".into(),
        ));
    }
    let mut temp = String::with_capacity(s.len());
    for c in s.chars() {
        let r = u32::from(c);
        if TABLE_B1.contains(&r) {
            continue;
        }
        if NON_ASCII_SPACE.contains(&r) {
            temp.push(' ');
            continue;
        }
        temp.push(c);
    }
    if temp.chars().any(|c| {
        NFKC_DISAGREE
            .iter()
            .any(|&(lo, hi)| (lo..=hi).contains(&u32::from(c)))
    }) {
        return Err(Failure::Unsupported(
            "SASLprep of a character whose NFKC Go's Unicode tables give differently".into(),
        ));
    }
    let out: String = temp.nfkc().collect();
    let prohibits: [Set; 11] = [
        TABLE_A1, TABLE_C1_2, TABLE_C2_1, TABLE_C2_2, TABLE_C3, TABLE_C4, TABLE_C5, TABLE_C6,
        TABLE_C7, TABLE_C8, TABLE_C9,
    ];
    for c in out.chars() {
        if prohibits.iter().any(|t| contains(t, u32::from(c))) {
            return Err(err("prohibited character", c));
        }
    }
    // passesBiDiRules
    if !out.is_empty() {
        if let Some(c) = out.chars().find(|&c| contains(TABLE_C8, u32::from(c))) {
            return Err(err("prohibited character", c));
        }
        if out.chars().any(|c| contains(TABLE_D1, u32::from(c))) {
            if let Some(c) = out.chars().find(|&c| contains(TABLE_D2, u32::from(c))) {
                return Err(err("BiDi string can't have runes from category L", c));
            }
            let first = out.chars().next().unwrap_or_default();
            if !contains(TABLE_D1, u32::from(first)) {
                return Err(err(
                    "BiDi string first rune must have category R or AL",
                    first,
                ));
            }
            let last = out.chars().last().unwrap_or_default();
            if !contains(TABLE_D1, u32::from(last)) {
                return Err(err(
                    "BiDi string last rune must have category R or AL",
                    last,
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4013_examples() {
        assert_eq!(prepare("I\u{AD}X"), Ok("IX".into()));
        assert_eq!(prepare("user"), Ok("user".into()));
        assert_eq!(prepare("\u{AA}"), Ok("a".into()));
        assert_eq!(prepare("\u{2168}"), Ok("IX".into()));
        assert_eq!(
            prepare("\u{7}"),
            Err(Failure::Go("prohibited character (rune: '\\u0007')".into()))
        );
        assert_eq!(
            prepare("\u{627}\u{31}"),
            Err(Failure::Go(
                "BiDi string last rune must have category R or AL (rune: '\\u0031')".into()
            ))
        );
    }
}

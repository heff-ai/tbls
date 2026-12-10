//! excl `Workbook.OpenSheet` matches sheet names with
//! `strings.ToLower(string(norm.NFKC.Bytes([]byte(name))))` (golang.org/x/text v0.44.0
//! normalization tables, Go 1.27's `unicode` case tables): a second sheet whose key equals
//! an earlier one's reopens that sheet.
//!
//! The port computes the key with `unicode-normalization` and `char::to_lowercase`, whose
//! tables follow other Unicode versions. Normalization and case stability make them agree
//! on every character both versions assign; `tests/fold.rs` checks every scalar value
//! against a dump of Go's per-character key and combining class (`tests/fixtures/
//! go_fold.tsv`). The 102 characters where they disagree (assigned by only one side) are
//! listed in [`DISAGREE`]: a sheet name holding one is refused (`Unsupported`) rather than
//! risking a different reopen decision.

use unicode_normalization::UnicodeNormalization;

/// Scalar values (inclusive ranges) whose Go key or NFKC combining class differs from the
/// Rust tables. Kept in step with Go by `tests/fold.rs`.
pub const DISAGREE: &[(u32, u32)] = &[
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

/// Whether `name` holds a character whose key Go computes differently.
pub fn uncertain(name: &str) -> bool {
    name.chars().any(|c| {
        let c = u32::from(c);
        DISAGREE.iter().any(|&(lo, hi)| (lo..=hi).contains(&c))
    })
}

/// Go `unicode.ToLower` for one rune: the simple lowercase mapping. Rust's full mapping
/// differs only for U+0130 (two characters); its simple mapping is U+0069.
fn simple_lower(c: char, out: &mut String) {
    if c == '\u{130}' {
        out.push('i');
        return;
    }
    let mut it = c.to_lowercase();
    match (it.next(), it.next()) {
        (Some(l), None) => out.push(l),
        _ => out.push(c),
    }
}

/// `strings.ToLower(NFKC(name))`.
pub fn key(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.nfkc() {
        simple_lower(c, &mut out);
    }
    out
}

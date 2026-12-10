//! Go `unicode` / `strconv` predicates and simple case mappings, backed by
//! tables generated from the Go toolchain so that classification matches Go
//! exactly (Rust's own tables follow a different Unicode version and use
//! different property definitions).

use crate::unicode_tables::{DIGIT, LETTER, PRINT, SPACE, TO_LOWER, TO_UPPER};

fn in_ranges(table: &[(u32, u32)], c: u32) -> bool {
    table
        .binary_search_by(|&(lo, hi)| {
            if hi < c {
                std::cmp::Ordering::Less
            } else if lo > c {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn mapped(table: &[(u32, u32)], c: char) -> char {
    match table.binary_search_by_key(&(c as u32), |&(k, _)| k) {
        Ok(i) => table
            .get(i)
            .and_then(|&(_, v)| char::from_u32(v))
            .unwrap_or(c),
        Err(_) => c,
    }
}

/// `unicode.IsLetter`.
pub fn is_letter(c: char) -> bool {
    in_ranges(LETTER, c as u32)
}

/// `unicode.IsDigit`.
pub fn is_digit(c: char) -> bool {
    in_ranges(DIGIT, c as u32)
}

/// `unicode.IsSpace`.
pub fn is_space(c: char) -> bool {
    in_ranges(SPACE, c as u32)
}

/// `strconv.IsPrint`.
pub fn is_print(c: char) -> bool {
    in_ranges(PRINT, c as u32)
}

/// `unicode.ToUpper`.
pub fn to_upper(c: char) -> char {
    mapped(TO_UPPER, c)
}

/// `unicode.ToLower`.
pub fn to_lower(c: char) -> char {
    mapped(TO_LOWER, c)
}

/// expr `utils.IsAlphabetic`.
pub fn is_alphabetic(c: char) -> bool {
    c == '_' || c == '$' || is_letter(c)
}

/// expr `utils.IsAlphaNumeric`.
pub fn is_alphanumeric(c: char) -> bool {
    is_alphabetic(c) || is_digit(c)
}

//! Go `unicode.IsLetter` / `unicode.IsDigit` over Go 1.27.3's tables.

use crate::unicode_tables::{DIGIT, LETTER};

fn in_table(t: &[(u32, u32)], c: char) -> bool {
    let r = c as u32;
    let i = t.partition_point(|&(_, hi)| hi < r);
    t.get(i).is_some_and(|&(lo, _)| lo <= r)
}

/// Go `unicode.IsLetter`.
pub fn is_letter(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphabetic();
    }
    in_table(LETTER, c)
}

/// Go `unicode.IsDigit`.
pub fn is_digit(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_digit();
    }
    in_table(DIGIT, c)
}

//! Go `strings` / `strconv` helpers whose results differ from Rust's std for some runes:
//! `strings.ToLower` / `strings.ToUpper` (Go's simple, per-rune case mappings), the
//! `strings.EqualFold` comparisons with an ASCII word, and `strconv.Quote` (`%q`).
//!
//! The case tables were checked rune by rune against Go 1.27's `unicode.ToLower` /
//! `unicode.ToUpper` (all 1,112,064 scalar values): where Rust's `char::to_lowercase` /
//! `to_uppercase` give one rune it is Go's; the only other runes are the ones listed below,
//! whose Rust mapping is several runes (full case mapping) while Go's is one.

/// `unicode.ToLower`: Rust's mapping, except U+0130 (Rust: `i` + U+0307).
pub fn to_lower_rune(c: char) -> char {
    if c == '\u{130}' {
        return 'i';
    }
    let mut l = c.to_lowercase();
    match (l.next(), l.next()) {
        (Some(x), None) => x,
        _ => c,
    }
}

/// `unicode.ToUpper`: Rust's mapping where it is a single rune, else Go's simple mapping.
pub fn to_upper_rune(c: char) -> char {
    let mut u = c.to_uppercase();
    match (u.next(), u.next()) {
        (Some(x), None) => x,
        _ => upper_exception(c),
    }
}

/// Go's `unicode.ToUpper` for the runes whose Rust upper case is several runes: the Greek
/// with ypogegrammeni / prosgegrammeni (U+1F80-U+1FAF, U+1FB3, U+1FC3, U+1FF3) map to their
/// title-case forms; every other such rune (ß, ŉ, ǰ, ΐ, ΰ, և, U+1E96-U+1E9A, the other
/// Greek extended ones, the Latin and Armenian ligatures) is unchanged.
fn upper_exception(c: char) -> char {
    let v = c as u32;
    let mapped = match v {
        0x1F80..=0x1F87 | 0x1F90..=0x1F97 | 0x1FA0..=0x1FA7 => v + 8,
        0x1FB3 => 0x1FBC,
        0x1FC3 => 0x1FCC,
        0x1FF3 => 0x1FFC,
        _ => v,
    };
    char::from_u32(mapped).unwrap_or(c)
}

/// `strings.ToLower`.
pub fn to_lower(s: &str) -> String {
    s.chars().map(to_lower_rune).collect()
}

/// `strings.ToUpper`.
pub fn to_upper(s: &str) -> String {
    s.chars().map(to_upper_rune).collect()
}

/// `strings.EqualFold(s, word)` for an ASCII `word`: besides ASCII case, Go's simple case
/// folding makes KELVIN SIGN (U+212A) equal `k` and LATIN SMALL LETTER LONG S (U+017F)
/// equal `s`; no other rune folds to an ASCII letter.
pub fn equal_fold_ascii(s: &str, word: &str) -> bool {
    debug_assert!(word.is_ascii());
    let mut a = s.chars();
    let mut b = word.chars();
    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                let x = match x {
                    '\u{212A}' => 'k',
                    '\u{17F}' => 's',
                    x => x,
                };
                if !x.eq_ignore_ascii_case(&y) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// `strconv.Quote` (`%q` of a string), with Go's printability tables.
pub fn quote(s: &str) -> String {
    gojson::quote::quote(s).unwrap_or_else(|| format!("{s:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_case_mappings() {
        assert_eq!(to_lower("dİsAble"), "disable");
        // No final-sigma rule: Go maps every Σ to σ.
        assert_eq!(to_lower("AΣ"), "aσ");
        assert_eq!(to_lower("\u{212A}"), "k");
        assert_eq!(to_upper("straße"), "STRAßE");
        assert_eq!(to_upper("\u{1F80}\u{1FB3}ŉ"), "\u{1F88}\u{1FBC}ŉ");
        assert_eq!(to_upper("ſ"), "S");
        assert_eq!(to_upper("(local)"), "(LOCAL)");
    }

    #[test]
    fn equal_fold_with_ascii_word() {
        assert!(equal_fold_ascii(
            "ActiveDirectoryPaſſword",
            "ActiveDirectoryPassword"
        ));
        assert!(equal_fold_ascii("WOR\u{212A}LOAD", "workload"));
        assert!(equal_fold_ascii("yes", "YES"));
        assert!(!equal_fold_ascii("dİsable", "disable"));
        assert!(!equal_fold_ascii("ye", "yes"));
        assert!(!equal_fold_ascii("yess", "yes"));
    }

    #[test]
    fn quotes_like_strconv() {
        assert_eq!(quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(quote("x.pİm"), "\"x.pİm\"");
        assert_eq!(quote("<a&b>\u{ad}\u{1}"), "\"<a&b>\\u00ad\\x01\"");
    }
}

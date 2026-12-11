//! Go strings that are not UTF-8 inside the engine.
//!
//! A Go string is bytes; `text/template` slices, indexes and prints them as bytes (a
//! `"\xff"` constant, `slice "é" 0 1`, `printf "%s"` of such a value). The engine keeps strings
//! as Rust `String`s in which each byte that is not part of valid UTF-8 is one escape
//! character U+10FF00 + byte (U+10FF80..=U+10FFFF), and a real character of that range is
//! escaped byte by byte, so every escape stands for exactly one byte: the convention of
//! `schema_rs::gostr` (ADR-018). Valid UTF-8 without such a character (the common case) is
//! never escaped.
//!
//! Values enter through [`crate::value::Val::string`] (inside a `schema_rs::gostr::Scope`
//! the caller's strings are already in this form; outside, they are plain text) and template
//! text through [`crate::Template::parse`] (plain text) or
//! [`crate::Template::parse_go_bytes`]. What the engine writes is in this form:
//! [`crate::Template::execute_bytes`] (or [`to_bytes`]) gives Go's bytes.

use std::borrow::Cow;
use std::cmp::Ordering;

/// Whether `s` holds an escape character.
pub fn has_escapes(s: &str) -> bool {
    schema_rs::gostr::has_escapes(s)
}

/// The byte an escape character stands for.
fn esc_byte(c: char) -> Option<u8> {
    if schema_rs::gostr::is_escape(c) {
        Some((u32::from(c) - schema_rs::gostr::ESCAPE_BASE) as u8)
    } else {
        None
    }
}

/// The engine's form of Go's bytes `b`.
pub fn from_bytes(b: &[u8]) -> String {
    schema_rs::gostr::from_go_bytes(b).into_owned()
}

/// The engine's form of a caller's string: as is inside a `schema_rs::gostr::Scope` (the
/// caller's escapes are Go's bytes), otherwise plain text (a real character of the escape
/// range becomes its bytes).
pub fn from_caller(s: &str) -> Cow<'_, str> {
    if !has_escapes(s) || schema_rs::gostr::active() {
        return Cow::Borrowed(s);
    }
    Cow::Owned(from_bytes(s.as_bytes()))
}

/// Go's bytes of `s` (engine form).
pub fn to_bytes(s: &str) -> Cow<'_, [u8]> {
    schema_rs::gostr::unescape(s)
}

/// Go `len(s)`.
pub fn go_len(s: &str) -> usize {
    if !has_escapes(s) {
        return s.len();
    }
    s.chars()
        .map(|c| {
            if esc_byte(c).is_some() {
                1
            } else {
                c.len_utf8()
            }
        })
        .sum()
}

/// Go `s[i]`.
pub fn byte_at(s: &str, i: usize) -> Option<u8> {
    if !has_escapes(s) {
        return s.as_bytes().get(i).copied();
    }
    to_bytes(s).get(i).copied()
}

/// Go `s[a:b]` (byte offsets; the caller checked `a <= b <= len(s)`).
pub fn slice(s: &str, a: usize, b: usize) -> String {
    if !has_escapes(s)
        && let Some(t) = s.get(a..b)
    {
        return t.to_string();
    }
    let bytes = to_bytes(s);
    from_bytes(bytes.get(a..b).unwrap_or_default())
}

/// Go `a < b` / `strings.Compare` on strings: byte order.
pub fn go_cmp(a: &str, b: &str) -> Ordering {
    if !has_escapes(a) && !has_escapes(b) {
        return a.as_bytes().cmp(b.as_bytes());
    }
    to_bytes(a).cmp(&to_bytes(b))
}

/// Go `utf8.DecodeRuneInString(s)` on the engine form: the rune (U+FFFD for a byte that
/// starts no valid sequence), its length in `s` and its length in Go's bytes.
pub fn decode(s: &str) -> Option<(char, usize, usize)> {
    let c = s.chars().next()?;
    if esc_byte(c).is_none() {
        return Some((c, c.len_utf8(), c.len_utf8()));
    }
    // A run of escapes: a real character of the escape range (four escaped bytes) decodes
    // as itself, anything else is one invalid byte.
    let mut bytes = Vec::with_capacity(4);
    for c in s.chars().take(4) {
        match esc_byte(c) {
            Some(b) => bytes.push(b),
            None => break,
        }
    }
    if let Some(chunk) = bytes.utf8_chunks().next()
        && let Some(r) = chunk.valid().chars().next()
    {
        let n = r.len_utf8();
        return Some((r, n * c.len_utf8(), n));
    }
    Some(('\u{FFFD}', c.len_utf8(), 1))
}

/// Go `utf8.RuneCountInString(s)`.
pub fn rune_count(s: &str) -> usize {
    if !has_escapes(s) {
        return s.chars().count();
    }
    let mut n = 0;
    let mut rest = s;
    while let Some((_, w, _)) = decode(rest) {
        n += 1;
        rest = rest.get(w..).unwrap_or_default();
    }
    n
}

/// The engine-form prefix of `s` holding its first `n` Go runes (fmt's `truncateString`).
pub fn truncate_runes(s: &str, n: usize) -> &str {
    let mut rest = s;
    let mut used = 0;
    for _ in 0..n {
        match decode(rest) {
            Some((_, w, _)) => {
                used += w;
                rest = rest.get(w..).unwrap_or_default();
            }
            None => break,
        }
    }
    s.get(..used).unwrap_or(s)
}

/// The Go byte offset of the engine-form offset `pos` in `s` (error columns).
pub fn go_offset(s: &str, pos: usize) -> usize {
    go_len(s.get(..pos).unwrap_or(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_round_trip() {
        let b = b"a\xff\xc3\xa9\xf4\x8f\xbe\x80z";
        let s = from_bytes(b);
        assert_eq!(&to_bytes(&s)[..], b);
        assert_eq!(go_len(&s), b.len());
        assert_eq!(byte_at(&s, 1), Some(0xff));
        assert_eq!(&to_bytes(&slice(&s, 2, 3))[..], b"\xc3");
        // a, invalid byte, é, U+10FF80, z
        assert_eq!(rune_count(&s), 5);
        assert_eq!(&to_bytes(truncate_runes(&s, 4))[..], &b[..8]);
        assert_eq!(go_cmp(&from_bytes(b"\x80"), "\u{1F600}"), Ordering::Less);
    }
}

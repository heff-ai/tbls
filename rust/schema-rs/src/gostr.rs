//! Go strings that are not UTF-8, carried through Rust `String`s (ADR-018, approved by the
//! user on 2026-12-11).
//!
//! A database can hold text that is not valid UTF-8 (SQLite passes the bytes on, and Go keeps
//! them in strings). The drivers carry each byte Go's `utf8.DecodeRune` rejects as one escape
//! character U+10FF00 + byte (U+10FF80..=U+10FFFF), and a real character of that range byte by
//! byte too, so that every escape stands for exactly one byte (`sqlite_catalog::text`, the
//! convention of `config_rs::argbytes`). A [`crate::Schema`] that holds such text says so
//! ([`crate::Schema::holds_go_bytes`]); only then (inside a [`Scope`]) are U+10FF80..=U+10FFFF
//! read as bytes. Valid UTF-8 (the common case) is never escaped, so every string operation on it is
//! as fast as before.
//!
//! Go's operations on such strings, as the outputs need them:
//! - bytes out (Markdown, DOT, PlantUML, Mermaid, YAML, templates, file names): [`go_bytes`],
//!   [`unescape_buffer`];
//! - `for range`, `[]rune(s)`, `utf8.RuneCountInString`, `encoding/json`, `regexp`, widths:
//!   each invalid byte is one `utf8.RuneError` (U+FFFD), [`go_runes`], [`go_lossy`];
//! - `<` on strings (sort): byte order, [`go_cmp`].

use std::borrow::Cow;
use std::cmp::Ordering;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

thread_local! {
    static ACTIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While a `Scope` made with `true` is alive on this thread, U+10FF80..=U+10FFFF in strings
/// are Go bytes: the functions below ([`go_bytes`], [`go_runes`], [`go_cmp`], ...) and
/// `encoding/json` read them as bytes. Outside (or with `false`) strings are plain text, so a
/// real character of that range from another source (`json://`, a config file) is kept. The
/// outputs open one around their work with [`crate::Schema::holds_go_bytes`].
pub struct Scope(bool);

impl Scope {
    pub fn new(on: bool) -> Scope {
        Scope(ACTIVE.with(|a| a.replace(on)))
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        let prev = self.0;
        ACTIVE.with(|a| a.set(prev));
    }
}

/// Whether a [`Scope`] of Go bytes is open on this thread.
pub fn active() -> bool {
    ACTIVE.with(std::cell::Cell::get)
}

/// Whether `s` holds escapes that stand for Go bytes here (a [`Scope`] is open).
fn escaped(s: &str) -> bool {
    active() && has_escapes(s)
}

/// The escape character of byte `b` (0x80..=0xFF) is U+10FF00 + `b`.
pub const ESCAPE_BASE: u32 = 0x10_FF00;

/// Whether `c` is in the escape range U+10FF80..=U+10FFFF.
pub fn is_escape(c: char) -> bool {
    (0x10_FF80..=0x10_FFFF).contains(&u32::from(c))
}

/// Whether `s` holds a character of the escape range (a fast byte scan: their UTF-8 encoding
/// starts with F4 8F BE or F4 8F BF).
pub fn has_escapes(s: &str) -> bool {
    bytes_hold_escapes(s.as_bytes())
}

/// [`has_escapes`] of UTF-8 bytes.
pub fn bytes_hold_escapes(b: &[u8]) -> bool {
    b.windows(3).any(|w| {
        w.first() == Some(&0xF4) && w.get(1) == Some(&0x8F) && w.get(2).is_some_and(|&x| x >= 0xBE)
    })
}

fn push_escape(out: &mut String, b: u8) {
    if let Some(c) = char::from_u32(ESCAPE_BASE + u32::from(b)) {
        out.push(c);
    }
}

/// The text of Go's bytes `b`, escaped where they are not UTF-8 (and real characters of the
/// escape range escaped byte by byte). Valid UTF-8 without such a character is borrowed.
pub fn from_go_bytes(b: &[u8]) -> Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(b)
        && !bytes_hold_escapes(b)
    {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(b.len() + 8);
    let mut i = 0;
    while i < b.len() {
        let rest = b.get(i..).unwrap_or_default();
        let valid = match std::str::from_utf8(rest) {
            Ok(s) => s,
            Err(e) => std::str::from_utf8(rest.get(..e.valid_up_to()).unwrap_or_default())
                .unwrap_or_default(),
        };
        for c in valid.chars() {
            if is_escape(c) {
                let mut buf = [0u8; 4];
                for &x in c.encode_utf8(&mut buf).as_bytes() {
                    push_escape(&mut out, x);
                }
            } else {
                out.push(c);
            }
        }
        i += valid.len();
        if let Some(&x) = b.get(i) {
            push_escape(&mut out, x);
            i += 1;
        }
    }
    Cow::Owned(out)
}

/// Go's bytes of `s` (each escape character is its byte, inside a [`Scope`]).
pub fn go_bytes(s: &str) -> Cow<'_, [u8]> {
    if !escaped(s) {
        return Cow::Borrowed(s.as_bytes());
    }
    unescape(s)
}

/// Every escape character of `s` as its byte, whatever the scope: for a caller that knows
/// `s` came from a driver that escaped Go's bytes (an error text, with
/// [`go_bytes_allowed`]).
pub fn unescape(s: &str) -> Cow<'_, [u8]> {
    if !has_escapes(s) {
        return Cow::Borrowed(s.as_bytes());
    }
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        if is_escape(c) {
            out.push((u32::from(c) - ESCAPE_BASE) as u8);
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    Cow::Owned(out)
}

/// Go's bytes of an output buffer (UTF-8 holding escapes): what Go would have written
/// (inside a [`Scope`]; unchanged outside).
pub fn unescape_buffer(b: Vec<u8>) -> Vec<u8> {
    if !active() || !bytes_hold_escapes(&b) {
        return b;
    }
    match String::from_utf8(b) {
        Ok(s) => go_bytes(&s).into_owned(),
        Err(e) => e.into_bytes(),
    }
}

/// Go's `for _, r := range s` over Go's bytes of `s`: a valid sequence is its character, each
/// byte `utf8.DecodeRune` rejects is U+FFFD (`utf8.RuneError`).
pub fn go_runes(s: &str) -> Vec<char> {
    if !escaped(s) {
        return s.chars().collect();
    }
    let b = go_bytes(s);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let rest = b.get(i..).unwrap_or_default();
        let valid = match std::str::from_utf8(rest) {
            Ok(v) => v,
            Err(e) => std::str::from_utf8(rest.get(..e.valid_up_to()).unwrap_or_default())
                .unwrap_or_default(),
        };
        out.extend(valid.chars());
        i += valid.len();
        if i < b.len() {
            out.push('\u{FFFD}');
            i += 1;
        }
    }
    out
}

/// `string([]rune(s))`: Go's bytes of `s` with each invalid byte replaced by U+FFFD (what
/// `encoding/json`, `[]rune` conversions and `strings.ToValidUTF8`-like paths print).
pub fn go_lossy(s: &str) -> Cow<'_, str> {
    if !escaped(s) {
        return Cow::Borrowed(s);
    }
    Cow::Owned(go_runes(s).into_iter().collect())
}

/// `utf8.RuneCountInString` of Go's bytes of `s`.
pub fn go_rune_count(s: &str) -> usize {
    if !escaped(s) {
        return s.chars().count();
    }
    go_runes(s).len()
}

/// Go's `a < b` / `strings.Compare`: the order of Go's bytes.
pub fn go_cmp(a: &str, b: &str) -> Ordering {
    if !escaped(a) && !escaped(b) {
        return a.cmp(b);
    }
    go_bytes(a).cmp(&go_bytes(b))
}

/// Whether the commands that print schema text as Go's bytes are running (set by the
/// command, see [`allow_go_bytes`]); drivers that meet text that is not UTF-8 decline
/// otherwise.
static GO_BYTES_OK: AtomicBool = AtomicBool::new(false);

/// Allow drivers to return text that is not UTF-8 (escaped) in this process: the caller
/// prints schemas and errors through the outputs of this port, which turn escapes back into
/// Go's bytes. Commands whose printing does not yet (and every caller by default) get
/// `Unsupported` instead.
pub fn allow_go_bytes(on: bool) {
    GO_BYTES_OK.store(on, AtomicOrdering::SeqCst);
}

/// See [`allow_go_bytes`].
pub fn go_bytes_allowed() -> bool {
    GO_BYTES_OK.load(AtomicOrdering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_runes() {
        let _scope = Scope::new(true);
        for b in [
            b"plain".to_vec(),
            b"a\xffb".to_vec(),
            b"\xe2\x82a".to_vec(),
            b"\xed\xa0\x80".to_vec(),
            "\u{10FFFF}x".as_bytes().to_vec(),
            b"\xc3\xa9\x80".to_vec(),
        ] {
            let s = from_go_bytes(&b);
            assert_eq!(go_bytes(&s).as_ref(), b.as_slice());
        }
        let s = from_go_bytes(b"\xe2\x82a\xc3\xa9");
        assert_eq!(go_runes(&s), vec!['\u{FFFD}', '\u{FFFD}', 'a', 'é']);
        assert_eq!(go_rune_count(&from_go_bytes("\u{10FFFF}".as_bytes())), 1);
        assert_eq!(go_lossy(&from_go_bytes(b"x\xff")), "x\u{FFFD}");
        // Byte order: 0x80 sorts before 0xC3 (é), unlike the escape's UTF-8.
        assert_eq!(
            go_cmp(&from_go_bytes(b"\x80"), "\u{e9}"),
            std::cmp::Ordering::Less
        );
        assert!(has_escapes(&from_go_bytes(b"\xff")));
        assert!(!has_escapes("\u{10FF7F}"));
        assert_eq!(
            unescape_buffer(from_go_bytes(b"a\xff").as_bytes().to_vec()),
            b"a\xff"
        );
    }
}

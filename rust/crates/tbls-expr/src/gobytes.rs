//! Go strings that are not UTF-8 inside this crate's Rust `String` messages.
//!
//! Error texts and panic messages are `String`s, but Go builds them from string values that
//! may hold any bytes (`"\xff"` literals, environment values). [`esc`] maps a Go string into a
//! `String` one to one: every byte Go's `utf8.DecodeRune` rejects becomes the character
//! U+10FF00 + byte, and every valid character in U+10FF80..=U+10FFFF (the range the escapes
//! use) is written as the escapes of its four bytes, so [`unesc`] always gives Go's bytes back.
//! Text that came from Rust literals or valid UTF-8 values is unchanged.

const BASE: u32 = 0x10FF00;

/// Whether `c` is an escaped byte (never a real character: [`esc`] escapes those).
pub fn is_escape(c: char) -> bool {
    (BASE + 0x80..=BASE + 0xFF).contains(&u32::from(c))
}

fn push_byte(out: &mut String, b: u8) {
    if let Some(c) = char::from_u32(BASE + u32::from(b)) {
        out.push(c);
    }
}

/// The message text of Go string `b`.
pub fn esc(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    for chunk in b.utf8_chunks() {
        for c in chunk.valid().chars() {
            if is_escape(c) {
                let mut buf = [0u8; 4];
                for &x in c.encode_utf8(&mut buf).as_bytes() {
                    push_byte(&mut out, x);
                }
            } else {
                out.push(c);
            }
        }
        for &x in chunk.invalid() {
            push_byte(&mut out, x);
        }
    }
    out
}

/// Go's bytes of a message text built with [`esc`].
pub fn unesc(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        if is_escape(c) {
            out.push((u32::from(c) - BASE) as u8);
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}

/// The Go rune at byte `i` of an escaped text and its length there: what
/// `utf8.DecodeRuneInString` gives on the original bytes (`U+FFFD` for an invalid byte; a
/// run of escapes that encodes a valid character, i.e. a real U+10FF80..U+10FFFF, is that
/// character). `None` at the end.
pub fn rune_at(s: &str, i: usize) -> Option<(char, usize)> {
    let c = s.get(i..)?.chars().next()?;
    if !is_escape(c) {
        return Some((c, c.len_utf8()));
    }
    // Up to four escaped bytes.
    let mut bytes = Vec::with_capacity(4);
    let mut lens = Vec::with_capacity(4);
    for e in s.get(i..).unwrap_or("").chars().take(4) {
        if !is_escape(e) {
            break;
        }
        bytes.push((u32::from(e) - BASE) as u8);
        lens.push(e.len_utf8());
    }
    if let Some(chunk) = bytes.utf8_chunks().next()
        && let Some(r) = chunk.valid().chars().next()
    {
        let w = r.len_utf8();
        return Some((r, lens.iter().take(w).sum()));
    }
    Some(('\u{FFFD}', c.len_utf8()))
}

/// An escaped text decoded as Go decodes its bytes rune by rune (every invalid byte becomes
/// U+FFFD): what Go's `unescape` copies for the non-escape characters of a literal.
pub fn go_decoded(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while let Some((r, n)) = rune_at(s, i) {
        out.push(r);
        i += n;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for b in [
            &b"plain"[..],
            b"a\xffb",
            b"\xe6\x97",
            "\u{10FFFF}\u{10FF80}x\u{10FF7F}".as_bytes(),
            b"\xf4\x8f\xbf\xbf\xff",
        ] {
            assert_eq!(unesc(&esc(b)), b);
        }
        assert_eq!(esc(b"abc"), "abc");
    }

    #[test]
    fn runes_as_go_decodes_them() {
        let s = esc("a\u{10FF80}é".as_bytes());
        let mut i = 0;
        let mut got = Vec::new();
        while let Some((r, n)) = rune_at(&s, i) {
            got.push(r);
            i += n;
        }
        assert_eq!(got, vec!['a', '\u{10FF80}', 'é']);
        assert_eq!(
            go_decoded(&esc(b"x\xff\xe6\x97y")),
            "x\u{FFFD}\u{FFFD}\u{FFFD}y"
        );
    }
}

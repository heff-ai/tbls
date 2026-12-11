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
}

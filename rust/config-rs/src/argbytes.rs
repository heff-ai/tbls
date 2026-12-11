//! Go strings that are not UTF-8 (command-line arguments and environment values on Unix are
//! bytes in Go), carried through Rust `String`s.
//!
//! Each byte Go's `utf8.DecodeRune` rejects (width 1, `RuneError`) becomes one character
//! U+10FF00 + byte (U+10FF80..=U+10FFFF, the end of Supplementary Private Use Area-B); every
//! other valid sequence stays as it is, except a real character of that range, which is
//! carried byte by byte too (its four UTF-8 bytes as four escapes). The mapping is the one of
//! `schema_rs::gostr` (ADR-018), lossless and collision-free, and keeps ASCII where it was,
//! so Go code that only looks at ASCII bytes (`filepath.Clean`/`Join`/`Abs`, `strings.Split`
//! on an ASCII separator, `%s` formatting) gives the same answer on the escaped text, and
//! [`unescape`] turns the result back into Go's bytes.
//!
//! A run that uses escapes is an "escaped run": every escape character in its argument and
//! environment strings stands for one byte. Anything that measures, quotes or encodes such a
//! string (`%q`, JSON, widths, rune counts) works on [`unescape`]'s bytes.

/// The first escape character: U+10FF00 + byte, for bytes 0x80..=0xFF.
const BASE: u32 = 0x10FF00;

/// Go's `utf8.DecodeRune(b)`: the rune and its width; an invalid or truncated sequence (an
/// overlong form, a surrogate, a value past U+10FFFF, a lone continuation byte) is `None`
/// with width 1. `b` is not empty.
pub fn decode_rune(b: &[u8]) -> (Option<char>, usize) {
    let n = match b[0] {
        0x00..=0x7F => return (Some(char::from(b[0])), 1),
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return (None, 1),
    };
    // Rust's UTF-8 validation rejects exactly what Go's DecodeRune rejects (overlongs,
    // surrogates, > U+10FFFF); a sequence that fails is one invalid byte, as in Go.
    match b.get(..n).map(std::str::from_utf8) {
        Some(Ok(s)) => (s.chars().next(), n),
        _ => (None, 1),
    }
}

/// Whether `c` is one of the escape characters.
pub fn is_escape(c: char) -> bool {
    (BASE + 0x80..=BASE + 0xFF).contains(&u32::from(c))
}

/// The escaped text of Go string `b` (collision-free: a real U+10FF80..=U+10FFFF is
/// escaped byte by byte). Always `Some`; the `Option` is kept for callers.
pub fn escape(b: &[u8]) -> Option<String> {
    Some(escape_bytes(b))
}

/// [`escape`] without the `Option`.
pub fn escape_bytes(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while let Some(rest) = b.get(i..).filter(|r| !r.is_empty()) {
        match decode_rune(rest) {
            (Some(c), w) if !is_escape(c) => {
                out.push(c);
                i += w;
            }
            (Some(_), w) => {
                for &x in rest.get(..w).unwrap_or_default() {
                    push_escape(&mut out, x);
                }
                i += w;
            }
            (None, _) => {
                push_escape(&mut out, rest.first().copied().unwrap_or(0));
                i += 1;
            }
        }
    }
    out
}

fn push_escape(out: &mut String, b: u8) {
    if let Some(c) = char::from_u32(BASE + u32::from(b)) {
        out.push(c);
    }
}

/// The escaped text of a UTF-8 string: unchanged unless it holds a real escape character.
pub fn escape_str(s: &str) -> std::borrow::Cow<'_, str> {
    if has_escapes(s) {
        std::borrow::Cow::Owned(escape_bytes(s.as_bytes()))
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

/// Go's `string([]rune(s))` of the bytes an escaped text stands for: each invalid byte is
/// U+FFFD (`utf8.RuneError`), every valid sequence its character.
pub fn lossy(s: &str) -> String {
    if !has_escapes(s) {
        return s.to_string();
    }
    let b = unescape(s);
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while let Some(rest) = b.get(i..).filter(|r| !r.is_empty()) {
        let (c, w) = decode_rune(rest);
        out.push(c.unwrap_or('\u{FFFD}'));
        i += w;
    }
    out
}

/// The text an escaped string stands for when its bytes are UTF-8 (`None` otherwise).
pub fn to_utf8(s: &str) -> Option<String> {
    if !has_escapes(s) {
        return Some(s.to_string());
    }
    String::from_utf8(unescape(s)).ok()
}

/// The Go bytes of an escaped text.
pub fn unescape(s: &str) -> Vec<u8> {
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

/// Whether the text holds an escape character (in an escaped run: a byte that is not UTF-8).
pub fn has_escapes(s: &str) -> bool {
    s.chars().any(is_escape)
}

/// Whether UTF-8 bytes (a file, an environment value) hold an escape character as valid
/// UTF-8 (`F4 8F BE xx` or `F4 8F BF xx`).
pub fn bytes_hold_escapes(b: &[u8]) -> bool {
    b.windows(3)
        .any(|w| w[0] == 0xF4 && w[1] == 0x8F && (w[2] == 0xBE || w[2] == 0xBF))
}

/// The OS path of an escaped text (its Go bytes). Off Unix an escaped run's escapes only
/// stand for real U+10FF80..U+10FFFF characters (arguments are UTF-16 there), so the bytes
/// are UTF-8; Go converts a string to UTF-16 with each invalid byte as U+FFFD, as the lossy
/// conversion does.
pub fn os_path(s: &str) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        std::path::PathBuf::from(std::ffi::OsString::from_vec(unescape(s)))
    }
    #[cfg(not(unix))]
    {
        std::path::PathBuf::from(String::from_utf8_lossy(&unescape(s)).into_owned())
    }
}

/// The escaped text of an OS string (always `Some`). Off Unix Go's string is the UTF-8 of
/// the UTF-16 value (an unpaired surrogate is U+FFFD, `syscall.UTF16ToString`).
pub fn escape_os(s: &std::ffi::OsStr) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        escape(s.as_bytes())
    }
    #[cfg(not(unix))]
    {
        Some(escape_bytes(s.to_string_lossy().as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_go_decoding() {
        for b in [
            b"plain".to_vec(),
            b"\xff".to_vec(),
            b"a\x80b".to_vec(),
            b"\xc0\xaf".to_vec(),         // overlong '/'
            b"\xed\xa0\x80".to_vec(),     // surrogate U+D800
            b"\xf0\x9f\x98".to_vec(),     // truncated
            b"\xf4\x90\x80\x80".to_vec(), // > U+10FFFF
            "é日本😀".as_bytes().to_vec(),
        ] {
            let e = escape(&b).unwrap();
            assert_eq!(unescape(&e), b);
        }
        // Go decodes each invalid byte on its own: `\xc0\xaf` is two errors, not one.
        assert_eq!(escape(b"\xc0\xaf").unwrap().chars().count(), 2);
        assert_eq!(escape(b"\xf0\x9f\x98").unwrap().chars().count(), 3);
        assert!(!has_escapes(&escape(b"/a/b").unwrap()));
        assert!(has_escapes(&escape(b"/a\xff/b").unwrap()));
        // A real escape character is carried byte by byte (collision-free).
        let real = "a\u{10FFFF}\u{10FF80}b";
        let e = escape(real.as_bytes()).unwrap();
        assert_eq!(e.chars().count(), 10);
        assert_eq!(unescape(&e), real.as_bytes());
        assert_eq!(to_utf8(&e).as_deref(), Some(real));
        assert_eq!(lossy(&escape(b"x\xffy").unwrap()), "x\u{FFFD}y");
        assert_eq!(to_utf8(&escape(b"x\xffy").unwrap()), None);
        assert!(bytes_hold_escapes("x\u{10FF80}".as_bytes()));
        assert!(!bytes_hold_escapes("x\u{10FF7F}".as_bytes()));
    }
}

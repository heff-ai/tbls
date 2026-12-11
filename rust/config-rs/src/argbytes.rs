//! Go strings that are not UTF-8 (command-line arguments and environment values on Unix are
//! bytes in Go), carried through Rust `String`s.
//!
//! Each byte Go's `utf8.DecodeRune` rejects (width 1, `RuneError`) becomes one character
//! U+10FF00 + byte (U+10FF80..=U+10FFFF, the end of Supplementary Private Use Area-B); every
//! valid sequence stays as it is. The mapping is lossless and keeps ASCII where it was, so Go
//! code that only looks at ASCII bytes (`filepath.Clean`/`Join`/`Abs`, `strings.Split` on an
//! ASCII separator, `%s` formatting) gives the same answer on the escaped text, and
//! [`unescape`] turns the result back into Go's bytes.
//!
//! A run that uses escapes is an "escaped run": its inputs were checked to hold no real
//! U+10FF80..=U+10FFFF character ([`escape`] returns `None` for one, and config files and
//! environment values with one decline), so in that run every such character in a string
//! stands for an argument byte. Anything that measures, quotes or encodes such a string
//! (`%q`, JSON, widths, rune counts) must not see it: callers decline those cases.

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

/// The escaped text of Go string `b`; `None` when `b` already holds an escape character as
/// valid UTF-8 (the run must decline: the mapping would not be one to one).
pub fn escape(b: &[u8]) -> Option<String> {
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match decode_rune(&b[i..]) {
            (Some(c), w) => {
                if is_escape(c) {
                    return None;
                }
                out.push(c);
                i += w;
            }
            (None, _) => {
                out.push(char::from_u32(BASE + u32::from(b[i]))?);
                i += 1;
            }
        }
    }
    Some(out)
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

/// The OS path of an escaped text (its Go bytes). Unix only: elsewhere an escaped run is
/// never started, and the text is used as is.
pub fn os_path(s: &str) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        std::path::PathBuf::from(std::ffi::OsString::from_vec(unescape(s)))
    }
    #[cfg(not(unix))]
    {
        std::path::PathBuf::from(s)
    }
}

/// The escaped text of an OS string (`None`: it holds an escape character already).
pub fn escape_os(s: &std::ffi::OsStr) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        escape(s.as_bytes())
    }
    #[cfg(not(unix))]
    {
        let t = s.to_str()?;
        (!t.chars().any(is_escape)).then(|| t.to_string())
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
        // A real escape character cannot be told apart: decline.
        assert!(escape("\u{10FFFF}".as_bytes()).is_none());
        assert!(bytes_hold_escapes("x\u{10FF80}".as_bytes()));
        assert!(!bytes_hold_escapes("x\u{10FF7F}".as_bytes()));
    }
}

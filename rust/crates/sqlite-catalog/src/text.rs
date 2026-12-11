//! Text that is not valid UTF-8 (ADR-018, approved by the user on 2026-12-11).
//!
//! SQLite hands the bytes of a TEXT value to go-sqlite3 as they are (UTF-8 databases), or as
//! its own UTF-16 to UTF-8 translation produced them (UTF-16 databases), and Go keeps them in
//! strings. This crate's values are Rust strings, so bytes that Go's `utf8.DecodeRune` rejects
//! are carried as escape characters: each such byte `b` becomes the character U+10FF00 + `b`
//! (U+10FF80..=U+10FFFF, the end of Supplementary Private Use Area-B), the convention of
//! `config_rs::argbytes` and `schema_rs::gostr`. A real character in that range is escaped
//! byte by byte too, so every escape character in a value stands for exactly one byte and the
//! mapping is lossless. Valid UTF-8 without such a character (the common case) is not touched.
//!
//! Comparisons inside this crate stay exact: names compare by bytes or with SQLite's ASCII-only
//! case folding, which escapes preserve (each escape is four bytes of 0x80 or more, which
//! SQLite's tokenizer treats like the one byte it stands for: an identifier character).

use std::borrow::Cow;

/// The escape character of byte `b` (0x80..=0xFF) is U+10FF00 + `b`.
pub const ESCAPE_BASE: u32 = 0x10_FF00;

/// Whether `c` is an escape character (or a real character of the escaped range).
pub fn is_escape(c: char) -> bool {
    (0x10_FF80..=0x10_FFFF).contains(&u32::from(c))
}

fn push_escape(out: &mut String, b: u8) {
    if let Some(c) = char::from_u32(ESCAPE_BASE + u32::from(b)) {
        out.push(c);
    }
}

/// The text of the bytes `b` as Go holds them, escaped where they are not UTF-8.
pub fn from_go_bytes(b: &[u8]) -> Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(b)
        && !s.chars().any(is_escape)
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
        // utf8.DecodeRune: an invalid sequence is one byte (RuneError, width 1).
        if let Some(&x) = b.get(i) {
            push_escape(&mut out, x);
            i += 1;
        }
    }
    Cow::Owned(out)
}

/// The bytes Go holds for `s` (the inverse of [`from_go_bytes`]).
pub fn to_go_bytes(s: &str) -> Cow<'_, [u8]> {
    if !s.chars().any(is_escape) {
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

/// `sqlite3VdbeMemTranslate` from UTF-16 (`big_endian` or little-endian) to UTF-8, built
/// without `SQLITE_REPLACE_INVALID_UTF` as in tbls' Go build: an odd trailing byte is dropped,
/// a surrogate followed by any unit is combined with it by SQLite's formula, and a surrogate
/// at the end is written as its own three bytes.
pub fn utf16_to_utf8(b: &[u8], big_endian: bool) -> Vec<u8> {
    let unit = |k: usize| -> u32 {
        let (x, y) = (
            u32::from(b.get(k).copied().unwrap_or(0)),
            u32::from(b.get(k + 1).copied().unwrap_or(0)),
        );
        if big_endian {
            (x << 8) | y
        } else {
            x | (y << 8)
        }
    };
    let n = b.len() & !1;
    let mut out = Vec::with_capacity(n * 3 / 2);
    let mut i = 0;
    while i < n {
        let mut c = unit(i);
        i += 2;
        if (0xD800..0xE000).contains(&c) && i < n {
            let c2 = unit(i);
            i += 2;
            c = (c2 & 0x03FF) + ((c & 0x003F) << 10) + (((c & 0x03C0) + 0x0040) << 10);
        }
        write_utf8(&mut out, c);
    }
    out
}

/// `WRITE_UTF8`.
fn write_utf8(out: &mut Vec<u8>, c: u32) {
    if c < 0x80 {
        out.push(c as u8);
    } else if c < 0x800 {
        out.push(0xC0 + ((c >> 6) & 0x1F) as u8);
        out.push(0x80 + (c & 0x3F) as u8);
    } else if c < 0x10000 {
        out.push(0xE0 + ((c >> 12) & 0x0F) as u8);
        out.push(0x80 + ((c >> 6) & 0x3F) as u8);
        out.push(0x80 + (c & 0x3F) as u8);
    } else {
        out.push(0xF0 + ((c >> 18) & 0x07) as u8);
        out.push(0x80 + ((c >> 12) & 0x3F) as u8);
        out.push(0x80 + ((c >> 6) & 0x3F) as u8);
        out.push(0x80 + (c & 0x3F) as u8);
    }
}

/// `sqlite3Utf8Trans1`.
const UTF8_TRANS1: [u8; 64] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x00, 0x01, 0x02, 0x03, 0x00, 0x01, 0x00, 0x00,
];

/// `sqlite3VdbeMemTranslate` from UTF-8 to UTF-16 code units (`READ_UTF8` + `WRITE_UTF16`):
/// how SQLite turns a bound UTF-8 parameter into a UTF-16 database's encoding before comparing
/// it with stored text.
pub fn utf8_to_utf16(b: &[u8]) -> Vec<u16> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let mut c = u32::from(b.get(i).copied().unwrap_or(0));
        i += 1;
        if c >= 0xC0 {
            c = u32::from(UTF8_TRANS1.get((c - 0xC0) as usize).copied().unwrap_or(0));
            while let Some(&x) = b.get(i) {
                if x & 0xC0 != 0x80 {
                    break;
                }
                c = (c << 6) + u32::from(0x3F & x);
                i += 1;
            }
            if c < 0x80 || (c & 0xFFFF_F800) == 0xD800 || (c & 0xFFFF_FFFE) == 0xFFFE {
                c = 0xFFFD;
            }
        }
        if c <= 0xFFFF {
            out.push(c as u16);
        } else {
            // WRITE_UTF16LE/BE for c > 0xFFFF.
            out.push((0xD800 + (((c - 0x10000) >> 10) & 0x03FF)) as u16);
            out.push((0xDC00 + (c & 0x03FF)) as u16);
        }
    }
    out
}

/// The UTF-16 code units of `b` (`big_endian` or little-endian), an odd trailing byte dropped.
pub fn utf16_units(b: &[u8], big_endian: bool) -> Vec<u16> {
    b.chunks_exact(2)
        .map(|c| {
            let pair = [
                c.first().copied().unwrap_or(0),
                c.get(1).copied().unwrap_or(0),
            ];
            if big_endian {
                u16::from_be_bytes(pair)
            } else {
                u16::from_le_bytes(pair)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_round_trip() {
        for b in [
            b"plain".to_vec(),
            b"a\xffb".to_vec(),
            b"\xe2\x82".to_vec(),
            b"\xed\xa0\x80".to_vec(),
            b"\xf4\x8f\xbf\xbf".to_vec(),
            b"\xc3\xa9\x80".to_vec(),
            b"\xf0\x9f\x98".to_vec(),
        ] {
            let s = from_go_bytes(&b);
            assert_eq!(to_go_bytes(&s).as_ref(), b.as_slice());
        }
        assert!(matches!(from_go_bytes(b"ok \xc3\xa9"), Cow::Borrowed(_)));
        // Each invalid byte is one escape, as utf8.DecodeRune consumes one byte.
        assert_eq!(from_go_bytes(b"\xe2\x82a").chars().count(), 3);
        // A real U+10FFFF is escaped byte by byte.
        assert_eq!(from_go_bytes("\u{10FFFF}".as_bytes()).chars().count(), 4);
    }

    #[test]
    fn utf16_translation() {
        // A lone high surrogate at the end: its own three bytes.
        assert_eq!(utf16_to_utf8(&[0x00, 0xD8], false), vec![0xED, 0xA0, 0x80]);
        // A pair.
        assert_eq!(
            utf16_to_utf8(&[0x3D, 0xD8, 0x00, 0xDE], false),
            "\u{1F600}".as_bytes()
        );
        // A low surrogate followed by 'A': SQLite's formula.
        assert_eq!(
            utf16_to_utf8(&[0xDC, 0x00, 0x00, 0x41], true),
            vec![0xF0, 0x90, 0x81, 0x81]
        );
        // An odd trailing byte is dropped.
        assert_eq!(utf16_to_utf8(&[0x41, 0x00, 0x42], false), b"A");
        assert_eq!(utf8_to_utf16(b"\xed\xa0\x80"), vec![0xFFFD]);
        assert_eq!(utf8_to_utf16("\u{FFFE}".as_bytes()), vec![0xFFFD]);
        assert_eq!(utf8_to_utf16("\u{1F600}".as_bytes()), vec![0xD83D, 0xDE00]);
    }
}

/// `sqlite3_value_text` of a REAL (`vdbeMemRenderNum`: `%!.17g` with `sqlite3FpDecode`'s
/// round-trip shortening): 17 significant digits, fewer when the shorter text reads back as
/// the same double, trailing zeros removed, `.0` kept, exponent form below 1e-4 or from 1e17,
/// at least two exponent digits.
pub fn real_text(r: f64) -> String {
    if r.is_nan() {
        return "NaN".into();
    }
    if r.is_infinite() {
        return if r < 0.0 { "-Inf".into() } else { "Inf".into() };
    }
    let neg = r < 0.0;
    let a = r.abs();
    let (mut digits, idp): (Vec<u8>, i32) = if a == 0.0 {
        (vec![b'0'], 1)
    } else {
        // sqlite3Fp2Convert10 to 18 digits (iRound 17 + 1).
        let s = format!("{a:.17e}");
        let (m, e) = s.split_once('e').unwrap_or((&s, "0"));
        let d: Vec<u8> = m.bytes().filter(u8::is_ascii_digit).collect();
        let e: i32 = e.parse().unwrap_or(0);
        let n = i32::try_from(d.len()).unwrap_or(18);
        let mut z = d;
        let mut idp = e + 1;
        let value =
            |v2: u64, p: i32| -> f64 { format!("{v2}e{p}").parse::<f64>().unwrap_or(f64::NAN) };
        let at = |z: &[u8], k: usize| z.get(k).copied().unwrap_or(b'0');
        let mut i_round: usize = 17;
        if at(&z, 15) == b'9' && at(&z, 14) == b'9' {
            let mut jj = 14usize;
            while jj > 0 && at(&z, jj - 1) == b'9' {
                jj -= 1;
            }
            let v2 = if jj == 0 {
                1
            } else {
                z.iter()
                    .take(jj)
                    .fold(0u64, |v, c| v * 10 + u64::from(c - b'0'))
                    + 1
            };
            if a == value(v2, idp - i32::try_from(jj).unwrap_or(0)) {
                i_round = jj + 1;
            }
        } else if idp >= n || (at(&z, 15) == b'0' && at(&z, 14) == b'0' && at(&z, 13) == b'0') {
            let mut jj = 13usize;
            while jj > 1 && at(&z, jj - 1) == b'0' {
                jj -= 1;
            }
            let v2 = z
                .iter()
                .take(jj)
                .fold(0u64, |v, c| v * 10 + u64::from(c - b'0'));
            if a == value(v2, idp - i32::try_from(jj).unwrap_or(0)) {
                i_round = jj + 1;
            }
        }
        // Round half up at digit i_round.
        let round_up = at(&z, i_round) >= b'5';
        z.truncate(i_round);
        if round_up {
            let mut j = i_round;
            loop {
                if j == 0 {
                    z.insert(0, b'1');
                    idp += 1;
                    break;
                }
                j -= 1;
                if let Some(c) = z.get_mut(j) {
                    if *c < b'9' {
                        *c += 1;
                        break;
                    }
                    *c = b'0';
                }
            }
        }
        while z.len() > 1 && z.last() == Some(&b'0') {
            z.pop();
        }
        (z, idp)
    };
    if digits.is_empty() {
        digits.push(b'0');
    }
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    let exp = idp - 1;
    let ds: String = digits.iter().map(|&c| char::from(c)).collect();
    if !(-4..=16).contains(&exp) {
        let (first, rest) = ds.split_at(1);
        out.push_str(first);
        out.push('.');
        out.push_str(if rest.is_empty() { "0" } else { rest });
        out.push('e');
        out.push(if exp < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", exp.unsigned_abs()));
    } else if idp <= 0 {
        out.push_str("0.");
        for _ in 0..(-idp) {
            out.push('0');
        }
        out.push_str(&ds);
    } else {
        let k = usize::try_from(idp).unwrap_or(0);
        let int: String = ds.chars().take(k).collect();
        let pad = k.saturating_sub(ds.len());
        out.push_str(&int);
        for _ in 0..pad {
            out.push('0');
        }
        out.push('.');
        let frac: String = ds.chars().skip(k).collect();
        out.push_str(if frac.is_empty() { "0" } else { &frac });
    }
    out
}

#[cfg(test)]
mod real_tests {
    /// Go build (SQLite 3.54.1) renders of REAL schema values, observed through
    /// `malformed database schema (<name>)`.
    #[test]
    fn real_text_matches_sqlite() {
        for (v, want) in [
            (0.1, "0.1"),
            (2.5, "2.5"),
            (1e100, "1.0e+100"),
            (1.0, "1.0"),
            (-0.0, "0.0"),
            (1e-7, "1.0e-07"),
            (123456789012.0, "123456789012.0"),
            (std::f64::consts::PI, "3.1415926535897931"),
            (1e15, "1000000000000000.0"),
            (1e16, "10000000000000000.0"),
            (1e17, "1.0e+17"),
            (123.456e-300, "1.23456e-298"),
            (5e-324, "4.9406564584124654e-324"),
            (f64::MAX, "1.7976931348623157e+308"),
            (100.0, "100.0"),
            (0.30000000000000004, "0.30000000000000004"),
            (9007199254740993.0, "9007199254740992.0"),
            (-1.25e-5, "-1.25e-05"),
            (1.5, "1.5"),
            (1.2345678901234568e17, "1.2345678901234568e+17"),
        ] {
            assert_eq!(super::real_text(v), want, "{v:e}");
        }
    }
}

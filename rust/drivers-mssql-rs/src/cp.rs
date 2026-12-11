//! go-mssqldb v1.11.2 `internal/cp`: decoding `char` / `varchar` values with the code page of
//! their collation (`CharsetToUTF8`). The tables in `cp/*.bin` are generated from
//! go-mssqldb's `cp*.go` by `cp/gen_cp.py.txt` (format described there).

use std::sync::OnceLock;

use schema_rs::Result;

/// `cp.Collation`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Collation {
    pub lcid_and_flags: u32,
    pub sort_id: u8,
}

struct Charset {
    /// Single-byte runes, -1 for a lead byte.
    sb: [i32; 256],
    /// Double-byte runes, sorted by code.
    db: Vec<(u16, u32)>,
}

fn load(bin: &'static [u8]) -> Charset {
    let u32_at = |i: usize| u32::from_le_bytes([bin[i], bin[i + 1], bin[i + 2], bin[i + 3]]);
    let mut sb = [0i32; 256];
    for (i, v) in sb.iter_mut().enumerate() {
        *v = u32_at(i * 4) as i32;
    }
    let n = u32_at(1024) as usize;
    let mut db = Vec::with_capacity(n);
    for k in 0..n {
        let o = 1028 + k * 6;
        db.push((u16::from_le_bytes([bin[o], bin[o + 1]]), u32_at(o + 2)));
    }
    Charset { sb, db }
}

macro_rules! charsets {
    ($($name:ident => $file:literal),* $(,)?) => {
        #[derive(Clone, Copy)]
        #[allow(non_camel_case_types)]
        enum Cp { $($name),* }
        fn charset(cp: Cp) -> &'static Charset {
            match cp {
                $(Cp::$name => {
                    static C: OnceLock<Charset> = OnceLock::new();
                    C.get_or_init(|| load(include_bytes!($file)))
                })*
            }
        }
    };
}

charsets! {
    Cp437 => "cp/cp437.bin", Cp850 => "cp/cp850.bin", Cp874 => "cp/cp874.bin",
    Cp932 => "cp/cp932.bin", Cp936 => "cp/cp936.bin", Cp949 => "cp/cp949.bin",
    Cp950 => "cp/cp950.bin", Cp1250 => "cp/cp1250.bin", Cp1251 => "cp/cp1251.bin",
    Cp1252 => "cp/cp1252.bin", Cp1253 => "cp/cp1253.bin", Cp1254 => "cp/cp1254.bin",
    Cp1255 => "cp/cp1255.bin", Cp1256 => "cp/cp1256.bin", Cp1257 => "cp/cp1257.bin",
    Cp1258 => "cp/cp1258.bin",
}

/// `collation2charset` (`None`: the bytes are returned as they are).
fn collation2charset(col: Collation) -> Option<Cp> {
    use Cp::*;
    Some(match col.sort_id {
        30..=34 => Cp437,
        40 | 41 | 42 | 44 | 49 | 55..=61 => Cp850,
        50..=54 | 71..=75 => Cp1252,
        80..=96 => Cp1250,
        104..=108 => Cp1251,
        112 | 113 | 114 | 121 | 124 => Cp1253,
        128..=130 => Cp1254,
        136..=138 => Cp1255,
        144..=146 => Cp1256,
        152..=160 => Cp1257,
        183..=186 => Cp1252,
        192 | 193 => Cp932,
        194 | 195 => Cp949,
        196 | 197 => Cp950,
        198 | 199 => Cp936,
        200 => Cp932,
        201 => Cp949,
        202 => Cp950,
        203 => Cp936,
        204..=206 => Cp874,
        210..=217 => Cp1252,
        _ => match col.lcid_and_flags & 0x000f_ffff {
            0x001e | 0x041e => Cp874,
            0x0411 | 0x10411 | 0x40411 => Cp932,
            0x0804 | 0x1004 | 0x20804 => Cp936,
            0x0012 | 0x0412 => Cp949,
            0x0404 | 0x1404 | 0x0c04 | 0x7c04 | 0x30404 | 0x21404 => Cp950,
            0x041c | 0x041a | 0x0405 | 0x040e | 0x104e | 0x0415 | 0x0418 | 0x041b | 0x0424
            | 0x1040e | 0x0442 | 0x081A | 0x141A => Cp1250,
            0x0423 | 0x0402 | 0x042f | 0x0419 | 0x0c1a | 0x0422 | 0x043f | 0x0444 | 0x082c
            | 0x046D | 0x0485 | 0x201A => Cp1251,
            0x0408 => Cp1253,
            0x041f | 0x042c | 0x0443 => Cp1254,
            0x040d => Cp1255,
            0x0401 | 0x0801 | 0xc01 | 0x1001 | 0x1401 | 0x1801 | 0x1c01 | 0x2001 | 0x2401
            | 0x2801 | 0x2c01 | 0x3001 | 0x3401 | 0x3801 | 0x3c01 | 0x4001 | 0x0429 | 0x0420
            | 0x0480 | 0x048C => Cp1256,
            0x0425 | 0x0426 | 0x0427 | 0x0827 => Cp1257,
            0x042a => Cp1258,
            0x0439 | 0x045a | 0x0465 | 0x043A | 0x0445 | 0x044D | 0x0451 | 0x0453 | 0x0454
            | 0x0461 | 0x0463 | 0x0481 => return None,
            _ => Cp1252,
        },
    })
}

/// Go `strings.Builder.WriteRune`: invalid runes become U+FFFD.
fn push_rune(out: &mut String, r: i64) {
    let c = u32::try_from(r)
        .ok()
        .and_then(char::from_u32)
        .unwrap_or(char::REPLACEMENT_CHARACTER);
    out.push(c);
}

thread_local! {
    static SAW_GO_BYTES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether a value held bytes that are not UTF-8 since the last call (and resets it).
pub(crate) fn take_go_bytes() -> bool {
    SAW_GO_BYTES.with(|c| c.replace(false))
}

/// `cp.CharsetToUTF8`.
pub fn charset_to_utf8(col: Collation, s: &[u8]) -> Result<String> {
    let Some(cp) = collation2charset(col) else {
        // string(s): Go keeps the bytes as they are, whatever they are (ADR-018: carried
        // as escapes, printed as Go's bytes).
        let t = schema_rs::gostr::from_go_bytes(s);
        if let std::borrow::Cow::Owned(_) = t {
            SAW_GO_BYTES.with(|c| c.set(true));
        }
        return Ok(t.into_owned());
    };
    if s.is_ascii() {
        return Ok(String::from_utf8_lossy(s).into_owned());
    }
    let cm = charset(cp);
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let mut ch = i64::from(cm.sb[usize::from(s[i])]);
        if ch == -1 {
            if i + 1 == s.len() {
                ch = 0xfffd;
            } else {
                let n = (u16::from(s[i]) << 8) | u16::from(s[i + 1]);
                i += 1;
                ch = match cm.db.binary_search_by_key(&n, |&(k, _)| k) {
                    Ok(j) => i64::from(cm.db[j].1),
                    Err(_) => 0xfffd,
                };
            }
        }
        push_rune(&mut out, ch);
        i += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn col(lcid: u32, sort_id: u8) -> Collation {
        Collation {
            lcid_and_flags: lcid,
            sort_id,
        }
    }

    #[test]
    fn decodes() {
        // Japanese_CI_AS: LCID 0x0411, sort id 0.
        let ja = col(0x00d0_0411, 0);
        assert_eq!(charset_to_utf8(ja, b"\x93\xfa\x96\x7b").unwrap(), "日本");
        assert_eq!(charset_to_utf8(ja, b"a\x93").unwrap(), "a\u{fffd}");
        assert_eq!(charset_to_utf8(ja, b"\xb1").unwrap(), "ｱ");
        // SQL_Latin1_General_CP1_CI_AS: sort id 52.
        let latin = col(0x00d0_0409, 52);
        assert_eq!(charset_to_utf8(latin, b"caf\xe9 \x80").unwrap(), "café €");
        assert_eq!(charset_to_utf8(latin, b"\x81").unwrap(), "\u{fffd}");
        assert_eq!(charset_to_utf8(latin, b"plain").unwrap(), "plain");
    }
}

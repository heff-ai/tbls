//! The pieces of Go's `strconv` and `encoding/csv` (go1.27.3) whose texts reach tbls' users
//! through pflag: `Quote`/`QuoteRune` (`%q`), `ParseBool`, `ParseInt(s, 0, 64)` and one CSV
//! record (`csv.NewReader(strings.NewReader(s)).Read()`, pflag's `readAsCSV`).

use crate::goprint::{IS_NOT_PRINT16, IS_NOT_PRINT32, IS_PRINT16, IS_PRINT32};

/// `strconv.IsPrint`.
pub fn is_print(r: u32) -> bool {
    if r <= 0xFF {
        if (0x20..=0x7E).contains(&r) {
            return true;
        }
        if (0xA1..=0xFF).contains(&r) {
            return r != 0xAD;
        }
        return false;
    }
    if r < 1 << 16 {
        let rr = r as u16;
        let i = IS_PRINT16.partition_point(|&x| x < rr);
        if i >= IS_PRINT16.len() || rr < IS_PRINT16[i & !1] || IS_PRINT16[i | 1] < rr {
            return false;
        }
        return IS_NOT_PRINT16.binary_search(&rr).is_err();
    }
    let i = IS_PRINT32.partition_point(|&x| x < r);
    if i >= IS_PRINT32.len() || r < IS_PRINT32[i & !1] || IS_PRINT32[i | 1] < r {
        return false;
    }
    if r >= 0x20000 {
        return true;
    }
    let rr = (r - 0x10000) as u16;
    IS_NOT_PRINT32.binary_search(&rr).is_err()
}

const LOWERHEX: &[u8; 16] = b"0123456789abcdef";

/// `appendEscapedRune` (ASCIIonly and graphicOnly false).
fn escaped_rune(out: &mut String, r: char, quote: char) {
    if r == quote || r == '\\' {
        out.push('\\');
        out.push(r);
        return;
    }
    let c = u32::from(r);
    if is_print(c) {
        out.push(r);
        return;
    }
    match r {
        '\x07' => out.push_str("\\a"),
        '\x08' => out.push_str("\\b"),
        '\x0c' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\x0b' => out.push_str("\\v"),
        _ => {
            if c < u32::from(' ') || c == 0x7F {
                out.push_str("\\x");
                out.push(char::from(LOWERHEX[(c >> 4) as usize & 0xF]));
                out.push(char::from(LOWERHEX[c as usize & 0xF]));
            } else if c < 0x10000 {
                out.push_str("\\u");
                for s in (0..4).rev() {
                    out.push(char::from(LOWERHEX[(c >> (4 * s)) as usize & 0xF]));
                }
            } else {
                out.push_str("\\U");
                for s in (0..8).rev() {
                    out.push(char::from(LOWERHEX[(c >> (4 * s)) as usize & 0xF]));
                }
            }
        }
    }
}

/// `strconv.Quote` (and `fmt`'s `%q` of a string) for a valid UTF-8 string.
pub fn quote(s: &str) -> String {
    quote_bytes(s.as_bytes())
}

/// `strconv.Quote` of a Go string's bytes: each byte `utf8.DecodeRune` rejects is `\xNN`.
pub fn quote_bytes(s: &[u8]) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut i = 0;
    while i < s.len() {
        match config_rs::argbytes::decode_rune(&s[i..]) {
            (Some(r), w) => {
                escaped_rune(&mut out, r, '"');
                i += w;
            }
            (None, _) => {
                out.push_str("\\x");
                out.push(char::from(LOWERHEX[usize::from(s[i] >> 4)]));
                out.push(char::from(LOWERHEX[usize::from(s[i] & 0xF)]));
                i += 1;
            }
        }
    }
    out.push('"');
    out
}

/// `strconv.QuoteRune` (`%q` of a rune).
pub fn quote_rune(r: char) -> String {
    let mut out = String::from("'");
    escaped_rune(&mut out, r, '\'');
    out.push('\'');
    out
}

/// `strconv.ParseBool`; the error is the `*NumError` text.
pub fn parse_bool(s: &str) -> Result<bool, String> {
    parse_bool_bytes(s.as_bytes())
}

/// [`parse_bool`] of a Go string's bytes.
pub fn parse_bool_bytes(s: &[u8]) -> Result<bool, String> {
    match s {
        b"1" | b"t" | b"T" | b"true" | b"TRUE" | b"True" => Ok(true),
        b"0" | b"f" | b"F" | b"false" | b"FALSE" | b"False" => Ok(false),
        _ => Err(num_error("ParseBool", s, SYNTAX)),
    }
}

const SYNTAX: &str = "invalid syntax";
const RANGE: &str = "value out of range";

fn num_error(func: &str, num: &[u8], err: &str) -> String {
    format!("strconv.{func}: parsing {}: {err}", quote_bytes(num))
}

fn lower(c: u8) -> u8 {
    c | (b'x' - b'X')
}

/// `strconv.ParseUint(s, 0, 64)`: `Err((is_range, text))`.
fn parse_uint_base0(s: &[u8]) -> Result<u64, (bool, String)> {
    const FN: &str = "ParseUint";
    let b = s;
    if b.is_empty() {
        return Err((false, num_error(FN, s, SYNTAX)));
    }
    let s0 = s;
    let mut base: u64 = 10;
    let mut digits = b;
    if b[0] == b'0' {
        if b.len() >= 3 && lower(b[1]) == b'b' {
            base = 2;
            digits = &b[2..];
        } else if b.len() >= 3 && lower(b[1]) == b'o' {
            base = 8;
            digits = &b[2..];
        } else if b.len() >= 3 && lower(b[1]) == b'x' {
            base = 16;
            digits = &b[2..];
        } else {
            base = 8;
            digits = &b[1..];
        }
    }
    let cutoff = u64::MAX / base + 1;
    let max_val = u64::MAX;
    let mut underscores = false;
    let mut n: u64 = 0;
    for &c in digits {
        let d = if c == b'_' {
            underscores = true;
            continue;
        } else if c.is_ascii_digit() {
            c - b'0'
        } else if lower(c).is_ascii_lowercase() {
            lower(c) - b'a' + 10
        } else {
            return Err((false, num_error(FN, s0, SYNTAX)));
        };
        if u64::from(d) >= base {
            return Err((false, num_error(FN, s0, SYNTAX)));
        }
        if n >= cutoff {
            return Err((true, num_error(FN, s0, RANGE)));
        }
        n = n.wrapping_mul(base);
        let n1 = n.wrapping_add(u64::from(d));
        if n1 < n || n1 > max_val {
            return Err((true, num_error(FN, s0, RANGE)));
        }
        n = n1;
    }
    if underscores && !underscore_ok(s0) {
        return Err((false, num_error(FN, s0, SYNTAX)));
    }
    Ok(n)
}

/// `strconv.underscoreOK`.
fn underscore_ok(s: &[u8]) -> bool {
    let mut b = s;
    let mut saw = b'^';
    let mut i = 0;
    if !b.is_empty() && (b[0] == b'-' || b[0] == b'+') {
        b = &b[1..];
    }
    let mut hex = false;
    if b.len() >= 2 && b[0] == b'0' && matches!(lower(b[1]), b'b' | b'o' | b'x') {
        i = 2;
        saw = b'0';
        hex = lower(b[1]) == b'x';
    }
    while i < b.len() {
        let c = b[i];
        i += 1;
        if c.is_ascii_digit() || hex && (b'a'..=b'f').contains(&lower(c)) {
            saw = b'0';
            continue;
        }
        if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
            continue;
        }
        if saw == b'_' {
            return false;
        }
        saw = b'!';
    }
    saw != b'_'
}

/// `strconv.ParseInt(s, 0, 64)` (pflag's `intValue.Set`); the error is the `*NumError` text.
pub fn parse_int(s: &str) -> Result<i64, String> {
    parse_int_bytes(s.as_bytes())
}

/// [`parse_int`] of a Go string's bytes.
pub fn parse_int_bytes(s: &[u8]) -> Result<i64, String> {
    const FN: &str = "ParseInt";
    if s.is_empty() {
        return Err(num_error(FN, s, SYNTAX));
    }
    let s0 = s;
    let (neg, rest) = if let Some(r) = s.strip_prefix(b"+") {
        (false, r)
    } else if let Some(r) = s.strip_prefix(b"-") {
        (true, r)
    } else {
        (false, s)
    };
    let un = match parse_uint_base0(rest) {
        Ok(v) => v,
        Err((false, _)) => {
            // The *NumError keeps ParseUint's Err but gets Func and Num rewritten.
            return Err(num_error(FN, s0, SYNTAX));
        }
        Err((true, _)) => u64::MAX,
    };
    let cutoff: u64 = 1 << 63;
    if !neg && un >= cutoff {
        return Err(num_error(FN, s0, RANGE));
    }
    if neg && un > cutoff {
        return Err(num_error(FN, s0, RANGE));
    }
    if neg {
        Ok((un as i64).wrapping_neg())
    } else {
        Ok(un as i64)
    }
}

/// One `encoding/csv` record with the default `Reader` settings, as `readAsCSV` reads it: the
/// error is the text pflag wraps (`EOF` or a `*csv.ParseError`).
pub fn read_csv_record(s: &str) -> Result<Vec<String>, String> {
    Ok(read_csv_record_bytes(s.as_bytes())?
        .into_iter()
        .map(|f| String::from_utf8_lossy(&f).into_owned())
        .collect())
}

/// [`read_csv_record`] of a Go string's bytes: the fields keep the bytes (Go's reader only
/// looks for ASCII `,`, `"`, `\r` and `\n`).
pub fn read_csv_record_bytes(s: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut r = CsvReader {
        input: s,
        pos: 0,
        num_line: 0,
    };
    r.read_record()
}

struct CsvReader<'a> {
    input: &'a [u8],
    pos: usize,
    num_line: usize,
}

fn length_nl(b: &[u8]) -> usize {
    usize::from(b.last() == Some(&b'\n'))
}

impl CsvReader<'_> {
    /// `readLine`: the line (with `\r\n` normalized to `\n`) and whether the read hit EOF.
    fn read_line(&mut self) -> (Vec<u8>, bool) {
        let rest = &self.input[self.pos..];
        let (mut line, mut eof) = match rest.iter().position(|&b| b == b'\n') {
            Some(i) => (rest[..=i].to_vec(), false),
            None => (rest.to_vec(), true),
        };
        let read_size = line.len();
        self.pos += read_size;
        if read_size > 0 && eof {
            eof = false;
            if line.last() == Some(&b'\r') {
                line.pop();
            }
        }
        self.num_line += 1;
        let n = line.len();
        if n >= 2 && line[n - 2] == b'\r' && line[n - 1] == b'\n' {
            line[n - 2] = b'\n';
            line.truncate(n - 1);
        }
        (line, eof)
    }

    fn read_record(&mut self) -> Result<Vec<Vec<u8>>, String> {
        let mut line;
        let mut eof;
        loop {
            (line, eof) = self.read_line();
            if !eof && line.len() == length_nl(&line) {
                continue; // Skip empty lines
            }
            break;
        }
        if eof {
            return Err("EOF".into());
        }
        let parse_error = |start: usize, line: usize, col: usize, err: &str| {
            if start != line {
                format!("record on line {start}; parse error on line {line}, column {col}: {err}")
            } else {
                format!("parse error on line {line}, column {col}: {err}")
            }
        };
        const BARE: &str = "bare \" in non-quoted-field";
        const QUOTE: &str = "extraneous or missing \" in quoted-field";
        let rec_line = self.num_line;
        let mut fields: Vec<Vec<u8>> = Vec::new();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos_line = self.num_line;
        let mut pos_col = 1usize;
        let mut rest: &[u8] = &line;
        // `line` is replaced while reading a multi-line quoted field.
        let mut owned: Vec<u8>;
        'parse_field: loop {
            if rest.first() != Some(&b'"') {
                // Non-quoted string field
                let i = rest.iter().position(|&b| b == b',');
                let field = match i {
                    Some(i) => &rest[..i],
                    None => &rest[..rest.len() - length_nl(rest)],
                };
                if let Some(j) = field.iter().position(|&b| b == b'"') {
                    return Err(parse_error(rec_line, self.num_line, pos_col + j, BARE));
                }
                fields.push(field.to_vec());
                match i {
                    Some(i) => {
                        rest = &rest[i + 1..];
                        pos_col += i + 1;
                        continue 'parse_field;
                    }
                    None => break 'parse_field,
                }
            }
            // Quoted string field
            rest = &rest[1..];
            pos_col += 1;
            buf.clear();
            loop {
                if let Some(i) = rest.iter().position(|&b| b == b'"') {
                    buf.extend_from_slice(&rest[..i]);
                    rest = &rest[i + 1..];
                    pos_col += i + 1;
                    match rest.first() {
                        Some(b'"') => {
                            buf.push(b'"');
                            rest = &rest[1..];
                            pos_col += 1;
                        }
                        Some(b',') => {
                            rest = &rest[1..];
                            pos_col += 1;
                            fields.push(std::mem::take(&mut buf));
                            continue 'parse_field;
                        }
                        _ if length_nl(rest) == rest.len() => {
                            fields.push(std::mem::take(&mut buf));
                            break 'parse_field;
                        }
                        _ => {
                            return Err(parse_error(rec_line, self.num_line, pos_col - 1, QUOTE));
                        }
                    }
                } else if !rest.is_empty() {
                    buf.extend_from_slice(rest);
                    pos_col += rest.len();
                    let (next, _eof) = self.read_line();
                    owned = next;
                    rest = &owned;
                    if !rest.is_empty() {
                        pos_line += 1;
                        pos_col = 1;
                    }
                } else {
                    return Err(parse_error(rec_line, pos_line, pos_col, QUOTE));
                }
            }
        }
        Ok(fields)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(quote("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(quote("\n\t\x01\x7f"), r#""\n\t\x01\x7f""#);
        assert_eq!(quote("héllo 日本"), "\"héllo 日本\"");
        assert_eq!(
            quote("\u{ad}\u{200b}\u{e0001}"),
            "\"\\u00ad\\u200b\\U000e0001\""
        );
        assert_eq!(quote_rune('Ã'), "'Ã'");
        assert_eq!(quote_bytes(b"a\xffb\xc0\xaf"), r#""a\xffb\xc0\xaf""#);
        assert_eq!(
            quote_bytes(b"\xed\xa0\x80\xf0\x9f\x98"),
            r#""\xed\xa0\x80\xf0\x9f\x98""#
        );
        assert_eq!(quote_bytes("\u{fffd}".as_bytes()), "\"\u{fffd}\"");
        assert_eq!(quote_rune('\''), r"'\''");
        assert_eq!(quote_rune('"'), "'\"'");
    }

    #[test]
    fn ints() {
        assert_eq!(parse_int("0x10"), Ok(16));
        assert_eq!(parse_int("010"), Ok(8));
        assert_eq!(parse_int("0b11"), Ok(3));
        assert_eq!(parse_int("1_0"), Ok(10));
        assert_eq!(parse_int("+5"), Ok(5));
        assert_eq!(parse_int("-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(
            parse_int("9223372036854775808"),
            Err("strconv.ParseInt: parsing \"9223372036854775808\": value out of range".into())
        );
        assert_eq!(
            parse_int("_1"),
            Err("strconv.ParseInt: parsing \"_1\": invalid syntax".into())
        );
        assert_eq!(
            parse_int(""),
            Err("strconv.ParseInt: parsing \"\": invalid syntax".into())
        );
        assert_eq!(
            parse_int("+"),
            Err("strconv.ParseInt: parsing \"+\": invalid syntax".into())
        );
    }

    #[test]
    fn csv() {
        let ok = |s: &str| read_csv_record(s).unwrap();
        assert_eq!(ok("a,\"b,c\""), vec!["a", "b,c"]);
        assert_eq!(ok("\"a\"\"b\",c"), vec!["a\"b", "c"]);
        assert_eq!(ok("a\nb"), vec!["a"]);
        assert_eq!(ok("\na,b"), vec!["a", "b"]);
        assert_eq!(ok("\"a\r\nb\",c"), vec!["a\nb", "c"]);
        assert_eq!(ok("a\r"), vec!["a"]);
        assert_eq!(ok(","), vec!["", ""]);
        assert_eq!(read_csv_record("\n"), Err("EOF".into()));
        assert_eq!(
            read_csv_record("a\"b"),
            Err("parse error on line 1, column 2: bare \" in non-quoted-field".into())
        );
        assert_eq!(
            read_csv_record("\"a"),
            Err("parse error on line 1, column 3: extraneous or missing \" in quoted-field".into())
        );
    }
}

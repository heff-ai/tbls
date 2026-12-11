//! Port of Go's `fmt` printer (`fmt/print.go`, `fmt/format.go`) over the value model, with
//! the `strconv` float formatting it uses. What would print a memory address (non-nil
//! pointers, funcs, maps and slices with `%p`) or is otherwise not reproduced makes the
//! whole call `Unsupported`.

use crate::value::{CallErr, Data, Kind, Val, same_type};

/// The address `%v`/`%p` print for a non-nil pointer, map or slice (Go: a heap address that
/// differs between runs): a fixed placeholder.
pub const PTR_ADDR_PLACEHOLDER: u64 = 0xc000010000;

/// The address printed for a non-nil func value (Go: its code address in the binary).
pub const FUNC_ADDR_PLACEHOLDER: u64 = 0x4f8300;

const LDIGITS: &[u8] = b"0123456789abcdefx";
const UDIGITS: &[u8] = b"0123456789ABCDEFX";

#[derive(Default, Clone, Copy)]
struct Flags {
    wid_present: bool,
    prec_present: bool,
    minus: bool,
    plus: bool,
    sharp: bool,
    space: bool,
    zero: bool,
    plus_v: bool,
    sharp_v: bool,
}

/// An argument to a print function: `None` is a nil `any`.
pub type Arg<'r, 'a> = Option<&'r Val<'a>>;

pub(crate) struct Printer {
    buf: String,
    f: Flags,
    wid: i64,
    prec: i64,
    reordered: bool,
    good_arg_num: bool,
    erroring: bool,
    unsupported: Option<String>,
    internal: Option<String>,
}

/// Go `utf8.RuneCountInString` (engine form, `gobytes`).
fn utf8_count(s: &str) -> i64 {
    crate::gobytes::rune_count(s) as i64
}

/// `%#U` of `u` (used by the template lexer's error messages).
pub fn sharp_u(u: u64) -> String {
    let mut p = Printer::new();
    p.f.sharp = true;
    p.fmt_unicode(u);
    p.buf
}

fn is_print(c: char) -> bool {
    gojson::quote::is_print(c).unwrap_or(false)
}

/// Go `strconv.Quote` / `QuoteToASCII` / `QuoteRune` family.
pub fn quote_with(s: &str, quote: char, ascii_only: bool) -> String {
    if quote == '"' && crate::gobytes::has_escapes(s) {
        // Go's bytes that are not UTF-8: `\xNN`.
        return quote_bytes(&crate::gobytes::to_bytes(s), ascii_only);
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        escaped_rune(&mut out, c, quote, ascii_only);
    }
    out.push(quote);
    out
}

fn escaped_rune(out: &mut String, c: char, quote: char, ascii_only: bool) {
    if c == quote || c == '\\' {
        out.push('\\');
        out.push(c);
        return;
    }
    if ascii_only {
        if c.is_ascii() && is_print(c) {
            out.push(c);
            return;
        }
    } else if is_print(c) {
        out.push(c);
        return;
    }
    let r = c as u32;
    match c {
        '\u{7}' => out.push_str("\\a"),
        '\u{8}' => out.push_str("\\b"),
        '\u{c}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{b}' => out.push_str("\\v"),
        _ if r < 0x20 || r == 0x7F => out.push_str(&format!("\\x{r:02x}")),
        _ if r < 0x10000 => out.push_str(&format!("\\u{r:04x}")),
        _ => out.push_str(&format!("\\U{r:08x}")),
    }
}

/// Go `strconv.Quote`.
pub fn quote(s: &str) -> String {
    quote_with(s, '"', false)
}

/// A Go string's bytes as this crate's text: bytes that are not UTF-8 become U+10FF00 + byte
/// (the escape `schema_rs::gostr` and `tbls_expr::gobytes` use; writers turn them back).
fn bytes_text(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    for chunk in b.utf8_chunks() {
        out.push_str(chunk.valid());
        for &x in chunk.invalid() {
            out.extend(char::from_u32(0x10FF00 + u32::from(x)));
        }
    }
    out
}

/// Go `strconv.Quote(string(b))` (`QuoteToASCII` with `ascii_only`): bytes that are not
/// UTF-8 are written as `\xNN`.
fn quote_bytes(b: &[u8], ascii_only: bool) -> String {
    let mut out = String::with_capacity(b.len() + 2);
    out.push('"');
    for chunk in b.utf8_chunks() {
        for c in chunk.valid().chars() {
            escaped_rune(&mut out, c, '"', ascii_only);
        }
        for &x in chunk.invalid() {
            out.push_str(&format!("\\x{x:02x}"));
        }
    }
    out.push('"');
    out
}

/// The first `n` runes of `b` (Go `truncate` over `string(b)`: an invalid byte is a rune).
fn truncate_bytes(b: &[u8], n: i64) -> &[u8] {
    let mut n = n;
    let mut i = 0;
    while i < b.len() {
        n -= 1;
        if n < 0 {
            return &b[..i];
        }
        let w = match b[i..].utf8_chunks().next() {
            Some(c) if !c.valid().is_empty() => c.valid().chars().next().map_or(1, char::len_utf8),
            _ => 1,
        };
        i += w;
    }
    b
}

fn can_backquote(s: &str) -> bool {
    if crate::gobytes::has_escapes(s) {
        // Go's `CanBackquote` rejects bytes that are not UTF-8.
        let b = crate::gobytes::to_bytes(s);
        return match std::str::from_utf8(&b) {
            Ok(t) => can_backquote_valid(t),
            Err(_) => false,
        };
    }
    can_backquote_valid(s)
}

fn can_backquote_valid(s: &str) -> bool {
    for c in s.chars() {
        if c.len_utf8() > 1 {
            if c == '\u{feff}' {
                return false;
            }
            continue;
        }
        if (c < ' ' && c != '\t') || c == '`' || c == '\u{7f}' {
            return false;
        }
    }
    true
}

fn rune_of(c: u64) -> char {
    if c > 0x10FFFF {
        return '\u{FFFD}';
    }
    char::from_u32(c as u32).unwrap_or('\u{FFFD}')
}

// ---------------------------------------------------------------------------------------
// strconv float formatting

/// Decimal digits of |f| (no leading or trailing zeros) and the decimal point position.
struct Digits {
    d: Vec<u8>,
    dp: i64,
}

fn parse_sci(s: &str) -> Digits {
    // "d.ddde±x" or "de±x"
    let (m, e) = s.split_once('e').unwrap_or((s, "0"));
    let exp: i64 = e.parse().unwrap_or(0);
    let mut d: Vec<u8> = m.bytes().filter(u8::is_ascii_digit).collect();
    while d.last() == Some(&b'0') {
        d.pop();
    }
    if d.is_empty() {
        return Digits { d, dp: 0 };
    }
    Digits { d, dp: exp + 1 }
}

fn parse_fixed(s: &str) -> Digits {
    let (ip, fp) = s.split_once('.').unwrap_or((s, ""));
    let mut all: Vec<u8> = ip.bytes().chain(fp.bytes()).collect();
    let mut dp = ip.len() as i64;
    while all.first() == Some(&b'0') {
        all.remove(0);
        dp -= 1;
    }
    while all.last() == Some(&b'0') {
        all.pop();
    }
    if all.is_empty() {
        return Digits { d: all, dp: 0 };
    }
    Digits { d: all, dp }
}

/// Go `strconv.AppendFloat(f, fmt, prec, 64)`.
pub fn format_float(f: f64, fmt: u8, prec: i64) -> Result<String, String> {
    format_float_bits(f, fmt, prec, 64)
}

/// Go `strconv.AppendFloat(f, fmt, prec, bits)` for `bits` 32 or 64 (`f` holds the
/// float32 value exactly when `bits` is 32).
pub fn format_float_bits(f: f64, fmt: u8, prec: i64, bits: u32) -> Result<String, String> {
    if f.is_nan() {
        return Ok("NaN".into());
    }
    if f.is_infinite() {
        return Ok(if f < 0.0 { "-Inf" } else { "+Inf" }.into());
    }
    if bits == 32 && matches!(fmt, b'b' | b'x' | b'X') {
        let b32 = (f as f32).to_bits();
        let neg = b32 >> 31 != 0;
        let mut exp = i64::from((b32 >> 23) & 0xFF);
        let mut mant = u64::from(b32 & ((1u32 << 23) - 1));
        if exp == 0 {
            exp += 1;
        } else {
            mant |= 1u64 << 23;
        }
        exp += -127;
        if fmt == b'b' {
            let e = exp - 23;
            return Ok(format!(
                "{}{mant}p{}{e}",
                if neg { "-" } else { "" },
                if e >= 0 { "+" } else { "" }
            ));
        }
        return Ok(fmt_x(prec, fmt, neg, mant, exp, 23));
    }
    if matches!(fmt, b'b' | b'x' | b'X') {
        let bits = f.to_bits();
        let neg = bits >> 63 != 0;
        let mut exp = ((bits >> 52) & 0x7FF) as i64;
        let mut mant = bits & ((1u64 << 52) - 1);
        if exp == 0 {
            exp += 1;
        } else {
            mant |= 1u64 << 52;
        }
        exp += -1023;
        if fmt == b'b' {
            let e = exp - 52;
            return Ok(format!(
                "{}{mant}p{}{e}",
                if neg { "-" } else { "" },
                if e >= 0 { "+" } else { "" }
            ));
        }
        return Ok(fmt_x(prec, fmt, neg, mant, exp, 52));
    }
    let neg = f.is_sign_negative();
    let a = f.abs();
    if a == 0.0 {
        return Ok(fmt_efg(neg, &[], 0, 0, prec, fmt, prec < 0));
    }
    let mut prec = prec;
    if prec < 0 {
        // Shortest digits that round-trip at the value's own size (Rust's `{:e}` of an
        // f32 is the shortest float32 representation, as Go's bitSize 32).
        let dg = if bits == 32 {
            parse_sci(&format!("{:e}", a as f32))
        } else {
            parse_sci(&format!("{a:e}"))
        };
        let nd = dg.d.len() as i64;
        match fmt {
            b'e' | b'E' => prec = (nd - 1).max(0),
            b'f' => prec = (nd - dg.dp).max(0),
            b'g' | b'G' => prec = nd,
            _ => {}
        }
        return Ok(fmt_efg(neg, &dg.d, dg.dp, nd, prec, fmt, true));
    }
    // Every float64 has an exact decimal expansion of at most 767 significant digits and
    // 1074 fractional digits, so a larger precision only adds zeros (padded by fmt_efg);
    // Rust's formatter takes at most 65,535.
    let exact = |p: i64| p.min(1100) as usize;
    let dg = match fmt {
        b'e' | b'E' => parse_sci(&format!("{:.*e}", exact(prec), a)),
        b'f' => parse_fixed(&format!("{:.*}", exact(prec), a)),
        b'g' | b'G' => {
            if prec == 0 {
                prec = 1;
            }
            parse_sci(&format!("{:.*e}", exact(prec - 1), a))
        }
        _ => return Ok("%".into()),
    };
    let nd = dg.d.len() as i64;
    Ok(fmt_efg(neg, &dg.d, dg.dp, nd, prec, fmt, false))
}

/// Go `fmtX`: `-0x1.yyyyp±ddd`.
fn fmt_x(prec: i64, fmt: u8, neg: bool, mant: u64, exp: i64, mant_bits: u32) -> String {
    let mut mant = mant;
    let mut exp = exp;
    if mant == 0 {
        exp = 0;
    }
    mant <<= 60 - mant_bits;
    while mant != 0 && mant & (1 << 60) == 0 {
        mant <<= 1;
        exp -= 1;
    }
    if (0..15).contains(&prec) {
        let shift = (prec * 4) as u32;
        let extra = (mant << shift) & ((1u64 << 60) - 1);
        mant >>= 60 - shift;
        if extra | (mant & 1) > 1 << 59 {
            mant += 1;
        }
        mant <<= 60 - shift;
        if mant & (1 << 61) != 0 {
            mant >>= 1;
            exp += 1;
        }
    }
    let hex: &[u8] = if fmt == b'X' {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut dst = String::new();
    if neg {
        dst.push('-');
    }
    dst.push('0');
    dst.push(fmt as char);
    dst.push((b'0' + ((mant >> 60) & 1) as u8) as char);
    mant <<= 4;
    if prec < 0 && mant != 0 {
        dst.push('.');
        while mant != 0 {
            dst.push(hex[((mant >> 60) & 15) as usize] as char);
            mant <<= 4;
        }
    } else if prec > 0 {
        dst.push('.');
        for _ in 0..prec {
            dst.push(hex[((mant >> 60) & 15) as usize] as char);
            mant <<= 4;
        }
    }
    dst.push(if fmt == b'X' { 'P' } else { 'p' });
    if exp < 0 {
        dst.push('-');
        exp = -exp;
    } else {
        dst.push('+');
    }
    if exp < 10 {
        dst.push('0');
    }
    dst.push_str(&exp.to_string());
    dst
}

fn fmt_efg(neg: bool, s: &[u8], dp: i64, nd: i64, prec: i64, fmt: u8, shortest: bool) -> String {
    let mut fmt = fmt;
    let mut prec = prec;
    if fmt == b'g' || fmt == b'G' {
        let mut eprec = prec;
        if eprec > nd && nd >= dp {
            eprec = nd;
        }
        if shortest {
            eprec = 6;
        }
        let exp = dp - 1;
        if exp < -4 || exp >= eprec {
            if prec > nd {
                prec = nd;
            }
            prec -= 1;
            fmt = fmt + b'e' - b'g';
        } else {
            if prec > dp {
                prec = nd;
            }
            prec = (prec - dp).max(0);
            fmt = b'f';
        }
    }
    let mut dst = String::new();
    let digit = |i: i64| -> char {
        if i >= 0 && i < nd {
            s[i as usize] as char
        } else {
            '0'
        }
    };
    match fmt {
        b'e' | b'E' => {
            if neg {
                dst.push('-');
            }
            dst.push(if nd != 0 { s[0] as char } else { '0' });
            if prec > 0 {
                dst.push('.');
                let mut i = 1;
                let m = nd.min(prec + 1);
                while i < m {
                    dst.push(s[i as usize] as char);
                    i += 1;
                }
                while i <= prec {
                    dst.push('0');
                    i += 1;
                }
            }
            dst.push(fmt as char);
            let mut exp = dp - 1;
            if nd == 0 {
                exp = 0;
            }
            if exp < 0 {
                dst.push('-');
                exp = -exp;
            } else {
                dst.push('+');
            }
            if exp < 10 {
                dst.push('0');
                dst.push_str(&exp.to_string());
            } else {
                dst.push_str(&exp.to_string());
            }
        }
        _ => {
            // %f
            if neg {
                dst.push('-');
            }
            if dp > 0 {
                let m = nd.min(dp);
                for i in 0..m {
                    dst.push(s[i as usize] as char);
                }
                for _ in m..dp {
                    dst.push('0');
                }
            } else {
                dst.push('0');
            }
            if prec > 0 {
                dst.push('.');
                for i in 1..=prec {
                    dst.push(digit(dp + i - 1));
                }
            }
        }
    }
    dst
}

// ---------------------------------------------------------------------------------------
// the printer

impl Printer {
    pub(crate) fn new() -> Printer {
        Printer {
            buf: String::new(),
            f: Flags::default(),
            wid: 0,
            prec: 0,
            reordered: false,
            good_arg_num: true,
            erroring: false,
            unsupported: None,
            internal: None,
        }
    }

    /// A caller's data said it cannot produce a value (`CallErr::Unsupported` from a
    /// `StructData` or method of the caller): passed on unchanged.
    fn unsupported(&mut self, why: impl Into<String>) {
        if self.unsupported.is_none() {
            self.unsupported = Some(why.into());
        }
    }

    /// An invariant of this port failed (never a Go behaviour): an internal error.
    fn internal(&mut self, why: impl Into<String>) {
        if self.internal.is_none() {
            self.internal = Some(why.into());
        }
    }

    fn finish(self) -> Result<String, CallErr> {
        if let Some(u) = self.unsupported {
            return Err(CallErr::Unsupported(u));
        }
        match self.internal {
            Some(i) => Err(CallErr::Go(format!("gotemplate: internal error: {i}"))),
            None => Ok(self.buf),
        }
    }

    fn clearflags(&mut self) {
        self.f = Flags::default();
        self.wid = 0;
        self.prec = 0;
    }

    fn write_padding(&mut self, n: i64) {
        if n <= 0 {
            return;
        }
        let pad = if self.f.zero && !self.f.minus {
            '0'
        } else {
            ' '
        };
        for _ in 0..n {
            self.buf.push(pad);
        }
    }

    fn pad(&mut self, s: &str) {
        if !self.f.wid_present || self.wid == 0 {
            self.buf.push_str(s);
            return;
        }
        let width = self.wid - utf8_count(s);
        if !self.f.minus {
            self.write_padding(width);
            self.buf.push_str(s);
        } else {
            self.buf.push_str(s);
            self.write_padding(width);
        }
    }

    fn fmt_boolean(&mut self, v: bool) {
        self.pad(if v { "true" } else { "false" });
    }

    fn fmt_unicode(&mut self, u: u64) {
        let mut prec = 4i64;
        if self.f.prec_present && self.prec > 4 {
            prec = self.prec;
        }
        let mut tail = String::new();
        if self.f.sharp
            && u <= 0x10FFFF
            && let Some(c) = char::from_u32(u as u32)
            && is_print(c)
        {
            tail = format!(" '{c}'");
        }
        let hex = format!("{u:X}");
        let mut s = String::from("U+");
        for _ in (hex.len() as i64)..prec {
            s.push('0');
        }
        s.push_str(&hex);
        s.push_str(&tail);
        let old_zero = self.f.zero;
        self.f.zero = false;
        self.pad(&s);
        self.f.zero = old_zero;
    }

    fn fmt_integer(&mut self, u: u64, base: u64, is_signed: bool, verb: char, digits: &[u8]) {
        let negative = is_signed && (u as i64) < 0;
        let mut u = if negative {
            (u as i64).wrapping_neg() as u64
        } else {
            u
        };
        let mut prec = 0i64;
        if self.f.prec_present {
            prec = self.prec;
            if prec == 0 && u == 0 {
                let old_zero = self.f.zero;
                self.f.zero = false;
                self.write_padding(self.wid);
                self.f.zero = old_zero;
                return;
            }
        } else if self.f.zero && !self.f.minus && self.f.wid_present {
            prec = self.wid;
            if negative || self.f.plus || self.f.space {
                prec -= 1;
            }
        }
        let mut rev: Vec<u8> = Vec::new();
        while u >= base {
            rev.push(digits[(u % base) as usize]);
            u /= base;
        }
        rev.push(digits[u as usize]);
        while (rev.len() as i64) < prec {
            rev.push(b'0');
        }
        if self.f.sharp {
            match base {
                2 => {
                    rev.push(b'b');
                    rev.push(b'0');
                }
                8 => {
                    if rev.last() != Some(&b'0') {
                        rev.push(b'0');
                    }
                }
                16 => {
                    rev.push(digits[16]);
                    rev.push(b'0');
                }
                _ => {}
            }
        }
        if verb == 'O' {
            rev.push(b'o');
            rev.push(b'0');
        }
        if negative {
            rev.push(b'-');
        } else if self.f.plus {
            rev.push(b'+');
        } else if self.f.space {
            rev.push(b' ');
        }
        rev.reverse();
        let s = String::from_utf8(rev).unwrap_or_default();
        let old_zero = self.f.zero;
        self.f.zero = false;
        self.pad(&s);
        self.f.zero = old_zero;
    }

    fn truncate_string<'s>(&self, s: &'s str) -> &'s str {
        if self.f.prec_present && crate::gobytes::has_escapes(s) {
            return crate::gobytes::truncate_runes(s, self.prec.max(0) as usize);
        }
        if self.f.prec_present {
            let mut n = self.prec;
            for (i, _) in s.char_indices() {
                n -= 1;
                if n < 0 {
                    return &s[..i];
                }
            }
        }
        s
    }

    fn fmt_s(&mut self, s: &str) {
        let s = self.truncate_string(s).to_string();
        self.pad(&s);
    }

    fn fmt_sbx(&mut self, b: &[u8], digits: &[u8]) {
        let mut length = b.len() as i64;
        if self.f.prec_present && self.prec < length {
            length = self.prec;
        }
        let mut width = 2 * length;
        if width > 0 {
            if self.f.space {
                if self.f.sharp {
                    width *= 2;
                }
                width += length - 1;
            } else if self.f.sharp {
                width += 2;
            }
        } else {
            if self.f.wid_present {
                self.write_padding(self.wid);
            }
            return;
        }
        if self.f.wid_present && self.wid > width && !self.f.minus {
            self.write_padding(self.wid - width);
        }
        if self.f.sharp {
            self.buf.push('0');
            self.buf.push(digits[16] as char);
        }
        for (i, &c) in b.iter().take(length as usize).enumerate() {
            if self.f.space && i > 0 {
                self.buf.push(' ');
                if self.f.sharp {
                    self.buf.push('0');
                    self.buf.push(digits[16] as char);
                }
            }
            self.buf.push(digits[(c >> 4) as usize] as char);
            self.buf.push(digits[(c & 0xF) as usize] as char);
        }
        if self.f.wid_present && self.wid > width && self.f.minus {
            self.write_padding(self.wid - width);
        }
    }

    fn fmt_q(&mut self, s: &str) {
        let s = self.truncate_string(s).to_string();
        if self.f.sharp && can_backquote(&s) {
            self.pad(&format!("`{s}`"));
            return;
        }
        let q = quote_with(&s, '"', self.f.plus);
        self.pad(&q);
    }

    /// Go `fmtBytes`: `[]byte` (and byte slices of other types for `%s %q %x %X`).
    fn fmt_bytes(&mut self, value: &Val<'_>, verb: char, type_string: &str) {
        let is_nil = value.is_nil();
        let b: Vec<u8> = (0..value.len())
            .map(|i| match value.index(i).data {
                Data::Uint(u) => u as u8,
                Data::Int(i) => i as u8,
                _ => 0,
            })
            .collect();
        match verb {
            'v' | 'd' => {
                if self.f.sharp_v {
                    self.buf.push_str(type_string);
                    if is_nil {
                        self.buf.push_str("(nil)");
                        return;
                    }
                    self.buf.push('{');
                    for (i, &c) in b.iter().enumerate() {
                        if i > 0 {
                            self.buf.push_str(", ");
                        }
                        self.fmt0x64(u64::from(c), true);
                    }
                    self.buf.push('}');
                } else {
                    self.buf.push('[');
                    for (i, &c) in b.iter().enumerate() {
                        if i > 0 {
                            self.buf.push(' ');
                        }
                        self.fmt_integer(u64::from(c), 10, false, verb, LDIGITS);
                    }
                    self.buf.push(']');
                }
            }
            's' => {
                let t = if self.f.prec_present {
                    truncate_bytes(&b, self.prec)
                } else {
                    &b[..]
                };
                let s = bytes_text(t);
                self.pad(&s);
            }
            'x' => self.fmt_sbx(&b, LDIGITS),
            'X' => self.fmt_sbx(&b, UDIGITS),
            'q' => {
                let t = if self.f.prec_present {
                    truncate_bytes(&b, self.prec)
                } else {
                    &b[..]
                };
                if let Ok(s) = std::str::from_utf8(t)
                    && self.f.sharp
                    && can_backquote(s)
                {
                    self.pad(&format!("`{s}`"));
                    return;
                }
                let q = quote_bytes(t, self.f.plus);
                self.pad(&q);
            }
            _ => self.print_value(value, verb, 0),
        }
    }

    fn fmt_c(&mut self, c: u64) {
        let r = rune_of(c);
        self.pad(&r.to_string());
    }

    fn fmt_qc(&mut self, c: u64) {
        let r = rune_of(c);
        let mut out = String::from("'");
        escaped_rune(&mut out, r, '\'', self.f.plus);
        out.push('\'');
        self.pad(&out);
    }

    fn fmt_float_f(&mut self, v: f64, size: u32, verb: u8, prec: i64) {
        let prec = if self.f.prec_present { self.prec } else { prec };
        let s = match format_float_bits(v, verb, prec, size) {
            Ok(s) => s,
            // `format_float_bits` never fails for the verbs that reach here.
            Err(e) => {
                self.internal(e);
                return;
            }
        };
        let mut num: Vec<u8> = Vec::with_capacity(s.len() + 1);
        if s.starts_with('-') || s.starts_with('+') {
            num.extend_from_slice(s.as_bytes());
        } else {
            num.push(b'+');
            num.extend_from_slice(s.as_bytes());
        }
        if self.f.space && num[0] == b'+' && !self.f.plus {
            num[0] = b' ';
        }
        if num[1] == b'I' || num[1] == b'N' {
            let old_zero = self.f.zero;
            self.f.zero = false;
            if num[1] == b'N' && !self.f.space && !self.f.plus {
                num.remove(0);
            }
            let s = String::from_utf8(num).unwrap_or_default();
            self.pad(&s);
            self.f.zero = old_zero;
            return;
        }
        if self.f.sharp && verb != b'b' {
            let mut digits = 0i64;
            if matches!(verb, b'v' | b'g' | b'G' | b'x') {
                digits = prec;
                if digits == -1 {
                    digits = 6;
                }
            }
            let mut tail: Vec<u8> = Vec::new();
            let mut has_decimal_point = false;
            let mut saw_nonzero = false;
            let mut i = 1;
            while i < num.len() {
                match num[i] {
                    b'.' => has_decimal_point = true,
                    b'p' | b'P' => {
                        tail.extend_from_slice(&num[i..]);
                        num.truncate(i);
                        break;
                    }
                    b'e' | b'E' if verb != b'x' && verb != b'X' => {
                        tail.extend_from_slice(&num[i..]);
                        num.truncate(i);
                        break;
                    }
                    c => {
                        if c != b'0' {
                            saw_nonzero = true;
                        }
                        if saw_nonzero {
                            digits -= 1;
                        }
                    }
                }
                i += 1;
            }
            if !has_decimal_point {
                if num.len() == 2 && num[1] == b'0' {
                    digits -= 1;
                }
                num.push(b'.');
            }
            while digits > 0 {
                num.push(b'0');
                digits -= 1;
            }
            num.extend_from_slice(&tail);
        }
        let s = String::from_utf8(num).unwrap_or_default();
        if self.f.plus || !s.starts_with('+') {
            if self.f.zero && !self.f.minus && self.f.wid_present && self.wid > s.len() as i64 {
                self.buf.push_str(&s[..1]);
                self.write_padding(self.wid - s.len() as i64);
                self.buf.push_str(&s[1..]);
                return;
            }
            self.pad(&s);
            return;
        }
        self.pad(&s[1..]);
    }

    // ---- pp methods ----

    fn bad_verb(&mut self, arg: Arg<'_, '_>, verb: char) {
        self.erroring = true;
        self.buf.push_str("%!");
        self.buf.push(verb);
        self.buf.push('(');
        match arg {
            Some(v) => {
                self.buf.push_str(&v.ty.name.clone());
                self.buf.push('=');
                self.print_value(v, 'v', 0);
            }
            None => self.buf.push_str("<nil>"),
        }
        self.buf.push(')');
        self.erroring = false;
    }

    fn fmt_bool(&mut self, arg: &Val<'_>, v: bool, verb: char) {
        match verb {
            't' | 'v' => self.fmt_boolean(v),
            _ => self.bad_verb(Some(arg), verb),
        }
    }

    fn fmt0x64(&mut self, v: u64, leading0x: bool) {
        let sharp = self.f.sharp;
        self.f.sharp = leading0x;
        self.fmt_integer(v, 16, false, 'v', LDIGITS);
        self.f.sharp = sharp;
    }

    fn fmt_int(&mut self, arg: &Val<'_>, v: u64, is_signed: bool, verb: char) {
        match verb {
            'v' => {
                if self.f.sharp_v && !is_signed {
                    self.fmt0x64(v, true);
                } else {
                    self.fmt_integer(v, 10, is_signed, verb, LDIGITS);
                }
            }
            'd' => self.fmt_integer(v, 10, is_signed, verb, LDIGITS),
            'b' => self.fmt_integer(v, 2, is_signed, verb, LDIGITS),
            'o' | 'O' => self.fmt_integer(v, 8, is_signed, verb, LDIGITS),
            'x' => self.fmt_integer(v, 16, is_signed, verb, LDIGITS),
            'X' => self.fmt_integer(v, 16, is_signed, verb, UDIGITS),
            'c' => self.fmt_c(v),
            'q' => self.fmt_qc(v),
            'U' => self.fmt_unicode(v),
            _ => self.bad_verb(Some(arg), verb),
        }
    }

    fn fmt_flt(&mut self, arg: &Val<'_>, v: f64, size: u32, verb: char) {
        match verb {
            'v' => self.fmt_float_f(v, size, b'g', -1),
            'b' | 'g' | 'G' | 'x' | 'X' => self.fmt_float_f(v, size, verb as u8, -1),
            'f' | 'e' | 'E' => self.fmt_float_f(v, size, verb as u8, 6),
            'F' => self.fmt_float_f(v, size, b'f', 6),
            _ => self.bad_verb(Some(arg), verb),
        }
    }

    fn fmt_complex(&mut self, arg: &Val<'_>, re: f64, im: f64, size: u32, verb: char) {
        match verb {
            'v' | 'b' | 'g' | 'G' | 'x' | 'X' | 'f' | 'F' | 'e' | 'E' => {
                let old_plus = self.f.plus;
                self.buf.push('(');
                self.fmt_flt(arg, re, size / 2, verb);
                self.f.plus = true;
                self.fmt_flt(arg, im, size / 2, verb);
                self.buf.push_str("i)");
                self.f.plus = old_plus;
            }
            _ => self.bad_verb(Some(arg), verb),
        }
    }

    fn fmt_string(&mut self, arg: Arg<'_, '_>, v: &str, verb: char) {
        match verb {
            'v' => {
                if self.f.sharp_v {
                    self.fmt_q(v);
                } else {
                    self.fmt_s(v);
                }
            }
            's' => self.fmt_s(v),
            'x' => self.fmt_sbx(&crate::gobytes::to_bytes(v), LDIGITS),
            'X' => self.fmt_sbx(&crate::gobytes::to_bytes(v), UDIGITS),
            'q' => self.fmt_q(v),
            _ => self.bad_verb(arg, verb),
        }
    }

    fn fmt_pointer(&mut self, value: &Val<'_>, verb: char) {
        let nillable = matches!(
            value.kind(),
            Kind::Func | Kind::Map | Kind::Ptr | Kind::Slice
        );
        if !nillable {
            self.bad_verb(Some(value), verb);
            return;
        }
        // Go prints the value's address (heap data, or a func's code address), which differs
        // between runs and builds: a fixed, documented placeholder is printed instead
        // (class G of the decline inventory).
        let u: u64 = if value.is_nil() {
            0
        } else if value.kind() == Kind::Func {
            FUNC_ADDR_PLACEHOLDER
        } else {
            PTR_ADDR_PLACEHOLDER
        };
        match verb {
            'v' => {
                if self.f.sharp_v {
                    self.buf.push('(');
                    self.buf.push_str(&value.ty.name.clone());
                    self.buf.push_str(")(");
                    if u == 0 {
                        self.buf.push_str("nil");
                    } else {
                        self.fmt0x64(u, true);
                    }
                    self.buf.push(')');
                } else if u == 0 {
                    self.pad("<nil>");
                } else {
                    self.fmt0x64(u, !self.f.sharp);
                }
            }
            'p' => self.fmt0x64(u, !self.f.sharp),
            'b' | 'o' | 'd' | 'x' | 'X' => self.fmt_int(value, u, false, verb),
            _ => self.bad_verb(Some(value), verb),
        }
    }

    /// Go `handleMethods`: `error` and `fmt.Stringer`.
    fn handle_methods(&mut self, arg: &Val<'_>, verb: char) -> bool {
        if self.erroring {
            return false;
        }
        if verb == 'w' {
            self.bad_verb(Some(arg), verb);
            return true;
        }
        if self.f.sharp_v {
            return false;
        }
        if !matches!(verb, 'v' | 's' | 'x' | 'X' | 'q') {
            return false;
        }
        for name in ["Error", "String"] {
            let Some(m) = string_method(arg, name) else {
                continue;
            };
            if arg.kind() == Kind::Ptr && arg.is_nil() {
                self.buf.push_str("<nil>");
                return true;
            }
            match (m.imp)(arg, &[]) {
                Ok(Some(s)) => {
                    let s = s.str().to_string();
                    self.fmt_string(Some(arg), &s, verb);
                }
                // A caller's `String`/`Error` implementation returned no value (Go's methods
                // always return a string): a caller bug.
                Ok(None) => self.internal(format!("{name} method returned an invalid value")),
                // Go `catchPanic`: `%!v(PANIC=String method: msg)`.
                Err(CallErr::Go(e)) => {
                    self.buf.push_str("%!");
                    self.buf.push(verb);
                    self.buf.push_str("(PANIC=");
                    self.buf.push_str(name);
                    self.buf.push_str(" method: ");
                    self.buf.push_str(&e);
                    self.buf.push(')');
                }
                Err(CallErr::Unsupported(u)) => self.unsupported(u),
            }
            return true;
        }
        false
    }

    pub(crate) fn print_arg(&mut self, arg: Arg<'_, '_>, verb: char) {
        let Some(v) = arg else {
            match verb {
                'T' | 'v' => self.pad("<nil>"),
                _ => self.bad_verb(None, verb),
            }
            return;
        };
        match verb {
            'T' => {
                let n = v.ty.name.clone();
                self.fmt_s(&n);
                return;
            }
            'p' => {
                self.fmt_pointer(v, 'p');
                return;
            }
            _ => {}
        }
        if is_basic_unnamed(v) {
            self.print_value(v, verb, 0);
            return;
        }
        // printArg's `case []byte` (the unnamed type only).
        if v.kind() == Kind::Slice
            && !v.ty.named
            && v.ty
                .elem
                .as_ref()
                .is_some_and(|e| e.kind == Kind::Uint8 && !e.named)
        {
            self.fmt_bytes(v, verb, "[]byte");
            return;
        }
        if !self.handle_methods(v, verb) {
            self.print_value(v, verb, 0);
        }
    }

    fn print_value(&mut self, value: &Val<'_>, verb: char, depth: usize) {
        if self.unsupported.is_some() {
            return;
        }
        if depth > 0 && self.handle_methods(value, verb) {
            return;
        }
        match &value.data {
            Data::Bool(b) => self.fmt_bool(value, *b, verb),
            Data::Int(i) => self.fmt_int(value, *i as u64, true, verb),
            Data::Uint(u) => self.fmt_int(value, *u, false, verb),
            Data::Float(f) => {
                let size = if value.kind() == Kind::Float32 {
                    32
                } else {
                    64
                };
                self.fmt_flt(value, *f, size, verb);
            }
            Data::Complex(re, im) => {
                let size = if value.kind() == Kind::Complex64 {
                    64
                } else {
                    128
                };
                self.fmt_complex(value, *re, *im, size, verb);
            }
            Data::Str(s) => {
                let s = s.clone();
                self.fmt_string(Some(value), &s, verb);
            }
            Data::Map(m) => {
                if self.f.sharp_v {
                    self.buf.push_str(&value.ty.name.clone());
                    if m.is_none() {
                        self.buf.push_str("(nil)");
                        return;
                    }
                    self.buf.push('{');
                } else {
                    self.buf.push_str("map[");
                }
                let sorted = sort_map(&value.map_entries());
                for (i, (k, v)) in sorted.iter().enumerate() {
                    if i > 0 {
                        if self.f.sharp_v {
                            self.buf.push_str(", ");
                        } else {
                            self.buf.push(' ');
                        }
                    }
                    self.print_value(k, verb, depth + 1);
                    self.buf.push(':');
                    self.print_value(v, verb, depth + 1);
                }
                self.buf.push(if self.f.sharp_v { '}' } else { ']' });
            }
            Data::Struct(_) => {
                if self.f.sharp_v {
                    self.buf.push_str(&value.ty.name.clone());
                }
                self.buf.push('{');
                let names: Vec<String> = value.ty.fields.iter().map(|f| f.name.clone()).collect();
                for (i, name) in names.iter().enumerate() {
                    if i > 0 {
                        if self.f.sharp_v {
                            self.buf.push_str(", ");
                        } else {
                            self.buf.push(' ');
                        }
                    }
                    if (self.f.plus_v || self.f.sharp_v) && !name.is_empty() {
                        self.buf.push_str(name);
                        self.buf.push(':');
                    }
                    let mut fv = match value.try_field(i) {
                        Ok(v) => v,
                        Err(u) => {
                            self.unsupported(u);
                            return;
                        }
                    };
                    if fv.kind() == Kind::Interface
                        && !fv.is_nil()
                        && let Some(e) = fv.elem()
                    {
                        fv = e;
                    }
                    if !value.ty.fields[i].exported {
                        // Unexported fields are printed without their methods.
                        let saved = self.erroring;
                        self.erroring = true;
                        self.print_value(&fv, verb, depth + 1);
                        self.erroring = saved;
                    } else {
                        self.print_value(&fv, verb, depth + 1);
                    }
                }
                self.buf.push('}');
            }
            Data::Iface(inner) => match inner {
                None => {
                    if self.f.sharp_v {
                        self.buf.push_str(&value.ty.name.clone());
                        self.buf.push_str("(nil)");
                    } else {
                        self.buf.push_str("<nil>");
                    }
                }
                Some(v) => {
                    let v = (**v).clone();
                    self.print_value(&v, verb, depth + 1);
                }
            },
            Data::Slice(_) => {
                if matches!(verb, 's' | 'q' | 'x' | 'X')
                    && value
                        .ty
                        .elem
                        .as_ref()
                        .is_some_and(|e| e.kind == Kind::Uint8)
                {
                    let name = value.ty.name.clone();
                    self.fmt_bytes(value, verb, &name);
                    return;
                }
                if self.f.sharp_v {
                    self.buf.push_str(&value.ty.name.clone());
                    if value.is_nil() {
                        self.buf.push_str("(nil)");
                        return;
                    }
                    self.buf.push('{');
                    for i in 0..value.len() {
                        if i > 0 {
                            self.buf.push_str(", ");
                        }
                        self.print_value(&value.index(i), verb, depth + 1);
                    }
                    self.buf.push('}');
                } else {
                    self.buf.push('[');
                    for i in 0..value.len() {
                        if i > 0 {
                            self.buf.push(' ');
                        }
                        self.print_value(&value.index(i), verb, depth + 1);
                    }
                    self.buf.push(']');
                }
            }
            Data::Ptr(p) => {
                if depth == 0
                    && p.is_some()
                    && let Some(a) = value.elem()
                    && matches!(a.kind(), Kind::Slice | Kind::Struct | Kind::Map)
                {
                    self.buf.push('&');
                    self.print_value(&a, verb, depth + 1);
                    return;
                }
                self.fmt_pointer(value, verb);
            }
            Data::Func(_) => self.fmt_pointer(value, verb),
        }
    }

    /// Go `doPrintf`.
    pub(crate) fn do_printf(&mut self, format: &str, a: &[Option<Val<'_>>]) {
        let fb = format.as_bytes();
        let end = fb.len();
        let mut arg_num = 0usize;
        let mut after_index;
        self.reordered = false;
        let mut i = 0usize;
        'format_loop: while i < end {
            self.good_arg_num = true;
            let lasti = i;
            while i < end && fb[i] != b'%' {
                i += 1;
            }
            if i > lasti {
                self.buf.push_str(&format[lasti..i]);
            }
            if i >= end {
                break;
            }
            i += 1;
            self.clearflags();
            'simple: while i < end {
                let c = fb[i];
                match c {
                    b'#' => self.f.sharp = true,
                    b'0' => self.f.zero = true,
                    b'+' => self.f.plus = true,
                    b'-' => self.f.minus = true,
                    b' ' => self.f.space = true,
                    _ => {
                        if c.is_ascii_lowercase() && arg_num < a.len() {
                            if c == b'v' || c == b'w' {
                                self.f.sharp_v = self.f.sharp;
                                self.f.sharp = false;
                                self.f.plus_v = self.f.plus;
                                self.f.plus = false;
                            }
                            let arg = a[arg_num].clone();
                            self.print_arg(arg.as_ref(), c as char);
                            arg_num += 1;
                            i += 1;
                            continue 'format_loop;
                        }
                        break 'simple;
                    }
                }
                i += 1;
            }
            let (an, ni, ai) = self.arg_number(arg_num, format, i, a.len());
            arg_num = an;
            i = ni;
            after_index = ai;
            if i < end && fb[i] == b'*' {
                i += 1;
                let (w, ok, an) = int_from_arg(a, arg_num);
                self.wid = w;
                self.f.wid_present = ok;
                arg_num = an;
                if !self.f.wid_present {
                    self.buf.push_str("%!(BADWIDTH)");
                }
                if self.wid < 0 {
                    self.wid = -self.wid;
                    self.f.minus = true;
                    self.f.zero = false;
                }
                after_index = false;
            } else {
                let (w, ok, ni) = parsenum(format, i, end);
                self.wid = w;
                self.f.wid_present = ok;
                i = ni;
                if after_index && self.f.wid_present {
                    self.good_arg_num = false;
                }
            }
            if i + 1 < end && fb[i] == b'.' {
                i += 1;
                if after_index {
                    self.good_arg_num = false;
                }
                let (an, ni, ai) = self.arg_number(arg_num, format, i, a.len());
                arg_num = an;
                i = ni;
                after_index = ai;
                if i < end && fb[i] == b'*' {
                    i += 1;
                    let (p, ok, an) = int_from_arg(a, arg_num);
                    self.prec = p;
                    self.f.prec_present = ok;
                    arg_num = an;
                    if self.prec < 0 {
                        self.prec = 0;
                        self.f.prec_present = false;
                    }
                    if !self.f.prec_present {
                        self.buf.push_str("%!(BADPREC)");
                    }
                    after_index = false;
                } else {
                    let (p, ok, ni) = parsenum(format, i, end);
                    self.prec = p;
                    self.f.prec_present = ok;
                    i = ni;
                    if !self.f.prec_present {
                        self.prec = 0;
                        self.f.prec_present = true;
                    }
                }
            }
            if !after_index {
                let (an, ni, _) = self.arg_number(arg_num, format, i, a.len());
                arg_num = an;
                i = ni;
            }
            if i >= end {
                self.buf.push_str("%!(NOVERB)");
                break;
            }
            let verb = format[i..].chars().next().unwrap_or('\u{FFFD}');
            i += verb.len_utf8();
            if verb == '%' {
                self.buf.push('%');
            } else if !self.good_arg_num {
                self.buf.push_str("%!");
                self.buf.push(verb);
                self.buf.push_str("(BADINDEX)");
            } else if arg_num >= a.len() {
                self.buf.push_str("%!");
                self.buf.push(verb);
                self.buf.push_str("(MISSING)");
            } else {
                if verb == 'w' || verb == 'v' {
                    self.f.sharp_v = self.f.sharp;
                    self.f.sharp = false;
                    self.f.plus_v = self.f.plus;
                    self.f.plus = false;
                }
                let arg = a[arg_num].clone();
                self.print_arg(arg.as_ref(), verb);
                arg_num += 1;
            }
        }
        if !self.reordered && arg_num < a.len() {
            self.clearflags();
            self.buf.push_str("%!(EXTRA ");
            for (i, arg) in a[arg_num..].iter().enumerate() {
                if i > 0 {
                    self.buf.push_str(", ");
                }
                match arg {
                    None => self.buf.push_str("<nil>"),
                    Some(v) => {
                        self.buf.push_str(&v.ty.name.clone());
                        self.buf.push('=');
                        self.print_arg(Some(v), 'v');
                    }
                }
            }
            self.buf.push(')');
        }
    }

    fn arg_number(
        &mut self,
        arg_num: usize,
        format: &str,
        i: usize,
        num_args: usize,
    ) -> (usize, usize, bool) {
        let fb = format.as_bytes();
        if fb.len() <= i || fb[i] != b'[' {
            return (arg_num, i, false);
        }
        self.reordered = true;
        let (index, wid, ok) = parse_arg_number(&format[i..]);
        if ok && 0 <= index && (index as usize) < num_args {
            return (index as usize, i + wid, true);
        }
        self.good_arg_num = false;
        (arg_num, i + wid, ok)
    }

    /// Go `doPrint`.
    pub(crate) fn do_print(&mut self, a: &[Option<Val<'_>>]) {
        let mut prev_string = false;
        for (n, arg) in a.iter().enumerate() {
            let is_string = arg.as_ref().is_some_and(|v| v.kind() == Kind::String);
            if n > 0 && !is_string && !prev_string {
                self.buf.push(' ');
            }
            self.print_arg(arg.as_ref(), 'v');
            prev_string = is_string;
        }
    }

    /// Go `doPrintln`.
    pub(crate) fn do_println(&mut self, a: &[Option<Val<'_>>]) {
        for (n, arg) in a.iter().enumerate() {
            if n > 0 {
                self.buf.push(' ');
            }
            self.print_arg(arg.as_ref(), 'v');
        }
        self.buf.push('\n');
    }
}

/// The basic types `printArg` switches on directly (no method lookup).
fn is_basic_unnamed(v: &Val<'_>) -> bool {
    if v.ty.named {
        return false;
    }
    matches!(
        v.ty.name.as_str(),
        "bool"
            | "float32"
            | "float64"
            | "complex64"
            | "complex128"
            | "int"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "uint"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "uintptr"
            | "string"
    )
}

/// A `String() string` / `Error() string` method in the method set of `arg`'s type
/// (as stored in an interface: `T`'s value methods, or all methods through `*T`).
fn string_method<'t>(arg: &'t Val<'_>, name: &str) -> Option<&'t crate::value::MethodInfo> {
    let m = if arg.kind() == Kind::Ptr {
        arg.ty
            .method(name, true)
            .or_else(|| arg.ty.elem.as_ref().and_then(|e| e.method(name, true)))
    } else {
        arg.ty.method(name, false)
    };
    m.filter(|m| m.sig.ins.is_empty() && m.sig.outs.len() == 1 && m.sig.outs[0] == "string")
}

fn too_large(x: i64) -> bool {
    !(-1_000_000..=1_000_000).contains(&x)
}

fn parsenum(s: &str, start: usize, end: usize) -> (i64, bool, usize) {
    let b = s.as_bytes();
    if start >= end {
        return (0, false, end);
    }
    let mut num = 0i64;
    let mut isnum = false;
    let mut newi = start;
    while newi < end && b[newi].is_ascii_digit() {
        if too_large(num) {
            return (0, false, end);
        }
        num = num * 10 + i64::from(b[newi] - b'0');
        isnum = true;
        newi += 1;
    }
    (num, isnum, newi)
}

fn parse_arg_number(format: &str) -> (i64, usize, bool) {
    let b = format.as_bytes();
    if b.len() < 3 {
        return (0, 1, false);
    }
    for (i, &c) in b.iter().enumerate().skip(1) {
        if c == b']' {
            let (width, ok, newi) = parsenum(format, 1, i);
            if !ok || newi != i {
                return (0, i + 1, false);
            }
            return (width - 1, i + 1, true);
        }
    }
    (0, 1, false)
}

fn int_from_arg(a: &[Option<Val<'_>>], arg_num: usize) -> (i64, bool, usize) {
    let mut new_arg_num = arg_num;
    let mut num = 0i64;
    let mut is_int = false;
    if arg_num < a.len() {
        if let Some(v) = &a[arg_num] {
            match &v.data {
                Data::Int(n) if v.kind().is_int() => {
                    num = *n;
                    is_int = true;
                }
                Data::Uint(n) if v.kind().is_uint() && (*n as i64) >= 0 => {
                    num = *n as i64;
                    is_int = true;
                }
                _ => {}
            }
        }
        new_arg_num = arg_num + 1;
        if too_large(num) {
            num = 0;
            is_int = false;
        }
    }
    (num, is_int, new_arg_num)
}

/// Go `internal/fmtsort.compare`. Go orders pointers by address and interface values of
/// different dynamic types by the address of their type descriptors (both vary between
/// builds and runs); this port keeps such keys in the map's own order (pointers) or orders
/// them by type name (interfaces), deterministically.
fn fmtsort_compare(a: &Val<'_>, b: &Val<'_>) -> std::cmp::Ordering {
    use std::cmp::Ordering::{Equal, Greater, Less};
    let fcmp = |x: f64, y: f64| match (x.is_nan(), y.is_nan()) {
        // cmp.Compare: NaN sorts before everything, -0 == +0.
        (true, true) => Equal,
        (true, false) => Less,
        (false, true) => Greater,
        _ => x.partial_cmp(&y).unwrap_or(Equal),
    };
    match (&a.data, &b.data) {
        (Data::Bool(x), Data::Bool(y)) => x.cmp(y),
        (Data::Int(x), Data::Int(y)) => x.cmp(y),
        (Data::Uint(x), Data::Uint(y)) => x.cmp(y),
        (Data::Float(x), Data::Float(y)) => fcmp(*x, *y),
        (Data::Complex(r1, i1), Data::Complex(r2, i2)) => {
            fcmp(*r1, *r2).then_with(|| fcmp(*i1, *i2))
        }
        (Data::Str(x), Data::Str(y)) => crate::gobytes::go_cmp(x, y),
        (Data::Ptr(x), Data::Ptr(y)) => match (x, y) {
            (None, None) => Equal,
            (None, Some(_)) => Less,
            (Some(_), None) => Greater,
            (Some(_), Some(_)) => Equal,
        },
        (Data::Struct(_), Data::Struct(_)) => {
            for i in 0..a.ty.fields.len().min(b.ty.fields.len()) {
                let c = fmtsort_compare(&a.field(i), &b.field(i));
                if c != Equal {
                    return c;
                }
            }
            Equal
        }
        (Data::Iface(x), Data::Iface(y)) => match (x, y) {
            (None, None) => Equal,
            (None, Some(_)) => Less,
            (Some(_), None) => Greater,
            (Some(x), Some(y)) => {
                if !same_type(&x.ty, &y.ty) {
                    return x.ty.name.cmp(&y.ty.name);
                }
                fmtsort_compare(x, y)
            }
        },
        _ => Equal,
    }
}

/// Go `internal/fmtsort.Sort` (a stable sort of the entries by key).
pub(crate) fn sort_map<'a>(entries: &[(Val<'a>, Val<'a>)]) -> Vec<(Val<'a>, Val<'a>)> {
    let mut v = entries.to_vec();
    v.sort_by(|(a, _), (b, _)| fmtsort_compare(a, b));
    v
}

/// Go `fmt.Sprint(a...)`.
pub fn sprint(a: &[Option<Val<'_>>]) -> Result<String, CallErr> {
    let mut p = Printer::new();
    p.do_print(a);
    p.finish()
}

/// Go `fmt.Sprintln(a...)`.
pub fn sprintln(a: &[Option<Val<'_>>]) -> Result<String, CallErr> {
    let mut p = Printer::new();
    p.do_println(a);
    p.finish()
}

/// Go `fmt.Sprintf(format, a...)`.
pub fn sprintf(format: &str, a: &[Option<Val<'_>>]) -> Result<String, CallErr> {
    let mut p = Printer::new();
    p.do_printf(format, a);
    p.finish()
}

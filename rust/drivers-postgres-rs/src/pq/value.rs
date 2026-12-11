//! lib/pq `decode` (`textDecode` and `binaryDecode` in `encode.go`, `internal/pqtime`) into
//! Go `driver.Value`s, and database/sql's `convertAssign` of those values into the
//! destinations tbls scans (`string`, `sql.NullString`, `uint64`, `bool`), with Go's texts.

use std::sync::Arc;

use tbls_expr::gotime::{self, Location, Time};

use crate::pq::{go_text, go_value, quote};

/// A Go `driver.Value` as lib/pq returns it from `rows.Next`.
#[derive(Debug, Clone)]
pub enum Value {
    /// `nil` (SQL NULL).
    Nil,
    /// `[]byte` (every type lib/pq does not decode, `bytea`, an infinite timestamp).
    Bytes(Vec<u8>),
    /// `string` (`char`, `bpchar`, `varchar`, `text`): Go's bytes.
    Str(Vec<u8>),
    /// `int64` (`int2`, `int4`, `int8`).
    Int(i64),
    /// `float64` (`float4`, `float8`).
    Float(f64),
    /// `bool`.
    Bool(bool),
    /// `time.Time` (`timestamp[tz]`, `date`, `time[tz]`).
    Time(Box<Time>),
}

impl PartialEq for Value {
    fn eq(&self, o: &Value) -> bool {
        match (self, o) {
            (Value::Nil, Value::Nil) => true,
            (Value::Bytes(a), Value::Bytes(b)) | (Value::Str(a), Value::Str(b)) => a == b,
            (Value::Int(a), Value::Int(b)) => a == b,
            (Value::Float(a), Value::Float(b)) => a.to_bits() == b.to_bits(),
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Time(a), Value::Time(b)) => a.deep_eq(b),
            _ => false,
        }
    }
}

impl Value {
    /// Go `%T`.
    pub fn go_type(&self) -> &'static str {
        match self {
            Value::Nil => "<nil>",
            Value::Bytes(_) => "[]uint8",
            Value::Str(_) => "string",
            Value::Int(_) => "int64",
            Value::Float(_) => "float64",
            Value::Bool(_) => "bool",
            Value::Time(_) => "time.Time",
        }
    }

    /// database/sql `asString` (`fmt.Sprintf("%v", v)` for the other types).
    pub fn as_string(&self) -> Vec<u8> {
        match self {
            Value::Nil => b"<nil>".to_vec(),
            Value::Bytes(b) | Value::Str(b) => b.clone(),
            Value::Int(i) => i.to_string().into_bytes(),
            Value::Float(f) => format_float(*f).into_bytes(),
            Value::Bool(b) => b.to_string().into_bytes(),
            Value::Time(t) => t.string().into_bytes(),
        }
    }

    /// Go `%v` (fmt) of the value: `[]byte` prints its numbers.
    pub fn sprint_v(&self) -> Vec<u8> {
        match self {
            Value::Bytes(b) => {
                let parts: Vec<String> = b.iter().map(u8::to_string).collect();
                format!("[{}]", parts.join(" ")).into_bytes()
            }
            v => v.as_string(),
        }
    }
}

/// What a `ParameterStatus` `TimeZone` gives lib/pq (`parameterStatus.currentLocation`).
#[derive(Debug, Clone, Default)]
pub struct Session {
    pub current_location: Option<Arc<Location>>,
}

impl Session {
    /// lib/pq `processParameterStatus` for `TimeZone`.
    pub fn set_time_zone(&mut self, tz: &[u8]) {
        self.current_location = match tz {
            b"UTC" | b"Etc/UTC" | b"Etc/Universal" | b"Etc/Zulu" | b"Etc/UCT" => {
                Some(gotime::utc_loc())
            }
            _ => gotime::load_location_named(tz).ok(),
        };
    }
}

/// lib/pq `decode(ps, s, typ, format)`.
pub fn decode(ps: &Session, s: &[u8], typ: u32, binary: bool) -> Result<Value, String> {
    if binary {
        binary_decode(s, typ)
    } else {
        text_decode(ps, s, typ)
    }
}

/// `binary.BigEndian.Uint64/32/16` reads `b[7]`/`b[3]`/`b[1]` first: Go's index panic.
fn need(s: &[u8], n: usize) -> Result<(), String> {
    if s.len() < n {
        return Err(format!(
            "runtime error: index out of range [{}] with length {}",
            n - 1,
            s.len()
        ));
    }
    Ok(())
}

/// A panic inside a decoder (Go's runtime error), as opposed to a returned error.
pub const PANIC: &str = "\u{0}panic:";

fn binary_decode(s: &[u8], typ: u32) -> Result<Value, String> {
    let panic = |e: String| format!("{PANIC}{e}");
    match typ {
        17 => Ok(Value::Bytes(s.to_vec())),
        20 => {
            need(s, 8).map_err(panic)?;
            let mut a = [0u8; 8];
            a.copy_from_slice(&s[..8]);
            Ok(Value::Int(i64::from_be_bytes(a)))
        }
        23 => {
            need(s, 4).map_err(panic)?;
            Ok(Value::Int(i64::from(i32::from_be_bytes([
                s[0], s[1], s[2], s[3],
            ]))))
        }
        21 => {
            need(s, 2).map_err(panic)?;
            Ok(Value::Int(i64::from(i16::from_be_bytes([s[0], s[1]]))))
        }
        2950 => {
            if s.len() != 16 {
                return Err(format!(
                    "pq: unable to decode uuid; bad length: {}",
                    s.len()
                ));
            }
            let h = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
            Ok(Value::Bytes(
                format!(
                    "{}-{}-{}-{}-{}",
                    h(&s[0..4]),
                    h(&s[4..6]),
                    h(&s[6..8]),
                    h(&s[8..10]),
                    h(&s[10..16])
                )
                .into_bytes(),
            ))
        }
        t => Err(format!(
            "pq: don't know how to decode binary parameter of type {t}"
        )),
    }
}

fn text_decode(ps: &Session, s: &[u8], typ: u32) -> Result<Value, String> {
    match typ {
        18 | 1042 | 1043 | 25 => Ok(Value::Str(s.to_vec())),
        17 => parse_bytea(s)
            .map(Value::Bytes)
            .map_err(|e| format!("pq: {e}")),
        1184 => parse_ts(ps.current_location.as_ref(), s),
        1114 | 1082 => parse_ts(None, s),
        1083 | 1266 => parse_time(typ, s)
            .map(|t| Value::Time(Box::new(t)))
            .map_err(|e| format!("pq: {e}")),
        16 => match s.first() {
            Some(&c) => Ok(Value::Bool(c == b't')),
            None => Err(format!(
                "{PANIC}runtime error: index out of range [0] with length 0"
            )),
        },
        20 | 23 | 21 => parse_int(s).map(Value::Int).map_err(|e| format!("pq: {e}")),
        700 | 701 => parse_float(s)
            .map(Value::Float)
            .map_err(|e| format!("pq: {e}")),
        _ => Ok(Value::Bytes(s.to_vec())),
    }
}

/// Go `strconv.Quote` of bytes.
fn q(b: &[u8]) -> String {
    quote(&go_text(b)).unwrap_or_default()
}

/// Go `strconv.ParseInt(s, 10, 64)` with its error text.
pub(crate) fn parse_int_text(s: &[u8]) -> Result<i64, String> {
    parse_int(s)
}

fn parse_int(s: &[u8]) -> Result<i64, String> {
    let syntax = || format!("strconv.ParseInt: parsing {}: invalid syntax", q(s));
    let range = || format!("strconv.ParseInt: parsing {}: value out of range", q(s));
    let (neg, digits) = match s.first() {
        Some(b'+') => (false, &s[1..]),
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() {
        return Err(syntax());
    }
    let mut n: u64 = 0;
    for &c in digits {
        if !c.is_ascii_digit() {
            return Err(syntax());
        }
        if n > u64::MAX / 10 {
            return Err(range());
        }
        n *= 10;
        let n1 = n.wrapping_add(u64::from(c - b'0'));
        if n1 < n {
            return Err(range());
        }
        n = n1;
    }
    let cutoff = 1u64 << 63;
    if (!neg && n >= cutoff) || (neg && n > cutoff) {
        return Err(range());
    }
    Ok(if neg {
        (n as i64).wrapping_neg()
    } else {
        n as i64
    })
}

/// Go `strconv.ParseFloat(s, 64)` for the texts a server sends (decimal, `Infinity`,
/// `NaN`), with its error text.
fn parse_float(s: &[u8]) -> Result<f64, String> {
    let syntax = || format!("strconv.ParseFloat: parsing {}: invalid syntax", q(s));
    let range = || format!("strconv.ParseFloat: parsing {}: value out of range", q(s));
    let Ok(t) = std::str::from_utf8(s) else {
        return Err(syntax());
    };
    // Go's `special`: an optional sign, then "inf"/"infinity" (any case); "nan" unsigned.
    let (sign, rest) = match t.as_bytes().first() {
        Some(b'+') => (1.0, &t[1..]),
        Some(b'-') => (-1.0, &t[1..]),
        _ => (1.0, t),
    };
    if rest.eq_ignore_ascii_case("inf") || rest.eq_ignore_ascii_case("infinity") {
        return Ok(sign * f64::INFINITY);
    }
    if rest.eq_ignore_ascii_case("nan") {
        return if rest.len() == t.len() {
            Ok(f64::NAN)
        } else {
            Err(syntax())
        };
    }
    // Decimal: digits with at most one point, an optional exponent; `_` only between
    // digits of a base-prefixed number, which a decimal is not.
    let b = rest.as_bytes();
    let mut i = 0;
    let mut digits = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
        digits += 1;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            digits += 1;
        }
    }
    if digits == 0 {
        return Err(syntax());
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return Err(syntax());
        }
    }
    if i != b.len() {
        return Err(syntax());
    }
    match t.parse::<f64>() {
        Ok(f) if f.is_infinite() => Err(range()),
        Ok(f) => Ok(f),
        Err(_) => Err(syntax()),
    }
}

/// Go `strconv.FormatFloat(f, 'g', -1, 64)`.
pub fn format_float(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf" } else { "-Inf" }.into();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0" } else { "0" }.into();
    }
    // Rust's `{:e}` gives the shortest round-trip digits: "-1.2345e3".
    let e = format!("{:e}", f.abs());
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let exp: i64 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    let nd = digits.len() as i64;
    let mut out = String::new();
    if f < 0.0 {
        out.push('-');
    }
    // strconv's %g with the shortest digits: %e when the exponent is < -4 or >= 6.
    if !(-4..6).contains(&exp) {
        push_e(&mut out, &digits, exp);
        return out;
    }
    let dp = exp + 1;
    // %f
    if dp <= 0 {
        out.push_str("0.");
        for _ in 0..(-dp) {
            out.push('0');
        }
        out.push_str(&digits);
    } else if nd <= dp {
        out.push_str(&digits);
        for _ in 0..(dp - nd) {
            out.push('0');
        }
    } else {
        let (a, b) = digits.split_at(dp as usize);
        out.push_str(a);
        out.push('.');
        out.push_str(b);
    }
    out
}

fn push_e(out: &mut String, digits: &str, exp: i64) {
    let (first, rest) = digits.split_at(1);
    out.push_str(first);
    if !rest.is_empty() {
        out.push('.');
        out.push_str(rest);
    }
    out.push('e');
    out.push(if exp < 0 { '-' } else { '+' });
    let a = exp.unsigned_abs();
    if a < 10 {
        out.push('0');
    }
    out.push_str(&a.to_string());
}

/// lib/pq `parseBytea` (hex and escape formats); the error without lib/pq's `pq: `.
pub fn parse_bytea(s: &[u8]) -> Result<Vec<u8>, String> {
    if let Some(hex) = s.strip_prefix(b"\\x") {
        return hex_decode(hex);
    }
    let mut out = Vec::new();
    let mut s = s;
    while !s.is_empty() {
        if s[0] == b'\\' {
            if s.len() >= 2 && s[1] == b'\\' {
                out.push(b'\\');
                s = &s[2..];
                continue;
            }
            if s.len() < 4 {
                let parts: Vec<String> = s.iter().map(u8::to_string).collect();
                return Err(format!("invalid bytea sequence [{}]", parts.join(" ")));
            }
            let r = parse_octal_byte(&s[1..4])
                .map_err(|e| format!("could not parse bytea value: {e}"))?;
            out.push(r);
            s = &s[4..];
        } else {
            match s.iter().position(|&b| b == b'\\') {
                None => {
                    out.extend_from_slice(s);
                    break;
                }
                Some(i) => {
                    out.extend_from_slice(&s[..i]);
                    s = &s[i..];
                }
            }
        }
    }
    Ok(out)
}

/// Go `strconv.ParseUint(s, 8, 8)`.
fn parse_octal_byte(s: &[u8]) -> Result<u8, String> {
    let mut n: u64 = 0;
    for &c in s {
        let d = match c {
            b'0'..=b'9' => u64::from(c - b'0'),
            b'a'..=b'z' => u64::from(c - b'a') + 10,
            b'A'..=b'Z' => u64::from(c - b'A') + 10,
            _ => 255,
        };
        if d >= 8 {
            return Err(format!(
                "strconv.ParseUint: parsing {}: invalid syntax",
                q(s)
            ));
        }
        n = n * 8 + d;
        if n > 255 {
            return Err(format!(
                "strconv.ParseUint: parsing {}: value out of range",
                q(s)
            ));
        }
    }
    Ok(n as u8)
}

/// Go `encoding/hex.Decode` with its errors.
fn hex_decode(src: &[u8]) -> Result<Vec<u8>, String> {
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let invalid = |c: u8| {
        // `%#U` of the rune: U+0067 'g' (the quoted character only when printable).
        let r = char::from(c);
        let printable = (0x20..0x7f).contains(&c) || (c >= 0xa1 && c != 0xad);
        if printable {
            format!("encoding/hex: invalid byte: U+{:04X} '{r}'", u32::from(c))
        } else {
            format!("encoding/hex: invalid byte: U+{:04X}", u32::from(c))
        }
    };
    let mut out = Vec::with_capacity(src.len() / 2);
    let mut j = 1;
    while j < src.len() {
        let (p, q) = (src[j - 1], src[j]);
        let a = val(p).ok_or_else(|| invalid(p))?;
        let b = val(q).ok_or_else(|| invalid(q))?;
        out.push((a << 4) | b);
        j += 2;
    }
    if src.len() % 2 == 1 {
        let c = src[j - 1];
        if val(c).is_none() {
            return Err(invalid(c));
        }
        return Err("encoding/hex: odd length hex string".into());
    }
    Ok(out)
}

/// lib/pq `parseTS` (`pqtime.Parse`): `-infinity` / `infinity` stay bytes.
fn parse_ts(current: Option<&Arc<Location>>, s: &[u8]) -> Result<Value, String> {
    if s == b"-infinity" || s == b"infinity" {
        return Ok(Value::Bytes(s.to_vec()));
    }
    let str_ = s;
    let mut err: Option<String> = None;
    let invalid = "invalid timestamp".to_string();
    let index = |c: u8| str_.iter().position(|&b| b == c).map_or(-1, |i| i as i64);
    // p.mustAtoi(str, begin, end)
    let must_atoi = |err: &mut Option<String>, begin: i64, end: i64| -> i64 {
        if err.is_some() {
            return 0;
        }
        if begin < 0 || end < 0 || begin > end || end > str_.len() as i64 {
            *err = Some(invalid.clone());
            return 0;
        }
        match atoi(&str_[begin as usize..end as usize]) {
            Some(n) => n,
            None => {
                *err = Some(format!("expected number; got '{}'", go_text(str_)));
                0
            }
        }
    };
    let expect = |err: &mut Option<String>, c: u8, pos: i64| {
        if err.is_some() {
            return;
        }
        if pos < 0 || pos + 1 > str_.len() as i64 {
            *err = Some(invalid.clone());
            return;
        }
        let got = str_[pos as usize];
        if got != c {
            *err = Some(format!("expected '{c}' at position {pos}; got '{got}'"));
        }
    };
    // strings.IndexRune(str, '-')
    let mon_sep = index(b'-');
    let year = must_atoi(&mut err, 0, mon_sep);
    let day_sep = mon_sep + 3;
    let month = must_atoi(&mut err, mon_sep + 1, day_sep);
    expect(&mut err, b'-', day_sep);
    let time_sep = day_sep + 3;
    let day = must_atoi(&mut err, day_sep + 1, time_sep);
    let mut min_len = mon_sep + 5 + 1;
    let is_bc = str_.ends_with(b" BC");
    if is_bc {
        min_len += 3;
    }
    let (mut hour, mut minute, mut second) = (0, 0, 0);
    if str_.len() as i64 > min_len {
        expect(&mut err, b' ', time_sep);
        let min_sep = time_sep + 3;
        expect(&mut err, b':', min_sep);
        hour = must_atoi(&mut err, time_sep + 1, min_sep);
        let sec_sep = min_sep + 3;
        expect(&mut err, b':', sec_sep);
        minute = must_atoi(&mut err, min_sep + 1, sec_sep);
        let sec_end = sec_sep + 3;
        second = must_atoi(&mut err, sec_sep + 1, sec_end);
    }
    let mut rem = mon_sep + 14 + 1;
    let len = str_.len() as i64;
    let at = |i: i64| -> Option<u8> {
        if i >= 0 && i < len {
            Some(str_[i as usize])
        } else {
            None
        }
    };
    let mut nano = 0i64;
    let mut tz_off = 0i64;
    if rem < len && at(rem) == Some(b'.') {
        let frac_start = rem + 1;
        let frac_off = match str_
            .get(frac_start.max(0) as usize..)
            .and_then(|r| r.iter().position(|b| b"-+Z ".contains(b)))
        {
            Some(o) => o as i64,
            None => len - frac_start,
        };
        let frac = must_atoi(&mut err, frac_start, frac_start + frac_off);
        // fracSec * (1000000000 / int(math.Pow(10, fracOff)))
        let p = 10f64.powi(frac_off as i32);
        let div = if p >= 1e18 {
            0
        } else {
            (1_000_000_000f64 / p) as i64
        };
        nano = frac.wrapping_mul(div);
        rem += frac_off + 1;
    }
    let tz_start = rem;
    if tz_start < len && matches!(at(tz_start), Some(b'-' | b'+')) {
        let sign = if at(tz_start) == Some(b'-') { -1 } else { 1 };
        let tz_hours = must_atoi(&mut err, tz_start + 1, tz_start + 3);
        rem += 3;
        let (mut tz_min, mut tz_sec) = (0, 0);
        if rem < len && at(rem) == Some(b':') {
            tz_min = must_atoi(&mut err, rem + 1, rem + 3);
            rem += 3;
        }
        if rem < len && at(rem) == Some(b':') {
            tz_sec = must_atoi(&mut err, rem + 1, rem + 3);
            rem += 3;
        }
        tz_off = sign * (tz_hours * 3600 + tz_min * 60 + tz_sec);
    } else if tz_start < len && at(tz_start) == Some(b'Z') {
        rem += 1;
    }
    let iso_year = if is_bc {
        rem += 3;
        1 - year
    } else {
        year
    };
    if rem < len {
        let tail = str_.get(rem.max(0) as usize..).unwrap_or_default();
        return Err(format!("pq: expected end of input, got {}", go_text(tail)));
    }
    let fixed = gotime::fixed_zone("", tz_off);
    let mut t = gotime::date(iso_year, month, day, hour, minute, second, nano, &fixed);
    if let Some(loc) = current {
        let lt = t.in_(loc.clone());
        if lt.zone().1 == tz_off {
            t = lt;
        }
    }
    match err {
        Some(e) => Err(format!("pq: {e}")),
        None => Ok(Value::Time(Box::new(t))),
    }
}

/// Go `strconv.Atoi` (a sign, decimal digits, the int64 range).
fn atoi(b: &[u8]) -> Option<i64> {
    parse_int(b).ok()
}

/// lib/pq `parseTime` for `time` and `timetz` (Go's `time.Parse`).
fn parse_time(typ: u32, s: &[u8]) -> Result<Time, String> {
    let mut layout: &[u8] = b"15:04:05";
    if typ == 1266 {
        let colons = s.iter().filter(|&&b| b == b':').count();
        layout = if colons > 3 {
            b"15:04:05-07:00:00"
        } else if colons > 2 {
            b"15:04:05-07:00"
        } else {
            b"15:04:05-07"
        };
    }
    let mut v = s.to_vec();
    let is2400 = s.starts_with(b"24:00:00");
    if is2400 {
        let mut n = b"00:00:00".to_vec();
        n.extend_from_slice(&s[8..]);
        v = n;
    }
    let t = gotime::parse(layout, &v)?;
    Ok(if is2400 {
        t.add(24 * 3_600_000_000_000)
    } else {
        t
    })
}

/// A scan destination's conversion failed: database/sql's text (without the
/// `sql: Scan error on column index ...` wrapper).
pub type ConvertError = String;

/// `convertAssign(&string, v)`: `None` for NULL (the caller words the error).
pub fn to_string(v: &Value) -> Option<String> {
    match v {
        Value::Nil => None,
        Value::Time(t) => Some(go_value(&t.format(b"2006-01-02T15:04:05.999999999Z07:00"))),
        v => Some(go_value(&v.as_string())),
    }
}

/// `convertAssign(&uint64, v)`.
pub fn to_uint64(v: &Value) -> Result<u64, ConvertError> {
    if let Value::Nil = v {
        return Err("converting NULL to uint64 is unsupported".into());
    }
    let s = v.as_string();
    let why = match std::str::from_utf8(&s)
        .ok()
        .and_then(|t| crate::pq::strconv::parse_uint("ParseUint", t, 64).ok())
    {
        Some(Ok(n)) => return Ok(n),
        Some(Err(e)) if e.ends_with(": value out of range") => "value out of range",
        _ => "invalid syntax",
    };
    Err(format!(
        "converting driver.Value type {} ({}) to a uint64: {why}",
        v.go_type(),
        q(&s)
    ))
}

/// `convertAssign(&bool, v)`: `driver.Bool.ConvertValue`.
pub fn to_bool(v: &Value) -> Result<bool, ConvertError> {
    let parse = |b: &[u8]| match b {
        b"1" | b"t" | b"T" | b"true" | b"TRUE" | b"True" => Some(true),
        b"0" | b"f" | b"F" | b"false" | b"FALSE" | b"False" => Some(false),
        _ => None,
    };
    match v {
        Value::Bool(b) => Ok(*b),
        Value::Str(s) | Value::Bytes(s) => {
            parse(s).ok_or_else(|| format!("sql/driver: couldn't convert {} into type bool", q(s)))
        }
        Value::Int(i) if *i == 0 || *i == 1 => Ok(*i == 1),
        Value::Int(i) => Err(format!("sql/driver: couldn't convert {i} into type bool")),
        v => Err(format!(
            "sql/driver: couldn't convert {} ({}) into type bool",
            go_text(&v.as_string()),
            v.go_type()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_like_go() {
        for (f, s) in [
            (1.0, "1"),
            (1.5, "1.5"),
            (123456.0, "123456"),
            (1e6, "1e+06"),
            (1234567.0, "1.234567e+06"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (-2.5e-7, "-2.5e-07"),
            (1e21, "1e+21"),
            (1e100, "1e+100"),
            (0.1, "0.1"),
            (f64::INFINITY, "+Inf"),
        ] {
            assert_eq!(format_float(f), s, "{f}");
        }
    }

    #[test]
    fn decodes_like_lib_pq() {
        let ps = Session::default();
        let d = |s: &[u8], t: u32| decode(&ps, s, t, false);
        assert_eq!(d(b"42", 23), Ok(Value::Int(42)));
        assert_eq!(
            d(b"4x", 20),
            Err("pq: strconv.ParseInt: parsing \"4x\": invalid syntax".into())
        );
        assert_eq!(d(b"t", 16), Ok(Value::Bool(true)));
        assert!(d(b"", 16).is_err_and(|e| e.starts_with(PANIC)));
        assert_eq!(d(b"\\x6869", 17), Ok(Value::Bytes(b"hi".to_vec())));
        assert_eq!(
            d(b"a\\\\b\\001", 17),
            Ok(Value::Bytes(b"a\\b\x01".to_vec()))
        );
        assert_eq!(
            d(b"\\x6", 17),
            Err("pq: encoding/hex: odd length hex string".into())
        );
        assert_eq!(
            d(b"\\xzz", 17),
            Err("pq: encoding/hex: invalid byte: U+007A 'z'".into())
        );
        assert_eq!(
            d(b"\\9zz", 17),
            Err("pq: could not parse bytea value: strconv.ParseUint: parsing \"9zz\": invalid syntax".into())
        );
        let t = d(b"2024-01-02 03:04:05.5+09", 1184).map(|v| to_string(&v));
        assert_eq!(t, Ok(Some("2024-01-02T03:04:05.5+09:00".into())));
        let t = d(b"0044-03-15 BC", 1082).map(|v| to_string(&v));
        assert_eq!(t, Ok(Some("-0043-03-15T00:00:00Z".into())));
        let t = d(b"24:00:00", 1083).map(|v| to_string(&v));
        assert_eq!(t, Ok(Some("0000-01-02T00:00:00Z".into())));
        assert_eq!(d(b"1.5", 701), Ok(Value::Float(1.5)));
        assert_eq!(d(b"-Infinity", 701), Ok(Value::Float(f64::NEG_INFINITY)));
        assert_eq!(d(b"abc", 19), Ok(Value::Bytes(b"abc".to_vec())));
        assert_eq!(decode(&ps, &[0, 0, 0, 7], 23, true), Ok(Value::Int(7)));
        assert!(
            decode(&ps, &[0, 7], 23, true)
                .is_err_and(|e| e.ends_with("index out of range [3] with length 2"))
        );
    }

    #[test]
    fn converts_like_database_sql() {
        assert_eq!(to_string(&Value::Int(-3)), Some("-3".into()));
        assert_eq!(to_string(&Value::Bool(true)), Some("true".into()));
        assert_eq!(to_uint64(&Value::Int(5)), Ok(5));
        assert_eq!(
            to_uint64(&Value::Int(-1)),
            Err("converting driver.Value type int64 (\"-1\") to a uint64: invalid syntax".into())
        );
        assert!(to_bool(&Value::Str(b"on".to_vec())).is_err());
        assert_eq!(
            to_bool(&Value::Nil),
            Err("sql/driver: couldn't convert <nil> (<nil>) into type bool".into())
        );
        assert_eq!(to_bool(&Value::Int(1)), Ok(true));
        assert_eq!(
            to_bool(&Value::Float(2.5)),
            Err("sql/driver: couldn't convert 2.5 (float64) into type bool".into())
        );
    }
}

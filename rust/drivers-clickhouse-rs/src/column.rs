//! Column types and their Native-format decoding, for the blocks clickhouse-go v2.51.0 reads
//! (`lib/proto/block.go` `Block.Decode`, `lib/column`), into the Go values its `database/sql`
//! driver hands to `Scan` (`stdRows.Next`: `Row(i, nullable)`, `driver.Valuer`s resolved,
//! nullable pointers dereferenced).
//!
//! Every type name `column.Type.Column` accepts is parsed; the wire formats of all of them
//! but the self-describing `Dynamic` / `JSON` / `Object` families and `QBit` are decoded
//! (see [`ColType::parse`] for those). Values keep what `convertAssign` needs: strings,
//! booleans, integers, floats, times (`RFC3339Nano` when scanned into a string), `[]string`,
//! NULL, and for anything else its Go type name (an `unsupported Scan` error).

use schema_rs::{Error, Result};

use crate::wire::Reader;

/// A Go value a column row scans from.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum GoVal {
    Nil,
    /// A Go `string` (bytes: a ClickHouse string need not be UTF-8).
    Str(Vec<u8>),
    Bool(bool),
    /// A signed integer and its Go type (`int8` ... `int64`, `time.Duration`).
    Int(i64, &'static str),
    /// An unsigned integer and its Go type.
    Uint(u64, &'static str),
    /// A float and its size in bits (32 or 64).
    Float(f64, u8),
    /// A `time.Time`: unix seconds, nanoseconds and the UTC offset of its location.
    Time {
        secs: i64,
        nanos: u32,
        off: i32,
    },
    /// `[]string`.
    Strings(Vec<Vec<u8>>),
    /// Any other value: its `%T` and `%v` texts.
    Other {
        ty: String,
        text: String,
    },
}

impl GoVal {
    /// `%T`.
    pub(crate) fn type_name(&self) -> String {
        match self {
            GoVal::Nil => "<nil>".into(),
            GoVal::Str(_) => "string".into(),
            GoVal::Bool(_) => "bool".into(),
            GoVal::Int(_, t) | GoVal::Uint(_, t) => (*t).into(),
            GoVal::Float(_, 32) => "float32".into(),
            GoVal::Float(..) => "float64".into(),
            GoVal::Time { .. } => "time.Time".into(),
            GoVal::Strings(_) => "[]string".into(),
            GoVal::Other { ty, .. } => ty.clone(),
        }
    }

    /// `%v`.
    pub(crate) fn text(&self) -> String {
        match self {
            GoVal::Nil => "<nil>".into(),
            GoVal::Str(b) => String::from_utf8_lossy(b).into_owned(),
            GoVal::Bool(b) => b.to_string(),
            GoVal::Int(n, _) => n.to_string(),
            GoVal::Uint(n, _) => n.to_string(),
            GoVal::Float(f, bits) => format_float_g(*f, *bits),
            GoVal::Time { secs, nanos, off } => go_time_string(*secs, *nanos, *off),
            GoVal::Strings(v) => format!(
                "[{}]",
                v.iter()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            GoVal::Other { text, .. } => text.clone(),
        }
    }
}

/// A parsed column type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ColType {
    String,
    FixedString(usize),
    Bool,
    /// Signed integer of this many bytes (1, 2, 4, 8) and its Go type.
    Int(usize, &'static str),
    /// Unsigned integer of this many bytes and its Go type.
    Uint(usize, &'static str),
    Float32,
    Float64,
    BFloat16,
    /// `Int128` .. `UInt256`: bytes and signedness (`*big.Int` values).
    BigInt(usize, bool),
    /// `Decimal(P, S)`: bytes and scale.
    Decimal(usize, u32),
    Uuid,
    Ipv4,
    Ipv6,
    /// `Date` (UInt16 days) / `Date32` (Int32 days) in a location (offset lookup by name).
    Date {
        wide: bool,
        tz: Option<String>,
    },
    DateTime {
        tz: Option<String>,
    },
    DateTime64 {
        precision: u32,
        tz: Option<String>,
    },
    Enum8(Vec<(i64, Vec<u8>)>),
    Enum16(Vec<(i64, Vec<u8>)>),
    /// `IntervalX`: the unit name (`Second`, ...).
    Interval(String),
    /// `Time` (Int32 seconds) / `Time64(p)` (Int64 ticks): `time.Duration`.
    Time,
    Time64(u32),
    Nothing,
    Array(Box<ColType>),
    Nullable(Box<ColType>),
    LowCardinality(Box<ColType>),
    Tuple(Vec<ColType>),
    Map(Box<ColType>, Box<ColType>),
    /// `Variant(...)`: the variants in ClickHouse's (sorted by name) order.
    Variant(Vec<(String, ColType)>),
    /// A type whose values this port does not decode (`Dynamic`, `JSON`, `Object`, `QBit`,
    /// `SharedVariant`): reading a block with rows of it is an error.
    Opaque(String),
}

/// The decoded values of a column.
pub(crate) type ColData = Vec<GoVal>;

fn bad(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

fn unsupported_type(t: &str) -> Error {
    bad(format!(
        "clickhouse: unsupported column type {}",
        gojson::quote::quote_bytes_str(t.as_bytes())
    ))
}

/// Split `a, b(c, d), 'e,f'` at top-level commas (outside parentheses and quotes).
fn split_args(s: &str) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut start = 0;
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' {
                i += 1;
            } else if c == q {
                quote = None;
            }
        } else {
            match c {
                b'\'' | b'"' | b'`' => quote = Some(c),
                b'(' => depth += 1,
                b')' => depth = depth.checked_sub(1)?,
                b',' if depth == 0 => {
                    out.push(s[start..i].trim());
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if depth != 0 || quote.is_some() {
        return None;
    }
    out.push(s[start..].trim());
    Some(out)
}

/// The text between the first `(` and the last `)` (`Type.params`).
fn params(t: &str) -> Option<&str> {
    let a = t.find('(')?;
    let b = t.rfind(')')?;
    (a < b).then(|| &t[a + 1..b])
}

/// A tuple element may be named (`a String`): drop the name.
fn tuple_element(e: &str) -> &str {
    let e = e.trim();
    match (e.find(' '), e.find('(')) {
        (Some(sp), Some(par)) if sp < par => e[sp + 1..].trim(),
        (Some(sp), None) => e[sp + 1..].trim(),
        _ => e,
    }
}

/// A `'...'` time zone argument.
fn unquote_tz(s: &str) -> String {
    s.trim().trim_matches('\'').to_string()
}

/// clickhouse-go's `extractEnumNamedValues` (including its quirks: escape positions are
/// remembered across values, and an index runs up from the previous one).
/// An enum's (index, name) pairs.
type EnumValues = Vec<(i64, Vec<u8>)>;

fn enum_values(t: &str) -> Option<(bool, EnumValues)> {
    let src = t.as_bytes().to_vec();
    let mut typ: Option<bool> = None;
    let (mut bracket_open, mut string_open) = (false, false);
    let (mut off, mut len) = (0usize, 0usize);
    let mut skipped: Vec<usize> = Vec::new();
    let (mut index_found, mut value_found) = (false, false);
    let mut value_index: i64 = 0;
    let mut out: Vec<(i64, Vec<u8>)> = Vec::new();
    let mut c = 0usize;
    while c < src.len() {
        let token = src[c];
        if token == b'(' && !string_open {
            match &src[..c] {
                b"Enum8" => typ = Some(false),
                b"Enum16" => typ = Some(true),
                _ => return None,
            }
            bracket_open = true;
        } else if bracket_open && token == b'\'' && !string_open {
            off = c + 1;
            string_open = true;
        } else if token == b'\'' && string_open {
            string_open = false;
            len = c - off;
            value_found = true;
        } else if token == b'\\' && string_open {
            skipped.push(c - off);
            c += 1;
        } else if token == b'=' && !string_open {
            if !value_found {
                return None;
            }
            let start = c + 1;
            for &t in &src[start..] {
                if t == b',' || t == b')' {
                    break;
                }
                c += 1;
            }
            let end = (c + 1).min(src.len());
            let s = std::str::from_utf8(src.get(start..end)?).ok()?.trim();
            value_index = crate::gostrconv::atoi(s).ok()?.ok()?;
            index_found = true;
        } else if (token == b',' || token == b')') && !string_open {
            if !value_found {
                return None;
            }
            if !index_found {
                value_index += 1;
            }
            let wide = typ?;
            if (!wide && value_index > 255) || (wide && value_index > 65535) {
                return None;
            }
            let mut name = src.get(off..off + len)?.to_vec();
            for &s in &skipped {
                if s < name.len() {
                    name.remove(s);
                }
            }
            out.push((value_index, name));
            index_found = false;
            value_found = false;
        }
        c += 1;
    }
    if out.is_empty() {
        return None;
    }
    Some((typ?, out))
}

/// Go's sort of variant type names (`sort.Strings`: byte order).
fn sorted_variants(args: &[&str]) -> Result<Vec<(String, ColType)>> {
    let mut v: Vec<(String, ColType)> = Vec::new();
    for a in args {
        v.push((a.to_string(), ColType::parse(a)?));
    }
    v.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(v)
}

impl ColType {
    /// `column.Type(t).Column(name, sc)`: the error is clickhouse-go's for a type it does not
    /// know (`clickhouse: unsupported column type "..."`).
    pub(crate) fn parse(t: &str) -> Result<ColType> {
        let one = |inner: Option<&str>| -> Result<ColType> {
            ColType::parse(inner.ok_or_else(|| unsupported_type(t))?.trim())
        };
        Ok(match t {
            "BFloat16" => ColType::BFloat16,
            "Float32" => ColType::Float32,
            "Float64" => ColType::Float64,
            "Int8" => ColType::Int(1, "int8"),
            "Int16" => ColType::Int(2, "int16"),
            "Int32" => ColType::Int(4, "int32"),
            "Int64" => ColType::Int(8, "int64"),
            "UInt8" => ColType::Uint(1, "uint8"),
            "UInt16" => ColType::Uint(2, "uint16"),
            "UInt32" => ColType::Uint(4, "uint32"),
            "UInt64" => ColType::Uint(8, "uint64"),
            "Int128" => ColType::BigInt(16, true),
            "UInt128" => ColType::BigInt(16, false),
            "Int256" => ColType::BigInt(32, true),
            "UInt256" => ColType::BigInt(32, false),
            "IPv4" => ColType::Ipv4,
            "IPv6" => ColType::Ipv6,
            "Bool" | "Boolean" => ColType::Bool,
            "Date" => ColType::Date {
                wide: false,
                tz: None,
            },
            "Date32" => ColType::Date {
                wide: true,
                tz: None,
            },
            "UUID" => ColType::Uuid,
            "Nothing" => ColType::Nothing,
            "Point" => ColType::Tuple(vec![ColType::Float64, ColType::Float64]),
            "Ring" | "LineString" => ColType::parse("Array(Point)")?,
            "Polygon" | "MultiLineString" => ColType::parse("Array(Ring)")?,
            "MultiPolygon" => ColType::parse("Array(Polygon)")?,
            "String" => ColType::String,
            "SharedVariant" => ColType::Opaque(t.into()),
            "Time" => ColType::Time,
            _ if t.starts_with("Map(") => {
                let a = split_args(params(t).ok_or_else(|| unsupported_type(t))?)
                    .ok_or_else(|| unsupported_type(t))?;
                match a.as_slice() {
                    [k, v] => {
                        ColType::Map(Box::new(ColType::parse(k)?), Box::new(ColType::parse(v)?))
                    }
                    _ => return Err(unsupported_type(t)),
                }
            }
            _ if t.starts_with("Tuple(") => {
                let a = split_args(params(t).ok_or_else(|| unsupported_type(t))?)
                    .ok_or_else(|| unsupported_type(t))?;
                let mut v = Vec::new();
                for e in a {
                    v.push(ColType::parse(tuple_element(e))?);
                }
                ColType::Tuple(v)
            }
            _ if t.starts_with("Variant(") => {
                let a = split_args(params(t).ok_or_else(|| unsupported_type(t))?)
                    .ok_or_else(|| unsupported_type(t))?;
                ColType::Variant(sorted_variants(&a)?)
            }
            _ if t.starts_with("Dynamic") || t.starts_with("JSON") || t.starts_with("QBit(") => {
                ColType::Opaque(t.into())
            }
            _ if t.starts_with("Decimal(") => {
                let a = split_args(params(t).ok_or_else(|| unsupported_type(t))?)
                    .ok_or_else(|| unsupported_type(t))?;
                let p: u32 = a
                    .first()
                    .and_then(|p| p.parse().ok())
                    .ok_or_else(|| unsupported_type(t))?;
                let s: u32 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
                let w = match p {
                    0..=9 => 4,
                    10..=18 => 8,
                    19..=38 => 16,
                    _ => 32,
                };
                ColType::Decimal(w, s)
            }
            _ if t.starts_with("Nested(") => {
                let a = split_args(params(t).ok_or_else(|| unsupported_type(t))?)
                    .ok_or_else(|| unsupported_type(t))?;
                let mut v = Vec::new();
                for e in a {
                    v.push(ColType::parse(tuple_element(e))?);
                }
                ColType::Array(Box::new(ColType::Tuple(v)))
            }
            _ if t.starts_with("Array(") => ColType::Array(Box::new(one(params(t))?)),
            _ if t.starts_with("Interval") => {
                ColType::Interval(t.trim_start_matches("Interval").to_string())
            }
            _ if t.starts_with("Nullable") => ColType::Nullable(Box::new(one(params(t))?)),
            _ if t.starts_with("FixedString") => {
                let n: usize = params(t)
                    .and_then(|a| a.trim().parse().ok())
                    .ok_or_else(|| unsupported_type(t))?;
                ColType::FixedString(n)
            }
            _ if t.starts_with("LowCardinality") => {
                ColType::LowCardinality(Box::new(one(params(t))?))
            }
            _ if t.starts_with("SimpleAggregateFunction") => {
                let a = split_args(params(t).ok_or_else(|| unsupported_type(t))?)
                    .ok_or_else(|| unsupported_type(t))?;
                match a.as_slice() {
                    [_, inner] => ColType::parse(inner)?,
                    _ => return Err(unsupported_type(t)),
                }
            }
            _ if t.starts_with("Enum8") || t.starts_with("Enum16") => {
                let (wide, values) =
                    enum_values(t).ok_or_else(|| bad(format!("{t}: invalid Enum")))?;
                if wide {
                    ColType::Enum16(values)
                } else {
                    ColType::Enum8(values)
                }
            }
            _ if t.starts_with("DateTime64") => {
                let a = split_args(params(t).ok_or_else(|| unsupported_type(t))?)
                    .ok_or_else(|| unsupported_type(t))?;
                let precision: u32 = a
                    .first()
                    .and_then(|p| p.parse().ok())
                    .ok_or_else(|| unsupported_type(t))?;
                ColType::DateTime64 {
                    precision,
                    tz: a.get(1).map(|z| unquote_tz(z)),
                }
            }
            _ if t.starts_with("DateTime") => ColType::DateTime {
                tz: params(t).map(unquote_tz),
            },
            _ if t.starts_with("Time64") => {
                let p: u32 = params(t)
                    .and_then(|a| a.trim().parse().ok())
                    .ok_or_else(|| unsupported_type(t))?;
                ColType::Time64(p)
            }
            _ => return Err(unsupported_type(t)),
        })
    }

    /// `ReadStatePrefix` (`column.CustomSerialization`), read before the data of a block
    /// with rows.
    pub(crate) fn read_prefix(&self, r: &mut Reader) -> Result<()> {
        match self {
            ColType::LowCardinality(_) => {
                let v = r.u64()?;
                if v != 1 {
                    return Err(bad("invalid key serialization version value"));
                }
                Ok(())
            }
            ColType::Array(t) | ColType::Nullable(t) => t.read_prefix(r),
            ColType::Map(k, v) => {
                k.read_prefix(r)?;
                v.read_prefix(r)
            }
            ColType::Tuple(ts) => {
                for t in ts {
                    t.read_prefix(r)?;
                }
                Ok(())
            }
            ColType::Variant(vs) => {
                let mode = r.u64()?;
                if mode != 0 {
                    return Err(bad(format!(
                        "unsupported variant discriminator serialization mode: {mode}"
                    )));
                }
                for (_, t) in vs {
                    t.read_prefix(r)?;
                }
                Ok(())
            }
            ColType::Opaque(t) => Err(bad(format!(
                "column type {t}: reading its values is not implemented in this build of tbls"
            ))),
            _ => Ok(()),
        }
    }

    /// The Go type name of this column's values (`ScanType` as `%T` prints it).
    fn go_type(&self) -> String {
        match self {
            ColType::String | ColType::FixedString(_) | ColType::Enum8(_) | ColType::Enum16(_) => {
                "string".into()
            }
            ColType::Interval(_) => "string".into(),
            ColType::Bool => "bool".into(),
            ColType::Int(_, t) | ColType::Uint(_, t) => (*t).into(),
            ColType::Float32 | ColType::BFloat16 => "float32".into(),
            ColType::Float64 => "float64".into(),
            ColType::BigInt(..) => "big.Int".into(),
            ColType::Decimal(..) => "decimal.Decimal".into(),
            ColType::Uuid => "uuid.UUID".into(),
            ColType::Ipv4 | ColType::Ipv6 => "net.IP".into(),
            ColType::Date { .. } | ColType::DateTime { .. } | ColType::DateTime64 { .. } => {
                "time.Time".into()
            }
            ColType::Time | ColType::Time64(_) => "time.Duration".into(),
            ColType::Nothing => "interface {}".into(),
            ColType::Array(t) => format!("[]{}", t.go_type()),
            ColType::Nullable(t) => format!("*{}", t.go_type()),
            ColType::LowCardinality(t) => t.go_type(),
            ColType::Tuple(_) => "[]interface {}".into(),
            ColType::Map(k, v) => format!("map[{}]{}", k.go_type(), v.go_type()),
            ColType::Variant(_) => "chcol.Variant".into(),
            ColType::Opaque(_) => "interface {}".into(),
        }
    }

    /// Decode `rows` values (`Decode`), as `stdRows.Next` hands them to `Scan`.
    pub(crate) fn decode(&self, r: &mut Reader, rows: usize, tz: &str) -> Result<ColData> {
        let mut v: ColData = Vec::with_capacity(rows.min(1 << 16));
        match self {
            ColType::String => {
                for _ in 0..rows {
                    v.push(GoVal::Str(r.str_bytes()?));
                }
            }
            ColType::FixedString(n) => {
                for _ in 0..rows {
                    v.push(GoVal::Str(r.bytes(*n)?));
                }
            }
            ColType::Bool => {
                for b in r.bytes(rows)? {
                    v.push(GoVal::Bool(b != 0));
                }
            }
            ColType::Int(w, t) => {
                for _ in 0..rows {
                    let b = r.bytes(*w)?;
                    let n = match *w {
                        1 => i64::from(b[0] as i8),
                        2 => i64::from(i16::from_le_bytes([b[0], b[1]])),
                        4 => i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]])),
                        _ => i64::from_le_bytes(b8(&b)),
                    };
                    v.push(GoVal::Int(n, t));
                }
            }
            ColType::Uint(w, t) => {
                for _ in 0..rows {
                    let b = r.bytes(*w)?;
                    let n = match *w {
                        1 => u64::from(b[0]),
                        2 => u64::from(u16::from_le_bytes([b[0], b[1]])),
                        4 => u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
                        _ => u64::from_le_bytes(b8(&b)),
                    };
                    v.push(GoVal::Uint(n, t));
                }
            }
            ColType::Float32 => {
                for _ in 0..rows {
                    let b = r.bytes(4)?;
                    v.push(GoVal::Float(
                        f64::from(f32::from_le_bytes([b[0], b[1], b[2], b[3]])),
                        32,
                    ));
                }
            }
            ColType::BFloat16 => {
                for _ in 0..rows {
                    let b = r.bytes(2)?;
                    let bits = u32::from(u16::from_le_bytes([b[0], b[1]])) << 16;
                    v.push(GoVal::Float(f64::from(f32::from_bits(bits)), 32));
                }
            }
            ColType::Float64 => {
                for _ in 0..rows {
                    v.push(GoVal::Float(f64::from_le_bytes(b8(&r.bytes(8)?)), 64));
                }
            }
            ColType::BigInt(w, signed) => {
                for _ in 0..rows {
                    let b = r.bytes(*w)?;
                    v.push(GoVal::Other {
                        ty: "big.Int".into(),
                        text: big_le_string(&b, *signed),
                    });
                }
            }
            ColType::Decimal(w, scale) => {
                // decimal.Decimal is a driver.Valuer: its Value() is String().
                for _ in 0..rows {
                    let b = r.bytes(*w)?;
                    v.push(GoVal::Str(
                        decimal_string(&big_le_string(&b, true), *scale).into_bytes(),
                    ));
                }
            }
            ColType::Uuid => {
                // uuid.UUID is a driver.Valuer: its Value() is String().
                for _ in 0..rows {
                    let b = r.bytes(16)?;
                    v.push(GoVal::Str(format_uuid(&b).into_bytes()));
                }
            }
            ColType::Ipv4 => {
                for _ in 0..rows {
                    let b = r.bytes(4)?;
                    v.push(GoVal::Other {
                        ty: "net.IP".into(),
                        text: format!("{}.{}.{}.{}", b[3], b[2], b[1], b[0]),
                    });
                }
            }
            ColType::Ipv6 => {
                for _ in 0..rows {
                    let b = r.bytes(16)?;
                    let a = <[u8; 16]>::try_from(b.as_slice()).unwrap_or([0; 16]);
                    let ip = std::net::Ipv6Addr::from(a);
                    let text = match ip.to_ipv4_mapped() {
                        Some(v4) => v4.to_string(),
                        None => ip.to_string(),
                    };
                    v.push(GoVal::Other {
                        ty: "net.IP".into(),
                        text,
                    });
                }
            }
            ColType::Date { wide, tz: ctz } => {
                let zone = ctz.as_deref().unwrap_or(tz);
                for _ in 0..rows {
                    let days = if *wide {
                        i64::from(r.i32()?)
                    } else {
                        let b = r.bytes(2)?;
                        i64::from(u16::from_le_bytes([b[0], b[1]]))
                    };
                    // The UTC midnight with the location's wall clock (getTimeWithDifferentLocation).
                    let wall = days * 86_400;
                    let off = zone_offset_for_wall(zone, wall);
                    v.push(GoVal::Time {
                        secs: wall - i64::from(off),
                        nanos: 0,
                        off,
                    });
                }
            }
            ColType::DateTime { tz: ctz } => {
                let zone = ctz.as_deref().unwrap_or(tz);
                for _ in 0..rows {
                    let b = r.bytes(4)?;
                    let secs = i64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
                    v.push(GoVal::Time {
                        secs,
                        nanos: 0,
                        off: zone_offset(zone, secs),
                    });
                }
            }
            ColType::DateTime64 { precision, tz: ctz } => {
                let zone = ctz.as_deref().unwrap_or(tz);
                let p = (*precision).min(9);
                let scale = 10i64.pow(9 - p);
                let per = 10i64.pow(p);
                for _ in 0..rows {
                    let ticks = i64::from_le_bytes(b8(&r.bytes(8)?));
                    let secs = ticks.div_euclid(per);
                    let nanos = u32::try_from(ticks.rem_euclid(per) * scale).unwrap_or(0);
                    v.push(GoVal::Time {
                        secs,
                        nanos,
                        off: zone_offset(zone, secs),
                    });
                }
            }
            ColType::Enum8(values) | ColType::Enum16(values) => {
                let wide = matches!(self, ColType::Enum16(_));
                for _ in 0..rows {
                    let k = if wide {
                        let b = r.bytes(2)?;
                        i64::from(i16::from_le_bytes([b[0], b[1]]))
                    } else {
                        i64::from(r.bytes(1)?[0] as i8)
                    };
                    // vi[proto.Enum8(int8(index))]: the last name with that key; "" if none.
                    let wrap = |i: i64| {
                        if wide {
                            i64::from(i as i16)
                        } else {
                            i64::from(i as i8)
                        }
                    };
                    let name = values
                        .iter()
                        .rev()
                        .find(|(i, _)| wrap(*i) == k)
                        .map(|(_, n)| n.clone())
                        .unwrap_or_default();
                    v.push(GoVal::Str(name));
                }
            }
            ColType::Interval(unit) => {
                for _ in 0..rows {
                    let n = i64::from_le_bytes(b8(&r.bytes(8)?));
                    let mut s = format!("{n} {unit}");
                    if n > 1 {
                        s.push('s');
                    }
                    v.push(GoVal::Str(s.into_bytes()));
                }
            }
            ColType::Time => {
                for _ in 0..rows {
                    let secs = i64::from(r.i32()?);
                    v.push(GoVal::Int(
                        secs.saturating_mul(1_000_000_000),
                        "time.Duration",
                    ));
                }
            }
            ColType::Time64(p) => {
                let p = (*p).min(9);
                let mul = 10i64.pow(9 - p);
                for _ in 0..rows {
                    let ticks = i64::from_le_bytes(b8(&r.bytes(8)?));
                    v.push(GoVal::Int(ticks.wrapping_mul(mul), "time.Duration"));
                }
            }
            ColType::Nothing => {
                r.skip(rows)?;
                v.resize(rows, GoVal::Nil);
            }
            ColType::Array(t) => {
                let offsets = read_offsets(r, rows)?;
                let total = offsets.last().copied().unwrap_or(0);
                let inner = t.decode(r, total, tz)?;
                let strings = matches!(t.go_type().as_str(), "string");
                let ty = self.go_type();
                let mut prev = 0usize;
                for &o in &offsets {
                    let items = &inner[prev..o];
                    if strings {
                        v.push(GoVal::Strings(
                            items
                                .iter()
                                .map(|x| match x {
                                    GoVal::Str(b) => b.clone(),
                                    other => other.text().into_bytes(),
                                })
                                .collect(),
                        ));
                    } else {
                        v.push(GoVal::Other {
                            ty: ty.clone(),
                            text: format!(
                                "[{}]",
                                items.iter().map(GoVal::text).collect::<Vec<_>>().join(" ")
                            ),
                        });
                    }
                    prev = o;
                }
            }
            ColType::Nullable(t) => {
                let nulls = r.bytes(rows)?;
                let inner = t.decode(r, rows, tz)?;
                for (n, x) in nulls.into_iter().zip(inner) {
                    v.push(if n != 0 { GoVal::Nil } else { x });
                }
            }
            ColType::LowCardinality(t) => {
                if rows != 0 {
                    let ser = r.u64()?;
                    let key_width = match ser & 0xff {
                        0 => 1,
                        1 => 2,
                        2 => 4,
                        3 => 8,
                        _ => return Err(bad("invalid index serialization version value")),
                    };
                    if ser & (1 << 9) == 0 {
                        return Err(bad("additional keys bit is missing"));
                    }
                    let dict_rows = usize::try_from(r.u64()?)
                        .map_err(|_| bad("LowCardinality: dictionary too big"))?;
                    let (dict_type, nullable) = match t.as_ref() {
                        ColType::Nullable(inner) => (inner.as_ref(), true),
                        other => (other, false),
                    };
                    let dict = dict_type.decode(r, dict_rows, tz)?;
                    let key_rows = usize::try_from(r.u64()?)
                        .map_err(|_| bad("LowCardinality: too many keys"))?;
                    for _ in 0..key_rows {
                        let b = r.bytes(key_width)?;
                        let mut k = [0u8; 8];
                        k[..key_width].copy_from_slice(&b);
                        let k = usize::try_from(u64::from_le_bytes(k)).unwrap_or(usize::MAX);
                        if nullable && k == 0 {
                            v.push(GoVal::Nil);
                            continue;
                        }
                        v.push(dict.get(k).cloned().ok_or_else(|| {
                            bad(format!("LowCardinality: index {k} out of range"))
                        })?);
                    }
                }
            }
            ColType::Tuple(ts) => {
                let mut cols = Vec::new();
                for t in ts {
                    cols.push(t.decode(r, rows, tz)?);
                }
                for i in 0..rows {
                    v.push(GoVal::Other {
                        ty: "[]interface {}".into(),
                        text: format!(
                            "[{}]",
                            cols.iter()
                                .map(|c| c.get(i).map(GoVal::text).unwrap_or_default())
                                .collect::<Vec<_>>()
                                .join(" ")
                        ),
                    });
                }
            }
            ColType::Map(k, val) => {
                let offsets = read_offsets(r, rows)?;
                let total = offsets.last().copied().unwrap_or(0);
                let keys = k.decode(r, total, tz)?;
                let vals = val.decode(r, total, tz)?;
                let ty = self.go_type();
                let mut prev = 0usize;
                for &o in &offsets {
                    let mut pairs: Vec<(String, String)> = (prev..o)
                        .map(|i| {
                            (
                                keys.get(i).map(GoVal::text).unwrap_or_default(),
                                vals.get(i).map(GoVal::text).unwrap_or_default(),
                            )
                        })
                        .collect();
                    pairs.sort();
                    v.push(GoVal::Other {
                        ty: ty.clone(),
                        text: format!(
                            "map[{}]",
                            pairs
                                .iter()
                                .map(|(a, b)| format!("{a}:{b}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                        ),
                    });
                    prev = o;
                }
            }
            ColType::Variant(vs) => {
                let disc = r.bytes(rows)?;
                let mut counts = vec![0usize; vs.len()];
                for &d in &disc {
                    if d != 255 {
                        let c = counts
                            .get_mut(usize::from(d))
                            .ok_or_else(|| bad(format!("invalid variant discriminator {d}")))?;
                        *c += 1;
                    }
                }
                let mut cols = Vec::new();
                for ((_, t), n) in vs.iter().zip(&counts) {
                    cols.push(t.decode(r, *n, tz)?.into_iter());
                }
                for &d in &disc {
                    if d == 255 {
                        v.push(GoVal::Nil);
                        continue;
                    }
                    let x = cols[usize::from(d)].next().unwrap_or(GoVal::Nil);
                    v.push(GoVal::Other {
                        ty: "chcol.Variant".into(),
                        text: format!("{{{}}}", x.text()),
                    });
                }
            }
            ColType::Opaque(t) => {
                if rows != 0 {
                    return Err(bad(format!(
                        "column type {t}: reading its values is not implemented in this build of tbls"
                    )));
                }
            }
        }
        Ok(v)
    }
}

fn b8(b: &[u8]) -> [u8; 8] {
    let mut a = [0u8; 8];
    let n = b.len().min(8);
    a[..n].copy_from_slice(&b[..n]);
    a
}

fn read_offsets(r: &mut Reader, rows: usize) -> Result<Vec<usize>> {
    let mut offsets = Vec::with_capacity(rows.min(1 << 16));
    let mut prev = 0usize;
    for _ in 0..rows {
        let o = usize::try_from(r.u64()?).map_err(|_| bad("array offset too big"))?;
        if o < prev || o > 1_000_000_000 {
            return Err(bad("invalid array offsets"));
        }
        offsets.push(o);
        prev = o;
    }
    Ok(offsets)
}

/// The decimal text of a little-endian two's-complement (or unsigned) integer.
pub(crate) fn big_le_string(b: &[u8], signed: bool) -> String {
    let neg = signed && b.last().is_some_and(|x| x & 0x80 != 0);
    // Magnitude as little-endian u32 limbs.
    let mut bytes = b.to_vec();
    if neg {
        // two's complement negation
        let mut carry = 1u16;
        for x in bytes.iter_mut() {
            let v = u16::from(!*x) + carry;
            *x = v as u8;
            carry = v >> 8;
        }
    }
    let mut limbs: Vec<u32> = bytes
        .chunks(4)
        .map(|c| {
            let mut a = [0u8; 4];
            a[..c.len()].copy_from_slice(c);
            u32::from_le_bytes(a)
        })
        .collect();
    let mut digits = Vec::new();
    loop {
        if limbs.iter().all(|&l| l == 0) {
            break;
        }
        let mut rem = 0u64;
        for l in limbs.iter_mut().rev() {
            let cur = (rem << 32) | u64::from(*l);
            *l = (cur / 1_000_000_000) as u32;
            rem = cur % 1_000_000_000;
        }
        digits.push(rem);
    }
    let mut s = String::new();
    if neg {
        s.push('-');
    }
    match digits.split_last() {
        None => s.push('0'),
        Some((top, rest)) => {
            s.push_str(&top.to_string());
            for d in rest.iter().rev() {
                s.push_str(&format!("{d:09}"));
            }
        }
    }
    s
}

/// shopspring `decimal.Decimal.String()` of `value * 10^-scale`.
pub(crate) fn decimal_string(value: &str, scale: u32) -> String {
    let (neg, abs) = match value.strip_prefix('-') {
        Some(a) => (true, a),
        None => (false, value),
    };
    if scale == 0 {
        return value.to_string();
    }
    let scale = scale as usize;
    let (int_part, frac) = if abs.len() > scale {
        (
            abs[..abs.len() - scale].to_string(),
            abs[abs.len() - scale..].to_string(),
        )
    } else {
        (
            "0".to_string(),
            format!("{}{abs}", "0".repeat(scale - abs.len())),
        )
    };
    let frac = frac.trim_end_matches('0');
    let mut s = String::new();
    if neg {
        s.push('-');
    }
    s.push_str(&int_part);
    if !frac.is_empty() {
        s.push('.');
        s.push_str(frac);
    }
    s
}

/// google/uuid `UUID.String()` of a ClickHouse UUID (two little-endian 64-bit halves).
pub(crate) fn format_uuid(b: &[u8]) -> String {
    let mut bytes = [0u8; 16];
    for (i, x) in bytes.iter_mut().enumerate() {
        *x = if i < 8 { b[7 - i] } else { b[23 - i] };
    }
    let h: String = bytes.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// The UTC offset of zone `name` (Go's `time.LoadLocation`, as clickhouse-go loads it) at
/// unix second `secs`.
fn zone_offset(name: &str, secs: i64) -> i32 {
    if let Some(off) = fixed_offset(name) {
        return off;
    }
    match tbls_expr::gotime::load_location_named(name.as_bytes()) {
        Ok(loc) => i32::try_from(loc.lookup(secs).1).unwrap_or(0),
        Err(_) => 0,
    }
}

/// The offset of the instant whose wall clock in `name` is `wall` (UTC seconds of the same
/// wall clock): Go's `time.Date` in that location.
fn zone_offset_for_wall(name: &str, wall: i64) -> i32 {
    let off = zone_offset(name, wall);
    let off2 = zone_offset(name, wall - i64::from(off));
    if off2 == off {
        off
    } else {
        // time.Date: try the offset before the transition first.
        let t = wall - i64::from(off2);
        if zone_offset(name, t) == off2 {
            off2
        } else {
            off
        }
    }
}

/// `Fixed/UTC±HH:MM:SS` (clickhouse-go's `timezone.Load`).
fn fixed_offset(name: &str) -> Option<i32> {
    let (sign, rest) = if let Some(r) = name.strip_prefix("Fixed/UTC+") {
        (1, r)
    } else {
        (-1, name.strip_prefix("Fixed/UTC-")?)
    };
    let b = rest.as_bytes();
    if b.len() != 8 || b[2] != b':' || b[5] != b':' {
        return None;
    }
    let n = |i: usize| -> Option<i32> {
        let s = std::str::from_utf8(&b[i..i + 2]).ok()?;
        s.parse().ok()
    };
    Some(sign * (n(0)? * 3600 + n(3)? * 60 + n(6)?))
}

/// The civil date of a day count.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn wall_parts(secs: i64, off: i32) -> (i64, i64, i64, i64, i64, i64) {
    let local = secs + i64::from(off);
    let (y, m, d) = civil_from_days(local.div_euclid(86_400));
    let sod = local.rem_euclid(86_400);
    (y, m, d, sod / 3600, sod % 3600 / 60, sod % 60)
}

fn zone_text(off: i32, z: bool) -> String {
    if off == 0 && z {
        return "Z".into();
    }
    let sign = if off < 0 { '-' } else { '+' };
    let a = off.unsigned_abs();
    if z {
        format!("{sign}{:02}:{:02}", a / 3600, a % 3600 / 60)
    } else {
        format!("{sign}{:02}{:02}", a / 3600, a % 3600 / 60)
    }
}

/// `t.Format(time.RFC3339Nano)`.
pub(crate) fn rfc3339_nano(secs: i64, nanos: u32, off: i32) -> String {
    let (y, mo, d, h, mi, s) = wall_parts(secs, off);
    let mut out = if (0..=9999).contains(&y) {
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}")
    } else {
        format!("{y}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}")
    };
    if nanos != 0 {
        let f = format!("{nanos:09}");
        out.push('.');
        out.push_str(f.trim_end_matches('0'));
    }
    out.push_str(&zone_text(off, true));
    out
}

/// `t.String()` (`2006-01-02 15:04:05.999999999 -0700 MST`, the zone abbreviation as the
/// offset text when unknown).
fn go_time_string(secs: i64, nanos: u32, off: i32) -> String {
    let (y, mo, d, h, mi, s) = wall_parts(secs, off);
    let mut out = format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}");
    if nanos != 0 {
        let f = format!("{nanos:09}");
        out.push('.');
        out.push_str(f.trim_end_matches('0'));
    }
    let z = zone_text(off, false);
    out.push(' ');
    out.push_str(&z);
    out.push(' ');
    out.push_str(if off == 0 { "UTC" } else { &z });
    out
}

/// `strconv.FormatFloat(f, 'g', -1, bits)`.
pub(crate) fn format_float_g(f: f64, bits: u8) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 {
            "+Inf".into()
        } else {
            "-Inf".into()
        };
    }
    // Shortest digits and exponent from Rust's round-trip formatting.
    let e = if bits == 32 {
        format!("{:e}", f as f32)
    } else {
        format!("{f:e}")
    };
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let exp: i64 = exp.parse().unwrap_or(0);
    let neg = mant.starts_with('-');
    let digits: String = mant.chars().filter(|c| c.is_ascii_digit()).collect();
    let digits = if digits.chars().all(|c| c == '0') {
        "0".to_string()
    } else {
        digits
    };
    let mut s = String::new();
    if neg {
        s.push('-');
    }
    if digits == "0" {
        s.push('0');
        return s;
    }
    if !(-4..6).contains(&exp) {
        // %e
        s.push_str(&digits[..1]);
        if digits.len() > 1 {
            s.push('.');
            s.push_str(&digits[1..]);
        }
        s.push('e');
        s.push(if exp < 0 { '-' } else { '+' });
        s.push_str(&format!("{:02}", exp.abs()));
        return s;
    }
    // %f
    let nd = digits.len() as i64;
    let dp = exp + 1;
    if dp <= 0 {
        s.push_str("0.");
        s.push_str(&"0".repeat((-dp) as usize));
        s.push_str(&digits);
    } else if dp >= nd {
        s.push_str(&digits);
        s.push_str(&"0".repeat((dp - nd) as usize));
    } else {
        s.push_str(&digits[..dp as usize]);
        s.push('.');
        s.push_str(&digits[dp as usize..]);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_types() {
        assert_eq!(ColType::parse("String").ok(), Some(ColType::String));
        assert_eq!(
            ColType::parse("Array(String)").ok(),
            Some(ColType::Array(Box::new(ColType::String)))
        );
        assert_eq!(
            ColType::parse("Enum8('a,b' = 1, 'c)' = 2)").ok(),
            Some(ColType::Enum8(vec![
                (1, b"a,b".to_vec()),
                (2, b"c)".to_vec())
            ]))
        );
        assert_eq!(
            ColType::parse("Tuple(a String, b Array(UInt8))").ok(),
            Some(ColType::Tuple(vec![
                ColType::String,
                ColType::Array(Box::new(ColType::Uint(1, "uint8")))
            ]))
        );
        assert_eq!(
            ColType::parse("Map(LowCardinality(String), Decimal(38, 2))").ok(),
            Some(ColType::Map(
                Box::new(ColType::LowCardinality(Box::new(ColType::String))),
                Box::new(ColType::Decimal(16, 2))
            ))
        );
        assert_eq!(
            ColType::parse("DateTime64(3, 'Asia/Tokyo')").ok(),
            Some(ColType::DateTime64 {
                precision: 3,
                tz: Some("Asia/Tokyo".into())
            })
        );
        assert_eq!(
            ColType::parse("Object('json')").err(),
            Some(Error::Go(
                "clickhouse: unsupported column type \"Object('json')\"".into()
            ))
        );
        assert!(ColType::parse("JSON").is_ok());
        assert!(ColType::parse("Variant(String, UInt64)").is_ok());
        assert!(ColType::parse("SimpleAggregateFunction(sum, UInt64)").is_ok());
        assert!(ColType::parse("IntervalSecond").is_ok());
        assert!(ColType::parse("MultiPolygon").is_ok());
    }

    #[test]
    fn decodes_array_of_strings() {
        let mut b = Vec::new();
        for o in [1u64, 1, 3] {
            b.extend_from_slice(&o.to_le_bytes());
        }
        for s in ["a", "b", "cd"] {
            b.push(u8::try_from(s.len()).unwrap_or(0));
            b.extend_from_slice(s.as_bytes());
        }
        let mut r = Reader::new(std::io::Cursor::new(b));
        let d = ColType::parse("Array(String)")
            .and_then(|t| t.decode(&mut r, 3, "UTC"))
            .ok();
        assert_eq!(
            d,
            Some(vec![
                GoVal::Strings(vec![b"a".to_vec()]),
                GoVal::Strings(vec![]),
                GoVal::Strings(vec![b"b".to_vec(), b"cd".to_vec()])
            ])
        );
    }

    #[test]
    fn values_like_go() {
        assert_eq!(big_le_string(&[0xff; 16], true), "-1");
        assert_eq!(big_le_string(&[0xff; 16], false), u128::MAX.to_string());
        assert_eq!(
            big_le_string(&[0xff; 32], false),
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        );
        assert_eq!(decimal_string("150", 2), "1.5");
        assert_eq!(decimal_string("-5", 3), "-0.005");
        assert_eq!(decimal_string("100", 2), "1");
        assert_eq!(decimal_string("0", 2), "0");
        assert_eq!(decimal_string("12", 0), "12");
        assert_eq!(format_float_g(1e6, 64), "1e+06");
        assert_eq!(format_float_g(123456.0, 64), "123456");
        assert_eq!(format_float_g(1e21, 64), "1e+21");
        assert_eq!(format_float_g(1234567.0, 64), "1.234567e+06");
        assert_eq!(format_float_g(0.0001, 64), "0.0001");
        assert_eq!(format_float_g(0.00001, 64), "1e-05");
        assert_eq!(format_float_g(0.1, 32), "0.1");
        assert_eq!(format_float_g(-2.5, 64), "-2.5");
        assert_eq!(rfc3339_nano(0, 0, 0), "1970-01-01T00:00:00Z");
        assert_eq!(
            rfc3339_nano(1_700_000_000, 120_000_000, 9 * 3600),
            "2023-11-15T07:13:20.12+09:00"
        );
        assert_eq!(
            enum_values("Enum8('a' = 1, 'b')").map(|x| x.1),
            Some(vec![(1, b"a".to_vec()), (2, b"b".to_vec())])
        );
        assert_eq!(
            enum_values("Enum8('it\\'s' = -1)").map(|x| x.1),
            Some(vec![(-1, b"it's".to_vec())])
        );
    }
}

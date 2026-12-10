//! Column types and their Native-format decoding, for the blocks clickhouse-go v2 reads
//! (`lib/proto/block.go` `Block.Decode`, `lib/column`).
//!
//! The driver's queries only return `String`, `UInt8`, `UUID` and `Array(String)` columns;
//! the server also sends `ProfileEvents` (and, with `send_logs_level`, `Log`) blocks, whose
//! columns are read and dropped. A type this module cannot read is `Unsupported`.

use schema_rs::{Error, Result};

use crate::wire::Reader;

/// A parsed column type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ColType {
    String,
    UInt8,
    UInt32,
    Bool,
    Uuid,
    /// Any other fixed-width type, by its width in bytes (numbers, dates, enums, ...).
    Fixed(usize),
    FixedString(usize),
    Array(Box<ColType>),
    Nullable(Box<ColType>),
    LowCardinality(Box<ColType>),
    Tuple(Vec<ColType>),
    Map(Box<ColType>, Box<ColType>),
    Nothing,
}

/// The decoded values of a column (only what the driver scans is kept).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ColData {
    Strings(Vec<Vec<u8>>),
    UInt8(Vec<u8>),
    UInt32(Vec<u32>),
    Bool(Vec<u8>),
    Uuid(Vec<[u8; 16]>),
    ArrayStrings(Vec<Vec<Vec<u8>>>),
    /// Read and dropped.
    Skipped(usize),
}

impl ColData {
    pub(crate) fn len(&self) -> usize {
        match self {
            ColData::Strings(v) => v.len(),
            ColData::UInt8(v) | ColData::Bool(v) => v.len(),
            ColData::UInt32(v) => v.len(),
            ColData::Uuid(v) => v.len(),
            ColData::ArrayStrings(v) => v.len(),
            ColData::Skipped(n) => *n,
        }
    }
}

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

/// Split `a, b(c, d), 'e,f'` at top-level commas (outside parentheses and quotes).
fn split_args(s: &str) -> Result<Vec<&str>> {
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
                b')' => {
                    depth = depth
                        .checked_sub(1)
                        .ok_or_else(|| unsupported(format!("unbalanced type {s:?}")))?;
                }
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
        return Err(unsupported(format!("unbalanced type {s:?}")));
    }
    out.push(s[start..].trim());
    Ok(out)
}

/// `Name(args)` -> (`Name`, `args`); a bare name has no args.
fn head_args(t: &str) -> Result<(&str, Option<&str>)> {
    let t = t.trim();
    match t.find('(') {
        None => Ok((t, None)),
        Some(p) => {
            let inner = t
                .strip_suffix(')')
                .and_then(|x| x.get(p + 1..))
                .ok_or_else(|| unsupported(format!("cannot parse type {t:?}")))?;
            Ok((&t[..p], Some(inner)))
        }
    }
}

/// A tuple element may be named (`a String`): drop the name.
fn tuple_element(e: &str) -> &str {
    let e = e.trim();
    // A type never contains a top-level space before its '('; a named element does.
    match (e.find(' '), e.find('(')) {
        (Some(sp), Some(par)) if sp < par => e[sp + 1..].trim(),
        (Some(sp), None) => e[sp + 1..].trim(),
        _ => e,
    }
}

impl ColType {
    pub(crate) fn parse(t: &str) -> Result<ColType> {
        let (head, args) = head_args(t)?;
        let one = |args: Option<&str>| -> Result<ColType> {
            let a = args.ok_or_else(|| unsupported(format!("type {t:?} without argument")))?;
            ColType::parse(a)
        };
        Ok(match head {
            "String" => ColType::String,
            "UInt8" => ColType::UInt8,
            "Bool" => ColType::Bool,
            "UUID" => ColType::Uuid,
            "Int8" | "Enum8" => ColType::Fixed(1),
            "UInt16" | "Int16" | "Date" | "Enum16" => ColType::Fixed(2),
            "UInt32" => ColType::UInt32,
            "Int32" | "Float32" | "Date32" | "DateTime" | "IPv4" | "Decimal32" => ColType::Fixed(4),
            "UInt64" | "Int64" | "Float64" | "DateTime64" | "Decimal64" => ColType::Fixed(8),
            "UInt128" | "Int128" | "IPv6" | "Decimal128" => ColType::Fixed(16),
            "UInt256" | "Int256" | "Decimal256" => ColType::Fixed(32),
            "Decimal" => {
                let a = args.ok_or_else(|| unsupported(format!("type {t:?}")))?;
                let p: u32 = split_args(a)?
                    .first()
                    .and_then(|p| p.parse().ok())
                    .ok_or_else(|| unsupported(format!("type {t:?}")))?;
                ColType::Fixed(match p {
                    0..=9 => 4,
                    10..=18 => 8,
                    19..=38 => 16,
                    _ => 32,
                })
            }
            "FixedString" => {
                let n: usize = args
                    .and_then(|a| a.trim().parse().ok())
                    .ok_or_else(|| unsupported(format!("type {t:?}")))?;
                ColType::FixedString(n)
            }
            "Nothing" => ColType::Nothing,
            "Array" => ColType::Array(Box::new(one(args)?)),
            "Nullable" => ColType::Nullable(Box::new(one(args)?)),
            "LowCardinality" => ColType::LowCardinality(Box::new(one(args)?)),
            "Tuple" => {
                let a = args.ok_or_else(|| unsupported(format!("type {t:?}")))?;
                let mut v = Vec::new();
                for e in split_args(a)? {
                    v.push(ColType::parse(tuple_element(e))?);
                }
                ColType::Tuple(v)
            }
            "Map" => {
                let a = args.ok_or_else(|| unsupported(format!("type {t:?}")))?;
                match split_args(a)?.as_slice() {
                    [k, v] => {
                        ColType::Map(Box::new(ColType::parse(k)?), Box::new(ColType::parse(v)?))
                    }
                    _ => return Err(unsupported(format!("type {t:?}"))),
                }
            }
            _ => return Err(unsupported(format!("column type {t:?} is not ported"))),
        })
    }

    /// `ReadStatePrefix` (`column.CustomSerialization`), read before the data of a block
    /// with rows.
    pub(crate) fn read_prefix(&self, r: &mut Reader) -> Result<()> {
        match self {
            ColType::LowCardinality(_) => {
                let v = r.u64()?;
                if v != 1 {
                    return Err(unsupported(
                        "LowCardinality: invalid key serialization version value",
                    ));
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
            _ => Ok(()),
        }
    }

    /// Decode `rows` values.
    pub(crate) fn decode(&self, r: &mut Reader, rows: usize) -> Result<ColData> {
        Ok(match self {
            ColType::String => ColData::Strings(read_strings(r, rows)?),
            ColType::UInt8 => ColData::UInt8(r.bytes(rows)?),
            ColType::UInt32 => {
                let mut v = Vec::with_capacity(rows.min(1 << 16));
                for _ in 0..rows {
                    v.push(r.u32()?);
                }
                ColData::UInt32(v)
            }
            ColType::Bool => ColData::Bool(r.bytes(rows)?),
            ColType::Uuid => {
                let mut v = Vec::with_capacity(rows.min(1 << 16));
                for _ in 0..rows {
                    let b = r.bytes(16)?;
                    let a = <[u8; 16]>::try_from(b.as_slice())
                        .map_err(|_| unsupported("short UUID"))?;
                    v.push(a);
                }
                ColData::Uuid(v)
            }
            ColType::Fixed(w) | ColType::FixedString(w) => {
                r.skip(
                    w.checked_mul(rows)
                        .ok_or_else(|| unsupported("block too big"))?,
                )?;
                ColData::Skipped(rows)
            }
            ColType::Nothing => {
                r.skip(rows)?;
                ColData::Skipped(rows)
            }
            ColType::Array(t) => {
                let offsets = read_offsets(r, rows)?;
                let total = offsets.last().copied().unwrap_or(0);
                let inner = t.decode(r, total)?;
                match inner {
                    ColData::Strings(values) => {
                        let mut out = Vec::with_capacity(rows);
                        let mut it = values.into_iter();
                        let mut prev = 0usize;
                        for &o in &offsets {
                            out.push(it.by_ref().take(o - prev).collect());
                            prev = o;
                        }
                        ColData::ArrayStrings(out)
                    }
                    _ => ColData::Skipped(rows),
                }
            }
            ColType::Nullable(t) => {
                r.skip(rows)?;
                t.decode(r, rows)?;
                ColData::Skipped(rows)
            }
            ColType::LowCardinality(t) => {
                if rows != 0 {
                    let ser = r.u64()?;
                    let key_width = match ser & 0xff {
                        0 => 1,
                        1 => 2,
                        2 => 4,
                        3 => 8,
                        _ => {
                            return Err(unsupported(
                                "LowCardinality: invalid index serialization version value",
                            ));
                        }
                    };
                    if ser & (1 << 9) == 0 {
                        return Err(unsupported(
                            "LowCardinality: additional keys bit is missing",
                        ));
                    }
                    let dict_rows = usize::try_from(r.u64()?)
                        .map_err(|_| unsupported("LowCardinality: dictionary too big"))?;
                    let dict_type = match t.as_ref() {
                        ColType::Nullable(inner) => inner.as_ref(),
                        other => other,
                    };
                    dict_type.decode(r, dict_rows)?;
                    let key_rows = usize::try_from(r.u64()?)
                        .map_err(|_| unsupported("LowCardinality: too many keys"))?;
                    r.skip(
                        key_rows
                            .checked_mul(key_width)
                            .ok_or_else(|| unsupported("block too big"))?,
                    )?;
                }
                ColData::Skipped(rows)
            }
            ColType::Tuple(ts) => {
                for t in ts {
                    t.decode(r, rows)?;
                }
                ColData::Skipped(rows)
            }
            ColType::Map(k, v) => {
                let offsets = read_offsets(r, rows)?;
                let total = offsets.last().copied().unwrap_or(0);
                k.decode(r, total)?;
                v.decode(r, total)?;
                ColData::Skipped(rows)
            }
        })
    }
}

fn read_strings(r: &mut Reader, rows: usize) -> Result<Vec<Vec<u8>>> {
    let mut v = Vec::with_capacity(rows.min(1 << 16));
    for _ in 0..rows {
        v.push(r.str_bytes()?);
    }
    Ok(v)
}

fn read_offsets(r: &mut Reader, rows: usize) -> Result<Vec<usize>> {
    let mut offsets = Vec::with_capacity(rows.min(1 << 16));
    let mut prev = 0usize;
    for _ in 0..rows {
        let o = usize::try_from(r.u64()?).map_err(|_| unsupported("array offset too big"))?;
        if o < prev || o > 1_000_000_000 {
            return Err(unsupported("invalid array offsets"));
        }
        offsets.push(o);
        prev = o;
    }
    Ok(offsets)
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
            Some(ColType::Fixed(1))
        );
        assert_eq!(
            ColType::parse("Tuple(a String, b Array(UInt8))").ok(),
            Some(ColType::Tuple(vec![
                ColType::String,
                ColType::Array(Box::new(ColType::UInt8))
            ]))
        );
        assert_eq!(
            ColType::parse("Map(LowCardinality(String), Decimal(38, 2))").ok(),
            Some(ColType::Map(
                Box::new(ColType::LowCardinality(Box::new(ColType::String))),
                Box::new(ColType::Fixed(16))
            ))
        );
        assert_eq!(
            ColType::parse("DateTime64(3, 'Asia/Tokyo')").ok(),
            Some(ColType::Fixed(8))
        );
        assert!(ColType::parse("Object('json')").is_err());
        assert!(ColType::parse("Array(String").is_err());
    }

    #[test]
    fn decodes_array_of_strings() {
        // offsets [1, 1, 3] then "a", "b", "cd"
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
            .and_then(|t| t.decode(&mut r, 3))
            .ok();
        assert_eq!(
            d,
            Some(ColData::ArrayStrings(vec![
                vec![b"a".to_vec()],
                vec![],
                vec![b"b".to_vec(), b"cd".to_vec()]
            ]))
        );
    }
}

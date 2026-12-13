//! The error texts of Go's `encoding/asn1.Unmarshal` for the fixed struct shapes
//! `crypto/x509` decodes private keys into (`pkcs8`, `ecPrivateKey`, `pkcs1PrivateKey`).
//! Only the structure is checked (as Go's decoder does); key semantics stay in `tls.rs`.

/// A field of a Go struct as `encoding/asn1` sees it.
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    /// Go `int` (`parseInt64`).
    Int,
    /// `*big.Int` (`parseBigInt`, i.e. `checkInteger`).
    BigInt,
    /// `asn1.ObjectIdentifier`.
    Oid,
    /// `[]byte` (OCTET STRING).
    Octets,
    /// `asn1.BitString`.
    Bits,
    /// `asn1.RawValue` (any element).
    Raw,
    /// A nested struct (SEQUENCE) with its Go type name.
    Seq(&'static str, &'static [Field]),
    /// A slice of structs (SEQUENCE OF).
    SeqOf(&'static [Field]),
}

/// A struct field and its `asn1:"..."` parameters.
#[derive(Clone, Copy)]
pub(crate) struct Field {
    pub kind: Kind,
    pub optional: bool,
    /// `explicit,tag:n`.
    pub explicit: Option<u8>,
}

const fn f(kind: Kind) -> Field {
    Field {
        kind,
        optional: false,
        explicit: None,
    }
}

const fn opt(kind: Kind) -> Field {
    Field {
        kind,
        optional: true,
        explicit: None,
    }
}

const fn opt_explicit(kind: Kind, tag: u8) -> Field {
    Field {
        kind,
        optional: true,
        explicit: Some(tag),
    }
}

const ALGORITHM_IDENTIFIER: &[Field] = &[f(Kind::Oid), opt(Kind::Raw)];

/// `crypto/x509.pkcs8`.
pub(crate) const PKCS8: Field = f(Kind::Seq(
    "pkcs8",
    &[
        f(Kind::Int),
        f(Kind::Seq("AlgorithmIdentifier", ALGORITHM_IDENTIFIER)),
        f(Kind::Octets),
    ],
));

/// `crypto/x509.ecPrivateKey`.
pub(crate) const EC_PRIVATE_KEY: Field = f(Kind::Seq(
    "ecPrivateKey",
    &[
        f(Kind::Int),
        f(Kind::Octets),
        opt_explicit(Kind::Oid, 0),
        opt_explicit(Kind::Bits, 1),
    ],
));

const ADDITIONAL_PRIME: &[Field] = &[f(Kind::BigInt), f(Kind::BigInt), f(Kind::BigInt)];

/// `crypto/x509.pkcs1PrivateKey`.
pub(crate) const PKCS1_PRIVATE_KEY: Field = f(Kind::Seq(
    "pkcs1PrivateKey",
    &[
        f(Kind::Int),
        f(Kind::BigInt),
        f(Kind::Int),
        f(Kind::BigInt),
        f(Kind::BigInt),
        f(Kind::BigInt),
        opt(Kind::BigInt),
        opt(Kind::BigInt),
        opt(Kind::BigInt),
        opt(Kind::SeqOf(ADDITIONAL_PRIME)),
    ],
));

fn syntax(m: &str) -> String {
    format!("asn1: syntax error: {m}")
}

fn structural(m: &str) -> String {
    format!("asn1: structure error: {m}")
}

struct Tl {
    class: u8,
    compound: bool,
    tag: u64,
    len: usize,
}

/// `parseBase128Int`.
fn base128(b: &[u8], mut off: usize) -> Result<(u64, usize), String> {
    let mut v: u64 = 0;
    let mut shifted = 0;
    while let Some(&c) = b.get(off) {
        if shifted == 5 {
            return Err(structural("base 128 integer too large"));
        }
        if shifted == 0 && c == 0x80 {
            return Err(syntax("integer is not minimally encoded"));
        }
        v = (v << 7) | u64::from(c & 0x7f);
        off += 1;
        shifted += 1;
        if c & 0x80 == 0 {
            if v > i32::MAX as u64 {
                return Err(structural("base 128 integer too large"));
            }
            return Ok((v, off));
        }
    }
    Err(syntax("truncated base 128 integer"))
}

/// `parseTagAndLength` (called with at least one byte).
fn tag_and_length(b: &[u8], mut off: usize) -> Result<(Tl, usize), String> {
    let Some(&c) = b.get(off) else {
        return Err("asn1: internal error in parseTagAndLength".into());
    };
    off += 1;
    let mut t = Tl {
        class: c >> 6,
        compound: c & 0x20 != 0,
        tag: u64::from(c & 0x1f),
        len: 0,
    };
    if t.tag == 0x1f {
        let (v, o) = base128(b, off)?;
        off = o;
        if v < 0x1f {
            return Err(syntax("non-minimal tag"));
        }
        t.tag = v;
    }
    let Some(&c) = b.get(off) else {
        return Err(syntax("truncated tag or length"));
    };
    off += 1;
    if c & 0x80 == 0 {
        t.len = usize::from(c & 0x7f);
        return Ok((t, off));
    }
    let n = usize::from(c & 0x7f);
    if n == 0 {
        return Err(syntax("indefinite length found (not DER)"));
    }
    let mut len: usize = 0;
    for _ in 0..n {
        let Some(&c) = b.get(off) else {
            return Err(syntax("truncated tag or length"));
        };
        off += 1;
        if len >= 1 << 23 {
            return Err(structural("length too large"));
        }
        len = (len << 8) | usize::from(c);
        if len == 0 {
            return Err(structural("superfluous leading zeros in length"));
        }
    }
    if len < 0x80 {
        return Err(structural("non-minimal length"));
    }
    t.len = len;
    Ok((t, off))
}

/// `checkInteger`.
fn check_integer(b: &[u8]) -> Result<(), String> {
    match b {
        [] => Err(structural("empty integer")),
        [0, x, ..] if x & 0x80 == 0 => Err(structural("integer not minimally-encoded")),
        [0xff, x, ..] if x & 0x80 != 0 => Err(structural("integer not minimally-encoded")),
        _ => Ok(()),
    }
}

fn parse_oid(b: &[u8]) -> Result<(), String> {
    if b.is_empty() {
        return Err(syntax("zero length OBJECT IDENTIFIER"));
    }
    let mut off = 0;
    while off < b.len() {
        off = base128(b, off)?.1;
    }
    Ok(())
}

fn parse_bits(b: &[u8]) -> Result<(), String> {
    let Some(&pad) = b.first() else {
        return Err(syntax("zero length BIT STRING"));
    };
    let last = b.last().copied().unwrap_or(0);
    if pad > 7 || (b.len() == 1 && pad > 0) || last & ((1u8 << pad.min(7)) - 1) != 0 {
        return Err(syntax("invalid padding bits in BIT STRING"));
    }
    Ok(())
}

/// The universal tag, compound flag and Go type name `getUniversalType` gives a kind
/// (`None`: matches any element).
fn universal(k: Kind) -> Option<(u64, bool, &'static str)> {
    match k {
        Kind::Int => Some((2, false, "int")),
        Kind::BigInt => Some((2, false, "")),
        Kind::Oid => Some((6, false, "ObjectIdentifier")),
        Kind::Octets => Some((4, false, "")),
        Kind::Bits => Some((3, false, "BitString")),
        Kind::Raw => None,
        Kind::Seq(name, _) => Some((16, true, name)),
        Kind::SeqOf(_) => Some((16, true, "")),
    }
}

/// `parseField`: the offset after the field, or Go's error text.
fn parse_field(b: &[u8], init: usize, field: Field) -> Result<usize, String> {
    if init == b.len() {
        return if field.optional {
            Ok(init)
        } else {
            Err(syntax("sequence truncated"))
        };
    }
    let (mut t, mut off) = tag_and_length(b, init)?;
    if let Some(n) = field.explicit {
        if off == b.len() {
            return Err(structural("explicit tag has no child"));
        }
        if t.class == 2 && t.tag == u64::from(n) && (t.len == 0 || t.compound) {
            if t.len == 0 {
                return Err(structural("zero length explicit tag was not an asn1.Flag"));
            }
            (t, off) = tag_and_length(b, off)?;
        } else if field.optional {
            return Ok(init);
        } else {
            return Err(structural("explicitly tagged member didn't match"));
        }
    }
    if let Some((tag, compound, name)) = universal(field.kind)
        && (t.class != 0 || t.tag != tag || t.compound != compound)
    {
        if field.optional {
            return Ok(init);
        }
        // Go prints `%+v` of its fieldParameters (a pointer for tagged fields); the
        // parameters here are always the plain ones.
        return Err(structural(&format!(
            "tags don't match ({tag} vs {{class:{} tag:{} length:{} isCompound:{}}}) \
             {{optional:false explicit:false application:false private:false \
             defaultValue:<nil> tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false}} \
             {name} @{off}",
            t.class, t.tag, t.len, t.compound
        )));
    }
    let end = off
        .checked_add(t.len)
        .filter(|&e| e <= b.len())
        .ok_or_else(|| syntax("data truncated"))?;
    let inner = b.get(off..end).unwrap_or_default();
    match field.kind {
        Kind::Int => {
            check_integer(inner)?;
            if inner.len() > 8 {
                return Err(structural("integer too large"));
            }
        }
        Kind::BigInt => check_integer(inner)?,
        Kind::Oid => parse_oid(inner)?,
        Kind::Bits => parse_bits(inner)?,
        Kind::Octets | Kind::Raw => {}
        Kind::Seq(_, fields) => {
            let mut o = 0;
            for &fl in fields {
                o = parse_field(inner, o, fl)?;
            }
        }
        Kind::SeqOf(fields) => {
            // parseSequenceOf: element tags and lengths first, then each element.
            let mut o = 0;
            let mut elems = Vec::new();
            while o < inner.len() {
                let (et, eo) = tag_and_length(inner, o)?;
                if et.class != 0 || !et.compound || et.tag != 16 {
                    return Err(structural("sequence tag mismatch"));
                }
                let e = eo
                    .checked_add(et.len)
                    .filter(|&e| e <= inner.len())
                    .ok_or_else(|| syntax("truncated sequence"))?;
                elems.push(o);
                o = e;
            }
            for start in elems {
                parse_field(
                    inner,
                    start,
                    f(Kind::Seq("pkcs1AdditionalRSAPrime", fields)),
                )?;
            }
        }
    }
    Ok(end)
}

/// `asn1.Unmarshal(der, &v)` for a struct shape: `Ok(rest offset)` or Go's error text.
pub(crate) fn unmarshal(der: &[u8], shape: Field) -> Result<usize, String> {
    parse_field(der, 0, shape)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_error_texts() {
        let e = |d: &[u8]| unmarshal(d, PKCS8).err().unwrap_or_default();
        assert_eq!(e(b""), "asn1: syntax error: sequence truncated");
        assert_eq!(e(b"x"), "asn1: syntax error: truncated tag or length");
        assert_eq!(
            e(&[0x30, 0x03, 0x02, 0x01, 0x00]),
            "asn1: syntax error: sequence truncated"
        );
        assert_eq!(
            e(&[0x30, 0x80]),
            "asn1: syntax error: indefinite length found (not DER)"
        );
        assert_eq!(
            e(&[0x30, 0x81, 0x05]),
            "asn1: structure error: non-minimal length"
        );
        assert_eq!(e(&[0x30, 0x05, 0x02]), "asn1: syntax error: data truncated");
        assert_eq!(
            e(&[0x30, 0x04, 0x02, 0x02, 0x00, 0x01]),
            "asn1: structure error: integer not minimally-encoded"
        );
        assert_eq!(
            e(&[0x30, 0x03, 0x04, 0x01, 0x00]),
            "asn1: structure error: tags don't match (2 vs {class:0 tag:4 length:1 isCompound:false}) \
             {optional:false explicit:false application:false private:false defaultValue:<nil> \
             tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false} int @2"
        );
        // A SEC 1 key decodes as ecPrivateKey; trailing data is the caller's business.
        let ec = [0x30, 0x06, 0x02, 0x01, 0x01, 0x04, 0x01, 0x07, 0xff];
        assert_eq!(unmarshal(&ec, EC_PRIVATE_KEY), Ok(8));
    }
}

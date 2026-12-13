//! The subset of Go's `encoding/asn1` (Go 1.27.3) `Unmarshal` the encrypted-key code paths
//! use, with Go's acceptance rules: `parseTagAndLength` (DER lengths, high tag numbers),
//! struct fields matched in order with `optional` defaults, trailing elements of a SEQUENCE
//! ignored, `ObjectIdentifier`, `int` (`parseInt64`), `*big.Int`, `[]byte` (OCTET STRING),
//! `BitString` and `RawValue`. Every caller maps a failure to one fixed Go text, so only
//! whether Go accepts matters here; the reasons are not kept.

/// A failed `asn1.Unmarshal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bad;

pub type R<T> = std::result::Result<T, Bad>;

pub const CLASS_UNIVERSAL: u8 = 0;
pub const CLASS_CONTEXT: u8 = 2;
pub const TAG_INTEGER: u32 = 2;
pub const TAG_BIT_STRING: u32 = 3;
pub const TAG_OCTET_STRING: u32 = 4;
pub const TAG_OID: u32 = 6;
pub const TAG_SEQUENCE: u32 = 16;

/// One element as `parseTagAndLength` saw it.
#[derive(Debug, Clone, Copy)]
pub struct Elem<'a> {
    pub class: u8,
    pub compound: bool,
    pub tag: u32,
    /// The contents (`innerBytes`).
    pub content: &'a [u8],
    /// The whole element (`RawValue.FullBytes`).
    pub full: &'a [u8],
}

/// `parseBase128Int`.
fn base128(b: &[u8], mut off: usize) -> R<(u32, usize)> {
    let mut v: i64 = 0;
    let mut shifted = 0;
    while let Some(&x) = b.get(off) {
        if shifted == 5 {
            return Err(Bad);
        }
        v <<= 7;
        if shifted == 0 && x == 0x80 {
            return Err(Bad);
        }
        v |= i64::from(x & 0x7f);
        off += 1;
        if x & 0x80 == 0 {
            return u32::try_from(v)
                .ok()
                .filter(|&v| v <= i32::MAX as u32)
                .map(|v| (v, off))
                .ok_or(Bad);
        }
        shifted += 1;
    }
    Err(Bad)
}

/// `parseTagAndLength`: (class, compound, tag, length) of the element at `off` and the
/// offset after its identifier and length (the length is not checked against the buffer).
fn header(b: &[u8], off: usize) -> R<(u8, bool, u32, usize, usize)> {
    let &t0 = b.get(off).ok_or(Bad)?;
    let mut off = off + 1;
    let class = t0 >> 6;
    let compound = t0 & 0x20 != 0;
    let mut tag = u32::from(t0 & 0x1f);
    if tag == 0x1f {
        let (t, o) = base128(b, off)?;
        if t < 0x1f {
            return Err(Bad);
        }
        tag = t;
        off = o;
    }
    let &l0 = b.get(off).ok_or(Bad)?;
    off += 1;
    let len = if l0 & 0x80 == 0 {
        usize::from(l0)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 {
            return Err(Bad);
        }
        let mut len = 0usize;
        for _ in 0..n {
            let &x = b.get(off).ok_or(Bad)?;
            off += 1;
            if len >= 1 << 23 {
                return Err(Bad);
            }
            len = (len << 8) | usize::from(x);
            if len == 0 {
                return Err(Bad);
            }
        }
        if len < 0x80 {
            return Err(Bad);
        }
        len
    };
    Ok((class, compound, tag, len, off))
}

/// `parseTagAndLength` followed by the `invalidLength` check: the element at `off`.
pub fn element(b: &[u8], off: usize) -> R<(Elem<'_>, usize)> {
    let start = off;
    let (class, compound, tag, len, off) = header(b, off)?;
    let end = off.checked_add(len).ok_or(Bad)?;
    let content = b.get(off..end).ok_or(Bad)?;
    let full = b.get(start..end).ok_or(Bad)?;
    Ok((
        Elem {
            class,
            compound,
            tag,
            content,
            full,
        },
        end,
    ))
}

/// The fields of one SEQUENCE (or of the top-level `Unmarshal` input), parsed in order.
pub struct Fields<'a> {
    b: &'a [u8],
    off: usize,
}

impl<'a> Fields<'a> {
    pub fn new(b: &'a [u8]) -> Fields<'a> {
        Fields { b, off: 0 }
    }

    /// The bytes after the fields parsed so far (`Unmarshal`'s `rest`).
    pub fn rest(&self) -> &'a [u8] {
        self.b.get(self.off..).unwrap_or_default()
    }

    /// A field of a universal type (`class`/`tag`/`compound` as `getUniversalType` gives
    /// them); `optional` fields whose tag does not match, or that are missing, are `None`.
    pub fn typed(&mut self, tag: u32, compound: bool, optional: bool) -> R<Option<Elem<'a>>> {
        if self.off == self.b.len() {
            return if optional { Ok(None) } else { Err(Bad) };
        }
        let (e, next) = element_tag_only(self.b, self.off)?;
        if e.0 != CLASS_UNIVERSAL || e.2 != tag || e.1 != compound {
            return if optional { Ok(None) } else { Err(Bad) };
        }
        let (e, next2) = element(self.b, self.off)?;
        debug_assert!(next2 >= next);
        self.off = next2;
        Ok(Some(e))
    }

    /// A `RawValue` field (any class and tag).
    pub fn raw(&mut self, optional: bool) -> R<Option<Elem<'a>>> {
        if self.off == self.b.len() {
            return if optional { Ok(None) } else { Err(Bad) };
        }
        let (e, next) = element(self.b, self.off)?;
        self.off = next;
        Ok(Some(e))
    }

    /// A SEQUENCE (struct) field: its fields.
    pub fn seq(&mut self) -> R<Fields<'a>> {
        let e = self.typed(TAG_SEQUENCE, true, false)?.ok_or(Bad)?;
        Ok(Fields::new(e.content))
    }

    /// An optional struct field (`pkix.AlgorithmIdentifier` with `asn1:"optional"`).
    pub fn opt_seq(&mut self) -> R<Option<Fields<'a>>> {
        Ok(self
            .typed(TAG_SEQUENCE, true, true)?
            .map(|e| Fields::new(e.content)))
    }

    /// An `ObjectIdentifier` field.
    pub fn oid(&mut self) -> R<Vec<u32>> {
        let e = self.typed(TAG_OID, false, false)?.ok_or(Bad)?;
        parse_oid(e.content)
    }

    /// A `[]byte` field (OCTET STRING).
    pub fn bytes(&mut self) -> R<&'a [u8]> {
        Ok(self
            .typed(TAG_OCTET_STRING, false, false)?
            .ok_or(Bad)?
            .content)
    }

    /// An `int` field (`parseInt64` on 64-bit platforms).
    pub fn int(&mut self) -> R<i64> {
        let e = self.typed(TAG_INTEGER, false, false)?.ok_or(Bad)?;
        parse_int64(e.content)
    }

    /// A `*big.Int` field: (negative, magnitude big-endian without leading zeros).
    pub fn big(&mut self, optional: bool) -> R<Option<BigInt>> {
        match self.typed(TAG_INTEGER, false, optional)? {
            Some(e) => parse_big(e.content).map(Some),
            None => Ok(None),
        }
    }

    /// `pkix.AlgorithmIdentifier`: (Algorithm, Parameters.FullBytes).
    pub fn alg_id(&mut self) -> R<(Vec<u32>, &'a [u8])> {
        let mut f = self.seq()?;
        let oid = f.oid()?;
        let params = f.raw(true)?.map(|e| e.full).unwrap_or_default();
        Ok((oid, params))
    }

    /// A field `asn1:"optional,explicit,tag:N"` of a universal type: `Ok(None)` when absent.
    /// As Go's `parseField`: the wrapper's header is read with `parseTagAndLength` alone (its
    /// length is not checked), the inner element follows it directly and must fit in the
    /// whole input, and parsing goes on after the inner element.
    pub fn explicit(&mut self, n: u32, tag: u32, compound: bool) -> Explicit<'a> {
        if self.off == self.b.len() {
            return Explicit::Absent;
        }
        let Ok((oc, ocomp, otag, olen, ohdr)) = header(self.b, self.off) else {
            return Explicit::Bad;
        };
        if oc != CLASS_CONTEXT || otag != n || !(olen == 0 || ocomp) {
            return Explicit::Absent;
        }
        if olen == 0 {
            // Go: "zero length explicit tag was not an asn1.Flag".
            return Explicit::Bad;
        }
        let Ok((ic, icomp, itag, ilen, ihdr)) = header(self.b, ohdr) else {
            return Explicit::Bad;
        };
        if ic != CLASS_UNIVERSAL || itag != tag || icomp != compound {
            // Go resets to the field's start and leaves it at its default.
            return Explicit::Absent;
        }
        let Some(end) = ihdr.checked_add(ilen).filter(|&e| e <= self.b.len()) else {
            return Explicit::Bad;
        };
        self.off = end;
        Explicit::Present(Elem {
            class: ic,
            compound: icomp,
            tag: itag,
            content: &self.b[ihdr..end],
            full: &self.b[ohdr..end],
        })
    }
}

/// The outcome of an explicitly tagged optional field.
pub enum Explicit<'a> {
    Absent,
    Present(Elem<'a>),
    Bad,
}

/// (class, compound, tag) of the element at `off` and the offset after its identifier and
/// length; `parseTagAndLength`'s own errors.
fn element_tag_only(b: &[u8], off: usize) -> R<((u8, bool, u32), usize)> {
    let &t0 = b.get(off).ok_or(Bad)?;
    let mut off = off + 1;
    let mut tag = u32::from(t0 & 0x1f);
    if tag == 0x1f {
        let (t, o) = base128(b, off)?;
        if t < 0x1f {
            return Err(Bad);
        }
        tag = t;
        off = o;
    }
    // Length errors come before the tag comparison in Go.
    let &l0 = b.get(off).ok_or(Bad)?;
    off += 1;
    if l0 & 0x80 != 0 {
        let n = usize::from(l0 & 0x7f);
        if n == 0 {
            return Err(Bad);
        }
        let mut len = 0usize;
        for _ in 0..n {
            let &x = b.get(off).ok_or(Bad)?;
            off += 1;
            if len >= 1 << 23 {
                return Err(Bad);
            }
            len = (len << 8) | usize::from(x);
            if len == 0 {
                return Err(Bad);
            }
        }
        if len < 0x80 {
            return Err(Bad);
        }
    }
    Ok(((t0 >> 6, t0 & 0x20 != 0, tag), off))
}

/// `parseObjectIdentifier`.
pub fn parse_oid(b: &[u8]) -> R<Vec<u32>> {
    if b.is_empty() {
        return Err(Bad);
    }
    let (v, mut off) = base128(b, 0)?;
    let mut s = if v < 80 {
        vec![v / 40, v % 40]
    } else {
        vec![2, v - 80]
    };
    while off < b.len() {
        let (v, o) = base128(b, off)?;
        s.push(v);
        off = o;
    }
    Ok(s)
}

/// `ObjectIdentifier.String()`.
pub fn oid_string(o: &[u32]) -> String {
    o.iter().map(u32::to_string).collect::<Vec<_>>().join(".")
}

/// `checkInteger`.
fn check_integer(b: &[u8]) -> R<()> {
    match b {
        [] => Err(Bad),
        [_] => Ok(()),
        [0, x, ..] if x & 0x80 == 0 => Err(Bad),
        [0xff, x, ..] if x & 0x80 != 0 => Err(Bad),
        _ => Ok(()),
    }
}

/// `parseInt64`.
pub fn parse_int64(b: &[u8]) -> R<i64> {
    check_integer(b)?;
    if b.len() > 8 {
        return Err(Bad);
    }
    let mut v: i64 = 0;
    for &x in b {
        v = (v << 8) | i64::from(x);
    }
    let shift = 64 - 8 * b.len() as u32;
    Ok(if shift >= 64 {
        v
    } else {
        (v << shift) >> shift
    })
}

/// A `*big.Int` as sign and big-endian magnitude (no leading zero bytes; zero is empty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BigInt {
    pub negative: bool,
    pub magnitude: Vec<u8>,
}

impl BigInt {
    /// `Sign() > 0`.
    pub fn positive(&self) -> bool {
        !self.negative && !self.magnitude.is_empty()
    }
}

/// `parseBigInt`.
pub fn parse_big(b: &[u8]) -> R<BigInt> {
    check_integer(b)?;
    let negative = b.first().is_some_and(|x| x & 0x80 != 0);
    if negative {
        // Two's complement magnitude: not needed by the callers (they only reject it).
        return Ok(BigInt {
            negative,
            magnitude: vec![1],
        });
    }
    let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    Ok(BigInt {
        negative: false,
        magnitude: b.get(start..).unwrap_or_default().to_vec(),
    })
}

/// `parseBitString`: Go's checks only.
pub fn check_bit_string(b: &[u8]) -> R<()> {
    let Some((&pad, rest)) = b.split_first() else {
        return Err(Bad);
    };
    if pad > 7 || (rest.is_empty() && pad > 0) {
        return Err(Bad);
    }
    if let Some(&last) = rest.last()
        && last & ((1u8 << pad) - 1) != 0
    {
        return Err(Bad);
    }
    Ok(())
}

/// DER writing for the keys re-encoded as Go's `x509.MarshalPKCS8PrivateKey` does.
pub mod write {
    pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = content.len();
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let bytes: Vec<u8> = n
                .to_be_bytes()
                .iter()
                .copied()
                .skip_while(|&b| b == 0)
                .collect();
            out.push(0x80 | bytes.len() as u8);
            out.extend_from_slice(&bytes);
        }
        out.extend_from_slice(content);
        out
    }

    /// A non-negative INTEGER from a big-endian magnitude.
    pub fn uint(magnitude: &[u8]) -> Vec<u8> {
        let start = magnitude
            .iter()
            .position(|&x| x != 0)
            .unwrap_or(magnitude.len());
        let m = magnitude.get(start..).unwrap_or_default();
        let mut c = Vec::with_capacity(m.len() + 1);
        if m.first().is_none_or(|&b| b & 0x80 != 0) {
            c.push(0);
        }
        c.extend_from_slice(m);
        tlv(0x02, &c)
    }

    pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_and_ints() {
        assert!(element(&[0x30, 0x81, 0x05, 0, 0, 0, 0, 0], 0).is_err()); // non-minimal
        assert!(element(&[0x30, 0x80], 0).is_err()); // indefinite
        assert!(element(&[0x04, 0x02, 1], 0).is_err()); // truncated
        assert_eq!(parse_int64(&[0xff]), Ok(-1));
        assert_eq!(parse_int64(&[0x00, 0x80]), Ok(128));
        assert!(parse_int64(&[0x00, 0x7f]).is_err());
        assert_eq!(
            oid_string(&parse_oid(&[0x2a, 0x86, 0x48]).unwrap()),
            "1.2.840"
        );
        assert_eq!(write::uint(&[0x80]), vec![2, 2, 0, 0x80]);
        assert_eq!(write::uint(&[]), vec![2, 1, 0]);
    }
}

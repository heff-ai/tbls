//! SQLite's `Mem` semantics for the read-only evaluator: storage classes, the text/number
//! conversions of vdbemem.c / util.c (`sqlite3AtoF`, `sqlite3Atoi64`, `sqlite3VdbeIntValue`,
//! `sqlite3VdbeRealValue`, `sqlite3VdbeMemNumerify`, `applyNumericAffinity`,
//! `sqlite3VdbeMemCast`), `sqlite3MemCompare` with the built-in collations, and the
//! arithmetic of the VDBE's `OP_Add` .. `OP_Remainder`.

use std::cmp::Ordering;

use crate::file::Value;
use crate::schema::{AFF_BLOB, AFF_INTEGER, AFF_NONE, AFF_NUMERIC, AFF_REAL, AFF_TEXT};

thread_local! {
    /// The database's text encoding while a statement is evaluated (1 UTF-8, 2 UTF-16le,
    /// 3 UTF-16be): SQLite keeps TEXT values in it, so their bytes (`sqlite3_value_blob`,
    /// `CAST(t AS BLOB)`, `hex()`), BINARY comparisons and the text of a BLOB depend on it.
    static ENC: std::cell::Cell<u8> = const { std::cell::Cell::new(1) };
}

/// The current text encoding (see `ENC`).
pub fn enc() -> u8 {
    ENC.with(std::cell::Cell::get)
}

/// Set the text encoding for this thread; returns the previous one.
pub fn set_enc(e: u8) -> u8 {
    ENC.with(|c| c.replace(e))
}

/// Sets the text encoding for a statement's evaluation and restores the previous one.
pub struct EncGuard(u8);

impl EncGuard {
    pub fn new(e: u8) -> EncGuard {
        EncGuard(set_enc(e))
    }
}

impl Drop for EncGuard {
    fn drop(&mut self) {
        set_enc(self.0);
    }
}

/// The bytes of a TEXT value in the database encoding (`sqlite3VdbeMemTranslate` from UTF-8).
pub fn text_to_db(t: &[u8]) -> Vec<u8> {
    match enc() {
        2 | 3 => {
            let be = enc() == 3;
            let mut out = Vec::with_capacity(t.len() * 2);
            for u in crate::text::utf8_to_utf16(t) {
                let b = if be { u.to_be_bytes() } else { u.to_le_bytes() };
                out.extend_from_slice(&b);
            }
            out
        }
        _ => t.to_vec(),
    }
}

/// The text of bytes held in the database encoding (`sqlite3VdbeMemTranslate` to UTF-8).
pub fn db_to_text(b: &[u8]) -> Vec<u8> {
    match enc() {
        2 | 3 => crate::text::utf16_to_utf8(b, enc() == 3),
        _ => b.to_vec(),
    }
}

/// One value. TEXT holds the bytes SQLite holds (UTF-8, possibly invalid).
#[derive(Debug, Clone, PartialEq)]
pub enum V {
    Null,
    Int(i64),
    Real(f64),
    Text(Vec<u8>),
    Blob(Vec<u8>),
}

impl V {
    pub fn from_value(v: &Value) -> V {
        match v {
            Value::Null => V::Null,
            Value::Integer(i) => V::Int(*i),
            Value::Real(r) => V::Real(*r),
            Value::Text(t) => V::Text(crate::text::to_go_bytes(t).into_owned()),
            Value::Blob(b) => V::Blob(b.clone()),
        }
    }

    pub fn to_value(&self) -> Value {
        match self {
            V::Null => Value::Null,
            V::Int(i) => Value::Integer(*i),
            V::Real(r) => Value::Real(*r),
            V::Text(t) => Value::Text(crate::text::from_go_bytes(t).into_owned()),
            V::Blob(b) => Value::Blob(b.clone()),
        }
    }

    pub fn text(s: impl Into<Vec<u8>>) -> V {
        V::Text(s.into())
    }

    pub fn is_null(&self) -> bool {
        matches!(self, V::Null)
    }

    /// `sqlite3_value_type` code: 1 integer, 2 real, 3 text, 4 blob, 5 null.
    pub fn type_name(&self) -> &'static str {
        match self {
            V::Null => "null",
            V::Int(_) => "integer",
            V::Real(_) => "real",
            V::Text(_) => "text",
            V::Blob(_) => "blob",
        }
    }

    /// `sqlite3_value_text` (None for NULL; a BLOB's bytes are read in the database
    /// encoding).
    pub fn as_text(&self) -> Option<Vec<u8>> {
        match self {
            V::Null => None,
            V::Int(i) => Some(i.to_string().into_bytes()),
            V::Real(r) => Some(crate::text::real_text(*r).into_bytes()),
            V::Text(t) => Some(t.clone()),
            V::Blob(b) => Some(db_to_text(b)),
        }
    }

    /// `sqlite3_value_blob` bytes (numbers as their text; TEXT in the database encoding).
    pub fn as_bytes(&self) -> Vec<u8> {
        match self {
            V::Text(t) => text_to_db(t),
            V::Blob(b) => b.clone(),
            _ => self.as_text().map(|t| text_to_db(&t)).unwrap_or_default(),
        }
    }

    /// `sqlite3VdbeIntValue`.
    pub fn as_int(&self) -> i64 {
        match self {
            V::Null => 0,
            V::Int(i) => *i,
            V::Real(r) => real_to_i64(*r),
            V::Text(t) | V::Blob(t) => atoi64(t).1,
        }
    }

    /// `sqlite3VdbeRealValue`.
    pub fn as_real(&self) -> f64 {
        match self {
            V::Null => 0.0,
            V::Int(i) => *i as f64,
            V::Real(r) => *r,
            V::Text(t) | V::Blob(t) => atof(t).1,
        }
    }

    /// `sqlite3VdbeBooleanValue(p, ifNull)`.
    pub fn truth(&self) -> Option<bool> {
        match self {
            V::Null => None,
            V::Int(i) => Some(*i != 0),
            _ => Some(self.as_real() != 0.0),
        }
    }

    /// `numericType`: the value as an INTEGER or REAL for arithmetic (NULL stays NULL).
    pub fn numeric(&self) -> V {
        match self {
            V::Null | V::Int(_) | V::Real(_) => self.clone(),
            V::Text(t) | V::Blob(t) => {
                let (rc, r) = atof(t);
                if rc <= 0 {
                    if rc & 2 == 0 && atoi64(t).0 <= 1 {
                        V::Int(atoi64(t).1)
                    } else {
                        V::Real(r)
                    }
                } else if rc & 2 == 0 && atoi64(t).0 == 0 {
                    V::Int(atoi64(t).1)
                } else {
                    V::Real(r)
                }
            }
        }
    }
}

/// `sqlite3RealToI64`.
pub fn real_to_i64(r: f64) -> i64 {
    if r < -9_223_372_036_854_774_784.0 {
        return i64::MIN;
    }
    if r > 9_223_372_036_854_774_784.0 {
        return i64::MAX;
    }
    r as i64
}

/// `sqlite3RealSameAsInt`.
pub fn real_same_as_int(r: f64, i: i64) -> bool {
    let r2 = i as f64;
    r == 0.0
        || (r.to_bits() == r2.to_bits()
            && (-2_251_799_813_685_248..2_251_799_813_685_248).contains(&i))
}

pub fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `sqlite3AtoF` over the bytes up to the first NUL (as `sqlite3MemRealValueRC` passes a
/// zero-terminated copy): `(rc, value)` with rc > 0 for a well-formed number (bit 2: a
/// decimal point or exponent), rc < 0 when only a prefix is a number, 0 when none is.
pub fn atof(b: &[u8]) -> (i32, f64) {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    let z = b.get(..end).unwrap_or_default();
    let at = |i: usize| z.get(i).copied().unwrap_or(0);
    let mut i = 0usize;
    let mut neg = false;
    let mut s: u64 = 0;
    let mut d: i32 = 0;
    let mut m_state: i32 = 0;
    loop {
        let c = at(i);
        if c.is_ascii_digit() {
            break;
        }
        if c == b'-' || c == b'+' {
            neg = c == b'-';
            i += 1;
            break;
        }
        if is_space(c) {
            i += 1;
            continue;
        }
        break;
    }
    if at(i).is_ascii_digit() {
        m_state = 1;
        while at(i).is_ascii_digit() {
            s = s * 10 + u64::from(at(i) - b'0');
            i += 1;
            if s >= (u64::MAX - 9) / 10 {
                m_state = 9;
                while at(i).is_ascii_digit() {
                    i += 1;
                    d += 1;
                }
                break;
            }
        }
    }
    if at(i) == b'.' {
        i += 1;
        if at(i).is_ascii_digit() {
            m_state |= 1;
            while at(i).is_ascii_digit() {
                if s < (u64::MAX - 9) / 10 {
                    s = s * 10 + u64::from(at(i) - b'0');
                    d -= 1;
                } else {
                    m_state = 11;
                }
                i += 1;
            }
        } else if m_state == 0 {
            return (0, 0.0);
        }
        m_state |= 2;
    } else if m_state == 0 {
        return (0, 0.0);
    }
    if at(i) == b'e' || at(i) == b'E' {
        let save = i;
        i += 1;
        let mut esign = 1;
        if at(i) == b'-' {
            esign = -1;
            i += 1;
        } else if at(i) == b'+' {
            i += 1;
        }
        if at(i).is_ascii_digit() {
            let mut exp: i32 = 0;
            while at(i).is_ascii_digit() {
                exp = if exp < 10000 {
                    exp * 10 + i32::from(at(i) - b'0')
                } else {
                    10000
                };
                i += 1;
            }
            m_state |= 2;
            d += esign * exp;
        } else {
            i = save;
        }
    }
    let mut r = if s == 0 {
        m_state |= 4;
        0.0
    } else {
        super::fp::fp10convert2(s, d)
    };
    if neg {
        r = -r;
    }
    if i >= z.len() {
        return (m_state, r);
    }
    if z.get(i..).is_some_and(|t| t.iter().all(|&c| is_space(c))) {
        return (m_state, r);
    }
    ((0xffff_fff0_u32 as i32) | m_state, r)
}

/// `sqlite3Atoi64` over all the bytes: `(rc, value)`; rc 0 exact, 1 extra text, 2 overflow,
/// 3 exactly 9223372036854775808, -1 no digits.
pub fn atoi64(z: &[u8]) -> (i32, i64) {
    let mut i = 0usize;
    while z.get(i).copied().is_some_and(is_space) {
        i += 1;
    }
    let mut neg = false;
    match z.get(i) {
        Some(b'-') => {
            neg = true;
            i += 1;
        }
        Some(b'+') => i += 1,
        _ => {}
    }
    let start = i;
    while z.get(i) == Some(&b'0') {
        i += 1;
    }
    let digits_at = i;
    let mut u: u64 = 0;
    let mut n = 0usize;
    while let Some(c) = z.get(digits_at + n).filter(|c| c.is_ascii_digit()) {
        u = u.wrapping_mul(10).wrapping_add(u64::from(c - b'0'));
        n += 1;
    }
    let mut v: i64 = if u > i64::MAX as u64 {
        if neg { i64::MIN } else { i64::MAX }
    } else if neg {
        -(u as i64)
    } else {
        u as i64
    };
    let mut rc = 0;
    if n == 0 && start == digits_at {
        rc = -1;
    } else if z
        .get(digits_at + n..)
        .is_some_and(|t| t.iter().any(|&c| !is_space(c)))
    {
        rc = 1;
    }
    if n < 19 {
        return (rc, v);
    }
    let digits = z.get(digits_at..digits_at + n).unwrap_or_default();
    let j = if n > 19 {
        Ordering::Greater
    } else {
        digits.cmp(b"9223372036854775808".as_slice())
    };
    match j {
        Ordering::Less => (rc, v),
        _ => {
            v = if neg { i64::MIN } else { i64::MAX };
            if j == Ordering::Greater {
                (2, v)
            } else if neg {
                (rc, v)
            } else {
                (3, v)
            }
        }
    }
}

/// `applyNumericAffinity(p, bTryForInt)` of a TEXT value (other values unchanged).
pub fn numeric_affinity(v: V, try_for_int: bool) -> V {
    let V::Text(t) = &v else { return v };
    let (rc, r) = atof(t);
    if rc <= 0 {
        return v;
    }
    if rc & 2 == 0 {
        let ix = real_to_i64(r);
        if real_same_as_int(r, ix) {
            return V::Int(ix);
        }
        let (arc, ai) = atoi64(t);
        if arc == 0 {
            return V::Int(ai);
        }
    }
    if try_for_int {
        return integer_affinity(r);
    }
    V::Real(r)
}

/// `sqlite3VdbeIntegerAffinity` of a REAL.
fn integer_affinity(r: f64) -> V {
    let ix = real_to_i64(r);
    if r == ix as f64 && ix > i64::MIN && ix < i64::MAX {
        V::Int(ix)
    } else {
        V::Real(r)
    }
}

/// `applyAffinity` (column affinity, comparison affinity).
pub fn apply_affinity(v: V, aff: u8) -> V {
    if aff >= AFF_NUMERIC {
        match v {
            V::Int(_) => v,
            V::Real(r) => {
                if aff <= AFF_REAL {
                    integer_affinity(r)
                } else {
                    v
                }
            }
            V::Text(_) => numeric_affinity(v, true),
            _ => v,
        }
    } else if aff == AFF_TEXT {
        match v {
            V::Int(_) | V::Real(_) => V::Text(v.as_bytes()),
            _ => v,
        }
    } else {
        v
    }
}

/// `sqlite3VdbeMemNumerify`.
pub fn numerify(v: &V) -> V {
    match v {
        V::Null | V::Int(_) | V::Real(_) => v.clone(),
        V::Text(t) | V::Blob(t) => {
            let (rc, r) = atof(t);
            let (arc, ai) = atoi64(t);
            if rc & 2 == 0 && arc < 2 {
                return V::Int(ai);
            }
            let ix = real_to_i64(r);
            if real_same_as_int(r, ix) {
                V::Int(ix)
            } else {
                V::Real(r)
            }
        }
    }
}

/// `sqlite3VdbeMemCast(p, sqlite3AffinityType(type))`.
pub fn cast(v: &V, aff: u8) -> V {
    if v.is_null() {
        return V::Null;
    }
    match aff {
        AFF_BLOB => match v {
            V::Blob(_) => v.clone(),
            _ => V::Blob(v.as_bytes()),
        },
        AFF_NUMERIC => numerify(v),
        AFF_INTEGER => V::Int(v.as_int()),
        AFF_REAL => V::Real(v.as_real()),
        // TEXT (and FLEXNUM never comes from a type name).
        _ if aff == AFF_TEXT => V::Text(match v {
            V::Blob(b) => db_to_text(b),
            _ => v.as_text().unwrap_or_default(),
        }),
        _ => numerify(v),
    }
}

/// A collating sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coll {
    Binary,
    NoCase,
    RTrim,
}

impl Coll {
    pub fn from_name(name: Option<&str>) -> Coll {
        match name {
            Some(n) if n.eq_ignore_ascii_case("nocase") => Coll::NoCase,
            Some(n) if n.eq_ignore_ascii_case("rtrim") => Coll::RTrim,
            _ => Coll::Binary,
        }
    }

    pub fn compare(self, a: &[u8], b: &[u8]) -> Ordering {
        match self {
            // BINARY is memcmp in the database encoding (NOCASE and RTRIM are UTF-8 only).
            Coll::Binary if enc() != 1 => text_to_db(a).cmp(&text_to_db(b)),
            Coll::Binary => a.cmp(b),
            Coll::NoCase => {
                let n = a.len().min(b.len());
                for k in 0..n {
                    let x = a.get(k).copied().unwrap_or(0).to_ascii_lowercase();
                    let y = b.get(k).copied().unwrap_or(0).to_ascii_lowercase();
                    if x != y {
                        return x.cmp(&y);
                    }
                }
                a.len().cmp(&b.len())
            }
            Coll::RTrim => {
                let ta = a.len() - a.iter().rev().take_while(|&&c| c == b' ').count();
                let tb = b.len() - b.iter().rev().take_while(|&&c| c == b' ').count();
                a.get(..ta)
                    .unwrap_or_default()
                    .cmp(b.get(..tb).unwrap_or_default())
            }
        }
    }
}

/// `sqlite3IntFloatCompare`.
fn int_float_compare(i: i64, r: f64) -> Ordering {
    if r.is_nan() {
        return Ordering::Greater;
    }
    if r < -9_223_372_036_854_775_808.0 {
        return Ordering::Greater;
    }
    if r >= 9_223_372_036_854_775_808.0 {
        return Ordering::Less;
    }
    let y = r as i64;
    if i < y {
        return Ordering::Less;
    }
    if i > y {
        return Ordering::Greater;
    }
    let fi = i as f64;
    fi.partial_cmp(&r).unwrap_or(Ordering::Equal)
}

/// `sqlite3MemCompare`: NULL < numbers < TEXT (by collation) < BLOB.
pub fn mem_compare(a: &V, b: &V, coll: Coll) -> Ordering {
    let rank = |v: &V| match v {
        V::Null => 0,
        V::Int(_) | V::Real(_) => 1,
        V::Text(_) => 2,
        V::Blob(_) => 3,
    };
    match (a, b) {
        (V::Int(x), V::Int(y)) => x.cmp(y),
        (V::Real(x), V::Real(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
        (V::Int(x), V::Real(y)) => int_float_compare(*x, *y),
        (V::Real(x), V::Int(y)) => int_float_compare(*y, *x).reverse(),
        (V::Text(x), V::Text(y)) => coll.compare(x, y),
        (V::Blob(x), V::Blob(y)) => x.cmp(y),
        _ => rank(a).cmp(&rank(b)),
    }
}

/// The affinity conversions `OP_Eq` .. `OP_Ge` apply before comparing.
pub fn compare_with_affinity(a: &V, b: &V, aff: u8, coll: Coll) -> Option<Ordering> {
    if a.is_null() || b.is_null() {
        return None;
    }
    let (mut x, mut y) = (a.clone(), b.clone());
    let is_str = |v: &V| matches!(v, V::Text(_));
    if aff >= AFF_NUMERIC {
        if is_str(&x) || is_str(&y) {
            if is_str(&x) {
                x = numeric_affinity(x, false);
            }
            if is_str(&y) {
                y = numeric_affinity(y, false);
            }
        }
    } else if aff == AFF_TEXT && (is_str(&x) || is_str(&y)) {
        if matches!(x, V::Int(_) | V::Real(_)) {
            x = V::Text(x.as_bytes());
        }
        if matches!(y, V::Int(_) | V::Real(_)) {
            y = V::Text(y.as_bytes());
        }
    }
    Some(mem_compare(&x, &y, coll))
}

/// `sqlite3CompareAffinity`-style combination of two expression affinities (0 = none).
pub fn compare_affinity(aff1: u8, aff2: u8) -> u8 {
    if aff1 > AFF_NONE && aff2 > AFF_NONE {
        if aff1 >= AFF_NUMERIC || aff2 >= AFF_NUMERIC {
            AFF_NUMERIC
        } else {
            AFF_BLOB
        }
    } else {
        (if aff1 <= AFF_NONE { aff2 } else { aff1 }) | AFF_NONE
    }
}

/// The arithmetic operators. `op`: b'+', b'-', b'*', b'/', b'%'.
pub fn arith(op: u8, a: &V, b: &V) -> V {
    let (x, y) = (a.numeric(), b.numeric());
    if let (V::Int(i), V::Int(j)) = (&x, &y) {
        let (i, j) = (*i, *j);
        let r = match op {
            b'+' => i.checked_add(j),
            b'-' => i.checked_sub(j),
            b'*' => i.checked_mul(j),
            b'/' => {
                if j == 0 {
                    return V::Null;
                }
                if j == -1 && i == i64::MIN {
                    None
                } else {
                    Some(i / j)
                }
            }
            _ => {
                if j == 0 {
                    return V::Null;
                }
                let j = if j == -1 { 1 } else { j };
                Some(i % j)
            }
        };
        if let Some(r) = r {
            return V::Int(r);
        }
    } else if x.is_null() || y.is_null() {
        return V::Null;
    }
    let (ra, rb) = (x.as_real(), y.as_real());
    let r = match op {
        b'+' => ra + rb,
        b'-' => ra - rb,
        b'*' => ra * rb,
        b'/' => {
            if rb == 0.0 {
                return V::Null;
            }
            ra / rb
        }
        _ => {
            // sqlite3VdbeIntValue of the operands as they were (TEXT '1e2' is 1).
            let ia = a.as_int();
            let ib = b.as_int();
            if ib == 0 {
                return V::Null;
            }
            let ib = if ib == -1 { 1 } else { ib };
            (ia % ib) as f64
        }
    };
    if r.is_nan() { V::Null } else { V::Real(r) }
}

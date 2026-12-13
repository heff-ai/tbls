//! The SQL functions of the Go build (func.c, printf.c of SQLite 3.54.1, the rtree and
//! compile-option functions, go-sqlite3's user-authentication callbacks) for the read-only
//! evaluator; JSON is in [`super::json`], date and time in [`super::date`]. The FTS auxiliary
//! functions fail outside a full-text query as in SQLite (`unable to use function ...`).

use std::cmp::Ordering;

use super::value::{Coll, V, atof, mem_compare, numeric_affinity};
use super::{Engine, runtime};
use crate::Error;

/// `SQLITE_MAX_LENGTH` of the build.
const MAX_LENGTH: usize = 1_000_000_000;

/// `SQLITE_LIMIT_LIKE_PATTERN_LENGTH`.
const MAX_LIKE_PATTERN: usize = 50_000;

pub fn check_size(n: usize) -> Result<(), Error> {
    if n > MAX_LENGTH {
        return Err(runtime("string or blob too big"));
    }
    Ok(())
}

pub fn unhex_bytes(h: &[u8]) -> Option<Vec<u8>> {
    if !h.len().is_multiple_of(2) {
        return None;
    }
    let d = |c: u8| -> Option<u8> { (c as char).to_digit(16).map(|x| x as u8) };
    h.chunks(2)
        .map(|p| Some(d(*p.first()?)? << 4 | d(*p.get(1)?)?))
        .collect()
}

/// `sqlite3Utf8Read`: one character from `z[*i..]`.
pub fn utf8_read(z: &[u8], i: &mut usize) -> u32 {
    let Some(&c0) = z.get(*i) else { return 0 };
    *i += 1;
    let mut c = u32::from(c0);
    if c >= 0xc0 {
        c = match c0 {
            0xc0..=0xdf => u32::from(c0 - 0xc0),
            0xe0..=0xef => u32::from(c0 - 0xe0),
            0xf0..=0xf7 => u32::from(c0 - 0xf0),
            0xf8..=0xfb => u32::from(c0 - 0xf8),
            0xfc..=0xfd => u32::from(c0 - 0xfc),
            _ => 0,
        };
        while let Some(&b) = z.get(*i) {
            if b & 0xc0 != 0x80 {
                break;
            }
            c = (c << 6).wrapping_add(u32::from(b & 0x3f));
            *i += 1;
        }
        if c < 0x80 || (c & 0xFFFF_F800) == 0xD800 || (c & 0xFFFF_FFFE) == 0xFFFE {
            c = 0xFFFD;
        }
    }
    c
}

/// The bytes of a C string (up to the first NUL).
fn cstr(b: &[u8]) -> &[u8] {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    b.get(..n).unwrap_or_default()
}

/// `SQLITE_SKIP_UTF8`-style character count up to the first NUL.
fn char_len(b: &[u8]) -> usize {
    let z = cstr(b);
    let mut i = 0;
    let mut n = 0;
    while i < z.len() {
        let c = z.get(i).copied().unwrap_or(0);
        i += 1;
        if c >= 0xc0 {
            while z.get(i).is_some_and(|b| b & 0xc0 == 0x80) {
                i += 1;
            }
        }
        n += 1;
    }
    n
}

fn encode_utf8(c: u32, out: &mut Vec<u8>) {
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

const NO_MATCH: u8 = 1;
const NO_WILDCARD_MATCH: u8 = 2;
const MATCH: u8 = 0;

struct CompareInfo {
    match_all: u32,
    match_one: u32,
    match_set: u32,
    no_case: bool,
}

/// `patternCompare` of func.c.
fn pattern_compare(pat: &[u8], s: &[u8], info: &CompareInfo, match_other: u32) -> u8 {
    let (mut p, mut z) = (0usize, 0usize);
    let mut escaped: Option<usize> = None;
    let lower = |c: u32| -> u32 {
        if c < 0x80 {
            u32::from((c as u8).to_ascii_lowercase())
        } else {
            c
        }
    };
    loop {
        let c = utf8_read(pat, &mut p);
        if c == 0 {
            break;
        }
        if c == info.match_all && c != 0 {
            let mut c = utf8_read(pat, &mut p);
            while c == info.match_all || (c == info.match_one && info.match_one != 0) {
                if c == info.match_one && utf8_read(s, &mut z) == 0 {
                    return NO_WILDCARD_MATCH;
                }
                c = utf8_read(pat, &mut p);
            }
            if c == 0 {
                return MATCH;
            }
            if c == match_other {
                if info.match_set == 0 {
                    c = utf8_read(pat, &mut p);
                    if c == 0 {
                        return NO_WILDCARD_MATCH;
                    }
                } else {
                    // "[...]" right after "*".
                    let back = p - 1;
                    while z < s.len() && s.get(z) != Some(&0) {
                        let r = pattern_compare(
                            pat.get(back..).unwrap_or_default(),
                            s.get(z..).unwrap_or_default(),
                            info,
                            match_other,
                        );
                        if r != NO_MATCH {
                            return r;
                        }
                        let b = s.get(z).copied().unwrap_or(0);
                        z += 1;
                        if b >= 0xc0 {
                            while s.get(z).is_some_and(|x| x & 0xc0 == 0x80) {
                                z += 1;
                            }
                        }
                    }
                    return NO_WILDCARD_MATCH;
                }
            }
            if c < 0x80 {
                let stop: Vec<u8> = if info.no_case {
                    vec![
                        (c as u8).to_ascii_uppercase(),
                        (c as u8).to_ascii_lowercase(),
                    ]
                } else {
                    vec![c as u8]
                };
                loop {
                    while z < s.len() && s.get(z).is_some_and(|b| *b != 0 && !stop.contains(b)) {
                        z += 1;
                    }
                    if z >= s.len() || s.get(z) == Some(&0) {
                        break;
                    }
                    z += 1;
                    let r = pattern_compare(
                        pat.get(p..).unwrap_or_default(),
                        s.get(z..).unwrap_or_default(),
                        info,
                        match_other,
                    );
                    if r != NO_MATCH {
                        return r;
                    }
                }
            } else {
                loop {
                    let c2 = utf8_read(s, &mut z);
                    if c2 == 0 {
                        break;
                    }
                    if c2 != c {
                        continue;
                    }
                    let r = pattern_compare(
                        pat.get(p..).unwrap_or_default(),
                        s.get(z..).unwrap_or_default(),
                        info,
                        match_other,
                    );
                    if r != NO_MATCH {
                        return r;
                    }
                }
            }
            return NO_WILDCARD_MATCH;
        }
        let mut c = c;
        if c == match_other {
            if info.match_set == 0 {
                c = utf8_read(pat, &mut p);
                if c == 0 {
                    return NO_MATCH;
                }
                escaped = Some(p);
            } else {
                let mut prior_c = 0u32;
                let mut seen = false;
                let mut invert = false;
                let cs = utf8_read(s, &mut z);
                if cs == 0 {
                    return NO_MATCH;
                }
                let mut c2 = utf8_read(pat, &mut p);
                if c2 == u32::from(b'^') {
                    invert = true;
                    c2 = utf8_read(pat, &mut p);
                }
                if c2 == u32::from(b']') {
                    if cs == u32::from(b']') {
                        seen = true;
                    }
                    c2 = utf8_read(pat, &mut p);
                }
                while c2 != 0 && c2 != u32::from(b']') {
                    let next = pat.get(p).copied().unwrap_or(0);
                    if c2 == u32::from(b'-') && next != b']' && next != 0 && prior_c > 0 {
                        c2 = utf8_read(pat, &mut p);
                        if cs >= prior_c && cs <= c2 {
                            seen = true;
                        }
                        prior_c = 0;
                    } else {
                        if cs == c2 {
                            seen = true;
                        }
                        prior_c = c2;
                    }
                    c2 = utf8_read(pat, &mut p);
                }
                if c2 == 0 || !(seen ^ invert) {
                    return NO_MATCH;
                }
                continue;
            }
        }
        let c2 = utf8_read(s, &mut z);
        if c == c2 {
            continue;
        }
        if info.no_case && lower(c) == lower(c2) && c < 0x80 && c2 < 0x80 {
            continue;
        }
        if c == info.match_one && escaped != Some(p) && c2 != 0 {
            continue;
        }
        return NO_MATCH;
    }
    if z >= s.len() || s.get(z) == Some(&0) {
        MATCH
    } else {
        NO_MATCH
    }
}

fn like(args: &[V], glob: bool) -> Result<V, Error> {
    let pat = args.first().cloned().unwrap_or(V::Null);
    let s = args.get(1).cloned().unwrap_or(V::Null);
    // sqlite3_value_bytes: the pattern's UTF-8 length.
    let pb = pat.as_text().unwrap_or_default();
    if pb.len() > MAX_LIKE_PATTERN {
        return Err(runtime("LIKE or GLOB pattern too complex"));
    }
    let mut info = if glob {
        CompareInfo {
            match_all: u32::from(b'*'),
            match_one: u32::from(b'?'),
            match_set: u32::from(b'['),
            no_case: false,
        }
    } else {
        CompareInfo {
            match_all: u32::from(b'%'),
            match_one: u32::from(b'_'),
            match_set: 0,
            no_case: true,
        }
    };
    let escape = if let Some(e) = args.get(2) {
        let Some(eb) = e.as_text() else {
            return Ok(V::Null);
        };
        let eb = cstr(&eb).to_vec();
        if char_len(&eb) != 1 {
            return Err(runtime("ESCAPE expression must be a single character"));
        }
        let mut i = 0;
        let esc = utf8_read(&eb, &mut i);
        if esc == info.match_all {
            info.match_all = 0;
        }
        if esc == info.match_one {
            info.match_one = 0;
        }
        esc
    } else {
        info.match_set
    };
    let (Some(a), Some(b)) = (s.as_text(), pat.as_text()) else {
        return Ok(V::Null);
    };
    Ok(V::Int(i64::from(
        pattern_compare(cstr(&b), cstr(&a), &info, escape) == MATCH,
    )))
}

/// `sqlite3FpDecode`: digits, decimal point position, sign; `None` for NaN/Inf
/// (`Some(Err(neg))`).
pub struct Fp {
    pub neg: bool,
    pub digits: Vec<u8>,
    pub idp: i32,
    /// 1 infinity, 2 NaN.
    pub special: u8,
}

pub fn fp_decode(r: f64, i_round: i32, mx_round: i32) -> Fp {
    if r.is_nan() {
        return Fp {
            neg: false,
            digits: Vec::new(),
            idp: 0,
            special: 2,
        };
    }
    let neg = r < 0.0;
    let a = r.abs();
    if a == 0.0 {
        return Fp {
            neg: false,
            digits: vec![b'0'],
            idp: 1,
            special: 0,
        };
    }
    if a.is_infinite() {
        return Fp {
            neg,
            digits: Vec::new(),
            idp: 0,
            special: 1,
        };
    }
    let nd: i64 = if i_round <= 0 || i_round >= 18 {
        18
    } else {
        i64::from(i_round) + 1
    };
    let (mut z, mut idp) = super::fp::decimal_digits(a, nd as i32);
    let mut n = z.len() as i32;
    let mut i_round = i_round;
    if i_round <= 0 {
        i_round = idp - i_round;
        if i_round == 0 && z.first().is_some_and(|&c| c >= b'5') {
            i_round = 1;
            z.insert(0, b'0');
            n += 1;
            idp += 1;
        }
    }
    let at = |z: &[u8], k: i32| z.get(k as usize).copied().unwrap_or(b'0');
    if i_round > 0 && (i_round < n || n > mx_round) {
        if i_round > mx_round {
            i_round = mx_round;
        }
        if i_round == 17 {
            let value =
                |v2: u64, p: i32| -> f64 { format!("{v2}e{p}").parse::<f64>().unwrap_or(f64::NAN) };
            let exp = idp - n;
            if at(&z, 15) == b'9' && at(&z, 14) == b'9' {
                let mut jj = 14;
                while jj > 0 && at(&z, jj - 1) == b'9' {
                    jj -= 1;
                }
                let v2 = if jj == 0 {
                    1
                } else {
                    z.iter()
                        .take(jj as usize)
                        .fold(0u64, |v, c| v * 10 + u64::from(c - b'0'))
                        + 1
                };
                if a == value(v2, exp + n - jj) {
                    i_round = jj + 1;
                }
            } else if idp >= n || (at(&z, 15) == b'0' && at(&z, 14) == b'0' && at(&z, 13) == b'0') {
                let mut jj = 13;
                while jj > 1 && at(&z, jj - 1) == b'0' {
                    jj -= 1;
                }
                let v2 = z
                    .iter()
                    .take(jj as usize)
                    .fold(0u64, |v, c| v * 10 + u64::from(c - b'0'));
                if a == value(v2, exp + n - jj) {
                    i_round = jj + 1;
                }
            }
        }
        let round_up = at(&z, i_round) >= b'5';
        z.truncate(i_round as usize);
        while (z.len() as i32) < i_round {
            z.push(b'0');
        }
        if round_up {
            let mut j = i_round as usize;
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
    }
    while z.len() > 1 && z.last() == Some(&b'0') {
        z.pop();
    }
    if z.is_empty() {
        z.push(b'0');
    }
    Fp {
        neg,
        digits: z,
        idp,
        special: 0,
    }
}

/// The `%f` / `%e` / `%g` conversions of `sqlite3_str_vappendf`.
#[allow(clippy::too_many_arguments)]
fn fmt_float(
    out: &mut Vec<u8>,
    r: f64,
    xtype: u8,
    precision: Option<i64>,
    width: i64,
    flags: &Flags,
    upper: bool,
) {
    let mut precision = precision.unwrap_or(6).min(100_000_000);
    let i_round = match xtype {
        b'f' => -(precision as i32),
        b'g' => {
            if precision == 0 {
                precision = 1;
            }
            precision as i32
        }
        _ => precision as i32 + 1,
    };
    let s = fp_decode(r, i_round, if flags.altform2 { 20 } else { 16 });
    let mut buf: Vec<u8> = Vec::new();
    let prefix: Option<u8>;
    if s.special == 2 {
        buf.extend_from_slice(if flags.zeropad { b"null" } else { b"NaN" });
        pad(out, &buf, width, flags.left, false, None);
        return;
    }
    let (digits, idp) = if s.special == 1 {
        if flags.zeropad {
            (vec![b'9'], 1000)
        } else {
            let mut b: Vec<u8> = Vec::new();
            if s.neg {
                b.push(b'-');
            } else if let Some(p) = flags.prefix {
                b.push(p);
            }
            b.extend_from_slice(b"Inf");
            pad(out, &b, width, flags.left, false, None);
            return;
        }
    } else {
        (s.digits.clone(), s.idp)
    };
    if s.neg {
        if flags.alternate && flags.prefix.is_none() && xtype == b'f' && idp <= i_round {
            prefix = None;
        } else {
            prefix = Some(b'-');
        }
    } else {
        prefix = flags.prefix;
    }
    let mut xtype = xtype;
    let exp = idp - 1;
    let flag_rtz;
    if xtype == b'g' {
        precision -= 1;
        flag_rtz = !flags.alternate;
        if exp < -4 || i64::from(exp) > precision {
            xtype = b'e';
        } else {
            precision -= i64::from(exp);
            xtype = b'f';
        }
    } else {
        flag_rtz = flags.altform2;
    }
    let mut e2: i64 = if xtype == b'e' { 0 } else { i64::from(idp) - 1 };
    let flag_dp = precision > 0 || flags.alternate || flags.altform2;
    if let Some(p) = prefix {
        buf.push(p);
    }
    let n = digits.len() as i64;
    let mut j: i64 = 0;
    if e2 < 0 {
        buf.push(b'0');
    } else if flags.thousands {
        while e2 >= 0 {
            buf.push(if j < n {
                let c = digits.get(j as usize).copied().unwrap_or(b'0');
                j += 1;
                c
            } else {
                b'0'
            });
            if e2 % 3 == 0 && e2 > 1 {
                buf.push(b',');
            }
            e2 -= 1;
        }
    } else {
        j = (e2 + 1).min(n);
        buf.extend_from_slice(digits.get(..j as usize).unwrap_or_default());
        e2 -= j;
        if e2 >= 0 {
            buf.extend(std::iter::repeat_n(b'0', (e2 + 1) as usize));
            e2 = -1;
        }
    }
    if flag_dp {
        buf.push(b'.');
    }
    if e2 < -1 && precision > 0 {
        let nn = (-1 - e2).min(precision);
        buf.extend(std::iter::repeat_n(b'0', nn as usize));
        precision -= nn;
    }
    if precision > 0 {
        let nn = (n - j).min(precision);
        if nn > 0 {
            buf.extend_from_slice(
                digits
                    .get(j as usize..(j + nn) as usize)
                    .unwrap_or_default(),
            );
            precision -= nn;
        }
        if precision > 0 && !flag_rtz {
            buf.extend(std::iter::repeat_n(b'0', precision as usize));
        }
    }
    if flag_rtz && flag_dp {
        while buf.last() == Some(&b'0') {
            buf.pop();
        }
        if buf.last() == Some(&b'.') {
            if flags.altform2 {
                buf.push(b'0');
            } else {
                buf.pop();
            }
        }
    }
    if xtype == b'e' {
        let mut exp = idp - 1;
        buf.push(if upper { b'E' } else { b'e' });
        if exp < 0 {
            buf.push(b'-');
            exp = -exp;
        } else {
            buf.push(b'+');
        }
        if exp >= 100 {
            buf.push(b'0' + (exp / 100) as u8);
            exp %= 100;
        }
        buf.push(b'0' + (exp / 10) as u8);
        buf.push(b'0' + (exp % 10) as u8);
    }
    pad(out, &buf, width, flags.left, flags.zeropad, prefix);
}

fn pad(out: &mut Vec<u8>, buf: &[u8], width: i64, left: bool, zero: bool, prefix: Option<u8>) {
    let len = buf.len() as i64;
    if len >= width {
        out.extend_from_slice(buf);
        return;
    }
    let n = (width - len) as usize;
    if left {
        out.extend_from_slice(buf);
        out.extend(std::iter::repeat_n(b' ', n));
    } else if !zero {
        out.extend(std::iter::repeat_n(b' ', n));
        out.extend_from_slice(buf);
    } else {
        let adj = usize::from(prefix.is_some()).min(buf.len());
        out.extend_from_slice(buf.get(..adj).unwrap_or_default());
        out.extend(std::iter::repeat_n(b'0', n));
        out.extend_from_slice(buf.get(adj..).unwrap_or_default());
    }
}

#[derive(Default)]
struct Flags {
    left: bool,
    prefix: Option<u8>,
    alternate: bool,
    altform2: bool,
    zeropad: bool,
    thousands: bool,
}

/// `printf()` / `format()` (`sqlite3_str_vappendf` with SQL arguments).
pub(crate) fn printf(args: &[V]) -> Result<V, Error> {
    let Some(fmt) = args.first().and_then(V::as_text) else {
        return Ok(V::Null);
    };
    let fmt = cstr(&fmt).to_vec();
    let mut ai = 1usize;
    let mut next_arg = || -> Option<V> {
        let v = args.get(ai).cloned();
        if v.is_some() {
            ai += 1;
        }
        v
    };
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0usize;
    let at = |k: usize| fmt.get(k).copied().unwrap_or(0);
    while i < fmt.len() {
        let c = at(i);
        if c != b'%' {
            out.push(c);
            i += 1;
            continue;
        }
        i += 1;
        if i >= fmt.len() {
            out.push(b'%');
            break;
        }
        let mut f = Flags::default();
        loop {
            match at(i) {
                b'-' => f.left = true,
                b'+' => f.prefix = Some(b'+'),
                b' ' => {
                    if f.prefix.is_none() {
                        f.prefix = Some(b' ')
                    }
                }
                b'#' => f.alternate = true,
                b'!' => f.altform2 = true,
                b'0' => f.zeropad = true,
                b',' => f.thousands = true,
                _ => break,
            }
            i += 1;
        }
        let mut width: i64 = 0;
        if at(i) == b'*' {
            width = next_arg().map(|v| v.as_int()).unwrap_or(0);
            if width < 0 {
                f.left = true;
                width = if width >= -2_147_483_647 { -width } else { 0 };
            }
            i += 1;
        } else {
            while at(i).is_ascii_digit() {
                width = (width * 10 + i64::from(at(i) - b'0')) & 0x7fff_ffff;
                i += 1;
            }
        }
        width = width.min(100_000_000);
        let mut precision: Option<i64> = None;
        if at(i) == b'.' {
            i += 1;
            if at(i) == b'*' {
                let mut p = next_arg().map(|v| v.as_int()).unwrap_or(0);
                i += 1;
                if p < 0 {
                    p = if p >= -2_147_483_647 { -p } else { -1 };
                }
                precision = if p < 0 { None } else { Some(p) };
            } else {
                let mut p: i64 = 0;
                while at(i).is_ascii_digit() {
                    p = (p * 10 + i64::from(at(i) - b'0')) & 0x7fff_ffff;
                    i += 1;
                }
                precision = Some(p);
            }
        }
        // Length modifiers are ignored.
        while at(i) == b'l' {
            i += 1;
        }
        let t = at(i);
        i += 1;
        match t {
            b'd' | b'i' | b'r' | b'u' | b'x' | b'X' | b'o' | b'p' => {
                let v = next_arg().map(|v| v.as_int()).unwrap_or(0);
                let (neg, mut mag) = if t == b'd' || t == b'i' || t == b'r' {
                    (v < 0, v.unsigned_abs())
                } else {
                    (false, v as u64)
                };
                let base: u64 = match t {
                    b'x' | b'X' | b'p' => 16,
                    b'o' => 8,
                    _ => 10,
                };
                let mut digits: Vec<u8> = Vec::new();
                if t == b'r' {
                    // etORDINAL: the suffix (counted by the precision), no thousands groups.
                    const ORD: &[u8; 8] = b"thstndrd";
                    let mut x = (mag % 10) as usize;
                    if x >= 4 || (mag / 10) % 10 == 1 {
                        x = 0;
                    }
                    digits.push(ORD.get(x * 2 + 1).copied().unwrap_or(b'h'));
                    digits.push(ORD.get(x * 2).copied().unwrap_or(b't'));
                }
                if mag == 0 {
                    digits.push(b'0');
                }
                while mag > 0 {
                    let d = (mag % base) as u8;
                    digits.push(if d < 10 {
                        b'0' + d
                    } else if t == b'X' {
                        b'A' + d - 10
                    } else {
                        b'a' + d - 10
                    });
                    mag /= base;
                }
                if let Some(p) = precision {
                    while (digits.len() as i64) < p {
                        digits.push(b'0');
                    }
                }
                if f.thousands && base == 10 && t != b'r' {
                    let mut g = Vec::new();
                    for (k, d) in digits.iter().enumerate() {
                        if k > 0 && k % 3 == 0 {
                            g.push(b',');
                        }
                        g.push(*d);
                    }
                    digits = g;
                }
                if f.alternate && v != 0 {
                    match t {
                        b'o' => digits.push(b'0'),
                        b'x' => {
                            digits.push(b'x');
                            digits.push(b'0')
                        }
                        b'X' => {
                            digits.push(b'X');
                            digits.push(b'0')
                        }
                        _ => {}
                    }
                }
                let prefix = if neg {
                    Some(b'-')
                } else if t == b'd' || t == b'i' || t == b'r' {
                    f.prefix
                } else {
                    None
                };
                if let Some(p) = prefix {
                    digits.push(p);
                }
                digits.reverse();
                let zero = f.zeropad && precision.is_none() && !f.left;
                if zero && (digits.len() as i64) < width {
                    let adj = usize::from(prefix.is_some());
                    let n = (width - digits.len() as i64) as usize;
                    let mut b = digits.get(..adj).unwrap_or_default().to_vec();
                    b.extend(std::iter::repeat_n(b'0', n));
                    b.extend_from_slice(digits.get(adj..).unwrap_or_default());
                    out.extend(b);
                } else {
                    pad(&mut out, &digits, width, f.left, false, None);
                }
            }
            b'f' | b'e' | b'E' | b'g' | b'G' => {
                let r = next_arg().map(|v| v.as_real()).unwrap_or(0.0);
                let x = t.to_ascii_lowercase();
                fmt_float(&mut out, r, x, precision, width, &f, t.is_ascii_uppercase());
            }
            b'c' => {
                let s = next_arg().and_then(|v| v.as_text()).unwrap_or_default();
                let s = cstr(&s);
                // A NULL or empty argument is one NUL byte.
                let mut ch: Vec<u8> = vec![0];
                if let Some(&b0) = s.first() {
                    ch.clear();
                    ch.push(b0);
                    if b0 >= 0xc0 {
                        for &b in s.iter().skip(1) {
                            if b & 0xc0 != 0x80 {
                                break;
                            }
                            ch.push(b);
                        }
                    }
                }
                let reps = precision.unwrap_or(1).max(0) as usize;
                let mut b = Vec::new();
                for _ in 0..reps
                    .max(1)
                    .min(if precision == Some(0) { 0 } else { usize::MAX })
                {
                    b.extend_from_slice(&ch);
                }
                check_size(b.len())?;
                pad(&mut out, &b, width, f.left, false, None);
            }
            b's' | b'z' => {
                let s = next_arg().and_then(|v| v.as_text()).unwrap_or_default();
                let s = cstr(&s).to_vec();
                let mut take = s.len();
                if let Some(p) = precision {
                    if f.altform2 {
                        // Precision counts characters.
                        let mut k = 0usize;
                        let mut chars = 0i64;
                        while k < s.len() && chars < p {
                            let b = s.get(k).copied().unwrap_or(0);
                            k += 1;
                            if b >= 0xc0 {
                                while s.get(k).is_some_and(|x| x & 0xc0 == 0x80) {
                                    k += 1;
                                }
                            }
                            chars += 1;
                        }
                        take = k;
                    } else {
                        take = take.min(p as usize);
                    }
                }
                let b = s.get(..take).unwrap_or_default();
                let w = if f.altform2 {
                    width + (b.len() as i64 - char_len(b) as i64)
                } else {
                    width
                };
                pad(&mut out, b, w, f.left, false, None);
            }
            b'q' | b'Q' | b'w' => {
                let v = next_arg();
                let s = v.as_ref().and_then(V::as_text);
                let q = if t == b'w' { b'"' } else { b'\'' };
                let alt = f.alternate && t != b'w';
                let (esc, mut need_quote): (Vec<u8>, u8) = match s {
                    None if t == b'Q' => (b"NULL".to_vec(), 0),
                    None => (b"(NULL)".to_vec(), 0),
                    Some(s) => (cstr(&s).to_vec(), u8::from(t == b'Q')),
                };
                // The bytes used: the precision counts bytes (characters with `!`).
                let mut k: i64 = precision.unwrap_or(-1);
                let mut i = 0usize;
                while k != 0 && i < esc.len() {
                    let ch = esc.get(i).copied().unwrap_or(0);
                    if f.altform2 && ch & 0xc0 == 0xc0 {
                        while esc.get(i + 1).is_some_and(|c| c & 0xc0 == 0x80) {
                            i += 1;
                        }
                    }
                    i += 1;
                    k -= 1;
                }
                let used = esc.get(..i).unwrap_or_default();
                let mut alt_on = alt;
                if alt {
                    let n_ctrl = used.iter().filter(|&&c| c <= 0x1f).count();
                    if n_ctrl > 0 || t == b'q' {
                        if t == b'Q' {
                            need_quote = 2;
                        }
                    } else {
                        alt_on = false;
                    }
                }
                let mut b = Vec::new();
                match need_quote {
                    2 => b.extend_from_slice(b"unistr('"),
                    1 => b.push(b'\''),
                    _ => {}
                }
                const HX: &[u8; 16] = b"0123456789abcdef";
                for &ch in used {
                    if alt_on && ch <= 0x1f {
                        b.extend_from_slice(b"\\u00");
                        b.push(if ch >= 0x10 { b'1' } else { b'0' });
                        b.push(HX.get(usize::from(ch & 0xf)).copied().unwrap_or(b'0'));
                        continue;
                    }
                    b.push(ch);
                    if ch == q {
                        b.push(ch);
                    } else if alt_on && ch == b'\\' {
                        b.push(b'\\');
                    }
                }
                match need_quote {
                    2 => b.extend_from_slice(b"')"),
                    1 => b.push(b'\''),
                    _ => {}
                }
                let w = if f.altform2 {
                    width + (b.len() as i64 - char_len(&b) as i64)
                } else {
                    width
                };
                pad(&mut out, &b, w, f.left, false, None);
            }
            b'j' | b'J' => {
                let v = next_arg();
                let s = v.as_ref().and_then(V::as_text).map(|s| cstr(&s).to_vec());
                let mut b = Vec::new();
                match s {
                    None => {
                        if t == b'J' {
                            b.extend_from_slice(b"null");
                        }
                    }
                    Some(esc) => {
                        if t == b'J' {
                            b.push(b'"');
                        }
                        let mut px: i64 = match precision {
                            None => i64::from(i32::MAX),
                            Some(p) => p,
                        };
                        if precision.is_some() && f.altform2 {
                            let mut i = 0i64;
                            while i < px && esc.get(i as usize).is_some_and(|&c| c != 0) {
                                if esc.get(i as usize).is_some_and(|c| c & 0xc0 == 0x80) {
                                    px += 1;
                                }
                                i += 1;
                            }
                            if i == px {
                                while esc.get(px as usize).is_some_and(|c| c & 0xc0 == 0x80) {
                                    px += 1;
                                }
                            }
                        }
                        const HX: &[u8; 16] = b"0123456789abcdef";
                        let mut i = 0i64;
                        while i < px {
                            let Some(&ch) = esc.get(i as usize) else {
                                break;
                            };
                            if ch <= 0x1f || ch == b'"' || ch == b'\\' {
                                b.push(b'\\');
                                if ch > 0x1f {
                                    b.push(ch);
                                } else if (1u32 << ch) & 0x3700 != 0 {
                                    b.push(
                                        b"btn?fr".get(usize::from(ch - 8)).copied().unwrap_or(b'?'),
                                    );
                                } else {
                                    b.extend_from_slice(b"u00");
                                    b.push(HX.get(usize::from(ch >> 4)).copied().unwrap_or(b'0'));
                                    b.push(HX.get(usize::from(ch & 0xf)).copied().unwrap_or(b'0'));
                                }
                            } else {
                                b.push(ch);
                            }
                            i += 1;
                        }
                        if t == b'J' {
                            b.push(b'"');
                        }
                    }
                }
                let len = if f.altform2 {
                    char_len(&b) as i64
                } else {
                    b.len() as i64
                };
                if width > len {
                    let sp = (width - len) as usize;
                    if f.left || b.is_empty() {
                        out.extend_from_slice(&b);
                        out.extend(std::iter::repeat_n(b' ', sp));
                    } else {
                        out.extend(std::iter::repeat_n(b' ', sp));
                        out.extend_from_slice(&b);
                    }
                } else {
                    out.extend_from_slice(&b);
                }
            }
            b'%' => out.push(b'%'),
            // etTOKEN / etSRCITEM outside SQLITE_PRINTF_INTERNAL: the output ends here.
            b'T' | b'S' => break,
            _ => {
                // An unknown conversion ends the output.
                break;
            }
        }
        check_size(out.len())?;
    }
    Ok(V::Text(out))
}

/// `vdbeMemRenderNum` of a REAL: `%!.17g` (NaN and infinities as `NaN`, `Inf`, `-Inf`).
pub fn render_real(r: f64) -> String {
    let mut out = Vec::new();
    let f = Flags {
        altform2: true,
        ..Default::default()
    };
    fmt_float(&mut out, r, b'g', Some(17), 0, &f, false);
    String::from_utf8_lossy(&out).into_owned()
}

fn round(args: &[V]) -> V {
    let mut n: i64 = 0;
    if let Some(a) = args.get(1) {
        if a.is_null() {
            return V::Null;
        }
        n = a.as_int().clamp(0, 30);
    }
    let Some(x) = args.first() else {
        return V::Null;
    };
    if x.is_null() {
        return V::Null;
    }
    let mut r = x.as_real();
    if !(-4_503_599_627_370_496.0..=4_503_599_627_370_496.0).contains(&r) {
        // No fractional part.
    } else if n == 0 {
        r = (r + if r < 0.0 { -0.5 } else { 0.5 }) as i64 as f64;
    } else {
        let mut out = Vec::new();
        let f = Flags {
            altform2: true,
            ..Default::default()
        };
        fmt_float(&mut out, r, b'f', Some(n), 0, &f, false);
        r = atof(&out).1;
    }
    V::Real(r)
}

fn trim(args: &[V], left: bool, right: bool) -> V {
    let Some(x) = args.first().and_then(V::as_text) else {
        return V::Null;
    };
    let set: Vec<Vec<u8>> = match args.get(1) {
        None => vec![b" ".to_vec()],
        Some(y) => {
            let Some(y) = y.as_text() else { return V::Null };
            let y = cstr(&y).to_vec();
            let mut v = Vec::new();
            let mut i = 0;
            while i < y.len() {
                let s = i;
                let b = y.get(i).copied().unwrap_or(0);
                i += 1;
                if b >= 0xc0 {
                    while y.get(i).is_some_and(|c| c & 0xc0 == 0x80) {
                        i += 1;
                    }
                }
                v.push(y.get(s..i).unwrap_or_default().to_vec());
            }
            v
        }
    };
    let mut lo = 0usize;
    let mut hi = x.len();
    if !set.is_empty() {
        if left {
            'l: while lo < hi {
                for c in &set {
                    if hi - lo >= c.len() && x.get(lo..lo + c.len()) == Some(c.as_slice()) {
                        lo += c.len();
                        continue 'l;
                    }
                }
                break;
            }
        }
        if right {
            'r: while hi > lo {
                for c in &set {
                    if hi - lo >= c.len() && x.get(hi - c.len()..hi) == Some(c.as_slice()) {
                        hi -= c.len();
                        continue 'r;
                    }
                }
                break;
            }
        }
    }
    V::Text(x.get(lo..hi).unwrap_or_default().to_vec())
}

fn substr(args: &[V]) -> V {
    let Some(x) = args.first() else {
        return V::Null;
    };
    let p1v = args.get(1).cloned().unwrap_or(V::Null);
    let mut p1 = p1v.as_int();
    let is_blob = matches!(x, V::Blob(_));
    let Some(z) = (match x {
        V::Blob(b) => Some(b.clone()),
        _ => x.as_text(),
    }) else {
        return V::Null;
    };
    if is_blob && z.is_empty() {
        // sqlite3_value_blob of an empty BLOB is a NULL pointer.
        return V::Null;
    }
    let mut len: i64 = 0;
    if is_blob {
        len = z.len() as i64;
    } else if p1 < 0 {
        len = char_len(&z) as i64;
    }
    let mut p2 = match args.get(2) {
        Some(v) => {
            if v.is_null() {
                return V::Null;
            }
            v.as_int()
        }
        None => i64::MAX,
    };
    if p1 == 0 && p1v.is_null() {
        return V::Null;
    }
    if p1 < 0 {
        p1 += len;
        if p1 < 0 {
            if p2 < 0 {
                p2 = 0;
            } else {
                p2 = p2.saturating_add(p1);
            }
            p1 = 0;
        }
    } else if p1 > 0 {
        p1 -= 1;
    } else if p2 > 0 {
        p2 -= 1;
    }
    if p2 < 0 {
        if p2 < -p1 {
            p2 = p1;
        } else {
            p2 = -p2;
        }
        p1 -= p2;
    }
    if is_blob {
        if p1 >= len {
            return V::Blob(Vec::new());
        }
        if p2 > len - p1 {
            p2 = len - p1;
        }
        return V::Blob(
            z.get(p1 as usize..(p1 + p2) as usize)
                .unwrap_or_default()
                .to_vec(),
        );
    }
    let step = |z: &[u8], mut k: usize| -> Option<usize> {
        let b = z.get(k).copied().unwrap_or(0);
        if (1..0x80).contains(&b) {
            Some(k + 1)
        } else if b == 0 {
            None
        } else {
            k += 1;
            while z.get(k).is_some_and(|c| c & 0xc0 == 0x80) {
                k += 1;
            }
            Some(k)
        }
    };
    let mut a = 0usize;
    while p1 > 0 {
        match step(&z, a) {
            Some(n) if a < z.len() => a = n,
            _ => break,
        }
        p1 -= 1;
    }
    let mut b = a;
    while p2 > 0 {
        match step(&z, b) {
            Some(n) if b < z.len() => b = n,
            _ => break,
        }
        p2 -= 1;
    }
    V::Text(z.get(a..b.min(z.len())).unwrap_or_default().to_vec())
}

fn hex_upper(b: &[u8]) -> Vec<u8> {
    let d = b"0123456789ABCDEF";
    let mut o = Vec::with_capacity(b.len() * 2);
    for &c in b {
        o.push(d.get(usize::from(c >> 4)).copied().unwrap_or(b'0'));
        o.push(d.get(usize::from(c & 15)).copied().unwrap_or(b'0'));
    }
    o
}

/// `quote()`.
fn quote(v: &V) -> V {
    V::Text(match v {
        V::Null => b"NULL".to_vec(),
        V::Int(i) => i.to_string().into_bytes(),
        // "%!0.17g": the zero-pad flag renders an infinity as 9.0e+999.
        V::Real(r) if r.is_infinite() => {
            if *r < 0.0 {
                b"-9.0e+999".to_vec()
            } else {
                b"9.0e+999".to_vec()
            }
        }
        V::Real(r) => crate::text::real_text(*r).into_bytes(),
        V::Blob(b) => {
            let mut o = b"X'".to_vec();
            o.extend(hex_upper(b));
            o.push(b'\'');
            o
        }
        V::Text(t) => {
            let mut o = vec![b'\''];
            for &c in cstr(t) {
                o.push(c);
                if c == b'\'' {
                    o.push(c);
                }
            }
            o.push(b'\'');
            o
        }
    })
}

/// `unistrFunc`.
fn unistr(z: &[u8]) -> Result<V, Error> {
    let z = cstr(z);
    let at = |k: usize| z.get(k).copied().unwrap_or(0);
    let nhex = |from: usize, n: usize| -> Option<u32> {
        let mut v: u32 = 0;
        for k in 0..n {
            let c = at(from + k);
            if !c.is_ascii_hexdigit() {
                return None;
            }
            v = (v << 4) + (c as char).to_digit(16).unwrap_or(0);
        }
        Some(v)
    };
    let bad = || Err(runtime("invalid Unicode escape"));
    let mut out = Vec::with_capacity(z.len());
    let mut i = 0usize;
    while i < z.len() {
        let c = at(i);
        if c != b'\\' {
            out.push(c);
            i += 1;
            continue;
        }
        let (v, step) = match at(i + 1) {
            b'\\' => {
                out.push(b'\\');
                i += 2;
                continue;
            }
            x if x.is_ascii_hexdigit() => match nhex(i + 1, 4) {
                Some(v) => (v, 5),
                None => return bad(),
            },
            b'+' => match nhex(i + 2, 6) {
                Some(v) => (v, 8),
                None => return bad(),
            },
            b'u' => match nhex(i + 2, 4) {
                Some(v) => (v, 6),
                None => return bad(),
            },
            b'U' => match nhex(i + 2, 8) {
                Some(v) => (v, 10),
                None => return bad(),
            },
            _ => return bad(),
        };
        // sqlite3AppendOneUtf8Character.
        if v < 0x80 {
            out.push(v as u8);
        } else if v < 0x800 {
            out.push(0xc0 + ((v >> 6) & 0x1f) as u8);
            out.push(0x80 + (v & 0x3f) as u8);
        } else if v < 0x10000 {
            out.push(0xe0 + ((v >> 12) & 0x0f) as u8);
            out.push(0x80 + ((v >> 6) & 0x3f) as u8);
            out.push(0x80 + (v & 0x3f) as u8);
        } else {
            out.push(0xf0 + ((v >> 18) & 0x07) as u8);
            out.push(0x80 + ((v >> 12) & 0x3f) as u8);
            out.push(0x80 + ((v >> 6) & 0x3f) as u8);
            out.push(0x80 + (v & 0x3f) as u8);
        }
        i += step;
    }
    Ok(V::Text(out))
}

/// A scalar function call.
pub fn scalar(
    eng: &Engine,
    name: &str,
    a: &[V],
    _infix: bool,
    coll: impl Fn() -> Coll,
) -> Result<V, Error> {
    let arg = |i: usize| a.get(i).cloned().unwrap_or(V::Null);
    let null_if_any = a.iter().any(V::is_null);
    Ok(match name {
        "abs" => match arg(0) {
            V::Null => V::Null,
            V::Int(i) => {
                if i == i64::MIN {
                    return Err(runtime("integer overflow"));
                }
                V::Int(i.abs())
            }
            v => V::Real(v.as_real().abs()),
        },
        "changes" | "total_changes" | "last_insert_rowid" => V::Int(0),
        "char" => {
            let mut o = Vec::new();
            for v in a {
                let x = v.as_int();
                let x = if !(0..=0x10ffff).contains(&x) {
                    0xfffd
                } else {
                    x
                };
                encode_utf8((x & 0x1fffff) as u32, &mut o);
            }
            V::Text(o)
        }
        "concat" => {
            let mut o = Vec::new();
            for v in a {
                if let Some(t) = v.as_text() {
                    o.extend(t);
                }
            }
            check_size(o.len())?;
            V::Text(o)
        }
        "concat_ws" => {
            let Some(sep) = arg(0).as_text() else {
                return Ok(V::Null);
            };
            let mut o = Vec::new();
            let mut first = true;
            for v in a.iter().skip(1) {
                if let Some(t) = v.as_text() {
                    if !first {
                        o.extend_from_slice(&sep);
                    }
                    first = false;
                    o.extend(t);
                }
            }
            check_size(o.len())?;
            V::Text(o)
        }
        "format" | "printf" => printf(a)?,
        "glob" => like(a, true)?,
        "like" => like(a, false)?,
        "hex" => V::Text(hex_upper(&arg(0).as_bytes())),
        "instr" => {
            let (h, n) = (arg(0), arg(1));
            if h.is_null() || n.is_null() {
                return Ok(V::Null);
            }
            let is_text = !(matches!(h, V::Blob(_)) && matches!(n, V::Blob(_)));
            // Two BLOBs compare bytes (sqlite3_value_blob); otherwise the UTF-8 text.
            let (hb, nb) = if is_text {
                (
                    h.as_text().unwrap_or_default(),
                    n.as_text().unwrap_or_default(),
                )
            } else {
                (h.as_bytes(), n.as_bytes())
            };
            let mut pos: i64 = 1;
            if !nb.is_empty() {
                let mut k = 0usize;
                loop {
                    if nb.len() > hb.len() - k {
                        pos = 0;
                        break;
                    }
                    if hb.get(k..k + nb.len()) == Some(nb.as_slice()) {
                        break;
                    }
                    pos += 1;
                    loop {
                        k += 1;
                        if !(is_text && hb.get(k).is_some_and(|c| c & 0xc0 == 0x80)) {
                            break;
                        }
                    }
                }
            }
            V::Int(pos)
        }
        "length" => match arg(0) {
            V::Null => V::Null,
            V::Blob(b) => V::Int(b.len() as i64),
            V::Text(t) => V::Int(char_len(&t) as i64),
            v => V::Int(v.as_text().unwrap_or_default().len() as i64),
        },
        "octet_length" => match arg(0) {
            V::Null => V::Null,
            v => V::Int(v.as_bytes().len() as i64),
        },
        "lower" | "upper" => match arg(0).as_text() {
            None => V::Null,
            Some(t) => V::Text(
                t.iter()
                    .map(|c| {
                        if name == "lower" {
                            c.to_ascii_lowercase()
                        } else {
                            c.to_ascii_uppercase()
                        }
                    })
                    .collect(),
            ),
        },
        "ltrim" => trim(a, true, false),
        "rtrim" => trim(a, false, true),
        "trim" => trim(a, true, true),
        "max" | "min" => {
            if null_if_any {
                return Ok(V::Null);
            }
            let c = coll();
            let mut best = 0usize;
            for i in 1..a.len() {
                let (Some(b), Some(x)) = (a.get(best), a.get(i)) else {
                    break;
                };
                let o = mem_compare(b, x, c);
                let take = if name == "min" {
                    o != Ordering::Less
                } else {
                    o == Ordering::Less
                };
                if take {
                    best = i;
                }
            }
            arg(best)
        }
        "nullif" => {
            let (x, y) = (arg(0), arg(1));
            if mem_compare(&x, &y, coll()) != Ordering::Equal {
                x
            } else {
                V::Null
            }
        }
        "quote" => quote(&arg(0)),
        "random" => V::Int(eng.next_random()),
        "randomblob" => {
            let n = arg(0).as_int().max(1);
            let n = usize::try_from(n).unwrap_or(usize::MAX);
            check_size(n)?;
            let mut o = Vec::with_capacity(n);
            while o.len() < n {
                o.extend_from_slice(&eng.next_random().to_le_bytes());
            }
            o.truncate(n);
            V::Blob(o)
        }
        "replace" => {
            let (Some(s), Some(p)) = (arg(0).as_text(), arg(1).as_text()) else {
                return Ok(V::Null);
            };
            if p.first().is_none_or(|&c| c == 0) {
                return Ok(V::Text(s));
            }
            let Some(r) = arg(2).as_text() else {
                return Ok(V::Null);
            };
            let mut o = Vec::new();
            let mut i = 0;
            while i < s.len() {
                if s.get(i..i + p.len()) == Some(p.as_slice()) {
                    o.extend_from_slice(&r);
                    i += p.len();
                } else {
                    o.push(s.get(i).copied().unwrap_or(0));
                    i += 1;
                }
            }
            check_size(o.len())?;
            V::Text(o)
        }
        "round" => round(a),
        "sign" => {
            let v = numeric_affinity(arg(0), false);
            match v {
                V::Int(_) | V::Real(_) => {
                    let x = v.as_real();
                    V::Int(if x < 0.0 {
                        -1
                    } else if x > 0.0 {
                        1
                    } else {
                        0
                    })
                }
                _ => V::Null,
            }
        }
        "sqlite_version" => V::text("3.54.1"),
        "sqlite_source_id" => V::text(
            "2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76",
        ),
        "fts5_source_id" => V::text(
            "fts5: 2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76",
        ),
        "substr" | "substring" => substr(a),
        "typeof" => V::text(arg(0).type_name()),
        "subtype" => V::Int(0),
        "sqlite_log" => V::Null,
        "unhex" => {
            let Some(x) = arg(0).as_text() else {
                return Ok(V::Null);
            };
            let ign: Vec<u32> = match a.get(1) {
                Some(y) => match y.as_text() {
                    Some(t) => {
                        let mut v = Vec::new();
                        let mut i = 0;
                        while i < t.len() {
                            v.push(utf8_read(&t, &mut i));
                        }
                        v
                    }
                    None => return Ok(V::Null),
                },
                None => Vec::new(),
            };
            let x = cstr(&x).to_vec();
            let mut o = Vec::new();
            let mut i = 0;
            while i < x.len() {
                let c = x.get(i).copied().unwrap_or(0);
                if c.is_ascii_hexdigit() {
                    let d = x.get(i + 1).copied().unwrap_or(0);
                    if !d.is_ascii_hexdigit() {
                        return Ok(V::Null);
                    }
                    o.push(
                        ((c as char).to_digit(16).unwrap_or(0) as u8) << 4
                            | (d as char).to_digit(16).unwrap_or(0) as u8,
                    );
                    i += 2;
                } else {
                    let mut k = i;
                    let ch = utf8_read(&x, &mut k);
                    if !ign.contains(&ch) {
                        return Ok(V::Null);
                    }
                    i = k;
                }
            }
            V::Blob(o)
        }
        "unicode" => match arg(0).as_text() {
            Some(t) if t.first().is_some_and(|&c| c != 0) => {
                let mut i = 0;
                V::Int(i64::from(utf8_read(&t, &mut i)))
            }
            _ => V::Null,
        },
        "zeroblob" => {
            let n = arg(0).as_int().max(0);
            let n = usize::try_from(n).unwrap_or(usize::MAX);
            check_size(n)?;
            V::Blob(vec![0; n])
        }
        "date" | "time" | "datetime" | "julianday" | "unixepoch" | "strftime" | "timediff"
        | "current_date" | "current_time" | "current_timestamp" => {
            return super::date::call(eng, name, a);
        }
        "match" | "bm25" | "highlight" | "snippet" | "offsets" | "matchinfo" | "fts5"
        | "fts5_get_locale" | "fts5_insttoken" | "fts5_locale" | "optimize" => {
            return Err(runtime(format!(
                "unable to use function {name} in the requested context"
            )));
        }
        "load_extension" => return Err(runtime("not authorized")),
        "unistr" => {
            let Some(z) = arg(0).as_text() else {
                return Ok(V::Null);
            };
            return unistr(&z);
        }
        "unistr_quote" => match arg(0) {
            V::Text(t) => {
                let r = printf(&[V::text("%#Q"), V::Text(t)])?;
                check_size(r.as_bytes().len())?;
                r
            }
            v => quote(&v),
        },
        "sqlite_compileoption_used" => match arg(0).as_text() {
            None => V::Null,
            Some(z) => {
                let z = cstr(&z);
                let z = if z.len() >= 7
                    && z.get(..7)
                        .is_some_and(|p| p.eq_ignore_ascii_case(b"SQLITE_"))
                {
                    z.get(7..).unwrap_or_default()
                } else {
                    z
                };
                let n = z.len();
                V::Int(i64::from(crate::COMPILE_OPTIONS.iter().any(|o| {
                    let o = o.as_bytes();
                    o.len() >= n
                        && o.get(..n).is_some_and(|p| p.eq_ignore_ascii_case(z))
                        && !o.get(n).is_some_and(|&c| {
                            c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80
                        })
                })))
            }
        },
        "sqlite_compileoption_get" => {
            let n = arg(0).as_int() as i32;
            match usize::try_from(n)
                .ok()
                .and_then(|n| crate::COMPILE_OPTIONS.get(n))
            {
                Some(o) => V::text(*o),
                None => V::Null,
            }
        }
        // go-sqlite3's user-authentication callbacks (no-ops returning 0; typed arguments).
        "authenticate" | "auth_user_add" | "auth_user_change" | "auth_user_delete"
        | "auth_enabled" => {
            let strings = match name {
                "auth_enabled" => 0,
                "auth_user_delete" => 1,
                _ => 2,
            };
            for (k, v) in a.iter().enumerate() {
                if k < strings {
                    if !matches!(v, V::Text(_) | V::Blob(_)) {
                        return Err(runtime("argument must be BLOB or TEXT"));
                    }
                } else if !matches!(v, V::Int(_)) {
                    return Err(runtime("argument must be an INTEGER"));
                }
            }
            V::Int(0)
        }
        "fts3_tokenizer" => {
            let z = arg(0)
                .as_text()
                .map(|t| cstr(&t).to_vec())
                .unwrap_or_default();
            if a.len() == 2 {
                return Err(runtime("fts3tokenize disabled"));
            }
            if !matches!(z.as_slice(), b"simple" | b"porter" | b"unicode61") {
                return Err(runtime(format!(
                    "unknown tokenizer: {}",
                    crate::text::from_go_bytes(&z)
                )));
            }
            // SQLITE_ENABLE_FTS3_TOKENIZER is off: the pointer is not handed out.
            V::Null
        }
        "rtreedepth" => match arg(0) {
            V::Blob(b) if b.len() >= 2 => V::Int(i64::from(u16::from_be_bytes([
                b.first().copied().unwrap_or(0),
                b.get(1).copied().unwrap_or(0),
            ]))),
            _ => return Err(runtime("Invalid argument to rtreedepth()")),
        },
        "rtreenode" => {
            let ndim = arg(0).as_int();
            if !(1..=5).contains(&ndim) {
                return Ok(V::Null);
            }
            let z = arg(1).as_bytes();
            if z.is_empty() || z.len() < 4 {
                return Ok(V::Null);
            }
            let ncell = usize::from(u16::from_be_bytes([
                z.get(2).copied().unwrap_or(0),
                z.get(3).copied().unwrap_or(0),
            ]));
            let per = 8 + 8 * ndim as usize;
            if z.len() < 4 + ncell * per {
                return Ok(V::Null);
            }
            let mut o = Vec::new();
            for c in 0..ncell {
                let off = 4 + c * per;
                if c > 0 {
                    o.push(b' ');
                }
                let mut rid = [0u8; 8];
                rid.copy_from_slice(z.get(off..off + 8).unwrap_or(&[0; 8]));
                o.push(b'{');
                o.extend(i64::from_be_bytes(rid).to_string().bytes());
                for k in 0..(2 * ndim as usize) {
                    let mut f = [0u8; 4];
                    f.copy_from_slice(z.get(off + 8 + 4 * k..off + 12 + 4 * k).unwrap_or(&[0; 4]));
                    o.push(b' ');
                    if let V::Text(t) =
                        printf(&[V::text("%g"), V::Real(f64::from(f32::from_be_bytes(f)))])?
                    {
                        o.extend(t);
                    }
                }
                o.push(b'}');
            }
            V::Text(o)
        }
        "rtreecheck" => {
            // rtreeCheckTable: the table's %_node must exist (else SQLITE_ERROR).
            let tab = match a.len() {
                1 => arg(0).as_text(),
                _ => {
                    let db = arg(0).as_text().unwrap_or_default();
                    if !db.eq_ignore_ascii_case(b"main") {
                        return Err(runtime("SQL logic error"));
                    }
                    arg(1).as_text()
                }
            };
            let tab = tab
                .map(|t| crate::text::from_go_bytes(cstr(&t)).into_owned())
                .unwrap_or_default();
            if eng.schema().find_table(&tab).is_none() {
                return Err(runtime("SQL logic error"));
            }
            eng.rtree_check(&tab)?
        }
        other => {
            return Err(Error::Internal(format!(
                "query evaluation: the SQL function {other}() of the build is not dispatched"
            )));
        }
    })
}

/// SumCtx of func.c (Kahan-Babuska-Neumaier).
#[derive(Default)]
struct Sum {
    r_sum: f64,
    r_err: f64,
    i_sum: i64,
    cnt: i64,
    approx: bool,
    ovrfl: bool,
}

impl Sum {
    fn kbn(&mut self, r: f64) {
        let s = self.r_sum;
        let t = s + r;
        if s.abs() > r.abs() {
            self.r_err += (s - t) + r;
        } else {
            self.r_err += (r - t) + s;
        }
        self.r_sum = t;
    }

    fn kbn_int(&mut self, v: i64) {
        if v <= -4_503_599_627_370_496 || v >= 4_503_599_627_370_496 {
            let sm = v % 16384;
            self.kbn((v - sm) as f64);
            self.kbn(sm as f64);
        } else {
            self.kbn(v as f64);
        }
    }

    fn init(&mut self, v: i64) {
        if v <= -4_503_599_627_370_496 || v >= 4_503_599_627_370_496 {
            let sm = v % 16384;
            self.r_sum = (v - sm) as f64;
            self.r_err = sm as f64;
        } else {
            self.r_sum = v as f64;
            self.r_err = 0.0;
        }
    }

    fn step(&mut self, v: &V) {
        let n = numeric_affinity(v.clone(), false);
        if n.is_null() {
            return;
        }
        self.cnt += 1;
        let is_int = matches!(n, V::Int(_));
        if !self.approx {
            if !is_int {
                let i = self.i_sum;
                self.init(i);
                self.approx = true;
                self.kbn(n.as_real());
            } else {
                match self.i_sum.checked_add(n.as_int()) {
                    Some(x) => self.i_sum = x,
                    None => {
                        self.ovrfl = true;
                        let i = self.i_sum;
                        self.init(i);
                        self.approx = true;
                        self.kbn_int(n.as_int());
                    }
                }
            }
        } else if is_int {
            self.kbn_int(n.as_int());
        } else {
            self.ovrfl = false;
            self.kbn(n.as_real());
        }
    }

    fn real(&self) -> f64 {
        if self.r_err.is_finite() {
            self.r_sum + self.r_err
        } else {
            self.r_sum
        }
    }
}

/// An aggregate over the argument rows (after FILTER, ORDER BY and DISTINCT).
pub fn aggregate(name: &str, nargs: usize, rows: &[Vec<V>], coll: Coll) -> Result<V, Error> {
    let first = |r: &Vec<V>| r.first().cloned().unwrap_or(V::Null);
    Ok(match name {
        "count" => {
            if nargs == 0 {
                V::Int(rows.len() as i64)
            } else {
                V::Int(rows.iter().filter(|r| !first(r).is_null()).count() as i64)
            }
        }
        "sum" | "total" | "avg" => {
            let mut s = Sum::default();
            for r in rows {
                s.step(&first(r));
            }
            match name {
                "sum" => {
                    if s.cnt == 0 {
                        V::Null
                    } else if s.approx {
                        if s.ovrfl {
                            return Err(runtime("integer overflow"));
                        }
                        V::Real(s.real())
                    } else {
                        V::Int(s.i_sum)
                    }
                }
                "total" => V::Real(if s.approx { s.real() } else { s.i_sum as f64 }),
                _ => {
                    if s.cnt == 0 {
                        V::Null
                    } else {
                        let r = if s.approx { s.real() } else { s.i_sum as f64 };
                        V::Real(r / s.cnt as f64)
                    }
                }
            }
        }
        "min" | "max" => {
            let mut best: Option<V> = None;
            for r in rows {
                let v = first(r);
                if v.is_null() {
                    continue;
                }
                let take = match &best {
                    None => true,
                    Some(b) => {
                        let c = mem_compare(b, &v, coll);
                        if name == "max" {
                            c == Ordering::Less
                        } else {
                            c == Ordering::Greater
                        }
                    }
                };
                if take {
                    best = Some(v);
                }
            }
            best.unwrap_or(V::Null)
        }
        "group_concat" | "string_agg" => {
            let mut out: Option<Vec<u8>> = None;
            for r in rows {
                let Some(t) = first(r).as_text() else {
                    continue;
                };
                match &mut out {
                    None => out = Some(t),
                    Some(o) => {
                        let sep = if nargs >= 2 {
                            r.get(1).and_then(V::as_text).unwrap_or_default()
                        } else {
                            b",".to_vec()
                        };
                        o.extend(sep);
                        o.extend(t);
                        check_size(o.len())?;
                    }
                }
            }
            match out {
                Some(o) => V::Text(o),
                None => V::Null,
            }
        }
        other => {
            return Err(Error::Internal(format!(
                "query evaluation: the aggregate {other}() is not dispatched"
            )));
        }
    })
}

//! glibc's text and wire-name primitives (C locale): `strtoul`, `inet_aton_exact`,
//! `inet_pton`, `ns_name_pton`/`unpack`, `res_hnok`, `ns_samebinaryname`.

/// `isspace` in the C locale.
pub fn isspace(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// The result of `strtoul`/`strtol`: the value, how many bytes were consumed (0: no
/// number, `endp == nptr`) and whether it overflowed (`ERANGE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Num {
    /// The value (two's complement for a negated unsigned value).
    pub value: u64,
    /// Bytes consumed (`endp - nptr`).
    pub len: usize,
    /// `errno == ERANGE`.
    pub overflow: bool,
}

fn digit_value(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some(u32::from(c - b'0')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 10),
        b'A'..=b'Z' => Some(u32::from(c - b'A') + 10),
        _ => None,
    }
}

/// `strtoul(s, &end, base)` on a NUL-free byte string (bases 0, 8, 10, 16).
pub fn strtoul(s: &[u8], base: u32) -> Num {
    let none = Num {
        value: 0,
        len: 0,
        overflow: false,
    };
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    let mut i = 0;
    while isspace(at(i)) {
        i += 1;
    }
    let mut neg = false;
    if at(i) == b'-' || at(i) == b'+' {
        neg = at(i) == b'-';
        i += 1;
    }
    let mut base = base;
    if (base == 0 || base == 16)
        && at(i) == b'0'
        && (at(i + 1) | 0x20) == b'x'
        && digit_value(at(i + 2)).is_some_and(|d| d < 16)
    {
        i += 2;
        base = 16;
    } else if base == 0 {
        base = if at(i) == b'0' { 8 } else { 10 };
    }
    let start = i;
    let mut v: u64 = 0;
    let mut overflow = false;
    while let Some(d) = digit_value(at(i)).filter(|d| *d < base) {
        match v
            .checked_mul(u64::from(base))
            .and_then(|x| x.checked_add(u64::from(d)))
        {
            Some(x) => v = x,
            None => overflow = true,
        }
        i += 1;
    }
    if i == start {
        return none;
    }
    if overflow {
        return Num {
            value: u64::MAX,
            len: i,
            overflow: true,
        };
    }
    Num {
        value: if neg { v.wrapping_neg() } else { v },
        len: i,
        overflow: false,
    }
}

/// `(int) strtol(s, NULL, 10)` as glibc's option parsing uses it.
pub fn strtol_int(s: &[u8]) -> i32 {
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    let mut i = 0;
    while isspace(at(i)) {
        i += 1;
    }
    let mut neg = false;
    if at(i) == b'-' || at(i) == b'+' {
        neg = at(i) == b'-';
        i += 1;
    }
    let mut v: i64 = 0;
    let mut sat = false;
    while at(i).is_ascii_digit() {
        let d = i64::from(at(i) - b'0');
        if !sat {
            match v.checked_mul(10).and_then(|x| x.checked_add(d)) {
                Some(x) => v = x,
                None => sat = true,
            }
        }
        i += 1;
    }
    let l: i64 = match (sat, neg) {
        (true, false) => i64::MAX,
        (true, true) => i64::MIN,
        (false, true) => -v,
        (false, false) => v,
    };
    // The C conversion from long to int keeps the low 32 bits.
    l as i32
}

/// `__inet_aton_exact`: `a`, `a.b`, `a.b.c`, `a.b.c.d` with C number syntax, nothing after.
pub fn inet_aton_exact(s: &[u8]) -> Option<[u8; 4]> {
    let max: [u64; 4] = [0xffff_ffff, 0xff_ffff, 0xffff, 0xff];
    let mut parts: Vec<u8> = Vec::new();
    let mut i = 0;
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    let val;
    loop {
        if !at(i).is_ascii_digit() {
            return None;
        }
        let n = strtoul(s.get(i..).unwrap_or_default(), 0);
        if n.overflow || n.value > 0xffff_ffff {
            return None;
        }
        i += n.len;
        if at(i) == b'.' {
            if parts.len() > 2 || n.value > 0xff {
                return None;
            }
            parts.push(n.value as u8);
            i += 1;
        } else {
            val = n.value;
            break;
        }
    }
    // inet_aton accepts trailing whitespace, the exact variant nothing at all.
    if i != s.len() {
        return None;
    }
    if val > *max.get(parts.len())? {
        return None;
    }
    let mut word: u32 = 0;
    for (k, p) in parts.iter().enumerate() {
        word |= u32::from(*p) << (24 - 8 * k);
    }
    word |= val as u32;
    Some(word.to_be_bytes())
}

/// `inet_pton4` (strict dotted quad, no leading zeros).
pub fn inet_pton4(s: &[u8]) -> Option<[u8; 4]> {
    let mut tmp = [0u8; 4];
    let mut tp = 0usize;
    let mut saw_digit = false;
    let mut octets = 0;
    for &ch in s {
        if ch.is_ascii_digit() {
            let cur = u32::from(*tmp.get(tp)?);
            let new = cur * 10 + u32::from(ch - b'0');
            if saw_digit && cur == 0 {
                return None;
            }
            if new > 255 {
                return None;
            }
            *tmp.get_mut(tp)? = new as u8;
            if !saw_digit {
                octets += 1;
                if octets > 4 {
                    return None;
                }
                saw_digit = true;
            }
        } else if ch == b'.' && saw_digit {
            if octets == 4 {
                return None;
            }
            tp += 1;
            *tmp.get_mut(tp)? = 0;
            saw_digit = false;
        } else {
            return None;
        }
    }
    if octets < 4 {
        return None;
    }
    Some(tmp)
}

/// `inet_pton6`.
pub fn inet_pton6(s: &[u8]) -> Option<[u8; 16]> {
    let mut tmp = [0u8; 16];
    let mut tp = 0usize;
    let mut colonp: Option<usize> = None;
    if s.is_empty() {
        return None;
    }
    let mut i = 0usize;
    if s.first() == Some(&b':') {
        i = 1;
        if s.get(1) != Some(&b':') {
            return None;
        }
    }
    let mut curtok = i;
    let mut xdigits = 0;
    let mut val: u32 = 0;
    while i < s.len() {
        let ch = *s.get(i)?;
        i += 1;
        if let Some(d) = digit_value(ch).filter(|d| *d < 16) {
            if xdigits == 4 {
                return None;
            }
            val = (val << 4) | d;
            if val > 0xffff {
                return None;
            }
            xdigits += 1;
            continue;
        }
        if ch == b':' {
            curtok = i;
            if xdigits == 0 {
                if colonp.is_some() {
                    return None;
                }
                colonp = Some(tp);
                continue;
            } else if i == s.len() {
                return None;
            }
            if tp + 2 > 16 {
                return None;
            }
            *tmp.get_mut(tp)? = (val >> 8) as u8;
            *tmp.get_mut(tp + 1)? = val as u8;
            tp += 2;
            xdigits = 0;
            val = 0;
            continue;
        }
        if ch == b'.'
            && tp + 4 <= 16
            && let Some(v4) = inet_pton4(s.get(curtok..)?)
        {
            tmp.get_mut(tp..tp + 4)?.copy_from_slice(&v4);
            tp += 4;
            xdigits = 0;
            break;
        }
        return None;
    }
    if xdigits > 0 {
        if tp + 2 > 16 {
            return None;
        }
        *tmp.get_mut(tp)? = (val >> 8) as u8;
        *tmp.get_mut(tp + 1)? = val as u8;
        tp += 2;
    }
    if let Some(c) = colonp {
        if tp == 16 {
            return None;
        }
        let n = tp - c;
        let moved: Vec<u8> = tmp.get(c..tp)?.to_vec();
        for b in tmp.get_mut(c..)? {
            *b = 0;
        }
        tmp.get_mut(16 - n..)?.copy_from_slice(&moved);
        tp = 16;
    }
    if tp != 16 {
        return None;
    }
    Some(tmp)
}

/// `ns_name_pton` into uncompressed wire form (`MAXCDNAME` 255).
pub fn name_pton(src: &[u8]) -> Option<Vec<u8>> {
    let mut dst: Vec<u8> = vec![0];
    let mut label = 0usize;
    let mut escaped = false;
    let mut i = 0;
    let at = |i: usize| src.get(i).copied().unwrap_or(0);
    while at(i) != 0 {
        let mut c = at(i);
        i += 1;
        if escaped {
            if c.is_ascii_digit() {
                let mut n = u32::from(c - b'0') * 100;
                let c2 = at(i);
                i += 1;
                if !c2.is_ascii_digit() {
                    return None;
                }
                n += u32::from(c2 - b'0') * 10;
                let c3 = at(i);
                i += 1;
                if !c3.is_ascii_digit() {
                    return None;
                }
                n += u32::from(c3 - b'0');
                if n > 255 {
                    return None;
                }
                c = n as u8;
            }
            escaped = false;
        } else if c == b'\\' {
            escaped = true;
            continue;
        } else if c == b'.' {
            let len = dst.len() - label - 1;
            if len > 63 {
                return None;
            }
            *dst.get_mut(label)? = len as u8;
            if at(i) == 0 {
                if len != 0 {
                    dst.push(0);
                }
                if dst.len() > 255 {
                    return None;
                }
                return Some(dst);
            }
            if len == 0 || at(i) == b'.' {
                return None;
            }
            label = dst.len();
            dst.push(0);
            continue;
        }
        dst.push(c);
        if dst.len() > 255 + 1 {
            return None;
        }
    }
    if escaped {
        return None;
    }
    let len = dst.len() - label - 1;
    if len > 63 {
        return None;
    }
    *dst.get_mut(label)? = len as u8;
    if len != 0 {
        dst.push(0);
    }
    if dst.len() > 255 {
        return None;
    }
    Some(dst)
}

/// Why a wire name could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameErr {
    /// `EMSGSIZE`: the name is malformed.
    Bad,
    /// glibc would read past the received bytes (undefined data): not reproduced.
    Undefined,
}

/// `ns_name_unpack(msg, eom, src, dst, NS_MAXCDNAME)`: the uncompressed name and the
/// number of bytes it occupies at `pos`.
pub fn name_unpack(msg: &[u8], pos: usize) -> Result<(Vec<u8>, usize), NameErr> {
    const DSTSIZ: usize = 255;
    let eom = msg.len();
    if pos >= eom {
        return Err(NameErr::Bad);
    }
    let mut dst: Vec<u8> = Vec::new();
    let mut srcp = pos;
    let mut len: Option<usize> = None;
    let mut checked = 0usize;
    loop {
        let Some(&n) = msg.get(srcp) else {
            return Err(NameErr::Undefined);
        };
        srcp += 1;
        if n == 0 {
            break;
        }
        match n & 0xc0 {
            0 => {
                let n = usize::from(n);
                if n >= 64 {
                    return Err(NameErr::Bad);
                }
                if n + 1 >= DSTSIZ - dst.len() || n >= eom - srcp {
                    return Err(NameErr::Bad);
                }
                checked += n + 1;
                dst.push(n as u8);
                dst.extend_from_slice(msg.get(srcp..srcp + n).ok_or(NameErr::Bad)?);
                srcp += n;
            }
            0xc0 => {
                if srcp >= eom {
                    return Err(NameErr::Bad);
                }
                if len.is_none() {
                    len = Some(srcp - pos + 1);
                }
                let target =
                    (usize::from(n & 0x3f) << 8) | usize::from(*msg.get(srcp).ok_or(NameErr::Bad)?);
                if target >= eom {
                    return Err(NameErr::Bad);
                }
                srcp = target;
                checked += 2;
                if checked >= eom {
                    return Err(NameErr::Bad);
                }
            }
            _ => return Err(NameErr::Bad),
        }
    }
    dst.push(0);
    Ok((dst, len.unwrap_or_else(|| srcp - pos)))
}

/// `__ns_name_length_uncompressed`.
pub fn name_length_uncompressed(msg: &[u8], pos: usize) -> Option<usize> {
    let mut p = pos;
    loop {
        let &b = msg.get(p)?;
        p += 1;
        if b == 0 {
            let length = p - pos;
            return (length <= 255).then_some(length);
        }
        if b <= 63 {
            if usize::from(b) <= msg.len() - p {
                p += usize::from(b);
            } else {
                return None;
            }
        } else {
            return None;
        }
    }
}

/// `binary_hnok` without the leading-dash rule.
fn binary_hnok_chars(dn: &[u8]) -> bool {
    let mut i = 0;
    loop {
        let l = usize::from(dn.get(i).copied().unwrap_or(0));
        if l == 0 {
            return true;
        }
        i += 1;
        for k in 0..l {
            let ch = dn.get(i + k).copied().unwrap_or(0);
            if !(ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_') {
                return false;
            }
        }
        i += l;
    }
}

/// `__res_binary_hnok` on an uncompressed wire name.
pub fn binary_hnok(dn: &[u8]) -> bool {
    let leading_dash = dn.first().is_some_and(|&l| l > 0) && dn.get(1) == Some(&b'-');
    !leading_dash && binary_hnok_chars(dn)
}

/// `res_hnok` on a text name.
pub fn res_hnok(dn: &[u8]) -> bool {
    dn.iter().all(|&c| c > b' ' && c <= b'~') && name_pton(dn).is_some_and(|w| binary_hnok(&w))
}

/// `__ns_samebinaryname`.
pub fn samebinaryname(a: &[u8], b: &[u8]) -> bool {
    // Label lengths are at most 63, so they never differ only by ASCII case.
    a.len() == b.len() && a.eq_ignore_ascii_case(b)
}

/// `ns_samename` on two text names (`ns_makecanon` then `strcasecmp`).
pub fn samename(a: &[u8], b: &[u8]) -> bool {
    match (makecanon(a), makecanon(b)) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(&y),
        _ => false,
    }
}

/// `ns_makecanon`: strip trailing unescaped dots, add one.
fn makecanon(src: &[u8]) -> Option<Vec<u8>> {
    if src.len() + 2 > 1025 {
        return None;
    }
    let mut d = src.to_vec();
    while d.len() >= 2 && d.last() == Some(&b'.') && d.get(d.len() - 2) != Some(&b'\\') {
        d.pop();
    }
    if d.last() == Some(&b'.') && d.len() == 1 {
        d.pop();
    }
    d.push(b'.');
    Some(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aton() {
        assert_eq!(inet_aton_exact(b"127.1"), Some([127, 0, 0, 1]));
        assert_eq!(inet_aton_exact(b"0x7f000001"), Some([127, 0, 0, 1]));
        assert_eq!(inet_aton_exact(b"010.0.0.1"), Some([8, 0, 0, 1]));
        assert_eq!(inet_aton_exact(b"1.2.3.4 "), None);
        assert_eq!(inet_aton_exact(b"08"), None);
        assert_eq!(inet_aton_exact(b"1.2.3.256"), None);
        assert_eq!(inet_aton_exact(b"1.2.65535"), Some([1, 2, 255, 255]));
        assert_eq!(inet_aton_exact(b"db"), None);
    }

    #[test]
    fn pton() {
        assert_eq!(inet_pton4(b"1.2.3.4"), Some([1, 2, 3, 4]));
        assert_eq!(inet_pton4(b"01.2.3.4"), None);
        assert!(inet_pton6(b"::1").is_some());
        assert!(inet_pton6(b"::ffff:1.2.3.4").is_some());
        assert!(inet_pton6(b"1::2::3").is_none());
        assert_eq!(name_pton(b"a.b."), Some(b"\x01a\x01b\x00".to_vec()));
        assert_eq!(name_pton(b"."), Some(b"\x00".to_vec()));
        assert_eq!(name_pton(b"a..b"), None);
        assert!(res_hnok(b"db"));
        assert!(!res_hnok(b"-db"));
        assert!(!res_hnok(b"a b"));
    }

    #[test]
    fn numbers() {
        assert_eq!(strtoul(b" 80", 10).value, 80);
        assert_eq!(strtoul(b"x", 10).len, 0);
        assert_eq!(strtol_int(b"-1"), -1);
        assert_eq!(strtol_int(b"99999999999999999999"), -1);
    }
}

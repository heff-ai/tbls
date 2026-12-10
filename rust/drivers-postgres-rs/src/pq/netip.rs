//! Go `net/netip.ParseAddr` (lib/pq parses `hostaddr` with it) and `Addr.String`, with
//! Go's error texts (`parseAddrError`).

use schema_rs::Result;

use crate::pq::quote;

/// A parsed `netip.Addr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addr {
    V4([u8; 4]),
    /// IPv6 with its zone (empty: none).
    V6([u8; 16], String),
}

fn err(input: &str, msg: &str, at: &str) -> Result<std::result::Result<Addr, String>> {
    Ok(Err(if at.is_empty() {
        format!("ParseAddr({}): {msg}", quote(input)?)
    } else {
        format!("ParseAddr({}): {msg} (at {})", quote(input)?, quote(at)?)
    }))
}

/// Go `netip.ParseAddr`; the inner error is `parseAddrError.Error()`.
pub fn parse_addr(s: &str) -> Result<std::result::Result<Addr, String>> {
    for &c in s.as_bytes() {
        match c {
            b'.' => return parse_ipv4(s),
            b':' => return parse_ipv6(s),
            b'%' => return err(s, "missing IPv6 address", ""),
            _ => {}
        }
    }
    err(s, "unable to parse IP", "")
}

/// `parseIPv4Fields(in, off, end, fields)`.
fn parse_ipv4_fields(
    input: &str,
    off: usize,
    end: usize,
    fields: &mut [u8],
) -> Result<std::result::Result<(), String>> {
    let s = &input.as_bytes()[off..end];
    let (mut val, mut pos, mut dig_len) = (0u32, 0usize, 0usize);
    let fail = |msg: &str, at: &[u8]| -> Result<std::result::Result<(), String>> {
        let at = String::from_utf8_lossy(at);
        Ok(err(input, msg, &at)?.map(|_| ()))
    };
    for i in 0..s.len() {
        let c = s[i];
        if c.is_ascii_digit() {
            if dig_len == 1 && val == 0 {
                return fail("IPv4 field has octet with leading zero", b"");
            }
            val = val * 10 + u32::from(c - b'0');
            dig_len += 1;
            if val > 255 {
                return fail("IPv4 field has value >255", b"");
            }
        } else if c == b'.' {
            if i == 0 || i == s.len() - 1 || s[i - 1] == b'.' {
                return fail("IPv4 field must have at least one digit", &s[i..]);
            }
            if pos == 3 {
                return fail("IPv4 address too long", b"");
            }
            fields[pos] = u8::try_from(val).unwrap_or(0);
            pos += 1;
            val = 0;
            dig_len = 0;
        } else {
            return fail("unexpected character", &s[i..]);
        }
    }
    if pos < 3 {
        return fail("IPv4 address too short", b"");
    }
    fields[3] = u8::try_from(val).unwrap_or(0);
    Ok(Ok(()))
}

fn parse_ipv4(s: &str) -> Result<std::result::Result<Addr, String>> {
    let mut f = [0u8; 4];
    Ok(parse_ipv4_fields(s, 0, s.len(), &mut f)?.map(|()| Addr::V4(f)))
}

fn parse_ipv6(input: &str) -> Result<std::result::Result<Addr, String>> {
    let mut s = input;
    let mut zone = "";
    if let Some(i) = s.find('%') {
        (s, zone) = (&s[..i], &s[i + 1..]);
        if zone.is_empty() {
            return err(input, "zone must be a non-empty string", "");
        }
    }
    let mut ip = [0u8; 16];
    let mut ellipsis: isize = -1;
    if s.len() >= 2 && s.starts_with("::") {
        ellipsis = 0;
        s = &s[2..];
        if s.is_empty() {
            return Ok(Ok(Addr::V6(ip, zone.to_string())));
        }
    }
    let mut i = 0usize;
    while i < 16 {
        let b = s.as_bytes();
        let mut off = 0usize;
        let mut acc: u32 = 0;
        while off < b.len() {
            let c = b[off];
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => break,
            };
            acc = (acc << 4) + u32::from(d);
            if off > 3 {
                return err(input, "each group must have 4 or less digits", s);
            }
            if acc > 0xFFFF {
                return err(input, "IPv6 field has value >=2^16", s);
            }
            off += 1;
        }
        if off == 0 {
            return err(
                input,
                "each colon-separated field must have at least one digit",
                s,
            );
        }
        if off < b.len() && b[off] == b'.' {
            if ellipsis < 0 && i != 12 {
                return err(
                    input,
                    "embedded IPv4 address must replace the final 2 fields of the address",
                    s,
                );
            }
            if i + 4 > 16 {
                return err(
                    input,
                    "too many hex fields to fit an embedded IPv4 at the end of the address",
                    s,
                );
            }
            let mut end = input.len();
            if !zone.is_empty() {
                end -= zone.len() + 1;
            }
            if let Err(e) = parse_ipv4_fields(input, end - s.len(), end, &mut ip[i..i + 4])? {
                return Ok(Err(e));
            }
            s = "";
            i += 4;
            break;
        }
        ip[i] = u8::try_from(acc >> 8).unwrap_or(0);
        ip[i + 1] = u8::try_from(acc & 0xFF).unwrap_or(0);
        i += 2;
        s = &s[off..];
        if s.is_empty() {
            break;
        }
        if !s.starts_with(':') {
            return err(input, "unexpected character, want colon", s);
        } else if s.len() == 1 {
            return err(input, "colon must be followed by more characters", s);
        }
        s = &s[1..];
        if s.starts_with(':') {
            if ellipsis >= 0 {
                return err(input, "multiple :: in address", s);
            }
            ellipsis = isize::try_from(i).unwrap_or(0);
            s = &s[1..];
            if s.is_empty() {
                break;
            }
        }
    }
    if !s.is_empty() {
        return err(input, "trailing garbage after address", s);
    }
    if i < 16 {
        if ellipsis < 0 {
            return err(input, "address string too short", "");
        }
        let e = usize::try_from(ellipsis).unwrap_or(0);
        let n = 16 - i;
        for j in (e..i).rev() {
            ip[j + n] = ip[j];
        }
        for b in &mut ip[e..e + n] {
            *b = 0;
        }
    } else if ellipsis >= 0 {
        return err(
            input,
            "the :: must expand to at least one field of zeros",
            "",
        );
    }
    Ok(Ok(Addr::V6(ip, zone.to_string())))
}

impl Addr {
    /// The zone of an IPv6 address (empty if none).
    pub fn zone(&self) -> &str {
        match self {
            Addr::V4(_) => "",
            Addr::V6(_, z) => z,
        }
    }

    /// Go `Addr.String()`.
    pub fn go_string(&self) -> String {
        match self {
            Addr::V4(a) => format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
            Addr::V6(a, zone) => {
                let mut out = String::new();
                if a[..10].iter().all(|&b| b == 0) && a[10] == 0xff && a[11] == 0xff {
                    out.push_str(&format!("::ffff:{}.{}.{}.{}", a[12], a[13], a[14], a[15]));
                } else {
                    let g = |i: usize| u16::from_be_bytes([a[2 * i], a[2 * i + 1]]);
                    let (mut zs, mut ze) = (255usize, 255usize);
                    for i in 0..8 {
                        let mut j = i;
                        while j < 8 && g(j) == 0 {
                            j += 1;
                        }
                        let l = j - i;
                        if l >= 2 && l > ze.wrapping_sub(zs) & 0xFF {
                            (zs, ze) = (i, j);
                        }
                    }
                    let mut i = 0;
                    while i < 8 {
                        if i == zs {
                            out.push_str("::");
                            i = ze;
                            if i >= 8 {
                                break;
                            }
                        } else if i > 0 {
                            out.push(':');
                        }
                        out.push_str(&format!("{:x}", g(i)));
                        i += 1;
                    }
                }
                if !zone.is_empty() {
                    out.push('%');
                    out.push_str(zone);
                }
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> String {
        match parse_addr(s) {
            Ok(Ok(a)) => a.go_string(),
            Ok(Err(e)) => e,
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn like_go() {
        assert_eq!(p("127.0.0.1"), "127.0.0.1");
        assert_eq!(p("::1"), "::1");
        assert_eq!(p("::"), "::");
        assert_eq!(p("2001:db8:0:0:1:0:0:1"), "2001:db8::1:0:0:1");
        assert_eq!(p("2001:db8:0:1:1:1:1:1"), "2001:db8:0:1:1:1:1:1");
        assert_eq!(p("::ffff:1.2.3.4"), "::ffff:1.2.3.4");
        assert_eq!(p("fe80::1%eth0"), "fe80::1%eth0");
        assert_eq!(p("x"), "ParseAddr(\"x\"): unable to parse IP");
        assert_eq!(p("1.2.3"), "ParseAddr(\"1.2.3\"): IPv4 address too short");
        assert_eq!(
            p("01.2.3.4"),
            "ParseAddr(\"01.2.3.4\"): IPv4 field has octet with leading zero"
        );
        assert_eq!(
            p("1.2..4"),
            "ParseAddr(\"1.2..4\"): IPv4 field must have at least one digit (at \".4\")"
        );
        assert_eq!(
            p("1.2.3.x"),
            "ParseAddr(\"1.2.3.x\"): unexpected character (at \"x\")"
        );
        assert_eq!(p("1:2"), "ParseAddr(\"1:2\"): address string too short");
        assert_eq!(
            p("1::2::3"),
            "ParseAddr(\"1::2::3\"): multiple :: in address (at \":3\")"
        );
        assert_eq!(p("%x"), "ParseAddr(\"%x\"): missing IPv6 address");
    }
}

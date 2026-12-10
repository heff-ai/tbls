//! `net.IP` and `netip.Addr` as far as the resolver and the dialer use them.
//!
//! Go keeps IPv4 addresses either as 4 bytes or as IPv4-mapped IPv6 (`::ffff:a.b.c.d`);
//! `net` treats both alike (`To4() != nil`) for dialing, address families and `String()`,
//! and RFC 6724 sorting classifies them alike, so [`Ip::V4`] stands for both here.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An IP address as Go's `net` sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ip {
    /// IPv4 (4 bytes, or IPv4-mapped IPv6 in Go).
    V4([u8; 4]),
    /// IPv6 that is not IPv4-mapped.
    V6([u8; 16]),
}

impl Ip {
    /// From 16 bytes (`net.IP` of length 16): IPv4-mapped addresses become [`Ip::V4`].
    pub fn from16(b: [u8; 16]) -> Ip {
        match b {
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b2, c, d] => Ip::V4([a, b2, c, d]),
            _ => Ip::V6(b),
        }
    }

    /// `IP.To4() != nil`.
    pub fn is4(&self) -> bool {
        matches!(self, Ip::V4(_))
    }

    /// The 16-byte form (`IP.To16()`).
    pub fn to16(&self) -> [u8; 16] {
        match *self {
            Ip::V4([a, b, c, d]) => [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d],
            Ip::V6(b) => b,
        }
    }

    /// `IP.Equal(IPv6unspecified)`.
    pub fn is_v6_unspecified(&self) -> bool {
        *self == Ip::V6([0; 16])
    }

    /// The std address (IPv4 as `Ipv4Addr`).
    pub fn std(&self) -> IpAddr {
        match *self {
            Ip::V4(b) => IpAddr::V4(Ipv4Addr::from(b)),
            Ip::V6(b) => IpAddr::V6(Ipv6Addr::from(b)),
        }
    }

    /// From a std address (an IPv4-mapped `Ipv6Addr` becomes [`Ip::V4`]).
    pub fn from_std(a: IpAddr) -> Ip {
        match a {
            IpAddr::V4(v) => Ip::V4(v.octets()),
            IpAddr::V6(v) => Ip::from16(v.octets()),
        }
    }

    /// `net.IP.String()` (IPv4 dotted, IPv6 as `netip` prints it without a zone).
    pub fn go_string(&self) -> String {
        match *self {
            Ip::V4([a, b, c, d]) => format!("{a}.{b}.{c}.{d}"),
            Ip::V6(b) => string6(&b),
        }
    }
}

/// `netip.Addr.appendTo6` without the zone: RFC 5952 text, the first longest run of two or
/// more zero groups compressed.
pub fn string6(b: &[u8; 16]) -> String {
    let mut g = [0u16; 8];
    for (i, w) in g.iter_mut().enumerate() {
        let hi = b.get(2 * i).copied().unwrap_or(0);
        let lo = b.get(2 * i + 1).copied().unwrap_or(0);
        *w = u16::from(hi) << 8 | u16::from(lo);
    }
    let (mut zs, mut ze) = (255usize, 255usize);
    for i in 0..8 {
        let mut j = i;
        while j < 8 && g.get(j) == Some(&0) {
            j += 1;
        }
        let l = j - i;
        if l >= 2 && l > ze.wrapping_sub(zs) {
            zs = i;
            ze = j;
        }
    }
    // Go compares `l > zeroEnd-zeroStart` on uint8 with both 255 at first: 0.
    let mut s = String::new();
    let mut i = 0usize;
    while i < 8 {
        if i == zs {
            s.push_str("::");
            i = ze;
            if i >= 8 {
                break;
            }
        } else if i > 0 {
            s.push(':');
        }
        s.push_str(&format!("{:x}", g.get(i).copied().unwrap_or(0)));
        i += 1;
    }
    s
}

/// `netip.ParseAddr`: the address and its zone (IPv6 only; empty when absent).
pub fn parse_addr(s: &str) -> Option<(Ip, String)> {
    for c in s.bytes() {
        match c {
            b'.' => return parse_ipv4(s).map(|a| (Ip::V4(a), String::new())),
            b':' => return parse_ipv6(s),
            b'%' => return None,
            _ => {}
        }
    }
    None
}

/// `netip.parseIPv4Fields` over all of `s`.
fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    parse_ipv4_fields(s.as_bytes())
}

fn parse_ipv4_fields(s: &[u8]) -> Option<[u8; 4]> {
    let mut fields = [0u8; 4];
    let (mut val, mut pos, mut dig_len) = (0u32, 0usize, 0usize);
    for (i, &c) in s.iter().enumerate() {
        if c.is_ascii_digit() {
            if dig_len == 1 && val == 0 {
                return None;
            }
            val = val * 10 + u32::from(c - b'0');
            dig_len += 1;
            if val > 255 {
                return None;
            }
        } else if c == b'.' {
            if i == 0 || i == s.len() - 1 || s.get(i - 1) == Some(&b'.') {
                return None;
            }
            if pos == 3 {
                return None;
            }
            *fields.get_mut(pos)? = u8::try_from(val).ok()?;
            pos += 1;
            val = 0;
            dig_len = 0;
        } else {
            return None;
        }
    }
    if pos < 3 {
        return None;
    }
    fields[3] = u8::try_from(val).ok()?;
    Some(fields)
}

/// `netip.parseIPv6`.
fn parse_ipv6(input: &str) -> Option<(Ip, String)> {
    let (addr, zone) = match input.find('%') {
        Some(i) => {
            let z = input.get(i + 1..)?;
            if z.is_empty() {
                return None;
            }
            (input.get(..i)?, z.to_string())
        }
        None => (input, String::new()),
    };
    let mut s = addr.as_bytes();
    let mut ip = [0u8; 16];
    let mut ellipsis: Option<usize> = None;
    if s.len() >= 2 && s.first() == Some(&b':') && s.get(1) == Some(&b':') {
        ellipsis = Some(0);
        s = s.get(2..)?;
        if s.is_empty() {
            return Some((Ip::V6([0; 16]), zone));
        }
    }
    let mut i = 0usize;
    while i < 16 {
        let mut off = 0usize;
        let mut acc = 0u32;
        while let Some(&c) = s.get(off) {
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => break,
            };
            acc = (acc << 4) + u32::from(d);
            if off > 3 || acc > 0xffff {
                return None;
            }
            off += 1;
        }
        if off == 0 {
            return None;
        }
        if s.get(off) == Some(&b'.') {
            if ellipsis.is_none() && i != 12 {
                return None;
            }
            if i + 4 > 16 {
                return None;
            }
            let v4 = parse_ipv4_fields(s)?;
            ip.get_mut(i..i + 4)?.copy_from_slice(&v4);
            s = &[];
            i += 4;
            break;
        }
        *ip.get_mut(i)? = (acc >> 8) as u8;
        *ip.get_mut(i + 1)? = acc as u8;
        i += 2;
        s = s.get(off..)?;
        if s.is_empty() {
            break;
        }
        if s.first() != Some(&b':') || s.len() == 1 {
            return None;
        }
        s = s.get(1..)?;
        if s.first() == Some(&b':') {
            if ellipsis.is_some() {
                return None;
            }
            ellipsis = Some(i);
            s = s.get(1..)?;
            if s.is_empty() {
                break;
            }
        }
    }
    if !s.is_empty() {
        return None;
    }
    if i < 16 {
        let e = ellipsis?;
        let n = 16 - i;
        let mut j = i;
        while j > e {
            j -= 1;
            *ip.get_mut(j + n)? = *ip.get(j)?;
        }
        for b in ip.get_mut(e..e + n)? {
            *b = 0;
        }
    } else if ellipsis.is_some() {
        return None;
    }
    Some((Ip::from16(ip), zone))
}

/// `net.JoinHostPort`.
pub fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// `TCPAddr.String()` / `UDPAddr.String()`.
pub fn addr_string(ip: &Ip, zone: &str, port: u16) -> String {
    let mut h = ip.go_string();
    if !zone.is_empty() {
        h.push('%');
        h.push_str(zone);
    }
    join_host_port(&h, &port.to_string())
}

/// `ipv6ZoneCache.index`: the interface index of `zone` (by name, from
/// `/sys/class/net/<name>/ifindex`), else its leading decimal number (`dtoi`), else 0.
pub fn zone_index(zone: &str) -> u32 {
    if zone.is_empty() {
        return 0;
    }
    if !zone.contains('/')
        && zone != "."
        && zone != ".."
        && let Ok(s) = std::fs::read_to_string(format!("/sys/class/net/{zone}/ifindex"))
        && let Ok(n) = s.trim().parse::<u32>()
    {
        return n;
    }
    u32::try_from(crate::conf::dtoi(zone.as_bytes())).unwrap_or(0)
}

/// The socket address Go dials for `ip%zone:port`.
pub fn socket_addr(ip: &Ip, zone: &str, port: u16) -> std::net::SocketAddr {
    match *ip {
        Ip::V4(b) => std::net::SocketAddr::from((b, port)),
        Ip::V6(b) => std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            Ipv6Addr::from(b),
            port,
            0,
            zone_index(zone),
        )),
    }
}

/// A std socket address as Go prints the `net.Addr` of a socket (`TCPAddr`/`UDPAddr`).
pub fn sockaddr_string(a: &std::net::SocketAddr) -> String {
    let zone = match a {
        std::net::SocketAddr::V6(v6) => zone_name(v6.scope_id()),
        std::net::SocketAddr::V4(_) => String::new(),
    };
    addr_string(&Ip::from_std(a.ip()), &zone, a.port())
}

/// `ipv6ZoneCache.name`: the interface named by `index`, else the number; empty for 0.
pub fn zone_name(index: u32) -> String {
    if index == 0 {
        return String::new();
    }
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let ifindex = std::fs::read_to_string(e.path().join("ifindex"));
            if ifindex.ok().and_then(|s| s.trim().parse::<u32>().ok()) == Some(index) {
                return e.file_name().to_string_lossy().into_owned();
            }
        }
    }
    index.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_print() {
        let p = |s: &str| parse_addr(s).map(|(ip, z)| (ip.go_string(), z));
        assert_eq!(p("127.0.0.1"), Some(("127.0.0.1".into(), String::new())));
        assert_eq!(p("127.0.0.01"), None);
        assert_eq!(p("1.2.3"), None);
        assert_eq!(p("1.2.3.4.5"), None);
        assert_eq!(p("256.1.1.1"), None);
        assert_eq!(p("::1"), Some(("::1".into(), String::new())));
        assert_eq!(p("::"), Some(("::".into(), String::new())));
        assert_eq!(
            p("::ffff:10.0.0.1"),
            Some(("10.0.0.1".into(), String::new()))
        );
        assert_eq!(p("fe80::1%eth0"), Some(("fe80::1".into(), "eth0".into())));
        assert_eq!(p("fe80::1%"), None);
        assert_eq!(p("%eth0"), None);
        assert_eq!(
            p("2001:db8:0:0:1:0:0:1"),
            Some(("2001:db8::1:0:0:1".into(), String::new()))
        );
        assert_eq!(
            p("2001:0db8:0000:0000:0000:0000:0000:0001"),
            Some(("2001:db8::1".into(), String::new()))
        );
        assert_eq!(
            p("1:0:1:0:1:0:1:0"),
            Some(("1:0:1:0:1:0:1:0".into(), String::new()))
        );
        assert_eq!(p("::1:2:3:4:5:6:7:8"), None);
        assert_eq!(p("1::2::3"), None);
        assert_eq!(p("12345::1"), None);
        assert_eq!(p("::1.2.3.4"), Some(("::102:304".into(), String::new())));
        assert_eq!(p("hostname"), None);
        assert_eq!(addr_string(&Ip::V6([0; 16]), "", 53), "[::]:53");
    }
}

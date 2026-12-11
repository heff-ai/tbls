//! The part of Go's `net/url` (go1.27) that `Config.MaskedDSN` uses: `url.Parse`,
//! `Userinfo` and `URL.String`.
//!
//! It works on Go's bytes (a DSN of an escaped run is not UTF-8: [`masked_dsn`] takes the
//! bytes and returns them). IP-literal hosts are checked with a port of `netip.ParseAddr`
//! ([`parse_addr`], Go's error texts); error messages quote with `strconv.Quote`
//! (`gojson::quote`). `http`/`https` hosts with several colons are rejected as Go 1.27 does
//! with `GODEBUG` unset (`urlstrictcolons`; D6).

use crate::error::{Result, go_err};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Path,
    Host,
    Zone,
    UserPassword,
    Fragment,
}

/// Go `shouldEscape` (the generated table of `gen_encoding_table.go`).
fn should_escape(c: u8, mode: Mode) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    if (mode == Mode::Host || mode == Mode::Zone)
        && matches!(
            c,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'['
                | b']'
                | b'<'
                | b'>'
                | b'"'
        )
    {
        return false;
    }
    match c {
        b'-' | b'_' | b'.' | b'~' => return false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match mode {
            Mode::Path => return c == b'?',
            Mode::UserPassword => return matches!(c, b'@' | b'/' | b'?' | b':'),
            Mode::Fragment => return false,
            Mode::Host | Mode::Zone => {}
        },
        _ => {}
    }
    if mode == Mode::Fragment && matches!(c, b'!' | b'(' | b')' | b'*') {
        return false;
    }
    true
}

fn unhex(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => c - b'A' + 10,
    }
}

/// `strconv.Quote` of Go's bytes.
fn go_quote(b: &[u8]) -> Result<String> {
    Ok(gojson::quote::quote_bytes_str(b))
}

/// The error of a failed `parse` step, before `url.Error` wrapping.
enum ParseErr {
    Msg(String),
    Unsupported(String),
}

type PResult<T> = std::result::Result<T, ParseErr>;
/// Parsed userinfo: username and optional password (raw bytes).
type UserInfo = (Vec<u8>, Option<Vec<u8>>);

fn msg<T>(m: impl Into<String>) -> PResult<T> {
    Err(ParseErr::Msg(m.into()))
}

fn lift(e: crate::error::Error) -> ParseErr {
    match e {
        crate::error::Error::Go(m) => ParseErr::Msg(m),
        crate::error::Error::Unsupported(m) => ParseErr::Unsupported(m),
    }
}

fn escape_error(b: &[u8]) -> ParseErr {
    match go_quote(b) {
        Ok(q) => ParseErr::Msg(format!("invalid URL escape {q}")),
        Err(e) => lift(e),
    }
}

/// Go `unescape(s, mode)` (modes Path, Host, Zone, UserPassword, Fragment).
fn unescape(s: &[u8], mode: Mode) -> PResult<Vec<u8>> {
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'%' => {
                if i + 2 >= s.len()
                    || !s[i + 1].is_ascii_hexdigit()
                    || !s[i + 2].is_ascii_hexdigit()
                {
                    let end = (i + 3).min(s.len());
                    return Err(escape_error(&s[i..end]));
                }
                if mode == Mode::Host && unhex(s[i + 1]) < 8 && &s[i..i + 3] != b"%25" {
                    return Err(escape_error(&s[i..i + 3]));
                }
                if mode == Mode::Zone {
                    let v = (unhex(s[i + 1]) << 4) | unhex(s[i + 2]);
                    if &s[i..i + 3] != b"%25" && v != b' ' && should_escape(v, Mode::Host) {
                        return Err(escape_error(&s[i..i + 3]));
                    }
                }
                i += 3;
            }
            c => {
                if (mode == Mode::Host || mode == Mode::Zone) && c < 0x80 && should_escape(c, mode)
                {
                    let q = go_quote(&s[i..i + 1]).map_err(lift)?;
                    return msg(format!("invalid character {q} in host name"));
                }
                i += 1;
            }
        }
    }
    let mut t = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' {
            t.push((unhex(s[i + 1]) << 4) | unhex(s[i + 2]));
            i += 3;
        } else {
            t.push(s[i]);
            i += 1;
        }
    }
    Ok(t)
}

/// Go `escape(s, mode)` (no query-component mode).
fn escape(s: &[u8], mode: Mode) -> Vec<u8> {
    const UPPERHEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut t = Vec::with_capacity(s.len());
    for &c in s {
        if should_escape(c, mode) {
            t.push(b'%');
            t.push(UPPERHEX[(c >> 4) as usize]);
            t.push(UPPERHEX[(c & 15) as usize]);
        } else {
            t.push(c);
        }
    }
    t
}

fn valid_encoded(s: &[u8], mode: Mode) -> bool {
    s.iter().all(|&c| {
        matches!(
            c,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'['
                | b']'
                | b'%'
        ) || !should_escape(c, mode)
    })
}

fn valid_optional_port(port: &[u8]) -> bool {
    if port.is_empty() {
        return true;
    }
    port[0] == b':' && port[1..].iter().all(u8::is_ascii_digit)
}

/// Go `validUserinfo` (`for _, r := range s`: every non-ASCII rune, and each invalid byte as
/// `utf8.RuneError`, is rejected, so a byte test is the same).
fn valid_userinfo(s: &[u8]) -> bool {
    s.iter().all(|&r| {
        r.is_ascii_alphanumeric()
            || matches!(
                r,
                b'-' | b'.'
                    | b'_'
                    | b':'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b'%'
                    | b'@'
            )
    })
}

fn find(s: &[u8], c: u8) -> Option<usize> {
    s.iter().position(|&x| x == c)
}

fn rfind(s: &[u8], c: u8) -> Option<usize> {
    s.iter().rposition(|&x| x == c)
}

fn find_sub(s: &[u8], sub: &[u8]) -> Option<usize> {
    s.windows(sub.len()).position(|w| w == sub)
}

struct Url {
    scheme: String,
    opaque: bool,
    /// (username, password if set)
    user: Option<(Vec<u8>, Option<Vec<u8>>)>,
    host: Vec<u8>,
    path: Vec<u8>,
    raw_path: Vec<u8>,
    raw_query: Vec<u8>,
    force_query: bool,
    fragment: Vec<u8>,
    raw_fragment: Vec<u8>,
}

fn get_scheme(raw: &[u8]) -> PResult<(String, &[u8])> {
    for (i, &c) in raw.iter().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' => {
                if i == 0 {
                    return Ok((String::new(), raw));
                }
            }
            b':' => {
                if i == 0 {
                    return msg("missing protocol scheme");
                }
                let scheme = String::from_utf8_lossy(raw.get(..i).unwrap_or_default()).into_owned();
                return Ok((scheme, raw.get(i + 1..).unwrap_or_default()));
            }
            _ => return Ok((String::new(), raw)),
        }
    }
    Ok((String::new(), raw))
}

fn parse_host(scheme: &str, host: &[u8]) -> PResult<Vec<u8>> {
    match rfind(host, b'[') {
        Some(i) if i > 0 => return msg("invalid IP-literal"),
        Some(_) => {
            // An IP-literal (RFC 3986, RFC 6874 zones).
            let Some(close) = rfind(host, b']') else {
                return msg("missing ']' in host");
            };
            let colon_port = host.get(close + 1..).unwrap_or_default();
            if !valid_optional_port(colon_port) {
                let q = go_quote(colon_port).map_err(lift)?;
                return msg(format!("invalid port {q} after host"));
            }
            let unescaped_colon_port = unescape(colon_port, Mode::Host)?;
            let hostname = host.get(1..close).unwrap_or_default();
            let unescaped_hostname = match find_sub(hostname, b"%25") {
                Some(z) => {
                    let mut h = unescape(hostname.get(..z).unwrap_or_default(), Mode::Host)?;
                    h.extend(unescape(hostname.get(z..).unwrap_or_default(), Mode::Zone)?);
                    h
                }
                None => unescape(hostname, Mode::Host)?,
            };
            match parse_addr(&unescaped_hostname) {
                Err(e) => return msg(format!("invalid host: {e}")),
                Ok(Addr::V4) => return msg("invalid IP-literal"),
                Ok(Addr::V6) => {}
            }
            let mut out = b"[".to_vec();
            out.extend(unescaped_hostname);
            out.push(b']');
            out.extend(unescaped_colon_port);
            return Ok(out);
        }
        None => {}
    }
    if let Some(mut i) = find(host, b':') {
        let last = rfind(host, b':').unwrap_or(i);
        // Go 1.26+ (`urlstrictcolons`, default for this `go 1.27.3` module; `GODEBUG` is
        // ignored, D6): an http(s) host keeps its first colon as the port's start, so the
        // port check below fails; other schemes take the last colon.
        if last != i && scheme != "http" && scheme != "https" {
            i = last;
        }
        let colon_port = host.get(i..).unwrap_or_default();
        if !valid_optional_port(colon_port) {
            let q = go_quote(colon_port).map_err(lift)?;
            return msg(format!("invalid port {q} after host"));
        }
    }
    unescape(host, Mode::Host)
}

/// What `netip.ParseAddr` found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Addr {
    V4,
    V6,
}

/// `netip.parseAddrError.Error()`.
fn addr_error(input: &[u8], m: &str, at: Option<&[u8]>) -> String {
    let q = gojson::quote::quote_bytes_str;
    match at.filter(|a| !a.is_empty()) {
        Some(a) => format!("ParseAddr({}): {m} (at {})", q(input), q(a)),
        None => format!("ParseAddr({}): {m}", q(input)),
    }
}

/// Go `netip.ParseAddr` (whether the address is IPv4 or IPv6, or Go's error text).
fn parse_addr(s: &[u8]) -> std::result::Result<Addr, String> {
    for &c in s {
        match c {
            b'.' => return parse_ipv4_fields(s, 0, s.len()).map(|()| Addr::V4),
            b':' => return parse_ipv6(s).map(|()| Addr::V6),
            b'%' => return Err(addr_error(s, "missing IPv6 address", None)),
            _ => {}
        }
    }
    Err(addr_error(s, "unable to parse IP", None))
}

/// Go `netip.parseIPv4Fields(in, off, end, fields)`.
fn parse_ipv4_fields(input: &[u8], off: usize, end: usize) -> std::result::Result<(), String> {
    let s = input.get(off..end).unwrap_or_default();
    let (mut val, mut pos, mut dig_len) = (0u32, 0, 0);
    for (i, &c) in s.iter().enumerate() {
        if c.is_ascii_digit() {
            if dig_len == 1 && val == 0 {
                return Err(addr_error(
                    input,
                    "IPv4 field has octet with leading zero",
                    None,
                ));
            }
            val = val * 10 + u32::from(c - b'0');
            dig_len += 1;
            if val > 255 {
                return Err(addr_error(input, "IPv4 field has value >255", None));
            }
        } else if c == b'.' {
            if i == 0 || i == s.len() - 1 || s.get(i - 1) == Some(&b'.') {
                return Err(addr_error(
                    input,
                    "IPv4 field must have at least one digit",
                    s.get(i..),
                ));
            }
            if pos == 3 {
                return Err(addr_error(input, "IPv4 address too long", None));
            }
            pos += 1;
            val = 0;
            dig_len = 0;
        } else {
            return Err(addr_error(input, "unexpected character", s.get(i..)));
        }
    }
    if pos < 3 {
        return Err(addr_error(input, "IPv4 address too short", None));
    }
    Ok(())
}

/// Go `netip.parseIPv6`.
fn parse_ipv6(input: &[u8]) -> std::result::Result<(), String> {
    let mut s = input;
    let mut zone: &[u8] = b"";
    if let Some(i) = find(s, b'%') {
        zone = s.get(i + 1..).unwrap_or_default();
        s = s.get(..i).unwrap_or_default();
        if zone.is_empty() {
            return Err(addr_error(input, "zone must be a non-empty string", None));
        }
    }
    let mut ellipsis: i64 = -1;
    if s.starts_with(b"::") {
        ellipsis = 0;
        s = s.get(2..).unwrap_or_default();
        if s.is_empty() {
            return Ok(());
        }
    }
    let mut i: i64 = 0;
    while i < 16 {
        let mut off = 0;
        let mut acc: u32 = 0;
        while let Some(&c) = s.get(off) {
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => break,
            };
            acc = (acc << 4) + u32::from(d);
            if off > 3 {
                return Err(addr_error(
                    input,
                    "each group must have 4 or less digits",
                    Some(s),
                ));
            }
            if acc > 0xFFFF {
                return Err(addr_error(input, "IPv6 field has value >=2^16", Some(s)));
            }
            off += 1;
        }
        if off == 0 {
            return Err(addr_error(
                input,
                "each colon-separated field must have at least one digit",
                Some(s),
            ));
        }
        if s.get(off) == Some(&b'.') {
            if ellipsis < 0 && i != 12 {
                return Err(addr_error(
                    input,
                    "embedded IPv4 address must replace the final 2 fields of the address",
                    Some(s),
                ));
            }
            if i + 4 > 16 {
                return Err(addr_error(
                    input,
                    "too many hex fields to fit an embedded IPv4 at the end of the address",
                    Some(s),
                ));
            }
            let mut end = input.len();
            if !zone.is_empty() {
                end -= zone.len() + 1;
            }
            parse_ipv4_fields(input, end - s.len(), end)?;
            s = b"";
            i += 4;
            break;
        }
        i += 2;
        s = s.get(off..).unwrap_or_default();
        if s.is_empty() {
            break;
        }
        if s.first() != Some(&b':') {
            return Err(addr_error(
                input,
                "unexpected character, want colon",
                Some(s),
            ));
        } else if s.len() == 1 {
            return Err(addr_error(
                input,
                "colon must be followed by more characters",
                Some(s),
            ));
        }
        s = s.get(1..).unwrap_or_default();
        if s.first() == Some(&b':') {
            if ellipsis >= 0 {
                return Err(addr_error(input, "multiple :: in address", Some(s)));
            }
            ellipsis = i;
            s = s.get(1..).unwrap_or_default();
            if s.is_empty() {
                break;
            }
        }
    }
    if !s.is_empty() {
        return Err(addr_error(input, "trailing garbage after address", Some(s)));
    }
    if i < 16 {
        if ellipsis < 0 {
            return Err(addr_error(input, "address string too short", None));
        }
    } else if ellipsis >= 0 {
        return Err(addr_error(
            input,
            "the :: must expand to at least one field of zeros",
            None,
        ));
    }
    Ok(())
}

fn parse_authority(scheme: &str, authority: &[u8]) -> PResult<(Option<UserInfo>, Vec<u8>)> {
    let at = rfind(authority, b'@');
    let host = match at {
        None => parse_host(scheme, authority)?,
        Some(i) => parse_host(scheme, authority.get(i + 1..).unwrap_or_default())?,
    };
    let Some(i) = at else {
        return Ok((None, host));
    };
    let userinfo = authority.get(..i).unwrap_or_default();
    if !valid_userinfo(userinfo) {
        return msg("net/url: invalid userinfo");
    }
    let user = match find(userinfo, b':') {
        None => (unescape(userinfo, Mode::UserPassword)?, None),
        Some(c) => (
            unescape(userinfo.get(..c).unwrap_or_default(), Mode::UserPassword)?,
            Some(unescape(
                userinfo.get(c + 1..).unwrap_or_default(),
                Mode::UserPassword,
            )?),
        ),
    };
    Ok((Some(user), host))
}

fn parse_inner(raw: &[u8]) -> PResult<Url> {
    if raw.iter().any(|&b| b < b' ' || b == 0x7f) {
        return msg("net/url: invalid control character in URL");
    }
    let mut u = Url {
        scheme: String::new(),
        opaque: false,
        user: None,
        host: Vec::new(),
        path: Vec::new(),
        raw_path: Vec::new(),
        raw_query: Vec::new(),
        force_query: false,
        fragment: Vec::new(),
        raw_fragment: Vec::new(),
    };
    if raw == b"*" {
        u.path = b"*".to_vec();
        return Ok(u);
    }
    let (scheme, rest) = get_scheme(raw)?;
    u.scheme = scheme.to_ascii_lowercase();
    let mut rest = rest;
    let questions = rest.iter().filter(|&&c| c == b'?').count();
    if rest.ends_with(b"?") && questions == 1 {
        u.force_query = true;
        rest = rest.get(..rest.len() - 1).unwrap_or_default();
    } else if let Some(q) = find(rest, b'?') {
        u.raw_query = rest.get(q + 1..).unwrap_or_default().to_vec();
        rest = rest.get(..q).unwrap_or_default();
    }
    if !rest.starts_with(b"/") {
        if !u.scheme.is_empty() {
            u.opaque = true;
            return Ok(u);
        }
        let segment = rest.split(|&c| c == b'/').next().unwrap_or_default();
        if segment.contains(&b':') {
            return msg("first path segment in URL cannot contain colon");
        }
    }
    if (!u.scheme.is_empty() || !rest.starts_with(b"///")) && rest.starts_with(b"//") {
        let mut authority = rest.get(2..).unwrap_or_default();
        rest = b"";
        if let Some(i) = find(authority, b'/') {
            rest = authority.get(i..).unwrap_or_default();
            authority = authority.get(..i).unwrap_or_default();
        }
        let (user, host) = parse_authority(&u.scheme, authority)?;
        u.user = user;
        u.host = host;
    }
    let path = unescape(rest, Mode::Path)?;
    if escape(&path, Mode::Path) != rest {
        u.raw_path = rest.to_vec();
    }
    u.path = path;
    Ok(u)
}

/// Go `url.Parse`.
fn parse(raw: &[u8]) -> Result<Url> {
    let (head, frag) = match find(raw, b'#') {
        Some(i) => (
            raw.get(..i).unwrap_or_default(),
            raw.get(i + 1..).unwrap_or_default(),
        ),
        None => (raw, &b""[..]),
    };
    let wrap = |e: ParseErr, url: &[u8]| -> crate::error::Error {
        match e {
            ParseErr::Unsupported(m) => crate::error::unsupported(m),
            ParseErr::Msg(m) => match go_quote(url) {
                Ok(q) => go_err(format!("parse {q}: {m}")),
                Err(e) => e,
            },
        }
    };
    let mut u = parse_inner(head).map_err(|e| wrap(e, head))?;
    if frag.is_empty() {
        return Ok(u);
    }
    let f = unescape(frag, Mode::Fragment).map_err(|e| wrap(e, raw))?;
    if escape(&f, Mode::Fragment) != frag {
        u.raw_fragment = frag.to_vec();
    }
    u.fragment = f;
    Ok(u)
}

impl Url {
    fn escaped_path(&self) -> Vec<u8> {
        if !self.raw_path.is_empty()
            && valid_encoded(&self.raw_path, Mode::Path)
            && let Ok(p) = unescape(&self.raw_path, Mode::Path)
            && p == self.path
        {
            return self.raw_path.clone();
        }
        if self.path == b"*" {
            return b"*".to_vec();
        }
        escape(&self.path, Mode::Path)
    }

    fn escaped_fragment(&self) -> Vec<u8> {
        if !self.raw_fragment.is_empty()
            && valid_encoded(&self.raw_fragment, Mode::Fragment)
            && let Ok(f) = unescape(&self.raw_fragment, Mode::Fragment)
            && f == self.fragment
        {
            return self.raw_fragment.clone();
        }
        escape(&self.fragment, Mode::Fragment)
    }

    /// Go `URL.String` for a URL with a user and password (the only case `MaskedDSN`
    /// prints): it has an authority, so it is never opaque.
    fn to_go_string(&self) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        if !self.scheme.is_empty() {
            buf.extend_from_slice(self.scheme.as_bytes());
            buf.push(b':');
        }
        let has_user = self.user.is_some();
        if !self.scheme.is_empty() || !self.host.is_empty() || has_user {
            if !self.host.is_empty() || !self.path.is_empty() || has_user {
                buf.extend_from_slice(b"//");
            }
            if let Some((name, pass)) = &self.user {
                buf.extend(escape(name, Mode::UserPassword));
                if let Some(p) = pass {
                    buf.push(b':');
                    buf.extend(escape(p, Mode::UserPassword));
                }
                buf.push(b'@');
            }
            if !self.host.is_empty() {
                buf.extend(escape(&self.host, Mode::Host));
            }
        }
        let path = self.escaped_path();
        if !path.is_empty() && path[0] != b'/' && !self.host.is_empty() {
            buf.push(b'/');
        }
        buf.extend(path);
        if self.force_query || !self.raw_query.is_empty() {
            buf.push(b'?');
            buf.extend_from_slice(&self.raw_query);
        }
        if !self.fragment.is_empty() {
            buf.push(b'#');
            buf.extend(self.escaped_fragment());
        }
        buf
    }
}

/// Go `Config.MaskedDSN` on a DSN URL. Go returns the URL unchanged along with a parse
/// error; the error is returned here.
/// `dsn` and the result are Go's bytes.
pub(crate) fn masked_dsn(dsn: &[u8]) -> Result<Vec<u8>> {
    let mut u = parse(dsn)?;
    let Some((name, Some(_))) = u.user.take() else {
        return Ok(dsn.to_vec());
    };
    const TMP: &[u8] = b"-----tbls-----";
    u.user = Some((name, Some(TMP.to_vec())));
    let s = u.to_go_string();
    // strings.Replace(u.String(), tmp, "*****", 1)
    Ok(match find_sub(&s, TMP) {
        Some(i) => [
            s.get(..i).unwrap_or_default(),
            b"*****",
            s.get(i + TMP.len()..).unwrap_or_default(),
        ]
        .concat(),
        None => s,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked() {
        let cases = [
            (
                "pg://root:pgpass@localhost:5432/testdb?sslmode=disable",
                "pg://root:*****@localhost:5432/testdb?sslmode=disable",
            ),
            (
                "pg://root@localhost:5432/testdb?sslmode=disable",
                "pg://root@localhost:5432/testdb?sslmode=disable",
            ),
            (
                "azuresql://client-id@tenant-id:client-secret@myworkspace.datawarehouse.fabric.microsoft.com/mydb",
                "azuresql://client-id%40tenant-id:*****@myworkspace.datawarehouse.fabric.microsoft.com/mydb",
            ),
        ];
        for (i, w) in cases {
            assert_eq!(masked_dsn(i.as_bytes()).unwrap(), w.as_bytes());
        }
        assert_eq!(
            masked_dsn(b"pg://a:b@h:x/").unwrap_err().to_string(),
            "parse \"pg://a:b@h:x/\": invalid port \":x\" after host"
        );
    }
}

//! A port of the parts of Go's `net/url` (go1.27.3) that tbls and dburl use: `Parse`,
//! `URL.String`, `EscapedPath`, `Hostname`, `Port`, `Query`, `ParseQuery`,
//! `Values.Encode`, `QueryEscape`, `PathEscape`, `QueryUnescape`, `PathUnescape` and
//! `Userinfo`, with Go's exact error messages.
//!
//! Go strings may hold any bytes; this port uses Rust `String`s and returns
//! `Unsupported` when percent-decoding would produce invalid UTF-8.

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::goquote::{go_quote, go_quote_bytes};

/// Go `url` encoding modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Path,
    PathSegment,
    Host,
    Zone,
    UserPassword,
    QueryComponent,
    Fragment,
}

/// Go `shouldEscape` (from `gen_encoding_table.go`).
pub fn should_escape(c: u8, mode: Mode) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    if mode == Mode::Host || mode == Mode::Zone {
        match c {
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':'
            | b'[' | b']' | b'<' | b'>' | b'"' => return false,
            _ => {}
        }
    }
    match c {
        b'-' | b'_' | b'.' | b'~' => return false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match mode {
            Mode::Path => return c == b'?',
            Mode::PathSegment => return c == b'/' || c == b';' || c == b',' || c == b'?',
            Mode::UserPassword => return c == b'@' || c == b'/' || c == b'?' || c == b':',
            Mode::QueryComponent => return true,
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

fn ishex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

fn unhex(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

fn escape_error(s: &[u8]) -> Error {
    match go_quote_bytes(s) {
        Ok(q) => Error::go(format!("invalid URL escape {q}")),
        Err(e) => e,
    }
}

/// Go `unescape(s, mode)`.
pub fn unescape(s: &str, mode: Mode) -> Result<String> {
    let b = s.as_bytes();
    let mut n = 0;
    let mut has_plus = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                n += 1;
                if i + 2 >= b.len() || !ishex(b[i + 1]) || !ishex(b[i + 2]) {
                    let rest = &b[i..];
                    let rest = &rest[..rest.len().min(3)];
                    return Err(escape_error(rest));
                }
                if mode == Mode::Host && unhex(b[i + 1]) < 8 && &b[i..i + 3] != b"%25" {
                    return Err(escape_error(&b[i..i + 3]));
                }
                if mode == Mode::Zone {
                    let v = (unhex(b[i + 1]) << 4) | unhex(b[i + 2]);
                    if &b[i..i + 3] != b"%25" && v != b' ' && should_escape(v, Mode::Host) {
                        return Err(escape_error(&b[i..i + 3]));
                    }
                }
                i += 3;
            }
            b'+' => {
                has_plus = mode == Mode::QueryComponent;
                i += 1;
            }
            c => {
                if (mode == Mode::Host || mode == Mode::Zone) && c < 0x80 && should_escape(c, mode)
                {
                    let q = go_quote_bytes(&b[i..i + 1])?;
                    return Err(Error::go(format!("invalid character {q} in host name")));
                }
                i += 1;
            }
        }
    }
    if n == 0 && !has_plus {
        return Ok(s.to_string());
    }
    let plus = if mode == Mode::QueryComponent {
        b' '
    } else {
        b'+'
    };
    let mut t: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                t.push((unhex(b[i + 1]) << 4) | unhex(b[i + 2]));
                i += 2;
            }
            b'+' => t.push(plus),
            c => t.push(c),
        }
        i += 1;
    }
    String::from_utf8(t).map_err(|_| {
        Error::unsupported("percent-decoding produced invalid UTF-8 (Go keeps raw bytes)")
    })
}

const UPPERHEX: &[u8; 16] = b"0123456789ABCDEF";

/// Go `escape(s, mode)`.
pub fn escape(s: &str, mode: Mode) -> String {
    let mut out = String::with_capacity(s.len());
    for &c in s.as_bytes() {
        if c == b' ' && mode == Mode::QueryComponent {
            out.push('+');
        } else if should_escape(c, mode) {
            out.push('%');
            out.push(UPPERHEX[(c >> 4) as usize] as char);
            out.push(UPPERHEX[(c & 15) as usize] as char);
        } else {
            out.push(c as char);
        }
    }
    out
}

/// Go `url.QueryEscape`.
pub fn query_escape(s: &str) -> String {
    escape(s, Mode::QueryComponent)
}

/// Go `url.PathEscape`.
pub fn path_escape(s: &str) -> String {
    escape(s, Mode::PathSegment)
}

/// Go `url.QueryUnescape`.
pub fn query_unescape(s: &str) -> Result<String> {
    unescape(s, Mode::QueryComponent)
}

/// Go `url.PathUnescape`.
pub fn path_unescape(s: &str) -> Result<String> {
    unescape(s, Mode::PathSegment)
}

/// Go `url.Userinfo`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Userinfo {
    pub username: String,
    pub password: String,
    pub password_set: bool,
}

impl Userinfo {
    /// Go `url.User`.
    pub fn user(username: &str) -> Self {
        Userinfo {
            username: username.to_string(),
            password: String::new(),
            password_set: false,
        }
    }

    /// Go `url.UserPassword`.
    pub fn user_password(username: &str, password: &str) -> Self {
        Userinfo {
            username: username.to_string(),
            password: password.to_string(),
            password_set: true,
        }
    }

    /// Go `Userinfo.String`.
    pub fn string(&self) -> String {
        let mut s = escape(&self.username, Mode::UserPassword);
        if self.password_set {
            s.push(':');
            s.push_str(&escape(&self.password, Mode::UserPassword));
        }
        s
    }
}

/// Go `url.Values` (a `map[string][]string`; kept sorted, which is the order every
/// order-dependent Go caller here uses).
pub type Values = BTreeMap<String, Vec<String>>;

/// `Values.Get`.
pub fn values_get<'a>(v: &'a Values, key: &str) -> &'a str {
    v.get(key)
        .and_then(|x| x.first())
        .map(|s| s.as_str())
        .unwrap_or("")
}

/// `Values.Set`.
pub fn values_set(v: &mut Values, key: &str, value: &str) {
    v.insert(key.to_string(), vec![value.to_string()]);
}

/// `Values.Add`.
pub fn values_add(v: &mut Values, key: &str, value: &str) {
    v.entry(key.to_string())
        .or_default()
        .push(value.to_string());
}

/// `Values.Encode`.
pub fn values_encode(v: &Values) -> String {
    let mut buf = String::new();
    for (k, vs) in v {
        let ke = query_escape(k);
        for x in vs {
            if !buf.is_empty() {
                buf.push('&');
            }
            buf.push_str(&ke);
            buf.push('=');
            buf.push_str(&query_escape(x));
        }
    }
    buf
}

/// Go `url.ParseQuery`: the values found and the first error (as Go's message), if any.
/// `Unsupported` is returned (as the outer error) when a pair decodes to invalid UTF-8.
pub fn parse_query(query: &str) -> Result<(Values, Option<String>)> {
    let mut m = Values::new();
    let mut err: Option<String> = None;
    if query.matches('&').count() + 1 > 10000 {
        return Ok((
            m,
            Some("number of URL query parameters exceeded limit".to_string()),
        ));
    }
    let mut q = query;
    while !q.is_empty() {
        let key;
        (key, q) = match q.split_once('&') {
            Some((a, b)) => (a, b),
            None => (q, ""),
        };
        if key.contains(';') {
            err = Some("invalid semicolon separator in query".to_string());
            continue;
        }
        if key.is_empty() {
            continue;
        }
        let (k, v) = key.split_once('=').unwrap_or((key, ""));
        let k = match query_unescape(k) {
            Ok(k) => k,
            Err(Error::Go(e)) => {
                if err.is_none() {
                    err = Some(e);
                }
                continue;
            }
            Err(e) => return Err(e),
        };
        let v = match query_unescape(v) {
            Ok(v) => v,
            Err(Error::Go(e)) => {
                if err.is_none() {
                    err = Some(e);
                }
                continue;
            }
            Err(e) => return Err(e),
        };
        m.entry(k).or_default().push(v);
    }
    Ok((m, err))
}

/// The keys of [`parse_query`]'s result in the order `url.ParseQuery` first inserts them into
/// its map (left to right in the query). A Go map with up to 8 keys iterates a rotation of
/// its insertion order, so this order is one of Go's possible iteration orders (D8, ADR-026).
pub fn query_key_order(query: &str) -> Vec<String> {
    let Ok((m, _)) = parse_query(query) else {
        return Vec::new();
    };
    let mut order: Vec<String> = Vec::new();
    for key in query.split('&') {
        if key.is_empty() || key.contains(';') {
            continue;
        }
        let k = key.split_once('=').map_or(key, |(k, _)| k);
        if let Ok(k) = query_unescape(k)
            && m.contains_key(&k)
            && !order.contains(&k)
        {
            order.push(k);
        }
    }
    order
}

/// Go `url.URL`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Url {
    pub scheme: String,
    pub opaque: String,
    pub user: Option<Userinfo>,
    pub host: String,
    pub path: String,
    pub fragment: String,
    pub raw_query: String,
    pub raw_path: String,
    pub raw_fragment: String,
    pub force_query: bool,
    pub omit_host: bool,
}

fn get_scheme(raw: &str) -> std::result::Result<(&str, &str), String> {
    for (i, c) in raw.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' => {
                if i == 0 {
                    return Ok(("", raw));
                }
            }
            b':' => {
                if i == 0 {
                    return Err("missing protocol scheme".to_string());
                }
                return Ok((&raw[..i], &raw[i + 1..]));
            }
            _ => return Ok(("", raw)),
        }
    }
    Ok(("", raw))
}

fn valid_optional_port(port: &str) -> bool {
    if port.is_empty() {
        return true;
    }
    let b = port.as_bytes();
    if b[0] != b':' {
        return false;
    }
    // Go ranges over runes; any non-ASCII rune is not a digit either.
    port[1..].chars().all(|c| c.is_ascii_digit())
}

fn valid_userinfo(s: &str) -> bool {
    s.chars().all(|r| {
        r.is_ascii_alphanumeric()
            || matches!(
                r,
                '-' | '.'
                    | '_'
                    | ':'
                    | '~'
                    | '!'
                    | '$'
                    | '&'
                    | '\''
                    | '('
                    | ')'
                    | '*'
                    | '+'
                    | ','
                    | ';'
                    | '='
                    | '%'
                    | '@'
            )
    })
}

fn parse_host(scheme: &str, host: &str) -> Result<String> {
    let open = host.rfind('[');
    if let Some(open) = open {
        if open > 0 {
            return Err(Error::go("invalid IP-literal"));
        }
        let Some(close) = host.rfind(']') else {
            return Err(Error::go("missing ']' in host"));
        };
        let colon_port = &host[close + 1..];
        if !valid_optional_port(colon_port) {
            return Err(Error::go(format!(
                "invalid port {} after host",
                go_quote(colon_port)?
            )));
        }
        let unescaped_colon_port = unescape(colon_port, Mode::Host)?;
        let hostname = &host[1..close];
        let unescaped_hostname = if let Some(z) = hostname.find("%25") {
            let hp = unescape(&hostname[..z], Mode::Host)?;
            let zp = unescape(&hostname[z..], Mode::Zone)?;
            hp + &zp
        } else {
            unescape(hostname, Mode::Host)?
        };
        match netip_kind(&unescaped_hostname) {
            AddrKind::V4 => return Err(Error::go("invalid IP-literal")),
            AddrKind::V6 => {}
            AddrKind::Invalid => {
                return Err(Error::unsupported(
                    "netip.ParseAddr error message for an invalid IP literal",
                ));
            }
        }
        return Ok(format!("[{unescaped_hostname}]{unescaped_colon_port}"));
    } else if let Some(mut i) = host.find(':') {
        let last = host.rfind(':').unwrap_or(i);
        if last != i {
            // urlstrictcolons (default): only http and https keep the first colon
            if !(scheme == "http" || scheme == "https") {
                i = last;
            }
        }
        let colon_port = &host[i..];
        if !valid_optional_port(colon_port) {
            return Err(Error::go(format!(
                "invalid port {} after host",
                go_quote(colon_port)?
            )));
        }
    }
    unescape(host, Mode::Host)
}

enum AddrKind {
    V4,
    V6,
    Invalid,
}

/// Classify like `netip.ParseAddr`: a valid IPv4, a valid IPv6 (with optional zone), or
/// an error.
fn netip_kind(s: &str) -> AddrKind {
    for c in s.bytes() {
        match c {
            b'.' => {
                return if parse_ipv4(s) {
                    AddrKind::V4
                } else {
                    AddrKind::Invalid
                };
            }
            b':' => {
                return if parse_ipv6(s) {
                    AddrKind::V6
                } else {
                    AddrKind::Invalid
                };
            }
            b'%' => return AddrKind::Invalid,
            _ => {}
        }
    }
    AddrKind::Invalid
}

fn parse_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 3
            && p.bytes().all(|c| c.is_ascii_digit())
            && !(p.len() > 1 && p.starts_with('0'))
            && p.parse::<u32>().map(|v| v <= 255).unwrap_or(false)
    })
}

fn parse_ipv6(input: &str) -> bool {
    let mut s = input;
    if let Some(i) = s.find('%') {
        if s[i + 1..].is_empty() {
            return false;
        }
        s = &s[..i];
    }
    let mut ellipsis: i32 = -1;
    let mut i: i32 = 0;
    if s.len() >= 2 && s.starts_with("::") {
        ellipsis = 0;
        s = &s[2..];
        if s.is_empty() {
            return true;
        }
    }
    while i < 16 {
        let b = s.as_bytes();
        let mut off = 0usize;
        let mut acc: u32 = 0;
        while off < b.len() {
            let c = b[off];
            if c.is_ascii_hexdigit() {
                acc = (acc << 4) + u32::from(unhex(c));
            } else {
                break;
            }
            if off > 3 || acc > 0xffff {
                return false;
            }
            off += 1;
        }
        if off == 0 {
            return false;
        }
        if off < b.len() && b[off] == b'.' {
            if ellipsis < 0 && i != 12 {
                return false;
            }
            if i + 4 > 16 {
                return false;
            }
            if !parse_ipv4(s) {
                return false;
            }
            s = "";
            i += 4;
            break;
        }
        i += 2;
        s = &s[off..];
        if s.is_empty() {
            break;
        }
        if !s.starts_with(':') || s.len() == 1 {
            return false;
        }
        s = &s[1..];
        if s.starts_with(':') {
            if ellipsis >= 0 {
                return false;
            }
            ellipsis = i;
            s = &s[1..];
            if s.is_empty() {
                break;
            }
        }
    }
    if !s.is_empty() {
        return false;
    }
    if i < 16 { ellipsis >= 0 } else { ellipsis < 0 }
}

fn parse_authority(scheme: &str, authority: &str) -> Result<(Option<Userinfo>, String)> {
    let at = authority.rfind('@');
    let host = match at {
        None => parse_host(scheme, authority)?,
        Some(i) => parse_host(scheme, &authority[i + 1..])?,
    };
    let Some(i) = at else {
        return Ok((None, host));
    };
    let userinfo = &authority[..i];
    if !valid_userinfo(userinfo) {
        return Err(Error::go("net/url: invalid userinfo"));
    }
    let user = match userinfo.split_once(':') {
        None => Userinfo::user(&unescape(userinfo, Mode::UserPassword)?),
        Some((u, p)) => Userinfo::user_password(
            &unescape(u, Mode::UserPassword)?,
            &unescape(p, Mode::UserPassword)?,
        ),
    };
    Ok((Some(user), host))
}

fn parse_inner(raw: &str) -> Result<Url> {
    if raw.bytes().any(|b| b < b' ' || b == 0x7f) {
        return Err(Error::go("net/url: invalid control character in URL"));
    }
    let mut url = Url::default();
    if raw == "*" {
        url.path = "*".to_string();
        return Ok(url);
    }
    let (scheme, rest) = get_scheme(raw).map_err(Error::Go)?;
    url.scheme = scheme.to_ascii_lowercase();
    let mut rest = rest;
    if rest.ends_with('?') && rest.matches('?').count() == 1 {
        url.force_query = true;
        rest = &rest[..rest.len() - 1];
    } else if let Some((a, q)) = rest.split_once('?') {
        rest = a;
        url.raw_query = q.to_string();
    }
    if !rest.starts_with('/') {
        if !url.scheme.is_empty() {
            url.opaque = rest.to_string();
            return Ok(url);
        }
        let segment = rest.split_once('/').map(|x| x.0).unwrap_or(rest);
        if segment.contains(':') {
            return Err(Error::go("first path segment in URL cannot contain colon"));
        }
    }
    let mut path = rest;
    if (!url.scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
        let mut authority = &rest[2..];
        path = "";
        if let Some(i) = authority.find('/') {
            path = &authority[i..];
            authority = &authority[..i];
        }
        let (user, host) = parse_authority(&url.scheme, authority)?;
        url.user = user;
        url.host = host;
    } else if !url.scheme.is_empty() && rest.starts_with('/') {
        url.omit_host = true;
    }
    url.set_path(path)?;
    Ok(url)
}

fn url_error(u: &str, e: Error) -> Error {
    match e {
        Error::Go(m) => match go_quote(u) {
            Ok(q) => Error::go(format!("parse {q}: {m}")),
            Err(e) => e,
        },
        e => e,
    }
}

/// Go `url.Parse`.
pub fn parse(raw: &str) -> Result<Url> {
    let (u, frag) = raw.split_once('#').unwrap_or((raw, ""));
    let mut url = parse_inner(u).map_err(|e| url_error(u, e))?;
    if frag.is_empty() {
        return Ok(url);
    }
    url.set_fragment(frag).map_err(|e| url_error(raw, e))?;
    Ok(url)
}

fn valid_encoded(s: &str, mode: Mode) -> bool {
    s.bytes().all(|c| match c {
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':'
        | b'@' | b'[' | b']' | b'%' => true,
        _ => !should_escape(c, mode),
    })
}

impl Url {
    fn set_path(&mut self, p: &str) -> Result<()> {
        let path = unescape(p, Mode::Path)?;
        self.raw_path = if escape(&path, Mode::Path) == p {
            String::new()
        } else {
            p.to_string()
        };
        self.path = path;
        Ok(())
    }

    fn set_fragment(&mut self, f: &str) -> Result<()> {
        let frag = unescape(f, Mode::Fragment)?;
        self.raw_fragment = if escape(&frag, Mode::Fragment) == f {
            String::new()
        } else {
            f.to_string()
        };
        self.fragment = frag;
        Ok(())
    }

    /// Go `URL.EscapedPath`.
    pub fn escaped_path(&self) -> String {
        if !self.raw_path.is_empty()
            && valid_encoded(&self.raw_path, Mode::Path)
            && let Ok(p) = unescape(&self.raw_path, Mode::Path)
            && p == self.path
        {
            return self.raw_path.clone();
        }
        if self.path == "*" {
            return "*".to_string();
        }
        escape(&self.path, Mode::Path)
    }

    /// Go `URL.EscapedFragment`.
    pub fn escaped_fragment(&self) -> String {
        if !self.raw_fragment.is_empty()
            && valid_encoded(&self.raw_fragment, Mode::Fragment)
            && let Ok(f) = unescape(&self.raw_fragment, Mode::Fragment)
            && f == self.fragment
        {
            return self.raw_fragment.clone();
        }
        escape(&self.fragment, Mode::Fragment)
    }

    /// Go `URL.String`.
    pub fn string(&self) -> String {
        let mut buf = String::new();
        if !self.scheme.is_empty() {
            buf.push_str(&self.scheme);
            buf.push(':');
        }
        if !self.opaque.is_empty() {
            buf.push_str(&self.opaque);
        } else {
            if (!self.scheme.is_empty() || !self.host.is_empty() || self.user.is_some())
                && !(self.omit_host && self.host.is_empty() && self.user.is_none())
            {
                if !self.host.is_empty() || !self.path.is_empty() || self.user.is_some() {
                    buf.push_str("//");
                }
                if let Some(ui) = &self.user {
                    buf.push_str(&ui.string());
                    buf.push('@');
                }
                if !self.host.is_empty() {
                    buf.push_str(&escape(&self.host, Mode::Host));
                }
            }
            let mut path = self.escaped_path();
            if self.omit_host
                && self.host.is_empty()
                && self.user.is_none()
                && path.starts_with("//")
            {
                buf.push_str("%2F");
                path = path[1..].to_string();
            }
            if !path.is_empty() && !path.starts_with('/') && !self.host.is_empty() {
                buf.push('/');
            }
            if buf.is_empty() {
                let segment = path.split_once('/').map(|x| x.0).unwrap_or(&path);
                if segment.contains(':') {
                    buf.push_str("./");
                }
            }
            buf.push_str(&path);
        }
        if self.force_query || !self.raw_query.is_empty() {
            buf.push('?');
            buf.push_str(&self.raw_query);
        }
        if !self.fragment.is_empty() {
            buf.push('#');
            buf.push_str(&self.escaped_fragment());
        }
        buf
    }

    /// Go `URL.Query` (malformed pairs are dropped).
    pub fn query(&self) -> Result<Values> {
        parse_query(&self.raw_query).map(|x| x.0)
    }

    /// Go `URL.Hostname`.
    pub fn hostname(&self) -> &str {
        split_host_port(&self.host).0
    }

    /// Go `URL.Port`.
    pub fn port(&self) -> &str {
        split_host_port(&self.host).1
    }

    /// `u.User.Username()` (empty when `User` is nil).
    pub fn username(&self) -> &str {
        self.user
            .as_ref()
            .map(|u| u.username.as_str())
            .unwrap_or("")
    }
}

fn split_host_port(host_port: &str) -> (&str, &str) {
    let mut host = host_port;
    let mut port = "";
    if let Some(colon) = host.rfind(':')
        && valid_optional_port(&host[colon..])
    {
        port = &host[colon + 1..];
        host = &host[..colon];
    }
    if host.starts_with('[') && host.ends_with(']') && host.len() >= 2 {
        host = &host[1..host.len() - 1];
    }
    (host, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic() {
        let u = parse("pg://u:p%20x@h:5432/d?sslmode=disable").unwrap();
        assert_eq!(u.scheme, "pg");
        assert_eq!(u.user.as_ref().unwrap().password, "p x");
        assert_eq!(u.hostname(), "h");
        assert_eq!(u.port(), "5432");
        assert_eq!(u.string(), "pg://u:p%20x@h:5432/d?sslmode=disable");
        assert_eq!(
            parse("my://root:pa%ss@h/db").unwrap_err(),
            Error::go(r#"parse "my://root:pa%ss@h/db": invalid URL escape "%ss""#)
        );
        assert_eq!(
            parse("pg://u@h:abc/d").unwrap_err(),
            Error::go(r#"parse "pg://u@h:abc/d": invalid port ":abc" after host"#)
        );
        assert!(parse_ipv6("::1"));
        assert!(parse_ipv6("fe80::1%en0"));
        assert!(parse_ipv6("::ffff:1.2.3.4"));
        assert!(!parse_ipv6("1::2::3"));
    }
}

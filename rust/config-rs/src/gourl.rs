//! The part of Go's `net/url` (go1.27) that `Config.MaskedDSN` uses: `url.Parse`,
//! `Userinfo` and `URL.String`.
//!
//! Not reproduced (`Unsupported`): IP-literal hosts (`[...]`, which need
//! `netip.ParseAddr`) and error messages that would quote non-ASCII text (`strconv.Quote`
//! needs `unicode.IsPrint`). `http`/`https` hosts with several colons are rejected as Go
//! 1.27 does with `GODEBUG` unset (`urlstrictcolons`; D6).

use crate::error::{Result, go_err, unsupported};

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

/// `strconv.Quote` for text that is ASCII or invalid UTF-8 bytes.
fn go_quote(b: &[u8]) -> Result<String> {
    let mut out = String::from("\"");
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c >= 0x80 {
            let (_, w) = crate::gostr::decode_rune(&b[i..]);
            if std::str::from_utf8(&b[i..i + w]).is_ok() {
                return Err(unsupported(
                    "net/url error message quoting non-ASCII text (strconv.Quote)",
                ));
            }
            out.push_str(&format!("\\x{c:02x}"));
            i += 1;
            continue;
        }
        match c {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x07 => out.push_str("\\a"),
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x0b => out.push_str("\\v"),
            0x20..=0x7e => out.push(c as char),
            _ => out.push_str(&format!("\\x{c:02x}")),
        }
        i += 1;
    }
    out.push('"');
    Ok(out)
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

struct Url {
    scheme: String,
    opaque: bool,
    /// (username, password if set)
    user: Option<(Vec<u8>, Option<Vec<u8>>)>,
    host: Vec<u8>,
    path: Vec<u8>,
    raw_path: Vec<u8>,
    raw_query: String,
    force_query: bool,
    fragment: Vec<u8>,
    raw_fragment: Vec<u8>,
}

fn get_scheme(raw: &str) -> PResult<(String, &str)> {
    for (i, c) in raw.bytes().enumerate() {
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
                return Ok((raw[..i].to_string(), &raw[i + 1..]));
            }
            _ => return Ok((String::new(), raw)),
        }
    }
    Ok((String::new(), raw))
}

fn parse_host(scheme: &str, host: &str) -> PResult<Vec<u8>> {
    match host.rfind('[') {
        Some(i) if i > 0 => return msg("invalid IP-literal"),
        Some(_) => {
            return Err(ParseErr::Unsupported(
                "IP-literal URL host (netip.ParseAddr)".to_string(),
            ));
        }
        None => {}
    }
    if let Some(mut i) = host.find(':') {
        let last = host.rfind(':').unwrap_or(i);
        // Go 1.26+ (`urlstrictcolons`, default for this `go 1.27.3` module; `GODEBUG` is
        // ignored, D6): an http(s) host keeps its first colon as the port's start, so the
        // port check below fails; other schemes take the last colon.
        if last != i && scheme != "http" && scheme != "https" {
            i = last;
        }
        let colon_port = &host[i..];
        if !valid_optional_port(colon_port.as_bytes()) {
            let q = go_quote(colon_port.as_bytes()).map_err(lift)?;
            return msg(format!("invalid port {q} after host"));
        }
    }
    unescape(host.as_bytes(), Mode::Host)
}

fn parse_authority(scheme: &str, authority: &str) -> PResult<(Option<UserInfo>, Vec<u8>)> {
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
        return msg("net/url: invalid userinfo");
    }
    let user = match userinfo.split_once(':') {
        None => (unescape(userinfo.as_bytes(), Mode::UserPassword)?, None),
        Some((u, p)) => (
            unescape(u.as_bytes(), Mode::UserPassword)?,
            Some(unescape(p.as_bytes(), Mode::UserPassword)?),
        ),
    };
    Ok((Some(user), host))
}

fn parse_inner(raw: &str) -> PResult<Url> {
    if raw.bytes().any(|b| b < b' ' || b == 0x7f) {
        return msg("net/url: invalid control character in URL");
    }
    let mut u = Url {
        scheme: String::new(),
        opaque: false,
        user: None,
        host: Vec::new(),
        path: Vec::new(),
        raw_path: Vec::new(),
        raw_query: String::new(),
        force_query: false,
        fragment: Vec::new(),
        raw_fragment: Vec::new(),
    };
    if raw == "*" {
        u.path = b"*".to_vec();
        return Ok(u);
    }
    let (scheme, rest) = get_scheme(raw)?;
    u.scheme = scheme.to_ascii_lowercase();
    let mut rest = rest;
    if rest.ends_with('?') && rest.matches('?').count() == 1 {
        u.force_query = true;
        rest = &rest[..rest.len() - 1];
    } else if let Some((r, q)) = rest.split_once('?') {
        rest = r;
        u.raw_query = q.to_string();
    }
    if !rest.starts_with('/') {
        if !u.scheme.is_empty() {
            u.opaque = true;
            return Ok(u);
        }
        let segment = rest.split('/').next().unwrap_or("");
        if segment.contains(':') {
            return msg("first path segment in URL cannot contain colon");
        }
    }
    if (!u.scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
        let mut authority = &rest[2..];
        rest = "";
        if let Some(i) = authority.find('/') {
            rest = &authority[i..];
            authority = &authority[..i];
        }
        let (user, host) = parse_authority(&u.scheme, authority)?;
        u.user = user;
        u.host = host;
    }
    let path = unescape(rest.as_bytes(), Mode::Path)?;
    if escape(&path, Mode::Path) != rest.as_bytes() {
        u.raw_path = rest.as_bytes().to_vec();
    }
    u.path = path;
    Ok(u)
}

/// Go `url.Parse`.
fn parse(raw: &str) -> Result<Url> {
    let (head, frag) = raw.split_once('#').unwrap_or((raw, ""));
    let wrap = |e: ParseErr, url: &str| -> crate::error::Error {
        match e {
            ParseErr::Unsupported(m) => unsupported(m),
            ParseErr::Msg(m) => match go_quote(url.as_bytes()) {
                Ok(q) => go_err(format!("parse {q}: {m}")),
                Err(e) => e,
            },
        }
    };
    let mut u = parse_inner(head).map_err(|e| wrap(e, head))?;
    if frag.is_empty() {
        return Ok(u);
    }
    let f = unescape(frag.as_bytes(), Mode::Fragment).map_err(|e| wrap(e, raw))?;
    if escape(&f, Mode::Fragment) != frag.as_bytes() {
        u.raw_fragment = frag.as_bytes().to_vec();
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

    /// Go `URL.String` for a URL with an authority (the only case `MaskedDSN` prints).
    fn to_go_string(&self) -> Result<String> {
        if self.opaque {
            return Err(unsupported("URL.String of an opaque URL"));
        }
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
        } else {
            return Err(unsupported("URL.String of a URL without authority"));
        }
        let path = self.escaped_path();
        if !path.is_empty() && path[0] != b'/' && !self.host.is_empty() {
            buf.push(b'/');
        }
        buf.extend(path);
        if self.force_query || !self.raw_query.is_empty() {
            buf.push(b'?');
            buf.extend_from_slice(self.raw_query.as_bytes());
        }
        if !self.fragment.is_empty() {
            buf.push(b'#');
            buf.extend(self.escaped_fragment());
        }
        String::from_utf8(buf).map_err(|_| unsupported("URL.String result is not UTF-8"))
    }
}

/// Go `Config.MaskedDSN` on a DSN URL. Go returns the URL unchanged along with a parse
/// error; the error is returned here.
pub(crate) fn masked_dsn(dsn: &str) -> Result<String> {
    let mut u = parse(dsn)?;
    let Some((name, Some(_))) = u.user.take() else {
        return Ok(dsn.to_string());
    };
    const TMP: &str = "-----tbls-----";
    u.user = Some((name, Some(TMP.as_bytes().to_vec())));
    let s = u.to_go_string()?;
    Ok(s.replacen(TMP, "*****", 1))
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
            assert_eq!(masked_dsn(i).unwrap(), w);
        }
        assert_eq!(
            masked_dsn("pg://a:b@h:x/").unwrap_err().to_string(),
            "parse \"pg://a:b@h:x/\": invalid port \":x\" after host"
        );
    }
}

//! The HTTP and DNS operations the Google auth libraries perform, behind a small trait so
//! the crate can run on `crates/gohttp` (feature `gohttp`) or on an in-memory fake in tests.
//!
//! A [`Transport`] must behave like Go's `net/http` client for the given
//! [`ClientProfile`]: it adds what Go's transport adds on its own (`User-Agent:
//! Go-http-client/1.1` when the request sets none, `Accept-Encoding: gzip` with transparent
//! decompression, `Content-Length`), follows redirects like `http.Client`, and reports
//! failures with Go's texts.

use std::time::Duration;

/// Which Go `*http.Client` the library code uses for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientProfile {
    /// `cloud.google.com/go/auth/internal.DefaultClient()`: a clone of
    /// `http.DefaultTransport` (proxy from the environment) with a 30s `Client.Timeout`.
    AuthDefault,
    /// `http.DefaultClient` (golang.org/x/oauth2 without a context client): the default
    /// transport, no timeout.
    Oauth2Default,
    /// `google.golang.org/api/transport/http` old-auth client used by
    /// `impersonate.CredentialsTokenSource`: a clone of `http.DefaultTransport` with
    /// `MaxIdleConnsPerHost = 100` and HTTP/2 configured, no timeout.
    ApiImpersonate,
    /// `cloud.google.com/go/compute/metadata` default client: no proxy, 2s dial timeout,
    /// 5s `Client.Timeout`.
    Metadata,
    /// As [`ClientProfile::Metadata`], with a 1s context deadline on the request
    /// (`universe/universe-domain` lookups).
    MetadataCtx1s,
}

impl ClientProfile {
    /// The overall deadline Go applies, if any.
    pub fn timeout(self) -> Option<Duration> {
        match self {
            ClientProfile::AuthDefault => Some(Duration::from_secs(30)),
            ClientProfile::Metadata => Some(Duration::from_secs(5)),
            ClientProfile::MetadataCtx1s => Some(Duration::from_secs(1)),
            ClientProfile::Oauth2Default | ClientProfile::ApiImpersonate => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// The URL string handed to `http.NewRequest`.
    pub url: String,
    /// Headers the library sets (canonical Go names), in the order it sets them.
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub profile: ClientProfile,
    /// `io.LimitReader` limit on the body read (`None`: `io.ReadAll` of everything).
    pub body_limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status_code: u16,
    /// `resp.Status`, e.g. `"400 Bad Request"` (the server's reason phrase).
    pub status: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// `resp.Header.Get(k)` (case-insensitive name, first value).
    pub fn header(&self, k: &str) -> String {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }
}

/// A failed exchange, with Go's error texts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// `http.NewRequest` failed (e.g. `parse "u": ...`).
    NewRequest(String),
    /// `client.Do` failed: the `*url.Error` text (`Post "u": ...`). `retryable` is
    /// `cloud.google.com/go/compute/metadata`'s `shouldRetry(0, err)` for that error
    /// (`io.ErrUnexpectedEOF`, ECONNRESET/ECONNREFUSED, or `Temporary()`); `timeout` and
    /// `temporary` are the `*url.Error`'s `Timeout()` and `Temporary()`.
    Do {
        text: String,
        retryable: bool,
        timeout: bool,
        temporary: bool,
    },
    /// Reading the response body failed: the `io.ReadAll` error text.
    ReadBody(String),
    /// The transport cannot reproduce what Go would do.
    Unsupported(String),
}

/// A failed `LookupHost` (the OnGCE probe only needs to know it failed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookupFailed;

/// A form value that is not UTF-8 after unescaping (not reproduced).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonUtf8;

pub trait Transport: Send + Sync {
    /// Send `req` and read the body (up to `req.body_limit`).
    fn round_trip(&self, req: &Request) -> Result<Response, HttpError>;

    /// `(&net.Resolver{}).LookupHost(ctx, host)`; Err on any failure.
    fn lookup_host(&self, host: &str) -> Result<Vec<String>, LookupFailed>;
}

/// Go `url.QueryEscape`.
pub fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Go `url.Values` (a `map[string][]string`) with `Set` semantics and sorted `Encode`.
#[derive(Debug, Clone, Default)]
pub struct Values(pub Vec<(String, Vec<String>)>);

impl Values {
    pub fn set(&mut self, k: &str, v: &str) {
        if let Some(e) = self.0.iter_mut().find(|(n, _)| n == k) {
            e.1 = vec![v.to_string()];
        } else {
            self.0.push((k.to_string(), vec![v.to_string()]));
        }
    }

    pub fn get(&self, k: &str) -> String {
        self.0
            .iter()
            .find(|(n, _)| n == k)
            .and_then(|(_, v)| v.first().cloned())
            .unwrap_or_default()
    }

    /// `Values.Encode()`: keys sorted, `QueryEscape`d.
    pub fn encode(&self) -> String {
        let mut keys: Vec<&(String, Vec<String>)> = self.0.iter().collect();
        keys.sort_by(|a, b| a.0.cmp(&b.0));
        let mut out = String::new();
        for (k, vs) in keys {
            let ke = query_escape(k);
            for v in vs {
                if !out.is_empty() {
                    out.push('&');
                }
                out.push_str(&ke);
                out.push('=');
                out.push_str(&query_escape(v));
            }
        }
        out
    }
}

fn unhex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Go `url.QueryUnescape` (None on a bad escape; the bytes are returned as they are).
fn query_unescape(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b.get(i).copied() {
            Some(b'%') => {
                let h = unhex(*b.get(i + 1)?)?;
                let l = unhex(*b.get(i + 2)?)?;
                out.push(h << 4 | l);
                i += 3;
            }
            Some(b'+') => {
                out.push(b' ');
                i += 1;
            }
            Some(c) => {
                out.push(c);
                i += 1;
            }
            None => break,
        }
    }
    Some(out)
}

/// Go `url.ParseQuery`: the values, and whether an error occurred (the first error is
/// returned by Go, but parsing continues; callers here only test for its presence).
/// Err(()) when an unescaped key or value is not UTF-8 (not reproduced).
pub fn parse_query(q: &str) -> Result<(Values, bool), NonUtf8> {
    let mut vals: Vec<(String, Vec<String>)> = Vec::new();
    let mut err = false;
    for part in q.split('&') {
        if part.is_empty() {
            continue;
        }
        if part.contains(';') {
            err = true;
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        let (Some(k), Some(v)) = (query_unescape(k), query_unescape(v)) else {
            err = true;
            continue;
        };
        let (Ok(k), Ok(v)) = (String::from_utf8(k), String::from_utf8(v)) else {
            return Err(NonUtf8);
        };
        if let Some(e) = vals.iter_mut().find(|(n, _)| *n == k) {
            e.1.push(v);
        } else {
            vals.push((k, vec![v]));
        }
    }
    if vals.len() > 10000 {
        return Err(NonUtf8);
    }
    Ok((Values(vals), err))
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c > 0x20 && c < 0x7f && !b"()<>@,;:\\\"/[]?=".contains(&c))
}

/// `mime.ParseMediaType(v)`'s media type, as the token parsers use it (an error gives "").
/// None when `v` has parameters beyond simple unique `; key=token` pairs or non-ASCII
/// text (Go's parameter grammar is not reproduced).
pub fn media_type(v: &str) -> Option<String> {
    if !v.is_ascii() {
        return None;
    }
    let (base, params) = v.split_once(';').unwrap_or((v, ""));
    let lower = base.trim().to_ascii_lowercase();
    // checkMediaTypeDisposition: token, optionally "/" token.
    let ok = match lower.split_once('/') {
        Some((a, b)) => is_token(a) && is_token(b),
        None => is_token(&lower),
    };
    if !ok {
        return Some(String::new());
    }
    let mut seen: Vec<String> = Vec::new();
    for p in params.split(';') {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        let (k, val) = p.split_once('=')?;
        let k = k.trim().to_ascii_lowercase();
        if !is_token(&k) || !is_token(val.trim()) || k.contains('*') || seen.contains(&k) {
            return None;
        }
        seen.push(k);
    }
    Some(lower)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn encode() {
        let mut v = Values::default();
        v.set("scope", "a b");
        v.set("assertion", "x/y+z");
        assert_eq!(v.encode(), "assertion=x%2Fy%2Bz&scope=a+b");
        let (p, err) = parse_query("access_token=a%20b&x=1&x=2").unwrap_or_default();
        assert!(!err);
        assert_eq!(p.get("access_token"), "a b");
        assert_eq!(
            media_type("application/json; charset=utf-8").as_deref(),
            Some("application/json")
        );
        assert_eq!(media_type("").as_deref(), Some(""));
    }
}

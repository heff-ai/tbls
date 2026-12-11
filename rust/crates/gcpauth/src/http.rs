//! The HTTP and DNS operations the Google auth libraries perform, behind a small trait so
//! the crate can run on `crates/gohttp` (feature `gohttp`) or on an in-memory fake in tests.
//!
//! A [`Transport`] must behave like Go's `net/http` client for the given
//! [`ClientProfile`]: it adds what Go's transport adds on its own (`User-Agent:
//! Go-http-client/1.1` when the request sets none, `Accept-Encoding: gzip` with transparent
//! decompression, `Content-Length`), follows redirects like `http.Client`, and reports
//! failures with Go's texts.

use std::time::Duration;

use crate::cert::ClientCert;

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

    /// [`Transport::round_trip`] on the profile's client with a TLS configuration whose
    /// `GetClientCertificate` returns `cert` (mTLS: the X.509 external-account token
    /// exchange, the impersonation client with a certificate source). `cert` is never
    /// [`ClientCert::Command`] (resolved by [`WithClientCert`]). A transport that cannot
    /// present client certificates must fail (never send the request without it).
    fn round_trip_cert(&self, req: &Request, cert: &ClientCert) -> Result<Response, HttpError> {
        let _ = cert;
        Err(HttpError::Do {
            text: format!(
                "{} {}: this transport cannot present a TLS client certificate",
                method_title(&req.method),
                crate::goquote::quote_str(&req.url)
            ),
            retryable: false,
            timeout: false,
            temporary: false,
        })
    }
}

/// The method as `url.Error` prints it (`POST` -> `Post`).
pub fn method_title(m: &str) -> String {
    let lower = m.to_lowercase();
    let mut c = lower.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// A transport whose every request presents a client certificate when the server asks (Go's
/// `http.Client` built with `TLSClientConfig.GetClientCertificate`).
pub struct WithClientCert {
    pub inner: std::sync::Arc<dyn Transport>,
    cert: ClientCert,
    env: std::sync::Arc<dyn crate::Env>,
    resolved: std::sync::OnceLock<Result<ClientCert, String>>,
}

impl WithClientCert {
    pub fn new(ctx: &crate::Ctx, cert: ClientCert) -> WithClientCert {
        WithClientCert {
            inner: ctx.http.clone(),
            cert,
            env: ctx.env.clone(),
            resolved: std::sync::OnceLock::new(),
        }
    }

    /// A context whose transport is this one.
    pub fn ctx(ctx: &crate::Ctx, cert: ClientCert) -> crate::Ctx {
        crate::Ctx {
            http: std::sync::Arc::new(WithClientCert::new(ctx, cert)),
            ..ctx.clone()
        }
    }
}

impl Transport for WithClientCert {
    fn round_trip(&self, req: &Request) -> Result<Response, HttpError> {
        // The metadata server's own client never has the certificate.
        if matches!(
            req.profile,
            ClientProfile::Metadata | ClientProfile::MetadataCtx1s
        ) {
            return self.inner.round_trip(req);
        }
        // A SecureConnect helper command (google.golang.org/api's source) runs once, before
        // the first request (Go: at the first handshake asking for a certificate) and its
        // certificate is kept.
        let cert = self.resolved.get_or_init(|| match &self.cert {
            ClientCert::Command(cmd) => {
                crate::cert::run_helper_env(self.env.as_ref(), cmd).map(ClientCert::Pem)
            }
            c => Ok(c.clone()),
        });
        match cert {
            Ok(c) => self.inner.round_trip_cert(req, c),
            Err(e) => Err(HttpError::Do {
                text: format!(
                    "{} {}: {e}",
                    method_title(&req.method),
                    crate::goquote::quote_str(&req.url)
                ),
                retryable: false,
                timeout: false,
                temporary: false,
            }),
        }
    }

    fn lookup_host(&self, host: &str) -> Result<Vec<String>, LookupFailed> {
        self.inner.lookup_host(host)
    }

    fn round_trip_cert(&self, req: &Request, cert: &ClientCert) -> Result<Response, HttpError> {
        self.inner.round_trip_cert(req, cert)
    }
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

/// Go `url.QueryUnescape`: the bytes, or the `url.EscapeError` text.
fn query_unescape(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b.get(i).copied() {
            Some(b'%') => {
                let (Some(h), Some(l)) = (
                    b.get(i + 1).copied().and_then(unhex),
                    b.get(i + 2).copied().and_then(unhex),
                ) else {
                    let bad = b.get(i..(i + 3).min(b.len())).unwrap_or_default();
                    return Err(format!(
                        "invalid URL escape {}",
                        crate::goquote::quote_str(&String::from_utf8_lossy(bad))
                    ));
                };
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
    Ok(out)
}

/// Go `url.ParseQuery`: the values (bytes that are not UTF-8 kept as U+FFFD), and the first
/// error's text (Go parses on after an error).
pub fn parse_query(q: &str) -> (Values, Option<String>) {
    let mut vals: Vec<(String, Vec<String>)> = Vec::new();
    let mut err: Option<String> = None;
    if q.matches('&').count() + 1 > 10000 {
        return (
            Values(vals),
            Some("number of URL query parameters exceeded limit".into()),
        );
    }
    for part in q.split('&') {
        if part.is_empty() {
            continue;
        }
        if part.contains(';') {
            err.get_or_insert_with(|| "invalid semicolon separator in query".into());
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        let k = match query_unescape(k) {
            Ok(k) => k,
            Err(e) => {
                err.get_or_insert(e);
                continue;
            }
        };
        let v = match query_unescape(v) {
            Ok(v) => v,
            Err(e) => {
                err.get_or_insert(e);
                continue;
            }
        };
        let k = String::from_utf8_lossy(&k).into_owned();
        let v = String::from_utf8_lossy(&v).into_owned();
        if let Some(e) = vals.iter_mut().find(|(n, _)| *n == k) {
            e.1.push(v);
        } else {
            vals.push((k, vec![v]));
        }
    }
    (Values(vals), err)
}

/// `mime.ParseMediaType(v)`'s media type as the token readers use it (`content, _, _ :=`):
/// "" when the type itself is invalid or a parameter name repeats; parameter syntax errors
/// keep the type.
pub fn media_type(v: &str) -> String {
    let (base, mut params) = v.split_once(';').unwrap_or((v, ""));
    let lower = base.trim().to_lowercase();
    // checkMediaTypeDisposition: token, optionally "/" token.
    let ok = match lower.split_once('/') {
        Some((a, b)) => is_token(a) && is_token(b),
        None => is_token(&lower),
    };
    if !ok {
        return String::new();
    }
    let mut seen: Vec<String> = Vec::new();
    loop {
        params = params.trim_start();
        if params.is_empty() {
            break;
        }
        let rest = params.strip_prefix(';').unwrap_or(params).trim_start();
        // consumeMediaParam: token "=" (token | quoted-string).
        let key_end = rest
            .char_indices()
            .find(|(_, c)| !is_token_char(*c))
            .map_or(rest.len(), |(i, _)| i);
        let key = &rest[..key_end];
        let after = rest[key_end..].trim_start();
        if key.is_empty() || !after.starts_with('=') {
            if params.trim() == ";" {
                break;
            }
            return lower;
        }
        let after = after[1..].trim_start();
        let consumed = if let Some(q) = after.strip_prefix('"') {
            let mut end = None;
            let mut esc = false;
            for (i, c) in q.char_indices() {
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    end = Some(i + 1);
                    break;
                }
            }
            match end {
                Some(e) => 1 + e,
                None => return lower,
            }
        } else {
            let n = after
                .char_indices()
                .find(|(_, c)| !is_token_char(*c))
                .map_or(after.len(), |(i, _)| i);
            if n == 0 {
                return lower;
            }
            n
        };
        let k = key.to_ascii_lowercase();
        let base_key = k.split('*').next().unwrap_or_default().to_string();
        if seen.contains(&k) || (k.ends_with('*') && seen.contains(&base_key)) {
            return String::new();
        }
        seen.push(k);
        params = &after[consumed..];
        let t = params.trim_start();
        if !t.is_empty() && !t.starts_with(';') {
            return lower;
        }
    }
    lower
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.chars().all(is_token_char)
}

fn is_token_char(c: char) -> bool {
    c.is_ascii() && c > ' ' && c != '\x7f' && !"()<>@,;:\\\"/[]?=".contains(c)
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
        let (p, err) = parse_query("access_token=a%20b&x=1&x=2");
        assert!(err.is_none());
        assert_eq!(p.get("access_token"), "a b");
        assert_eq!(
            parse_query("a=%zz&b;c").1.as_deref(),
            Some("invalid URL escape \"%zz\"")
        );
        assert_eq!(
            media_type("application/json; charset=utf-8"),
            "application/json"
        );
        assert_eq!(
            media_type("application/x-www-form-urlencoded; charset=utf-8; charset=x"),
            ""
        );
        assert_eq!(media_type("text/plain; bad"), "text/plain");
        assert_eq!(media_type(""), "");
    }
}

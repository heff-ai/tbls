//! clickhouse-go v2.51.0 `ParseDSN` / `Options.fromDSN` + `setDefaults`, for the DSNs dburl
//! generates for `clickhouse://` / `ch://` (native), `ch+http://` (`http://`) and
//! `ch+https://` (`https://`) URLs.
//!
//! Go ranges over the query parameters in map order. Everything that does not depend on
//! that order is reproduced; when two parameters fail with different errors (Go reports
//! whichever it meets first) the first in the DSN is reported (one of Go's orders, ADR-026).

use std::collections::BTreeMap;
use std::time::Duration;

use gohttp::url;
use schema_rs::{Error, Result};

use crate::gostrconv;

/// `clickhouse.Protocol`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Native,
    Http,
}

/// `clickhouse.CompressionMethod`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    None,
    Lz4,
    Lz4Hc,
    Zstd,
    Gzip,
    Deflate,
    Brotli,
}

impl Method {
    /// `CompressionMethod.String()`.
    pub fn name(self) -> &'static str {
        match self {
            Method::None => "none",
            Method::Zstd => "zstd",
            Method::Lz4 => "lz4",
            Method::Lz4Hc => "lz4hc",
            Method::Gzip => "gzip",
            Method::Deflate => "deflate",
            Method::Brotli => "br",
        }
    }

    fn from_name(s: &str) -> Option<Method> {
        Some(match s {
            "none" => Method::None,
            "zstd" => Method::Zstd,
            "lz4" => Method::Lz4,
            "lz4hc" => Method::Lz4Hc,
            "gzip" => Method::Gzip,
            "deflate" => Method::Deflate,
            "br" => Method::Brotli,
            _ => return None,
        })
    }
}

/// `clickhouse.Compression`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compression {
    pub method: Method,
    pub level: i64,
}

/// `clickhouse.ConnOpenStrategy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenStrategy {
    InOrder,
    RoundRobin,
    Random,
}

/// A setting value from the DSN (`int` or `string` in Go).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingValue {
    Int(i64),
    Str(String),
}

impl SettingValue {
    /// `fmt.Sprint(v)`.
    pub fn text(&self) -> String {
        match self {
            SettingValue::Int(n) => n.to_string(),
            SettingValue::Str(s) => s.clone(),
        }
    }
}

/// `tls.Config{InsecureSkipVerify, ServerName}` from `secure`, `skip_verify`,
/// `tls_server_name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tls {
    pub skip_verify: bool,
    pub server_name: String,
}

/// The connection options (`clickhouse.Options` after `setDefaults`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub protocol: Protocol,
    /// The DSN's scheme (`Options.scheme`, lowercase).
    pub scheme: String,
    /// `host:port` addresses (`Options.Addr`), in Go's order.
    pub addrs: Vec<String>,
    pub username: String,
    pub password: String,
    pub database: String,
    pub tls: Option<Tls>,
    pub compression: Option<Compression>,
    /// Settings, sorted by name (Go sends them in map order on the native protocol).
    pub settings: BTreeMap<String, SettingValue>,
    pub dial_timeout: Duration,
    /// `DialTimeout` was negative (Go's dialer then fails at once).
    pub dial_timeout_negative: bool,
    pub read_timeout: Duration,
    pub read_timeout_negative: bool,
    pub open_strategy: OpenStrategy,
    pub debug: bool,
    /// `ConnMaxLifetime` in nanoseconds (default one hour).
    pub conn_max_lifetime_ns: i64,
    pub block_buffer_size: u8,
    /// `client_info_product`: (name, version) pairs.
    pub products: Vec<(String, String)>,
    /// `http_proxy` (the URL as given).
    pub http_proxy: Option<String>,
    /// `http_path`.
    pub http_path: String,
}

fn from_gohttp(e: gohttp::Error) -> Error {
    match e {
        gohttp::Error::Go(t) => Error::Go(t),
        gohttp::Error::Unsupported(t) => Error::Unsupported(t),
    }
}

const REDACTED: &str = "xxxxx";

/// `redactRawURL`.
fn redact_raw_url(raw: &str) -> String {
    let mut s = raw.to_string();
    if let Some(q) = s.find('?') {
        s = format!("{}{}", &s[..=q], redact_query(&s[q + 1..]));
    }
    let start = s.find("://").map_or(0, |i| i + 3);
    if let Some(at) = s[start..].rfind('@') {
        let at = at + start;
        if let Some(colon) = s[start..at].find(':') {
            let pass_start = start + colon + 1;
            s = format!("{}{REDACTED}{}", &s[..pass_start], &s[at..]);
        }
    }
    s
}

/// `redactQuery`.
fn redact_query(query: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut masking = false;
    for segment in query.split('&') {
        match credential_param(segment) {
            Some((i, key)) if key == "password" => {
                out.push(format!("{}{REDACTED}", &segment[..i]));
                masking = true;
            }
            Some((i, _)) => {
                out.push(format!(
                    "{}{}",
                    &segment[..i],
                    redact_proxy_value(&segment[i..])
                ));
                masking = false;
            }
            None if masking && !segment.contains('=') => {}
            None => {
                masking = false;
                out.push(segment.to_string());
            }
        }
    }
    out.join("&")
}

/// `credentialParam`.
fn credential_param(segment: &str) -> Option<(usize, String)> {
    let mut p = 0usize;
    loop {
        if let Some((key, _)) = segment[p..].split_once('=') {
            let key = url::query_unescape(key).unwrap_or_else(|_| key.to_string());
            let key = key.to_lowercase();
            if key == "password" || key == "http_proxy" {
                let eq = segment[p..].find('=').unwrap_or(0);
                return Some((p + eq + 1, key));
            }
        }
        p += segment[p..].find('?')? + 1;
    }
}

/// `redactProxyValue`.
fn redact_proxy_value(value: &str) -> String {
    match url::query_unescape(value) {
        Ok(u) => url::query_escape(&redact_raw_url(&u)),
        Err(_) => REDACTED.to_string(),
    }
}

/// The inner error of a `url.Parse` failure (`parse "<u>": <inner>`).
fn parse_inner_error(raw: &str) -> Result<Option<String>> {
    match url::parse(raw) {
        Ok(_) => Ok(None),
        Err(gohttp::Error::Go(t)) => {
            let cut = raw.split_once('#').map_or(raw, |(u, _)| u);
            for cand in [cut, raw] {
                let prefix = format!("parse {}: ", crate::gostrconv::quote(cand)?);
                if let Some(inner) = t.strip_prefix(&prefix) {
                    return Ok(Some(inner.to_string()));
                }
            }
            // A parser error without the `parse "<u>": ` frame: the text itself.
            Ok(Some(t))
        }
        Err(e) => Err(from_gohttp(e)),
    }
}

/// `redactURLError(err, raw, url.Parse)` for a failed parse of `raw`.
fn redacted_parse_error(raw: &str, inner: &str) -> Result<String> {
    let redacted = redact_raw_url(raw);
    let same = parse_inner_error(&redacted)?.is_some_and(|i| i == inner);
    let inner = if same {
        inner.to_string()
    } else {
        "invalid URL (details hidden because they may contain credentials; URL-encode the username, password and http_proxy values)".to_string()
    };
    Ok(format!(
        "parse {}: {inner}",
        crate::gostrconv::quote(&redacted)?
    ))
}

/// `parseHostList`.
fn parse_host_list(v: &str) -> Vec<String> {
    v.split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_string)
        .collect()
}

/// What one query parameter does (`fromDSN`'s loop body), or Go's error.
enum Effect {
    Hosts(Vec<String>),
    AltHosts(Vec<String>),
    Debug(bool),
    CompressMethod(Method, bool),
    CompressNoop,
    CompressLevel(i64),
    DialTimeout(i64),
    BlockBufferSize(u8),
    ReadTimeout(i64),
    Secure(bool),
    SkipVerify(bool),
    TlsServerName(String),
    Strategy(Option<OpenStrategy>),
    ConnMaxLifetime(i64),
    Username(String),
    Password(String),
    Database(String),
    Products(Vec<(String, String)>),
    HttpProxy(String),
    HttpPath(String),
    Setting(SettingValue),
    Nothing,
}

fn param(key: &str, v: &str) -> Result<std::result::Result<Effect, String>> {
    use Effect::*;
    let go = |r: std::result::Result<Effect, String>| Ok(r);
    match key {
        "hosts" => go(Ok(Hosts(parse_host_list(v)))),
        "alt_hosts" => go(Ok(AltHosts(parse_host_list(v)))),
        "debug" => go(Ok(Debug(gostrconv::parse_bool(v)?.unwrap_or(false)))),
        "compress" => {
            if gostrconv::parse_bool(v)?.unwrap_or(false) {
                return go(Ok(CompressMethod(Method::Lz4, true)));
            }
            go(Ok(match Method::from_name(v) {
                Some(m) => CompressMethod(m, false),
                None => CompressNoop,
            }))
        }
        "compress_level" => go(match gostrconv::parse_int(v, 8)? {
            Ok(l) => Ok(CompressLevel(l)),
            Err(e) => Err(format!("compress_level invalid value: {e}")),
        }),
        "max_compression_buffer" => go(match gostrconv::atoi(v)? {
            Ok(_) => Ok(Nothing),
            Err(e) => Err(format!("max_compression_buffer invalid value: {e}")),
        }),
        "dial_timeout" => go(match gostrconv::parse_duration(v) {
            Ok(d) => Ok(DialTimeout(d)),
            Err(e) => Err(format!("clickhouse [dsn parse]: dial timeout: {e}")),
        }),
        "block_buffer_size" => go(match gostrconv::parse_uint(v, 8)? {
            Ok(0) => Err("block_buffer_size must be greater than 0".to_string()),
            Ok(n) => Ok(BlockBufferSize(u8::try_from(n).unwrap_or(u8::MAX))),
            Err(e) => Err(e),
        }),
        "read_timeout" => go(match gostrconv::parse_duration(v) {
            Ok(d) => Ok(ReadTimeout(d)),
            Err(e) => Err(format!("clickhouse [dsn parse]:read timeout: {e}")),
        }),
        "secure" => {
            if v.is_empty() {
                return go(Ok(Secure(true)));
            }
            go(match gostrconv::parse_bool(v)? {
                Ok(b) => Ok(Secure(b)),
                Err(e) => Err(format!("clickhouse [dsn parse]:secure: {e}")),
            })
        }
        "skip_verify" => {
            if v.is_empty() {
                return go(Ok(SkipVerify(true)));
            }
            go(match gostrconv::parse_bool(v)? {
                Ok(b) => Ok(SkipVerify(b)),
                Err(e) => Err(format!("clickhouse [dsn parse]:verify: {e}")),
            })
        }
        "tls_server_name" => {
            let n = v.trim_matches(|c: char| c.is_whitespace());
            if n.is_empty() {
                return go(Err(
                    "clickhouse [dsn parse]: tls_server_name must not be empty".to_string(),
                ));
            }
            go(Ok(TlsServerName(n.to_string())))
        }
        "connection_open_strategy" => go(Ok(Strategy(match v {
            "in_order" => Some(OpenStrategy::InOrder),
            "round_robin" => Some(OpenStrategy::RoundRobin),
            "random" => Some(OpenStrategy::Random),
            _ => None,
        }))),
        "max_open_conns" => go(match gostrconv::atoi(v)? {
            Ok(_) => Ok(Nothing),
            Err(e) => Err(format!("max_open_conns invalid value: {e}")),
        }),
        "max_idle_conns" => go(match gostrconv::atoi(v)? {
            Ok(_) => Ok(Nothing),
            Err(e) => Err(format!("max_idle_conns invalid value: {e}")),
        }),
        "conn_max_lifetime" => go(match gostrconv::parse_duration(v) {
            Ok(d) => Ok(ConnMaxLifetime(d)),
            Err(e) => Err(format!("conn_max_lifetime invalid value: {e}")),
        }),
        "username" => go(Ok(Username(v.to_string()))),
        "password" => go(Ok(Password(v.to_string()))),
        "database" => go(Ok(Database(v.to_string()))),
        "client_info_product" => go(Ok(Products(
            v.split(',')
                .map(|chunk| {
                    let (n, ver) = chunk.split_once('/').unwrap_or((chunk, ""));
                    (n.to_string(), ver.to_string())
                })
                .collect(),
        ))),
        "http_proxy" => match parse_inner_error(v)? {
            None => go(Ok(HttpProxy(v.to_string()))),
            Some(inner) => go(Err(format!(
                "clickhouse [dsn parse]: http_proxy: {}",
                redacted_parse_error(v, &inner)?
            ))),
        },
        "http_path" => {
            let mut p = v.to_string();
            if !p.is_empty() && !p.starts_with('/') {
                p.insert(0, '/');
            }
            go(Ok(HttpPath(p)))
        }
        _ => {
            let value = match v.to_lowercase().as_str() {
                "true" => SettingValue::Int(1),
                "false" => SettingValue::Int(0),
                _ => match gostrconv::atoi(v)? {
                    Ok(n) => SettingValue::Int(n),
                    Err(_) => SettingValue::Str(v.to_string()),
                },
            };
            go(Ok(Setting(value)))
        }
    }
}

/// Parse a clickhouse-go DSN (what `stdDriver.Open` does on the first connection), then
/// `setDefaults`.
pub fn parse(dsn: &str) -> Result<Options> {
    // churl.Parse is net/url's parser of Go 1.25.7 (several hosts allowed); dburl already
    // parsed the URL with Go 1.27.3's, so a failure here is not expected.
    // Go 1.27.3's parser keeps the first colon of an http(s) host (`urlstrictcolons`),
    // churl the last one, as for any other scheme: parse under another scheme name.
    let lower = dsn.to_ascii_lowercase();
    let lenient = lower.starts_with("http:") || lower.starts_with("https:");
    let mut u = url::parse(&if lenient {
        format!("x{dsn}")
    } else {
        dsn.to_string()
    })
    .map_err(|e| match e {
        gohttp::Error::Go(_) => match parse_inner_error(dsn) {
            Ok(Some(inner)) => match redacted_parse_error(dsn, &inner) {
                Ok(t) => Error::Go(t),
                Err(e) => e,
            },
            Ok(None) => Error::Go("parse dsn address failed".into()),
            Err(e) => e,
        },
        other => from_gohttp(other),
    })?;
    if lenient {
        u.scheme.remove(0);
    }
    if u.host.is_empty() {
        return Err(Error::Go("parse dsn address failed".into()));
    }
    let (mut username, mut password) = match &u.user {
        Some(ui) => (ui.username.clone(), ui.password.clone()),
        None => (String::new(), String::new()),
    };
    let mut addrs: Vec<String> = u.host.split(',').map(str::to_string).collect();
    let mut database = u.path.strip_prefix('/').unwrap_or(&u.path).to_string();
    // `%XX` that decodes to bytes that are not UTF-8: Go's url.Parse keeps the bytes (gohttp's
    // parser reads them as U+FFFD); the byte-preserving parser gives them as `gostr` escapes,
    // which the native protocol writes as Go's bytes (`wire::Writer::string`).
    if dsn.contains('%')
        && let Ok(g) = datasource_rs::neturl::parse(dsn)
    {
        let esc = datasource_rs::gobytes::has_escapes;
        if let Some(ui) = &g.user {
            if esc(&ui.username) {
                username.clone_from(&ui.username);
            }
            if esc(&ui.password) {
                password.clone_from(&ui.password);
            }
        }
        let db = g.path.strip_prefix('/').unwrap_or(&g.path);
        if esc(db) {
            database = db.to_string();
        }
    }
    // dsn.Query(): parse errors drop the pair.
    let (params, _) = url::parse_query(&u.raw_query).map_err(from_gohttp)?;

    let mut effects = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for (k, vs) in &params {
        let v = vs.first().map(String::as_str).unwrap_or("");
        match param(k, v)? {
            Ok(e) => effects.push((k.clone(), e)),
            Err(e) => {
                if !errors.contains(&e) {
                    errors.push(e);
                }
            }
        }
    }
    match errors.as_slice() {
        [] => {}
        // Go reports the first failure in map order; the port the first in the DSN's
        // order, one of Go's orders (ADR-026).
        [first, ..] => return Err(Error::Go(first.clone())),
    }

    let (mut secure, mut skip_verify, mut tls_server_name) = (false, false, String::new());
    let mut compression: Option<Compression> = None;
    let mut settings = BTreeMap::new();
    let mut hosts_front: Vec<String> = Vec::new();
    let mut hosts_back: Vec<String> = Vec::new();
    let mut dial_timeout = 0i64;
    let mut read_timeout = 0i64;
    let mut open_strategy = OpenStrategy::InOrder;
    let mut debug = false;
    let mut conn_max_lifetime = 0i64;
    let mut block_buffer_size = 0u8;
    let mut products = Vec::new();
    let mut http_proxy = None;
    let mut http_path = String::new();
    let mut level: Option<i64> = None;
    let mut method: Option<(Method, bool)> = None;
    for (k, e) in effects {
        match e {
            Effect::Hosts(h) => hosts_front = h,
            Effect::AltHosts(h) => hosts_back = h,
            Effect::Debug(b) => debug = b,
            Effect::CompressMethod(m, from_bool) => method = Some((m, from_bool)),
            Effect::CompressNoop | Effect::Nothing => {}
            Effect::CompressLevel(l) => level = Some(l),
            Effect::DialTimeout(d) => dial_timeout = d,
            Effect::BlockBufferSize(n) => block_buffer_size = n,
            Effect::ReadTimeout(d) => read_timeout = d,
            Effect::Secure(b) => secure = b,
            Effect::SkipVerify(b) => skip_verify = b,
            Effect::TlsServerName(n) => tls_server_name = n,
            Effect::Strategy(s) => {
                if let Some(s) = s {
                    open_strategy = s;
                }
            }
            Effect::ConnMaxLifetime(d) => conn_max_lifetime = d,
            Effect::Username(s) => username = s,
            Effect::Password(s) => password = s,
            Effect::Database(s) => database = s,
            Effect::Products(p) => products = p,
            Effect::HttpProxy(p) => http_proxy = Some(p),
            Effect::HttpPath(p) => http_path = p,
            Effect::Setting(v) => {
                settings.insert(k, v);
            }
        }
    }
    // compress / compress_level, whichever order Go meets them in.
    compression = match (method, level) {
        (None, None) => compression,
        (None, Some(l)) => Some(Compression {
            method: Method::None,
            level: l,
        }),
        (Some((m, from_bool)), l) => Some(Compression {
            method: m,
            level: l.unwrap_or(if from_bool { 0 } else { 3 }),
        }),
    };
    if !hosts_front.is_empty() {
        hosts_front.extend(addrs);
        addrs = hosts_front;
    }
    addrs.extend(hosts_back);

    if !tls_server_name.is_empty() && !secure {
        return Err(Error::Go(
            "clickhouse [dsn parse]: tls_server_name requires secure=true".into(),
        ));
    }
    let tls = secure.then_some(Tls {
        skip_verify,
        server_name: tls_server_name,
    });
    let scheme = u.scheme.clone();
    let protocol = match scheme.as_str() {
        "http" => {
            if secure {
                return Err(Error::Go(
                    "clickhouse [dsn parse]: http with TLS specify".into(),
                ));
            }
            Protocol::Http
        }
        "https" => {
            if !secure {
                return Err(Error::Go(
                    "clickhouse [dsn parse]: https without TLS".into(),
                ));
            }
            Protocol::Http
        }
        _ => Protocol::Native,
    };

    // setDefaults
    if username.is_empty() {
        username = "default".to_string();
    }
    let dur = |ns: i64, default: Duration| -> Duration {
        if ns == 0 {
            default
        } else {
            Duration::from_nanos(ns.unsigned_abs())
        }
    };
    if addrs.is_empty() {
        addrs.push(match protocol {
            Protocol::Native => "localhost:9000".into(),
            Protocol::Http => "localhost:8123".into(),
        });
    }
    Ok(Options {
        protocol,
        scheme,
        addrs,
        username,
        password,
        database,
        tls,
        compression,
        settings,
        dial_timeout: dur(dial_timeout, Duration::from_secs(30)),
        dial_timeout_negative: dial_timeout < 0,
        read_timeout: dur(read_timeout, Duration::from_secs(300)),
        read_timeout_negative: read_timeout < 0,
        open_strategy,
        debug,
        conn_max_lifetime_ns: if conn_max_lifetime == 0 {
            3_600_000_000_000
        } else {
            conn_max_lifetime
        },
        block_buffer_size: if block_buffer_size == 0 {
            2
        } else {
            block_buffer_size
        },
        products,
        http_proxy,
        http_path,
    })
}

/// `ClientInfo{Products, Comment: ["database/sql"]}.String()` for a go1.27.3 Linux build.
pub fn client_name(products: &[(String, String)]) -> String {
    let mut p: Vec<String> = products.iter().map(|(n, v)| format!("{n}/{v}")).collect();
    p.push("clickhouse-go/2.51.0".into());
    format!(
        "{} (database/sql; lv:go/1.27.3; os:{})",
        p.join(" "),
        std::env::consts::OS
    )
}

#[cfg(test)]
mod tests {
    /// Integration pass: user, password and database decoded to bytes that are not UTF-8
    /// keep Go's bytes (gostr escapes; the native protocol writes them as bytes).
    #[test]
    fn percent_bytes_stay_go_bytes() {
        let o = parse("clickhouse://u%FF:p%E9@h:9000/db%FF").unwrap();
        assert_eq!(&*schema_rs::gostr::unescape(&o.username), b"u\xff");
        assert_eq!(&*schema_rs::gostr::unescape(&o.password), b"p\xe9");
        assert_eq!(&*schema_rs::gostr::unescape(&o.database), b"db\xff");
        let mut w = crate::wire::Buffer::default();
        w.string(&o.database);
        assert_eq!(w.buf, b"\x03db\xff");
    }

    use super::*;

    fn go_err(dsn: &str) -> String {
        match parse(dsn) {
            Err(Error::Go(t)) => t,
            other => panic!("{dsn}: {other:?}"),
        }
    }

    #[test]
    fn parses_dburl_dsns() {
        let o = parse("clickhouse://default@localhost:9000/testdb").expect("dsn");
        assert_eq!(o.protocol, Protocol::Native);
        assert_eq!(o.addrs, vec!["localhost:9000".to_string()]);
        assert_eq!(
            (
                o.username.as_str(),
                o.password.as_str(),
                o.database.as_str()
            ),
            ("default", "", "testdb")
        );
        let o = parse("clickhouse://u%40x:p%3Aw@h:9000/db%20x").expect("dsn");
        assert_eq!(
            (o.username, o.password, o.database),
            ("u@x".into(), "p:w".into(), "db x".into())
        );
        assert_eq!(
            parse("http://u:p@h:8123/db").ok().map(|o| o.protocol),
            Some(Protocol::Http)
        );
        assert_eq!(
            go_err("https://u:p@h/db"),
            "clickhouse [dsn parse]: https without TLS"
        );
        assert_eq!(
            go_err("http://u:p@h/db?secure"),
            "clickhouse [dsn parse]: http with TLS specify"
        );
    }

    #[test]
    fn parameters() {
        let o = parse(
            "clickhouse://h1:9000,h2:9000/db?hosts=a:1,+b:2&alt_hosts=c:3&compress=zstd&compress_level=5&max_execution_time=60&x=true&y=abc&secure&skip_verify=1&connection_open_strategy=round_robin&username=me&database=other&client_info_product=tbls/1.0,x",
        )
        .expect("dsn");
        assert_eq!(o.addrs, ["a:1", "b:2", "h1:9000", "h2:9000", "c:3"]);
        assert_eq!(
            o.compression,
            Some(Compression {
                method: Method::Zstd,
                level: 5
            })
        );
        assert_eq!(o.settings.len(), 3);
        assert_eq!(o.settings.get("y"), Some(&SettingValue::Str("abc".into())));
        assert_eq!(o.settings.get("x"), Some(&SettingValue::Int(1)));
        assert_eq!(
            o.tls,
            Some(Tls {
                skip_verify: true,
                server_name: String::new()
            })
        );
        assert_eq!(o.open_strategy, OpenStrategy::RoundRobin);
        assert_eq!((o.username.as_str(), o.database.as_str()), ("me", "other"));
        assert_eq!(
            client_name(&o.products),
            "tbls/1.0 x/ clickhouse-go/2.51.0 (database/sql; lv:go/1.27.3; os:linux)"
        );
        assert_eq!(
            parse("clickhouse://h:9000/?compress=1")
                .ok()
                .and_then(|o| o.compression),
            Some(Compression {
                method: Method::Lz4,
                level: 0
            })
        );
    }

    #[test]
    fn errors() {
        assert_eq!(
            go_err("clickhouse://h:9000/?dial_timeout=5"),
            "clickhouse [dsn parse]: dial timeout: time: missing unit in duration \"5\""
        );
        assert_eq!(
            go_err("clickhouse://h:9000/?block_buffer_size=0"),
            "block_buffer_size must be greater than 0"
        );
        assert_eq!(
            go_err("clickhouse://h:9000/?block_buffer_size=x"),
            "strconv.ParseUint: parsing \"x\": invalid syntax"
        );
        assert_eq!(
            go_err("clickhouse://h:9000/?tls_server_name=x"),
            "clickhouse [dsn parse]: tls_server_name requires secure=true"
        );
        assert_eq!(
            go_err("clickhouse://h:9000/?secure=maybe&tls_server_name=x"),
            "clickhouse [dsn parse]:secure: strconv.ParseBool: parsing \"maybe\": invalid syntax"
        );
        // Two different errors: Go's map order decides; the port reports the first (ADR-026).
        assert_eq!(
            go_err("clickhouse://h:9000/?secure=maybe&skip_verify=no"),
            "clickhouse [dsn parse]:secure: strconv.ParseBool: parsing \"maybe\": invalid syntax"
        );
        assert_eq!(
            go_err("clickhouse://h:9000/?http_proxy=http://u:p@a:b:c/"),
            "clickhouse [dsn parse]: http_proxy: parse \"http://u:xxxxx@a:b:c/\": invalid port \":b:c\" after host"
        );
    }

    #[test]
    fn redaction() {
        assert_eq!(
            redact_raw_url("http://u:secret@h/?password=x&a=1"),
            "http://u:xxxxx@h/?password=xxxxx&a=1"
        );
    }
}

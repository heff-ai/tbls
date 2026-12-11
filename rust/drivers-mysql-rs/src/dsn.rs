//! go-sql-driver/mysql v1.10.1 `ParseDSN` (`dsn.go`): the driver DSN dburl generates
//! (`[user[:password]@][net[(addr)]]/dbname[?param1=value1&...]`), every DSN parameter with
//! the driver's error texts, and `Config.normalize`.
//!
//! `Unsupported` (the caller falls back to the Go original) only for:
//! - `strict` (go-sql-driver panics: a recorded crash, ADR-024);
//! - `loc` with `ZONEINFO` set, or with `GOROOT` set for a name no zone source has, or a
//!   zone file larger than Go's `maxFileSize`;
//! - percent-decoding that yields bytes that are not UTF-8 (Go keeps raw bytes).

use std::time::Duration;

use schema_rs::{Error, Result};

use crate::collations::{UNSAFE_COLLATIONS, collation_id};
use crate::tls::{TlsParam, TlsSetup};

/// `defaultMaxAllowedPacket` (64 MiB).
pub const DEFAULT_MAX_ALLOWED_PACKET: i64 = 64 << 20;

/// A parsed go-sql-driver DSN (`mysql.Config`).
#[derive(Debug, Clone)]
pub struct Config {
    /// `cfg.User`.
    pub user: String,
    /// `cfg.Passwd`.
    pub passwd: String,
    /// `cfg.Net`.
    pub net: String,
    /// `cfg.Addr` after `normalize` (`host:port` for `tcp`, `ensureHavePort`).
    pub addr: String,
    /// `cfg.DBName` (`url.PathUnescape`d).
    pub db_name: String,
    /// `cfg.Params`: system variables (`SET key = value`), value `QueryUnescape`d; a key given
    /// twice keeps the last value (Go map), at its first position.
    pub params: Vec<(String, String)>,
    /// `cfg.ConnectionAttributes`.
    pub connection_attributes: String,
    /// `cfg.Collation`.
    pub collation: String,
    /// `cfg.charsets` (empty: not set).
    pub charsets: Vec<String>,
    /// `cfg.Loc` (the validated `time.LoadLocation` name).
    pub loc: String,
    /// `cfg.MaxAllowedPacket`.
    pub max_allowed_packet: i64,
    /// `cfg.ServerPubKey`.
    pub server_pub_key: String,
    /// `cfg.TLSConfig` as parsed.
    pub tls: TlsParam,
    /// `cfg.TLS` after `normalize` (`None`: no TLS).
    pub tls_setup: Option<TlsSetup>,
    /// `cfg.Timeout` (`None` unless positive).
    pub timeout: Option<Duration>,
    /// `cfg.ReadTimeout` (`None` unless positive).
    pub read_timeout: Option<Duration>,
    /// `cfg.WriteTimeout` (`None` unless positive).
    pub write_timeout: Option<Duration>,
    pub allow_all_files: bool,
    pub allow_cleartext_passwords: bool,
    pub allow_fallback_to_plaintext: bool,
    pub allow_native_passwords: bool,
    pub allow_old_passwords: bool,
    pub check_conn_liveness: bool,
    pub client_found_rows: bool,
    pub columns_with_alias: bool,
    pub interpolate_params: bool,
    pub multi_statements: bool,
    pub parse_time: bool,
    pub reject_read_only: bool,
    pub compress: bool,
}

impl Default for Config {
    /// `NewConfig()`.
    fn default() -> Self {
        Config {
            user: String::new(),
            passwd: String::new(),
            net: String::new(),
            addr: String::new(),
            db_name: String::new(),
            params: Vec::new(),
            connection_attributes: String::new(),
            collation: String::new(),
            charsets: Vec::new(),
            loc: "UTC".into(),
            max_allowed_packet: DEFAULT_MAX_ALLOWED_PACKET,
            server_pub_key: String::new(),
            tls: TlsParam::Off,
            tls_setup: None,
            timeout: None,
            read_timeout: None,
            write_timeout: None,
            allow_all_files: false,
            allow_cleartext_passwords: false,
            allow_fallback_to_plaintext: false,
            allow_native_passwords: true,
            allow_old_passwords: false,
            check_conn_liveness: true,
            client_found_rows: false,
            columns_with_alias: false,
            interpolate_params: false,
            multi_statements: false,
            parse_time: false,
            reject_read_only: false,
            compress: false,
        }
    }
}

/// Go `strconv.Quote`.
pub(crate) fn go_quote(s: &str) -> String {
    gojson::quote::quote(s).unwrap_or_else(|| format!("{s:?}"))
}

fn go(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

fn from_http(e: gohttp::Error) -> Error {
    crate::tls::from_http(e)
}

/// go-sql-driver `ParseDSN`.
pub fn parse_dsn(dsn: &str) -> Result<Config> {
    let mut cfg = Config::default();
    let b = dsn.as_bytes();
    if let Some(i) = dsn.rfind('/') {
        let mut j: isize;
        if i > 0 {
            // [username[:password]@][protocol[(address)]]: the last '@' in dsn[:i].
            j = i as isize;
            while j >= 0 {
                if b[j as usize] == b'@' {
                    let at = &dsn[..j as usize];
                    match at.find(':') {
                        Some(k) => {
                            cfg.passwd = at[k + 1..].to_string();
                            cfg.user = at[..k].to_string();
                        }
                        None => cfg.user = at.to_string(),
                    }
                    break;
                }
                j -= 1;
            }
            // [protocol[(address)]]: the first '(' in dsn[j+1:i].
            let start = (j + 1) as usize;
            let mut k = start;
            while k < i {
                if b[k] == b'(' {
                    if b[i - 1] != b')' {
                        if dsn[k + 1..i].contains(')') {
                            return Err(go("invalid DSN: did you forget to escape a param value?"));
                        }
                        return Err(go(
                            "invalid DSN: network address not terminated (missing closing brace)",
                        ));
                    }
                    cfg.addr = dsn[k + 1..i - 1].to_string();
                    break;
                }
                k += 1;
            }
            cfg.net = dsn[start..k].to_string();
        }
        // dbname[?param1=value1&...&paramN=valueN]
        let rest = &dsn[i + 1..];
        let dbname = match rest.find('?') {
            Some(q) => {
                parse_params(&mut cfg, &rest[q + 1..])?;
                &rest[..q]
            }
            None => rest,
        };
        cfg.db_name = gohttp::url::path_unescape(dbname).map_err(|e| match e {
            gohttp::Error::Go(t) => go(format!("invalid dbname {}: {t}", go_quote(dbname))),
            u => from_http(u),
        })?;
    } else if !dsn.is_empty() {
        return Err(go(
            "invalid DSN: missing the slash separating the database name",
        ));
    }
    normalize(&mut cfg)?;
    Ok(cfg)
}

/// `readBool`.
fn read_bool(v: &str) -> Option<bool> {
    match v {
        "1" | "true" | "TRUE" | "True" => Some(true),
        "0" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

fn bool_param(dst: &mut bool, value: &str) -> Result<()> {
    *dst = read_bool(value).ok_or_else(|| go(format!("invalid bool value: {value}")))?;
    Ok(())
}

/// `url.QueryUnescape` with its error text.
fn query_unescape(v: &str) -> Result<String> {
    gohttp::url::query_unescape(v).map_err(from_http)
}

/// A Go `time.Duration` as a timeout: `None` unless positive.
fn positive(ns: i64) -> Option<Duration> {
    u64::try_from(ns)
        .ok()
        .filter(|&n| n > 0)
        .map(Duration::from_nanos)
}

/// Go `strings.ToLower`, as far as the comparison with an ASCII word needs it: the two
/// non-ASCII letters whose simple lowercase is ASCII (KELVIN SIGN, LATIN CAPITAL I WITH DOT).
fn go_to_lower(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\u{212A}' => 'k',
            '\u{130}' => 'i',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// go-sql-driver `parseDSNParams`.
fn parse_params(cfg: &mut Config, params: &str) -> Result<()> {
    for v in params.split('&') {
        let Some((key, value)) = v.split_once('=') else {
            continue;
        };
        match key {
            "allowAllFiles" => bool_param(&mut cfg.allow_all_files, value)?,
            "allowCleartextPasswords" => bool_param(&mut cfg.allow_cleartext_passwords, value)?,
            "allowFallbackToPlaintext" => {
                bool_param(&mut cfg.allow_fallback_to_plaintext, value)?;
            }
            "allowNativePasswords" => bool_param(&mut cfg.allow_native_passwords, value)?,
            "allowOldPasswords" => bool_param(&mut cfg.allow_old_passwords, value)?,
            "checkConnLiveness" => bool_param(&mut cfg.check_conn_liveness, value)?,
            "clientFoundRows" => bool_param(&mut cfg.client_found_rows, value)?,
            "charset" => cfg.charsets = value.split(',').map(str::to_string).collect(),
            "collation" => cfg.collation = value.to_string(),
            "columnsWithAlias" => bool_param(&mut cfg.columns_with_alias, value)?,
            "compress" => bool_param(&mut cfg.compress, value)?,
            "interpolateParams" => bool_param(&mut cfg.interpolate_params, value)?,
            "loc" => {
                let name = query_unescape(value)?;
                load_location(&name)?;
                cfg.loc = name;
            }
            "multiStatements" => bool_param(&mut cfg.multi_statements, value)?,
            "parseTime" => bool_param(&mut cfg.parse_time, value)?,
            "timeTruncate" => {
                parse_duration(value)
                    .map_err(|e| go(format!("invalid timeTruncate value: {value}, error: {e}")))?;
            }
            "readTimeout" => cfg.read_timeout = positive(parse_duration(value).map_err(go)?),
            "rejectReadOnly" => bool_param(&mut cfg.reject_read_only, value)?,
            "serverPubKey" => {
                cfg.server_pub_key = gohttp::url::query_unescape(value).map_err(|e| match e {
                    gohttp::Error::Go(t) => {
                        go(format!("invalid value for server pub key name: {t}"))
                    }
                    u => from_http(u),
                })?;
            }
            "strict" => {
                // go-sql-driver panics (ADR-024).
                return Err(Error::Unsupported(godiag::crash::panic(
                    "strict mode has been removed. See https://github.com/go-sql-driver/mysql/wiki/strict-mode",
                )));
            }
            "timeout" => cfg.timeout = positive(parse_duration(value).map_err(go)?),
            "tls" => {
                let config = match read_bool(value) {
                    Some(true) => "true".to_string(),
                    Some(false) => "false".to_string(),
                    None => {
                        let vl = go_to_lower(value);
                        if vl == "skip-verify" || vl == "preferred" {
                            vl
                        } else {
                            gohttp::url::query_unescape(value).map_err(|e| match e {
                                gohttp::Error::Go(t) => {
                                    go(format!("invalid value for TLS config name: {t}"))
                                }
                                u => from_http(u),
                            })?
                        }
                    }
                };
                cfg.tls = TlsParam::from_config(&config);
            }
            "writeTimeout" => cfg.write_timeout = positive(parse_duration(value).map_err(go)?),
            "maxAllowedPacket" => cfg.max_allowed_packet = atoi(value)?,
            "connectionAttributes" => {
                cfg.connection_attributes =
                    gohttp::url::query_unescape(value).map_err(|e| match e {
                        gohttp::Error::Go(t) => {
                            go(format!("invalid connectionAttributes value: {t}"))
                        }
                        u => from_http(u),
                    })?;
            }
            _ => {
                let v = query_unescape(value)?;
                match cfg.params.iter_mut().find(|(k, _)| k == key) {
                    Some(p) => p.1 = v,
                    None => cfg.params.push((key.to_string(), v)),
                }
            }
        }
    }
    Ok(())
}

/// go-sql-driver `Config.normalize`.
fn normalize(cfg: &mut Config) -> Result<()> {
    if cfg.interpolate_params
        && !cfg.collation.is_empty()
        && UNSAFE_COLLATIONS.contains(&cfg.collation.as_str())
    {
        return Err(go(
            "invalid DSN: interpolateParams can not be used with unsafe collations",
        ));
    }
    if cfg.net.is_empty() {
        cfg.net = "tcp".to_string();
    }
    if cfg.addr.is_empty() {
        match cfg.net.as_str() {
            "tcp" => cfg.addr = "127.0.0.1:3306".to_string(),
            "unix" => cfg.addr = "/tmp/mysql.sock".to_string(),
            n => return Err(go(format!("default addr for network '{n}' unknown"))),
        }
    } else if cfg.net == "tcp" {
        cfg.addr = ensure_have_port(&cfg.addr);
    }
    cfg.tls_setup = cfg.tls.setup(&cfg.addr)?;
    if let Some(s) = &mut cfg.tls_setup
        && cfg.allow_fallback_to_plaintext
    {
        s.fallback = true;
    }
    if !cfg.server_pub_key.is_empty() {
        // tbls never calls mysql.RegisterServerPubKey.
        return Err(go(format!(
            "invalid value / unknown server pub key name: {}",
            cfg.server_pub_key
        )));
    }
    Ok(())
}

/// `collations[cfg.Collation]`, for the handshake.
pub(crate) fn handshake_collation(cfg: &Config) -> Result<u8> {
    if cfg.collation.is_empty() {
        return Ok(crate::collations::DEFAULT_COLLATION_ID);
    }
    match collation_id(&cfg.collation) {
        Some(id) => Ok(id),
        None if !cfg.charsets.is_empty() => Err(go(format!(
            "unknown collation: {}",
            go_quote(&cfg.collation)
        ))),
        None => Ok(crate::collations::DEFAULT_COLLATION_ID),
    }
}

/// go-sql-driver `ensureHavePort`: `net.JoinHostPort(addr, "3306")` when
/// `net.SplitHostPort(addr)` fails.
fn ensure_have_port(addr: &str) -> String {
    if split_host_port(addr).is_some() {
        return addr.to_string();
    }
    if addr.contains(':') {
        format!("[{addr}]:3306")
    } else {
        format!("{addr}:3306")
    }
}

/// Go `net.SplitHostPort`: `None` where Go returns an error.
pub(crate) fn split_host_port(hostport: &str) -> Option<(String, String)> {
    let i = hostport.rfind(':')?;
    let (mut j, mut k) = (0, 0);
    let host = if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        if end + 1 != i {
            return None; // missing port or too many colons
        }
        j = 1;
        k = end + 1;
        &hostport[1..end]
    } else {
        let host = &hostport[..i];
        if host.contains(':') {
            return None; // too many colons
        }
        host
    };
    if hostport[j..].contains('[') || hostport[k..].contains(']') {
        return None;
    }
    Some((host.to_string(), hostport[i + 1..].to_string()))
}

/// Go `strconv.Atoi` with its error texts.
pub(crate) fn atoi(s: &str) -> Result<i64> {
    let err = |what: &str| go(format!("strconv.Atoi: parsing {}: {what}", go_quote(s)));
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() {
        return Err(err("invalid syntax"));
    }
    let mut n: u64 = 0;
    for c in digits.bytes() {
        if !c.is_ascii_digit() {
            return Err(err("invalid syntax"));
        }
        n = match n
            .checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(c - b'0')))
        {
            Some(n) => n,
            None => return Err(err("value out of range")),
        };
    }
    if neg {
        if n > 1 << 63 {
            return Err(err("value out of range"));
        }
        Ok((n as i64).wrapping_neg())
    } else {
        i64::try_from(n).map_err(|_| err("value out of range"))
    }
}

/// Go `time` package `quote` (for duration and location errors).
fn time_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for (i, c) in s.char_indices() {
        if (c as u32) >= 0x80 || c < ' ' {
            for b in &s.as_bytes()[i..i + c.len_utf8()] {
                out.push_str(&format!("\\x{b:02x}"));
            }
        } else {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out.push('"');
    out
}

/// Go `time.ParseDuration` (nanoseconds) with its error texts.
pub fn parse_duration(orig: &str) -> std::result::Result<i64, String> {
    let invalid = || format!("time: invalid duration {}", time_quote(orig));
    let mut s = orig;
    let mut neg = false;
    if let Some(c) = s.as_bytes().first()
        && (*c == b'-' || *c == b'+')
    {
        neg = *c == b'-';
        s = &s[1..];
    }
    if s == "0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(invalid());
    }
    let mut d: u64 = 0;
    const LIMIT: u64 = 1 << 63;
    while !s.is_empty() {
        let b = s.as_bytes();
        if !(b[0] == b'.' || b[0].is_ascii_digit()) {
            return Err(invalid());
        }
        // leadingInt
        let mut i = 0;
        let mut v: u64 = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            if v > LIMIT / 10 {
                return Err(invalid());
            }
            v = v * 10 + u64::from(b[i] - b'0');
            if v > LIMIT {
                return Err(invalid());
            }
            i += 1;
        }
        let pre = i != 0;
        s = &s[i..];
        let (mut f, mut scale, mut post) = (0u64, 1f64, false);
        if s.as_bytes().first() == Some(&b'.') {
            s = &s[1..];
            let b = s.as_bytes();
            let mut i = 0;
            let mut overflow = false;
            while i < b.len() && b[i].is_ascii_digit() {
                if !overflow {
                    if f > (LIMIT - 1) / 10 {
                        overflow = true;
                    } else {
                        let y = f * 10 + u64::from(b[i] - b'0');
                        if y > LIMIT {
                            overflow = true;
                        } else {
                            f = y;
                            scale *= 10.0;
                        }
                    }
                }
                i += 1;
            }
            post = i != 0;
            s = &s[i..];
        }
        if !pre && !post {
            return Err(invalid());
        }
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() && !(b[i] == b'.' || b[i].is_ascii_digit()) {
            i += 1;
        }
        if i == 0 {
            return Err(format!(
                "time: missing unit in duration {}",
                time_quote(orig)
            ));
        }
        let u = &s[..i];
        s = &s[i..];
        let unit: u64 = match u {
            "ns" => 1,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => {
                return Err(format!(
                    "time: unknown unit {} in duration {}",
                    time_quote(u),
                    time_quote(orig)
                ));
            }
        };
        if v > LIMIT / unit {
            return Err(invalid());
        }
        v *= unit;
        if f > 0 {
            v += (f as f64 * (unit as f64 / scale)) as u64;
            if v > LIMIT {
                return Err(invalid());
            }
        }
        d += v;
        if d > LIMIT {
            return Err(invalid());
        }
    }
    if neg {
        return Ok((d as i64).wrapping_neg());
    }
    i64::try_from(d).map_err(|_| invalid())
}

/// The zone names in Go 1.27.3's embedded tzdata (`time/tzdata`, the `timetzdata` build tag
/// of the reference and release builds).
const EMBEDDED_ZONES: &str = include_str!("tznames.txt");

/// Go `time.LoadLocation(name)`: `Ok` where Go returns a location, Go's error otherwise.
pub fn load_location(name: &str) -> Result<()> {
    if name.is_empty() || name == "UTC" || name == "Local" {
        return Ok(());
    }
    if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
        return Err(go("time: invalid location name"));
    }
    if std::env::var_os("ZONEINFO").is_some_and(|v| !v.is_empty()) {
        return Err(Error::Unsupported(
            "time.LoadLocation with ZONEINFO set".into(),
        ));
    }
    let mut first_err: Option<String> = None;
    for dir in [
        "/usr/share/zoneinfo/",
        "/usr/share/lib/zoneinfo/",
        "/usr/lib/locale/TZ/",
        "/etc/zoneinfo",
    ] {
        let path = format!("{dir}/{name}");
        let err = if name.contains('\0') {
            "invalid argument".to_string()
        } else {
            match std::fs::read(&path) {
                Ok(data) => {
                    if data.len() > 10 << 20 {
                        return Err(Error::Unsupported(format!("zone file {path} too large")));
                    }
                    if data.starts_with(b"TZif") {
                        return Ok(());
                    }
                    "malformed time zone information".to_string()
                }
                Err(e) => match e.raw_os_error() {
                    Some(2) => continue, // ENOENT
                    Some(n) => gonet::errno::errno_text(n).to_string(),
                    None => {
                        return Err(Error::Unsupported(format!("reading {path}: {e}")));
                    }
                },
            }
        };
        if first_err.is_none() {
            first_err = Some(err);
        }
    }
    if EMBEDDED_ZONES.lines().any(|l| l == name) {
        return Ok(());
    }
    if let Some(e) = first_err {
        return Err(go(e));
    }
    if std::env::var_os("GOROOT").is_some() {
        return Err(Error::Unsupported(
            "time.LoadLocation reads $GOROOT/lib/time/zoneinfo.zip".into(),
        ));
    }
    Err(go(format!("unknown time zone {name}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(d: &str) -> Config {
        parse_dsn(d).unwrap_or_else(|e| panic!("{d}: {e}"))
    }

    fn err(d: &str) -> String {
        match parse_dsn(d) {
            Err(Error::Go(t)) => t,
            r => panic!("{d}: {r:?}"),
        }
    }

    #[test]
    fn dburl_dsns() {
        let c = ok("root:mypass@tcp(localhost:33308)/testdb");
        assert_eq!(c.user, "root");
        assert_eq!(c.passwd, "mypass");
        assert_eq!(c.addr, "localhost:33308");
        assert_eq!(c.db_name, "testdb");
        // A password with '@', ':' and '/' (dburl writes it unescaped).
        let c = ok("u:p@:/x@tcp(h:1)/db");
        assert_eq!((c.user.as_str(), c.passwd.as_str()), ("u", "p@:/x"));
        assert_eq!(c.addr, "h:1");
        let c = ok("u@tcp(h)/db");
        assert_eq!((c.user.as_str(), c.passwd.as_str()), ("u", ""));
        assert_eq!(c.addr, "h:3306");
        assert_eq!(ok("tcp(::1)/db").addr, "[::1]:3306");
        assert_eq!(ok("tcp([::1]:7)/db").addr, "[::1]:7");
        let c = ok("/db?parseTime=true&x");
        assert_eq!(c.addr, "127.0.0.1:3306");
        assert!(c.parse_time);
        let c = ok("u@unix(/tmp/s)/d%41?charset=utf8,latin1&sql_mode=%27ANSI%27&x=1&x=2");
        assert_eq!((c.net.as_str(), c.addr.as_str()), ("unix", "/tmp/s"));
        assert_eq!(c.db_name, "dA");
        assert_eq!(c.charsets, ["utf8", "latin1"]);
        assert_eq!(
            c.params,
            [
                ("sql_mode".to_string(), "'ANSI'".to_string()),
                ("x".to_string(), "2".to_string())
            ]
        );
        assert_eq!(ok("unix()/db").addr, "/tmp/mysql.sock");
    }

    #[test]
    fn errors_like_go() {
        assert_eq!(
            err("nodsn"),
            "invalid DSN: missing the slash separating the database name"
        );
        assert_eq!(
            err("tcp(h/db"),
            "invalid DSN: network address not terminated (missing closing brace)"
        );
        assert_eq!(
            err("tcp(h)x/db"),
            "invalid DSN: did you forget to escape a param value?"
        );
        assert_eq!(err("udp()/db"), "default addr for network 'udp' unknown");
        assert_eq!(err("/db?compress=yes"), "invalid bool value: yes");
        assert_eq!(
            err("/d%zz"),
            r#"invalid dbname "d%zz": invalid URL escape "%zz""#
        );
        assert_eq!(
            err("/db?maxAllowedPacket=1x"),
            r#"strconv.Atoi: parsing "1x": invalid syntax"#
        );
        assert_eq!(
            err("/db?maxAllowedPacket=99999999999999999999"),
            r#"strconv.Atoi: parsing "99999999999999999999": value out of range"#
        );
        assert_eq!(
            err("/db?timeout=1"),
            r#"time: missing unit in duration "1""#
        );
        assert_eq!(
            err("/db?readTimeout=1q"),
            r#"time: unknown unit "q" in duration "1q""#
        );
        assert_eq!(
            err("/db?timeTruncate=x"),
            r#"invalid timeTruncate value: x, error: time: invalid duration "x""#
        );
        assert_eq!(
            err("/db?loc=Nowhere%2FZone"),
            "unknown time zone Nowhere/Zone"
        );
        assert_eq!(err("/db?loc=..%2Fx"), "time: invalid location name");
        assert_eq!(
            err("/db?tls=%zz"),
            r#"invalid value for TLS config name: invalid URL escape "%zz""#
        );
        assert_eq!(
            err("/db?serverPubKey=k"),
            "invalid value / unknown server pub key name: k"
        );
        assert_eq!(
            err("/db?interpolateParams=true&collation=sjis_bin"),
            "invalid DSN: interpolateParams can not be used with unsafe collations"
        );
        assert!(matches!(
            parse_dsn("/db?strict=true"),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("1.5h"), Ok(5_400_000_000_000));
        assert_eq!(parse_duration("-1s"), Ok(-1_000_000_000));
        assert_eq!(parse_duration("1h2m3s4ms5us6ns"), Ok(3_723_004_005_006));
        assert_eq!(parse_duration("0"), Ok(0));
        assert_eq!(
            parse_duration(""),
            Err(r#"time: invalid duration """#.to_string())
        );
        assert_eq!(
            parse_duration("1\u{e9}"),
            Err(r#"time: unknown unit "\xc3\xa9" in duration "1\xc3\xa9""#.to_string())
        );
    }
}

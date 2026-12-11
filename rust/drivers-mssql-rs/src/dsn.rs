//! go-mssqldb v1.11.2 `msdsn.Parse` for the URL DSNs tbls' dburl generates
//! (`sqlserver://user:pass@host:port/instance?database=db&...`): the connection settings
//! this crate's client uses, and the exact Go error texts of invalid parameters.
//!
//! Also the ADO (`key=value;...`) and ODBC (`odbc:...`) connection string forms
//! (`splitConnectionString`, `splitConnectionStringOdbc`).

use std::collections::BTreeMap;
use std::time::Duration;

use datasource_rs::neturl;
use schema_rs::{Error, Result};

/// go-mssqldb `msdsn.Encryption`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    /// `EncryptionOff`: the default; TLS for the login packet only (when the server can).
    Off,
    /// `EncryptionRequired` (`encrypt=true`): TLS for the whole session.
    Required,
    /// `EncryptionDisabled` (`encrypt=disable`): no TLS unless the server requires it.
    Disabled,
    /// `EncryptionStrict` (`encrypt=strict`): TDS 8.0, TLS before PRELOGIN (ALPN `tds/8.0`).
    Strict,
}

/// The `tls.Config` go-mssqldb's `SetupTLS` builds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsSetup {
    /// `ServerName` (`hostnameincertificate`, or the host).
    pub server_name: String,
    /// `InsecureSkipVerify` (`TrustServerCertificate`, or set by the callbacks below).
    pub insecure_skip_verify: bool,
    /// `MinVersion` (`tlsmin`; 0 = Go's default).
    pub min_version: u16,
    /// `RootCAs` from `certificate` (PEM).
    pub root_cas: Option<Vec<u8>>,
    /// `setupTLSCommonName` (a `ServerName` with `:` and a `certificate`): the leaf's common
    /// name must equal the server name, and it must verify against the system roots with the
    /// certificate file as intermediates (PEM).
    pub common_name_intermediates: Option<Vec<u8>>,
    /// `setupTLSServerCertificateOnly` (`servercertificate`): the leaf must be these DER bytes.
    pub server_certificate: Option<Vec<u8>>,
}

/// The `protocol` a connection dials (`msdsn.ProtocolParsers`: `tcp`, `admin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    /// The dedicated administrator connection (SQL Browser `CLNT_UCAST_DAC`, port 1434).
    Admin,
}

/// The `msdsn.Config` fields this client uses, plus the connection string parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub host: String,
    pub instance: String,
    /// 0 = not given (1433).
    pub port: u16,
    pub database: String,
    pub user: String,
    pub password: String,
    /// `change password` (SQL Server authentication only).
    pub change_password: String,
    pub encryption: Encryption,
    /// `TLSConfig` (`None`: `encrypt=disable`).
    pub tls: Option<TlsSetup>,
    /// `HostInCertificateProvided`: a routed connection keeps the `ServerName`.
    pub host_in_certificate_provided: bool,
    pub app_name: String,
    pub workstation: String,
    /// 0 = default (4096).
    pub packet_size: u16,
    pub read_only_intent: bool,
    /// `connection timeout` (0 = none): the read/write deadline of every I/O.
    pub conn_timeout: Duration,
    pub dial_timeout: Duration,
    pub keep_alive: Duration,
    /// `notraceid`: no TRACEID in PRELOGIN.
    pub no_trace_id: bool,
    /// `multiSubnetFailover` (default true): dial every address of the host at once.
    pub multi_subnet_failover: bool,
    pub protocol: Protocol,
    /// `failoverpartner` / `failoverport` (0 = keep the port).
    pub failover_partner: String,
    pub failover_port: u16,
    /// `columnencryption` (Always Encrypted).
    pub column_encryption: bool,
    /// `epa enabled` / `MSSQL_USE_EPA` (channel binding for NTLM).
    pub epa_enabled: bool,
    /// The lower-cased connection string parameters (`msdsn.Config.Parameters`).
    pub params: BTreeMap<String, String>,
}

use azidentity::gostr::{equal_fold_ascii as equal_fold, to_lower, to_upper};

/// `strconv.Quote` (`%q`).
pub(crate) fn quote(s: &str) -> Result<String> {
    Ok(azidentity::gostr::quote(s))
}

/// go-mssqldb `parseBoolParam` (`yes`/`no`, then `strconv.ParseBool`), with its error text.
fn parse_bool_param(s: &str) -> Result<std::result::Result<bool, String>> {
    // strings.EqualFold
    if equal_fold(s, "yes") {
        return Ok(Ok(true));
    }
    if equal_fold(s, "no") {
        return Ok(Ok(false));
    }
    Ok(match s {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        _ => Err(format!(
            "strconv.ParseBool: parsing {}: invalid syntax",
            quote(s)?
        )),
    })
}

/// Go `net.SplitHostPort`, `None` on any error (msdsn then uses the whole host).
fn split_host_port(hostport: &str) -> Option<(String, String)> {
    let i = hostport.rfind(':')?;
    let (host, j, k) = if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        if end + 1 != i {
            return None;
        }
        (&hostport[1..end], 1, end + 1)
    } else {
        let host = &hostport[..i];
        if host.contains(':') {
            return None;
        }
        (host, 0, 0)
    };
    if hostport[j..].contains('[') || hostport[k..].contains(']') {
        return None;
    }
    Some((host.to_string(), hostport[i + 1..].to_string()))
}

/// go-mssqldb `splitConnectionStringURL`.
fn split_url(dsn: &str) -> Result<BTreeMap<String, String>> {
    let mut res = BTreeMap::new();
    let u = match neturl::parse(dsn) {
        Ok(u) => u,
        // Any url.Parse failure (go-mssqldb hides its text: it may hold credentials).
        Err(_) => {
            return Err(Error::Go(
                "unable to parse connection string: invalid URL format".into(),
            ));
        }
    };
    if u.scheme != "sqlserver" {
        return Err(Error::Go(format!("scheme {} is not recognized", u.scheme)));
    }
    if let Some(user) = &u.user {
        res.insert("user id".to_string(), user.username.clone());
        if user.password_set {
            res.insert("password".to_string(), user.password.clone());
        }
    }
    let (host, port) = split_host_port(&u.host).unwrap_or_else(|| (u.host.clone(), String::new()));
    if !u.path.is_empty() {
        // u.Path[1:] (with the `sqlserver://` authority the path starts with '/').
        let rest = u.path.get(1..).unwrap_or_default();
        res.insert("server".to_string(), format!("{host}\\{rest}"));
    } else {
        res.insert("server".to_string(), host);
    }
    if !port.is_empty() {
        res.insert("port".to_string(), port);
    }
    // `u.Query()` drops malformed pairs. Go walks the map in random order and stops at the
    // first key given twice or whose lower-case form is already in `res` (filled as it goes),
    // so with several such keys the one named differs between runs. The port walks the keys
    // in the order they first appear in the URL, one of Go's possible orders (D8, ADR-026).
    let query = match u.query() {
        Ok(q) => q,
        // Percent-decoded bytes that are not UTF-8: Go keeps them; they reach the server
        // through str2ucs2 ([]rune: U+FFFD per invalid byte), which this text does too.
        Err(_) => lenient_query(&u.raw_query),
    };
    let mut order = neturl::query_key_order(&u.raw_query);
    order.retain(|k| query.contains_key(k));
    for k in query.keys() {
        if !order.contains(k) {
            order.push(k.clone());
        }
    }
    for k in &order {
        let Some(v) = query.get(k) else { continue };
        if v.len() > 1 {
            return Err(Error::Go(format!("key {k} provided more than once")));
        }
        let lk = to_lower(k);
        if res.contains_key(&lk) {
            return Err(Error::Go(format!(
                "key {} provided more than once (connection string keys are case-insensitive; remove the duplicate)",
                quote(k)?
            )));
        }
        if let Some(v) = v.first() {
            res.insert(lk, v.clone());
        }
    }
    Ok(res)
}

/// Go's text of bytes as `[]rune` sees them: U+FFFD for each byte that does not start a
/// valid UTF-8 sequence.
pub(crate) fn go_runes_text(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(t) => t.to_string(),
        Err(_) => {
            let mut s = String::with_capacity(b.len() + 8);
            let mut i = 0;
            while i < b.len() {
                let w = match b[i] {
                    0x00..=0x7f => 1,
                    0xc0..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf7 => 4,
                    _ => 0,
                };
                match b.get(i..i + w).and_then(|c| std::str::from_utf8(c).ok()) {
                    Some(c) if w > 0 => {
                        s.push_str(c);
                        i += w;
                    }
                    _ => {
                        s.push(char::REPLACEMENT_CHARACTER);
                        i += 1;
                    }
                }
            }
            s
        }
    }
}

/// `url.ParseQuery` keeping values whose percent-decoding is not UTF-8 (as Go's bytes,
/// read through [`go_runes_text`]); malformed pairs are dropped as `u.Query()` drops them.
fn lenient_query(raw: &str) -> neturl::Values {
    let mut m = neturl::Values::new();
    for pair in raw.split('&') {
        if pair.is_empty() || pair.contains(';') {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let dec = |x: &str| {
            neturl::query_unescape_go(x)
                .ok()
                .map(|t| go_runes_text(&datasource_rs::gobytes::unescape(&t)))
        };
        if let (Some(k), Some(v)) = (dec(k), dec(v)) {
            m.entry(k).or_default().push(v);
        }
    }
    m
}

/// Go `strconv.ParseUint(s, base, bits)` for base 10 and base 0 (prefixes, underscores),
/// with its error text.
pub(crate) fn parse_uint(
    s: &str,
    base0: bool,
    bits: u32,
) -> Result<std::result::Result<u64, String>> {
    let syntax = || -> Result<std::result::Result<u64, String>> {
        Ok(Err(format!(
            "strconv.ParseUint: parsing {}: invalid syntax",
            quote(s)?
        )))
    };
    let range = || -> Result<std::result::Result<u64, String>> {
        Ok(Err(format!(
            "strconv.ParseUint: parsing {}: value out of range",
            quote(s)?
        )))
    };
    if s.is_empty() {
        return syntax();
    }
    let b = s.as_bytes();
    let lower = |c: u8| c | 0x20;
    let (base, digits): (u64, &[u8]) = if !base0 {
        (10, b)
    } else if b[0] == b'0' {
        if b.len() >= 3 && lower(b[1]) == b'b' {
            (2, &b[2..])
        } else if b.len() >= 3 && lower(b[1]) == b'o' {
            (8, &b[2..])
        } else if b.len() >= 3 && lower(b[1]) == b'x' {
            (16, &b[2..])
        } else {
            (8, &b[1..])
        }
    } else {
        (10, b)
    };
    let max: u64 = if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let cutoff = u64::MAX / base + 1;
    let mut underscores = false;
    let mut n: u64 = 0;
    for &c in digits {
        let d = match c {
            b'_' if base0 => {
                underscores = true;
                continue;
            }
            b'0'..=b'9' => c - b'0',
            _ if lower(c).is_ascii_lowercase() => lower(c) - b'a' + 10,
            _ => return syntax(),
        };
        if u64::from(d) >= base {
            return syntax();
        }
        if n >= cutoff {
            return range();
        }
        n *= base;
        let n1 = n.wrapping_add(u64::from(d));
        if n1 < n || n1 > max {
            return range();
        }
        n = n1;
    }
    if underscores && !underscore_ok(b) {
        return syntax();
    }
    Ok(Ok(n))
}

/// Go `strconv.underscoreOK`.
fn underscore_ok(mut s: &[u8]) -> bool {
    let lower = |c: u8| c | 0x20;
    let mut saw = b'^';
    let mut i = 0;
    if !s.is_empty() && (s[0] == b'-' || s[0] == b'+') {
        s = &s[1..];
    }
    let mut hex = false;
    if s.len() >= 2 && s[0] == b'0' && matches!(lower(s[1]), b'b' | b'o' | b'x') {
        i = 2;
        saw = b'0';
        hex = lower(s[1]) == b'x';
    }
    while i < s.len() {
        let c = s[i];
        i += 1;
        if c.is_ascii_digit() || hex && (b'a'..=b'f').contains(&lower(c)) {
            saw = b'0';
            continue;
        }
        if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
            continue;
        }
        if saw == b'_' {
            return false;
        }
        saw = b'!';
    }
    saw != b'_'
}

/// go-mssqldb `splitAdoConnectionStringParts`: `;`-separated parts, `"`-quoted sections
/// (with `""` inside them) kept whole.
fn split_ado_parts(dsn: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let r: Vec<char> = dsn.chars().collect();
    let mut i = 0;
    while i < r.len() {
        let c = r[i];
        if c == '"' {
            if in_quotes && r.get(i + 1) == Some(&'"') {
                cur.push('"');
                cur.push('"');
                i += 1;
            } else {
                in_quotes = !in_quotes;
                cur.push(c);
            }
        } else if c == ';' && !in_quotes {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
        i += 1;
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}

/// go-mssqldb `adoSynonyms`.
fn ado_synonym(name: &str) -> Option<&'static str> {
    Some(match name {
        "app" | "application name" => "app name",
        "data source" | "address" | "network address" | "addr" => "server",
        "user" | "uid" => "user id",
        "pwd" => "password",
        "initial catalog" => "database",
        "connect timeout" | "timeout" => "connection timeout",
        "failover partner" => "failoverpartner",
        "failover partner spn" => "failoverpartnerspn",
        "application intent" => "applicationintent",
        "trust server certificate" => "trustservercertificate",
        "multi subnet failover" => "multisubnetfailover",
        "host name in certificate" => "hostnameincertificate",
        "server spn" => "serverspn",
        "server certificate" => "servercertificate",
        "wsid" => "workstation id",
        "column encryption setting" => "columnencryption",
        _ => return None,
    })
}

/// go-mssqldb `splitConnectionString` (ADO: `key=value;...`; the last of a key wins).
fn split_ado(dsn: &str) -> BTreeMap<String, String> {
    let mut res = BTreeMap::new();
    for part in split_ado_parts(dsn) {
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (part.as_str(), None),
        };
        let mut name = to_lower(k).trim().to_string();
        if name.is_empty() {
            continue;
        }
        let mut value = String::new();
        if let Some(v) = v {
            value = v.trim().to_string();
            if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
                value = value[1..value.len() - 1].replace("\"\"", "\"");
            }
        }
        if let Some(syn) = ado_synonym(&name) {
            name = syn.to_string();
        }
        // "server" in ADO can include a protocol and a port.
        if name == "server" {
            for prot in ["tcp", "admin"] {
                let prefix = format!("{prot}:");
                if value.starts_with(&prefix) {
                    res.insert("protocol".to_string(), prot.to_string());
                }
                if let Some(rest) = value.strip_prefix(&prefix) {
                    value = rest.to_string();
                }
            }
            let parts: Vec<&str> = value.split(',').collect();
            if parts.len() == 2 && !parts[1].is_empty() {
                res.insert("port".to_string(), parts[1].to_string());
                value = parts[0].to_string();
            }
        }
        res.insert(name, value);
    }
    res
}

/// go-mssqldb `normalizeOdbcKey`.
fn normalize_odbc_key(s: &str) -> String {
    to_lower(s.trim_end_matches(char::is_whitespace))
}

/// go-mssqldb `splitConnectionStringOdbc` (after `odbc:`), with its error texts (byte
/// indexes, as Go's `range` gives them).
fn split_odbc(dsn: &str) -> Result<BTreeMap<String, String>> {
    #[derive(PartialEq)]
    enum St {
        BeforeKey,
        Key,
        BeginValue,
        BareValue,
        Braced,
        BracedClosing,
        EndValue,
    }
    let mut res = BTreeMap::new();
    let mut st = St::BeforeKey;
    let (mut key, mut value) = (String::new(), String::new());
    let unexpected = |c: char, i: usize| {
        Error::Go(format!(
            "unexpected character {c} at index {i}. Expected semi-colon or whitespace"
        ))
    };
    for (i, c) in dsn.char_indices() {
        match st {
            St::BeforeKey => {
                if c == '=' {
                    return Err(Error::Go(format!(
                        "unexpected character = at index {i}. Expected start of key or semi-colon or whitespace"
                    )));
                } else if !c.is_whitespace() && c != ';' {
                    st = St::Key;
                    key.push(c);
                }
            }
            St::Key => match c {
                '=' => {
                    key = normalize_odbc_key(&key);
                    st = St::BeginValue;
                }
                ';' => {
                    key = normalize_odbc_key(&key);
                    res.insert(std::mem::take(&mut key), std::mem::take(&mut value));
                    st = St::BeforeKey;
                }
                _ => key.push(c),
            },
            St::BeginValue => {
                if c == '{' {
                    st = St::Braced;
                } else if c == ';' {
                    res.insert(std::mem::take(&mut key), value.clone());
                    st = St::BeforeKey;
                } else if !c.is_whitespace() {
                    st = St::BareValue;
                    value.push(c);
                }
            }
            St::BareValue => {
                if c == ';' {
                    res.insert(
                        std::mem::take(&mut key),
                        value.trim_end_matches(char::is_whitespace).to_string(),
                    );
                    value.clear();
                    st = St::BeforeKey;
                } else {
                    value.push(c);
                }
            }
            St::Braced => {
                if c == '}' {
                    st = St::BracedClosing;
                } else {
                    value.push(c);
                }
            }
            St::BracedClosing => {
                if c == '}' {
                    value.push(c);
                    st = St::Braced;
                    continue;
                }
                res.insert(std::mem::take(&mut key), std::mem::take(&mut value));
                if c == ';' {
                    st = St::BeforeKey;
                } else if c.is_whitespace() {
                    st = St::EndValue;
                } else {
                    return Err(unexpected(c, i));
                }
            }
            St::EndValue => {
                if c == ';' {
                    st = St::BeforeKey;
                } else if !c.is_whitespace() {
                    return Err(unexpected(c, i));
                }
            }
        }
    }
    match st {
        St::BeforeKey | St::EndValue => {}
        St::Key => {
            res.insert(normalize_odbc_key(&key), value);
        }
        St::BeginValue | St::BracedClosing => {
            res.insert(key, value);
        }
        St::BareValue => {
            res.insert(key, value.trim_end_matches(char::is_whitespace).to_string());
        }
        St::Braced => {
            return Err(Error::Go(format!(
                "unexpected end of braced value at index {}",
                dsn.len()
            )));
        }
    }
    Ok(res)
}

/// go-mssqldb `msdsn.Parse`: a `sqlserver://` URL (what tbls' dburl generates), an
/// `odbc:` connection string, or an ADO connection string (anything else).
pub fn parse(dsn: &str) -> Result<Config> {
    let params = if dsn.starts_with("sqlserver://") {
        split_url(dsn)?
    } else if let Some(odbc) = dsn.strip_prefix("odbc:") {
        split_odbc(odbc)?
    } else {
        split_ado(dsn)
    };
    let get = |k: &str| params.get(k).map(String::as_str);

    if let Some(l) = get("log") {
        // Only selects what go-mssqldb logs, and tbls sets no logger.
        if let Err(e) = parse_uint(l, false, 64)? {
            return Err(Error::Go(format!("invalid log parameter '{l}': {e}")));
        }
    }
    if let Some(tz) = get("timezone") {
        // Only used to decode date/time values, which drivers/mssql never reads;
        // time.LoadLocation (with ZONEINFO, the system zoneinfo, the embedded tzdata).
        if let Err(e) = tbls_expr::gotime::load_location_named(tz.as_bytes()) {
            return Err(Error::Go(format!("invalid timezone '{tz}': {e}")));
        }
    }
    let database = get("database").unwrap_or("").to_string();
    let user = get("user id").unwrap_or("").to_string();
    let password = get("password").unwrap_or("").to_string();
    let change_password = get("change password").unwrap_or("").to_string();
    let mut port = 0u16;
    if let Some(p) = get("port") {
        match parse_uint(p, false, 16)? {
            Ok(n) => port = n as u16,
            Err(e) => return Err(Error::Go(format!("invalid tcp port '{p}': {e}"))),
        }
    }
    let mut packet_size = 0u16;
    if let Some(p) = get("packet size") {
        match parse_uint(p, true, 16)? {
            Ok(n) => packet_size = (n as u16).clamp(512, 32767),
            Err(e) => return Err(Error::Go(format!("invalid packet size '{p}': {e}"))),
        }
    }
    let mut conn_timeout = Duration::ZERO;
    if let Some(t) = get("connection timeout") {
        match parse_uint(t, false, 64)? {
            // timeoutConn: a timeout that is not positive (wrapped) means none.
            Ok(n) => conn_timeout = positive_or_zero(go_seconds(n)),
            Err(e) => {
                return Err(Error::Go(format!("invalid connection timeout '{t}': {e}")));
            }
        }
    }
    let mut keep_alive = Duration::from_secs(30);
    if let Some(t) = get("keepalive") {
        match parse_uint(t, false, 64)? {
            Ok(n) => keep_alive = positive_or_zero(go_seconds(n)),
            Err(e) => return Err(Error::Go(format!("invalid keepAlive value '{t}': {e}"))),
        }
    }
    let workstation = match get("workstation id") {
        Some(w) => w.to_string(),
        None => hostname(),
    };
    let app_name = get("app name").unwrap_or("go-mssqldb").to_string();
    let mut read_only_intent = false;
    if get("applicationintent") == Some("ReadOnly") {
        if database.is_empty() {
            return Err(Error::Go(
                "database must be specified when ApplicationIntent is ReadOnly".into(),
            ));
        }
        read_only_intent = true;
    }
    let failover_partner = get("failoverpartner").unwrap_or("").to_string();
    let mut failover_port = 0u16;
    if let Some(p) = get("failoverport") {
        match parse_uint(p, true, 16)? {
            Ok(n) => failover_port = n as u16,
            Err(e) => return Err(Error::Go(format!("invalid failover port '{p}': {e}"))),
        }
    }
    if let Some(d) = get("disableretry")
        && let Err(e) = parse_bool_param(d)?
    {
        return Err(Error::Go(format!("invalid disableRetry '{d}': {e}")));
    }
    // ProtocolParsers (tcp, then the hidden admin), tcpParser.ParseServer.
    let protocol = match get("protocol") {
        None | Some("tcp") => Protocol::Tcp,
        Some("admin") => Protocol::Admin,
        Some(other) => {
            return Err(Error::Go(format!(
                "No protocol handler is available for protocol: '{other}'"
            )));
        }
    };
    let server = get("server").unwrap_or("");
    let (mut host, instance) = match server.split_once('\\') {
        Some((h, i)) => (h.to_string(), i.to_string()),
        None => (server.to_string(), String::new()),
    };
    if host == "." || to_upper(&host) == "(LOCAL)" || host.is_empty() {
        host = "localhost".to_string();
    }
    if protocol == Protocol::Admin && instance.is_empty() {
        port = 1434;
    }
    let mut dial_timeout = Duration::from_secs(15);
    if let Some(t) = get("dial timeout") {
        match parse_uint(t, false, 64)? {
            // DialTimeout < 0 (a wrapped product): no dial deadline at all.
            Ok(n) => {
                let ns = go_seconds(n);
                dial_timeout = if ns < 0 {
                    NO_DEADLINE
                } else {
                    Duration::from_nanos(ns as u64)
                };
            }
            Err(e) => return Err(Error::Go(format!("invalid dial timeout '{t}': {e}"))),
        }
    }
    let host_in_certificate_provided = get("hostnameincertificate").is_some();
    let host_in_certificate = get("hostnameincertificate").unwrap_or(&host).to_string();
    let (encryption, tls) = parse_tls(&params, &host_in_certificate)?;
    let mut column_encryption = false;
    if let Some(c) = get("columnencryption") {
        column_encryption = match parse_bool_param(c)? {
            Ok(b) => b,
            Err(_) if equal_fold(c, "Enabled") => true,
            Err(_) if equal_fold(c, "Disabled") => false,
            Err(e) => {
                // Go prints the zero bool, not the text.
                return Err(Error::Go(format!("invalid columnencryption 'false' : {e}")));
            }
        };
    }
    let mut multi_subnet_failover = true;
    if let Some(m) = get("multisubnetfailover") {
        multi_subnet_failover = match parse_bool_param(m)? {
            Ok(b) => b,
            Err(_) if equal_fold(m, "Enabled") => true,
            Err(_) if equal_fold(m, "Disabled") => false,
            Err(e) => {
                // Go prints the zero bool, not the text.
                return Err(Error::Go(format!(
                    "invalid multiSubnetFailover value 'false': {e}"
                )));
            }
        };
    }
    let no_trace_id = match get("notraceid") {
        Some(n) => parse_bool_param(n)?.unwrap_or(false),
        None => false,
    };
    if let Some(g) = get("guid conversion")
        && let Err(e) = parse_bool_param(g)?
    {
        return Err(Error::Go(format!("invalid guid conversion '{g}': {e}")));
    }
    let epa = match get("epa enabled") {
        Some(e) => Some(e.to_string()),
        None => std::env::var("MSSQL_USE_EPA").ok(),
    };
    let mut epa_enabled = false;
    if let Some(e) = epa.filter(|e| !e.is_empty()) {
        match parse_bool_param(&e)? {
            Ok(b) => epa_enabled = b,
            Err(err) => {
                return Err(Error::Go(format!("invalid epa enabled value '{e}': {err}")));
            }
        }
    }
    Ok(Config {
        host,
        instance,
        port,
        database,
        user,
        password,
        change_password,
        encryption,
        tls,
        host_in_certificate_provided,
        app_name,
        workstation,
        packet_size,
        read_only_intent,
        conn_timeout,
        dial_timeout,
        keep_alive,
        no_trace_id,
        multi_subnet_failover,
        protocol,
        failover_partner,
        failover_port,
        column_encryption,
        epa_enabled,
        params,
    })
}

/// `time.Duration(n) * time.Second` in nanoseconds, wrapping on overflow as Go's int64
/// arithmetic does.
fn go_seconds(n: u64) -> i64 {
    (n as i64).wrapping_mul(1_000_000_000)
}

/// A non-positive duration as zero (no timeout).
fn positive_or_zero(ns: i64) -> Duration {
    if ns > 0 {
        Duration::from_nanos(ns as u64)
    } else {
        Duration::ZERO
    }
}

/// A dial without deadline (Go's `DialTimeout < 0`): longer than any run.
pub(crate) const NO_DEADLINE: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

/// go-mssqldb `parseTLS` + `SetupTLS`.
fn parse_tls(
    params: &BTreeMap<String, String>,
    host: &str,
) -> Result<(Encryption, Option<TlsSetup>)> {
    let get = |k: &str| params.get(k).map(String::as_str);
    let mut trust = false;
    let mut strict = false;
    let encryption = match get("encrypt") {
        Some(e) => match to_lower(e).as_str() {
            "mandatory" | "yes" | "1" | "t" | "true" => Encryption::Required,
            "disable" => Encryption::Disabled,
            "strict" => {
                strict = true;
                Encryption::Strict
            }
            "optional" | "no" | "0" | "f" | "false" => Encryption::Off,
            other => return Err(Error::Go(format!("invalid encrypt '{other}'"))),
        },
        None => {
            trust = true;
            Encryption::Off
        }
    };
    if let Some(t) = get("trustservercertificate") {
        match parse_bool_param(t)? {
            Ok(b) => trust = b,
            Err(e) => {
                return Err(Error::Go(format!(
                    "invalid trust server certificate '{t}': {e}"
                )));
            }
        }
    }
    let certificate = get("certificate").unwrap_or("");
    let server_certificate = get("servercertificate").unwrap_or("");
    let host_in_certificate = get("hostnameincertificate").unwrap_or("");
    if !server_certificate.is_empty() {
        if !certificate.is_empty() {
            return Err(Error::Go(
                "cannot specify both 'certificate' and 'serverCertificate' parameters".into(),
            ));
        }
        if !host_in_certificate.is_empty() {
            return Err(Error::Go(
                "cannot specify both 'serverCertificate' and 'hostnameincertificate' parameters"
                    .into(),
            ));
        }
    }
    if encryption == Encryption::Disabled {
        return Ok((encryption, None));
    }
    if strict {
        trust = false;
    }
    let setup_err = |m: String| Error::Go(format!("failed to setup TLS: {m}"));
    let mut t = TlsSetup {
        server_name: host.to_string(),
        insecure_skip_verify: trust,
        min_version: match get("tlsmin").unwrap_or("") {
            "1.0" => 0x0301,
            "1.1" => 0x0302,
            "1.2" => 0x0303,
            "1.3" => 0x0304,
            _ => 0,
        },
        ..TlsSetup::default()
    };
    if !server_certificate.is_empty() {
        let pem = read_certificate(server_certificate).map_err(|e| match e {
            Error::Go(m) => setup_err(format!(
                "cannot read server certificate {}: {m}",
                azidentity::gostr::quote(server_certificate)
            )),
            u => u,
        })?;
        // pem.Decode: the first block, whatever its type.
        let (block, _) = gohttp::pem::decode(&pem);
        let Some(block) = block else {
            return Err(setup_err("failed to decode PEM certificate".into()));
        };
        t.insecure_skip_verify = true;
        t.server_certificate = Some(block.bytes);
        return Ok((encryption, Some(t)));
    }
    if certificate.is_empty() {
        return Ok((encryption, Some(t)));
    }
    let pem = read_certificate(certificate).map_err(|e| match e {
        Error::Go(m) => setup_err(format!(
            "cannot read certificate {}: {m}",
            azidentity::gostr::quote(certificate)
        )),
        u => u,
    })?;
    if t.server_name.contains(':') && !trust {
        // setupTLSCommonName (an IPv6 host or a `hostnameincertificate` with ':'):
        // InsecureSkipVerify plus a VerifyConnection that checks the leaf's common name and
        // verifies it with the certificate file as intermediates (`connect.rs`).
        t.insecure_skip_verify = true;
        t.common_name_intermediates = Some(pem);
        return Ok((encryption, Some(t)));
    }
    t.root_cas = Some(pem);
    Ok((encryption, Some(t)))
}

/// go-mssqldb `readCertificate`: `.pem` files as they are, `.der` files PEM-encoded.
fn read_certificate(path: &str) -> Result<Vec<u8>> {
    let ext = match path.rfind(['.', '/']) {
        Some(i) if path.as_bytes().get(i) == Some(&b'.') => to_lower(&path[i..]),
        _ => String::new(),
    };
    // `os.ReadFile` with the running OS's `*PathError` texts (`gosys`).
    let read = |p: &str| {
        gosys::osfile::read_file(p).map_err(|e| match e {
            gosys::osfile::FileError::Go(t) | gosys::osfile::FileError::Unsupported(t) => {
                Error::Go(t)
            }
        })
    };
    match ext.as_str() {
        ".pem" => read(path),
        ".der" => {
            let der = read(path)?;
            // x509.ParseCertificate: gohttp's parser checks what Go's does; a malformed
            // file fails with its text (Go's asn1 detail may differ for broken DER).
            let cert = gohttp::x509::parse_certificate(&der).map_err(|e| match e {
                gohttp::Error::Go(t) => Error::Go(t),
                gohttp::Error::Unsupported(t) => Error::Go(t),
            })?;
            Ok(pem_encode_certificate(&cert.raw))
        }
        other => Err(Error::Go(format!(
            "certificate type {other} is not supported"
        ))),
    }
}

/// `pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})`.
fn pem_encode_certificate(der: &[u8]) -> Vec<u8> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = Vec::with_capacity(der.len().div_ceil(3) * 4);
    for c in der.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(c.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(c.get(2).copied().unwrap_or(0));
        for i in 0..4 {
            if i <= c.len() {
                b64.push(T[((n >> (18 - 6 * i)) & 63) as usize]);
            } else {
                b64.push(b'=');
            }
        }
    }
    let mut out = b"-----BEGIN CERTIFICATE-----\n".to_vec();
    for line in b64.chunks(64) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END CERTIFICATE-----\n");
    out
}

/// Go `os.Hostname()` (the LOGIN7 workstation name), "" when unknown.
fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim_end_matches('\n').to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(v: &[(&str, &str)]) -> BTreeMap<String, String> {
        v.iter()
            .map(|(k, x)| (k.to_string(), x.to_string()))
            .collect()
    }

    #[test]
    fn query_bytes_like_go() {
        assert_eq!(go_runes_text(b"a\xffb"), "a\u{fffd}b");
        assert_eq!(go_runes_text(b"\xe2\x82"), "\u{fffd}\u{fffd}");
        let q = lenient_query("app+name=%ff%fe&x=1&bad%zz=2&;=3");
        assert_eq!(
            q.get("app name"),
            Some(&vec!["\u{fffd}\u{fffd}".to_string()])
        );
        assert_eq!(q.get("x"), Some(&vec!["1".to_string()]));
        assert_eq!(q.len(), 2);
        // Go's int64 wrap of huge second counts; DialTimeout < 0 means no deadline.
        assert_eq!(go_seconds(18_446_744_073_709_551_615), -1_000_000_000);
        assert_eq!(positive_or_zero(go_seconds(9_223_372_037)), Duration::ZERO);
    }

    #[test]
    fn ado_and_odbc_strings_like_go() {
        // Expected maps printed by go-mssqldb v1.11.2 msdsn.Parse (Config.Parameters).
        assert_eq!(
            split_ado(r#"server=h;user id=u;password="a;b""c""#),
            m(&[("password", "a;b\"c"), ("server", "h"), ("user id", "u")])
        );
        assert_eq!(
            split_ado(r"Data Source=tcp:admin:host\inst,1444;Initial Catalog=db;UID=me"),
            m(&[
                ("database", "db"),
                ("port", "1444"),
                ("protocol", "admin"),
                ("server", r"host\inst"),
                ("user id", "me")
            ])
        );
        assert_eq!(
            split_ado("sqlserver:?database=x"),
            m(&[("sqlserver:?database", "x")])
        );
        assert_eq!(split_ado("Server=h,;x"), m(&[("server", "h,"), ("x", "")]));
        assert_eq!(
            split_odbc("server={x;}}y};uid=me ; pwd=p").ok(),
            Some(m(&[("pwd", "p"), ("server", "x;}y"), ("uid", "me")]))
        );
        assert_eq!(
            split_odbc("  Key A  =  v v  ;b").ok(),
            Some(m(&[("b", ""), ("key a", "v v")]))
        );
        for (dsn, err) in [
            (
                "=x",
                "unexpected character = at index 0. Expected start of key or semi-colon or whitespace",
            ),
            ("a={b", "unexpected end of braced value at index 4"),
            (
                "a={b}c",
                "unexpected character c at index 5. Expected semi-colon or whitespace",
            ),
        ] {
            assert_eq!(split_odbc(dsn).err(), Some(Error::Go(err.into())), "{dsn}");
        }
        let c = parse(r"Data Source=tcp:admin:host\inst,1444;Initial Catalog=db;UID=me")
            .expect("ADO string");
        assert_eq!(
            (c.host.as_str(), c.instance.as_str(), c.port, c.protocol),
            ("host", "inst", 1444, Protocol::Admin)
        );
        let c = parse("server=.;port=1").expect("ADO string");
        assert_eq!((c.host.as_str(), c.port), ("localhost", 1));
    }

    fn go_err(dsn: &str) -> String {
        match parse(dsn) {
            Err(Error::Go(m)) => m,
            other => panic!("{dsn}: {other:?}"),
        }
    }

    #[test]
    fn tbls_dsn() {
        let c = parse("sqlserver://SA:pw@localhost:11433/testdb?database=testdb").unwrap();
        assert_eq!(c.host, "localhost");
        assert_eq!(c.instance, "testdb");
        assert_eq!(c.port, 11433);
        assert_eq!(c.database, "testdb");
        assert_eq!(c.user, "SA");
        assert_eq!(c.password, "pw");
        assert_eq!(c.encryption, Encryption::Off);
        assert!(c.tls.as_ref().unwrap().insecure_skip_verify);
        assert_eq!(c.app_name, "go-mssqldb");
    }

    #[test]
    fn encryption_modes() {
        let c = parse("sqlserver://h:1/?encrypt=DISABLE").unwrap();
        assert_eq!(c.encryption, Encryption::Disabled);
        let c = parse("sqlserver://h:1/?encrypt=true&TrustServerCertificate=yes").unwrap();
        assert_eq!(c.encryption, Encryption::Required);
        // Verifying setups (Go's crypto/tls from gohttp).
        let c = parse("sqlserver://h:1/?encrypt=true").unwrap();
        assert!(!c.tls.as_ref().unwrap().insecure_skip_verify);
        let c = parse("sqlserver://h:1/?TrustServerCertificate=false").unwrap();
        assert!(!c.tls.as_ref().unwrap().insecure_skip_verify);
        let c = parse("sqlserver://h:1/?encrypt=true&hostnameincertificate=x").unwrap();
        assert_eq!(c.tls.as_ref().unwrap().server_name, "x");
        assert!(c.host_in_certificate_provided);
        assert_eq!(
            parse("sqlserver://h:1/?encrypt=true&certificate=/x/ca.crt").unwrap_err(),
            Error::Go(
                "failed to setup TLS: cannot read certificate \"/x/ca.crt\": certificate type .crt is not supported"
                    .into()
            )
        );
        let c = parse("sqlserver://h:1/?encrypt=strict&trustservercertificate=true").unwrap();
        assert_eq!(c.encryption, Encryption::Strict);
        assert!(!c.tls.as_ref().unwrap().insecure_skip_verify);
        assert_eq!(
            go_err("sqlserver://h:1/?servercertificate=a.pem&certificate=b.pem"),
            "cannot specify both 'certificate' and 'serverCertificate' parameters"
        );
    }

    #[test]
    fn parse_uint_base0() {
        let ok = |s: &str| parse_uint(s, true, 16).unwrap().unwrap();
        let err = |s: &str| parse_uint(s, true, 16).unwrap().unwrap_err();
        assert_eq!(ok("0x10"), 16);
        assert_eq!(ok("010"), 8);
        assert_eq!(ok("0b11"), 3);
        assert_eq!(ok("0o17"), 15);
        assert_eq!(ok("1_000"), 1000);
        assert_eq!(ok("0"), 0);
        assert_eq!(
            err("0x"),
            "strconv.ParseUint: parsing \"0x\": invalid syntax"
        );
        assert_eq!(
            err("_1"),
            "strconv.ParseUint: parsing \"_1\": invalid syntax"
        );
        assert_eq!(
            err("70000"),
            "strconv.ParseUint: parsing \"70000\": value out of range"
        );
        assert_eq!(
            err("08"),
            "strconv.ParseUint: parsing \"08\": invalid syntax"
        );
    }

    #[test]
    fn errors() {
        assert_eq!(
            go_err("sqlserver://h:1/?encrypt=Bogus"),
            "invalid encrypt 'bogus'"
        );
        assert_eq!(
            go_err("sqlserver://h:1/?TrustServerCertificate=maybe"),
            "invalid trust server certificate 'maybe': strconv.ParseBool: parsing \"maybe\": invalid syntax"
        );
        assert_eq!(
            go_err("sqlserver://h:1/?database=a&database=b"),
            "key database provided more than once"
        );
        assert_eq!(
            go_err("sqlserver://u@h:1/?User+Id=x"),
            "key \"User Id\" provided more than once (connection string keys are case-insensitive; remove the duplicate)"
        );
        // D8 (ADR-026): keys differing only in case, walked in URL order.
        assert_eq!(
            go_err("sqlserver://h:1/?Database=a&database=b"),
            "key \"database\" provided more than once (connection string keys are case-insensitive; remove the duplicate)"
        );
        assert_eq!(
            go_err("sqlserver://h:99999/"),
            "invalid tcp port '99999': strconv.ParseUint: parsing \"99999\": value out of range"
        );
        assert_eq!(
            go_err("sqlserver://h:1/?dial+timeout=x"),
            "invalid dial timeout 'x': strconv.ParseUint: parsing \"x\": invalid syntax"
        );
        assert_eq!(
            go_err("sqlserver://h:1/?multisubnetfailover=x"),
            "invalid multiSubnetFailover value 'false': strconv.ParseBool: parsing \"x\": invalid syntax"
        );
    }

    #[test]
    fn host_forms() {
        let c = parse("sqlserver://h/").unwrap();
        assert_eq!((c.host.as_str(), c.instance.as_str(), c.port), ("h", "", 0));
        let c = parse("sqlserver://[::1]:5/").unwrap();
        assert_eq!((c.host.as_str(), c.port), ("::1", 5));
        let c = parse("sqlserver://:5").unwrap();
        assert_eq!(c.host, "localhost");
        let c = parse("sqlserver://h/inst").unwrap();
        assert_eq!((c.instance.as_str(), c.port), ("inst", 0));
        let c = parse("sqlserver://h/?protocol=admin").unwrap();
        assert_eq!(c.port, 1434);
        assert_eq!(
            go_err("sqlserver://h/?protocol=np"),
            "No protocol handler is available for protocol: 'np'"
        );
        assert_eq!(
            go_err("sqlserver://h/?log=x"),
            "invalid log parameter 'x': strconv.ParseUint: parsing \"x\": invalid syntax"
        );
    }
}

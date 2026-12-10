//! go-mssqldb v1.11.2 `msdsn.Parse` for the URL DSNs tbls' dburl generates
//! (`sqlserver://user:pass@host:port/instance?database=db&...`): the connection settings
//! this crate's client uses, and the exact Go error texts of invalid parameters.
//!
//! Parameters that change what goes over the wire in a way this client does not reproduce
//! (certificates, other protocols, failover partners, Always Encrypted, integrated or Azure
//! AD authentication, logging, ...) are `Unsupported`, at the point where Go would read
//! them, so an earlier Go error still wins.

use std::collections::BTreeMap;
use std::time::Duration;

use datasource_rs::neturl;
use schema_rs::{Error, Result};

/// go-mssqldb `msdsn.Encryption` (the values this client supports).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    /// `EncryptionOff`: the default; TLS for the login packet only (when the server can).
    Off,
    /// `EncryptionRequired` (`encrypt=true`): TLS for the whole session.
    Required,
    /// `EncryptionDisabled` (`encrypt=disable`): no TLS at all.
    Disabled,
}

/// The `msdsn.Config` fields this client uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub host: String,
    pub instance: String,
    /// 0 = not given (1433).
    pub port: u16,
    pub database: String,
    pub user: String,
    pub password: String,
    pub encryption: Encryption,
    /// `TrustServerCertificate` (`InsecureSkipVerify`); false: Go's chain and host name
    /// verification (`crate::tls::go_config`).
    pub trust_server_certificate: bool,
    /// `certificate`: the PEM read by `readCertificate` (`RootCAs`), when given.
    pub certificate_pem: Option<Vec<u8>>,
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
    /// `tlsmin=1.3`: TLS 1.3 only.
    pub tls13_only: bool,
    /// `multiSubnetFailover` (default true): dial every address of the host at once.
    pub multi_subnet_failover: bool,
}

/// Go `strconv.Quote`, as `datasource_rs` reproduces it.
pub(crate) fn quote(s: &str) -> Result<String> {
    datasource_rs::goquote::go_quote(s).map_err(|e| Error::Unsupported(e.to_string()))
}

/// Go `strconv.ParseUint(s, 10, bits)`, with its error text.
fn parse_uint10(s: &str, bits: u32) -> Result<std::result::Result<u64, String>> {
    let syntax = || -> Result<std::result::Result<u64, String>> {
        Ok(Err(format!(
            "strconv.ParseUint: parsing {}: invalid syntax",
            quote(s)?
        )))
    };
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return syntax();
    }
    let max: u64 = if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let mut n: u64 = 0;
    let mut overflow = false;
    for b in s.bytes() {
        let d = u64::from(b - b'0');
        match n.checked_mul(10).and_then(|x| x.checked_add(d)) {
            Some(v) => n = v,
            None => {
                overflow = true;
                break;
            }
        }
    }
    if overflow || n > max {
        return Ok(Err(format!(
            "strconv.ParseUint: parsing {}: value out of range",
            quote(s)?
        )));
    }
    Ok(Ok(n))
}

/// go-mssqldb `parseBoolParam` (`yes`/`no`, then `strconv.ParseBool`), with its error text.
fn parse_bool_param(s: &str) -> Result<std::result::Result<bool, String>> {
    if s.eq_ignore_ascii_case("yes") {
        return Ok(Ok(true));
    }
    if s.eq_ignore_ascii_case("no") {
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
        Err(datasource_rs::Error::Go(_)) => {
            return Err(Error::Go(
                "unable to parse connection string: invalid URL format".into(),
            ));
        }
        Err(e) => return Err(Error::Unsupported(e.to_string())),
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
        let rest = u
            .path
            .strip_prefix('/')
            .ok_or_else(|| Error::Unsupported("URL path without a leading slash".into()))?;
        res.insert("server".to_string(), format!("{host}\\{rest}"));
    } else {
        res.insert("server".to_string(), host);
    }
    if !port.is_empty() {
        res.insert("port".to_string(), port);
    }
    // `u.Query()` drops malformed pairs; Go walks the map in random order and stops at the
    // first duplicate, so the error is reproduced only when exactly one key can fail.
    let query = u.query().map_err(|e| Error::Unsupported(e.to_string()))?;
    let mut lowered: BTreeMap<String, Vec<&String>> = BTreeMap::new();
    for k in query.keys() {
        lowered.entry(k.to_lowercase()).or_default().push(k);
    }
    if lowered.values().any(|ks| ks.len() > 1) {
        return Err(Error::Unsupported(
            "connection string keys that differ only in case (Go reports one at random)".into(),
        ));
    }
    let mut failing = Vec::new();
    for (k, v) in &query {
        if v.len() > 1 {
            failing.push(format!("key {k} provided more than once"));
        } else if res.contains_key(&k.to_lowercase()) {
            failing.push(format!(
                "key {} provided more than once (connection string keys are case-insensitive; remove the duplicate)",
                quote(k)?
            ));
        }
    }
    match failing.len() {
        0 => {}
        1 => return Err(Error::Go(failing.remove(0))),
        _ => {
            return Err(Error::Unsupported(
                "several duplicate keys (Go reports one at random)".into(),
            ));
        }
    }
    for (k, v) in query {
        if let Some(v) = v.into_iter().next() {
            res.insert(k.to_lowercase(), v);
        }
    }
    Ok(res)
}

fn unsupported_param(name: &str) -> Error {
    Error::Unsupported(format!("go-mssqldb connection parameter {name:?}"))
}

/// go-mssqldb `msdsn.Parse` of a `sqlserver://` URL.
pub fn parse(dsn: &str) -> Result<Config> {
    if !dsn.starts_with("sqlserver://") {
        return Err(Error::Unsupported(
            "go-mssqldb ADO / ODBC connection strings".into(),
        ));
    }
    let params = split_url(dsn)?;
    let get = |k: &str| params.get(k).map(String::as_str);

    if get("log").is_some_and(|l| l != "0") {
        return Err(unsupported_param("log"));
    }
    if get("timezone").is_some() {
        return Err(unsupported_param("timezone"));
    }
    let database = get("database").unwrap_or("").to_string();
    let user = get("user id").unwrap_or("").to_string();
    let password = get("password").unwrap_or("").to_string();
    if get("change password").is_some_and(|s| !s.is_empty()) {
        return Err(unsupported_param("change password"));
    }
    let mut port = 0u16;
    if let Some(p) = get("port") {
        match parse_uint10(p, 16)? {
            Ok(n) => port = u16::try_from(n).map_err(|_| unsupported_param("port"))?,
            Err(e) => return Err(Error::Go(format!("invalid tcp port '{p}': {e}"))),
        }
    }
    let mut packet_size = 0u16;
    if let Some(p) = get("packet size") {
        // ParseUint(base 0): only plain decimal is reproduced.
        if p.is_empty() || p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(unsupported_param("packet size"));
        }
        match parse_uint10(p, 16)? {
            Ok(n) => {
                let n = u16::try_from(n).map_err(|_| unsupported_param("packet size"))?;
                packet_size = n.clamp(512, 32767);
            }
            Err(_) => return Err(unsupported_param("packet size")),
        }
    }
    let mut conn_timeout = Duration::ZERO;
    if let Some(t) = get("connection timeout") {
        match parse_uint10(t, 64)? {
            Ok(n) => conn_timeout = Duration::from_secs(n),
            Err(e) => {
                return Err(Error::Go(format!("invalid connection timeout '{t}': {e}")));
            }
        }
    }
    let mut keep_alive = Duration::from_secs(30);
    if let Some(t) = get("keepalive") {
        match parse_uint10(t, 64)? {
            Ok(n) => keep_alive = Duration::from_secs(n),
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
    for p in ["failoverpartner", "failoverport", "failoverpartnerspn"] {
        if get(p).is_some() {
            return Err(unsupported_param(p));
        }
    }
    if let Some(d) = get("disableretry")
        && let Err(e) = parse_bool_param(d)?
    {
        return Err(Error::Go(format!("invalid disableRetry '{d}': {e}")));
    }
    // `protocol=tcp` selects the default (and only) dialer.
    if get("protocol").is_some_and(|p| p != "tcp") {
        return Err(unsupported_param("protocol"));
    }
    // tcpParser.ParseServer
    let server = get("server").unwrap_or("");
    let (mut host, instance) = match server.split_once('\\') {
        Some((h, i)) => (h.to_string(), i.to_string()),
        None => (server.to_string(), String::new()),
    };
    if host == "." || host.to_uppercase() == "(LOCAL)" || host.is_empty() {
        host = "localhost".to_string();
    }
    let mut dial_timeout = Duration::from_secs(15);
    if let Some(t) = get("dial timeout") {
        match parse_uint10(t, 64)? {
            Ok(n) => dial_timeout = Duration::from_secs(n),
            Err(e) => return Err(Error::Go(format!("invalid dial timeout '{t}': {e}"))),
        }
    }
    if get("hostnameincertificate").is_some() {
        return Err(unsupported_param("hostnameincertificate"));
    }
    // parseTLS
    let mut trust = false;
    let encryption = match get("encrypt") {
        Some(e) => match e.to_lowercase().as_str() {
            "mandatory" | "yes" | "1" | "t" | "true" => Encryption::Required,
            "disable" => Encryption::Disabled,
            "strict" => return Err(unsupported_param("encrypt=strict")),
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
    // TLSVersionFromString: 1.0 / 1.1 / 1.2 lower Go's TLS 1.2 minimum (a server this
    // client cannot reach without them gives an Unsupported handshake error); anything
    // else is the default.
    let tls13_only = get("tlsmin") == Some("1.3");
    if get("servercertificate").is_some() {
        return Err(unsupported_param("servercertificate"));
    }
    // SetupTLS (only when encryption is not disabled): the certificate file is read even
    // when TrustServerCertificate skips verification.
    let mut certificate_pem = None;
    if encryption != Encryption::Disabled
        && let Some(path) = get("certificate").filter(|p| !p.is_empty())
    {
        certificate_pem = Some(read_certificate(path).map_err(|e| match e {
            Error::Go(m) => Error::Go(format!(
                "failed to setup TLS: cannot read certificate {}: {m}",
                quote(path).unwrap_or_default()
            )),
            u => u,
        })?);
    }
    if encryption != Encryption::Disabled && !trust && host.contains(':') {
        // setupTLSCommonName (a ServerName with ':').
        return Err(Error::Unsupported(
            "TLS verification against an IPv6 host name (setupTLSCommonName)".into(),
        ));
    }
    if get("columnencryption").is_some() {
        return Err(unsupported_param("columnencryption"));
    }
    let mut multi_subnet_failover = true;
    if let Some(m) = get("multisubnetfailover") {
        multi_subnet_failover = match parse_bool_param(m)? {
            Ok(b) => b,
            Err(_) if m.eq_ignore_ascii_case("enabled") => true,
            Err(_) if m.eq_ignore_ascii_case("disabled") => false,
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
    if let Some(e) = epa.filter(|e| !e.is_empty()) {
        match parse_bool_param(&e)? {
            Ok(_) => {}
            Err(err) => {
                return Err(Error::Go(format!("invalid epa enabled value '{e}': {err}")));
            }
        }
    }
    // Not part of msdsn.Parse, but decided at connect time.
    if get("authenticator").is_some() {
        return Err(unsupported_param("authenticator"));
    }
    if user.contains('\\') {
        return Err(Error::Unsupported(
            "integrated (NTLM) authentication for a DOMAIN\\user login".into(),
        ));
    }
    if !instance.is_empty() && port == 0 {
        return Err(Error::Unsupported(
            "instance name without a port (SQL Server Browser lookup)".into(),
        ));
    }
    Ok(Config {
        host,
        instance,
        port,
        database,
        user,
        password,
        encryption,
        trust_server_certificate: trust,
        certificate_pem,
        app_name,
        workstation,
        packet_size,
        read_only_intent,
        conn_timeout,
        dial_timeout,
        keep_alive,
        no_trace_id,
        tls13_only,
        multi_subnet_failover,
    })
}

/// go-mssqldb `readCertificate`: `.pem` files as they are, `.der` files PEM-encoded.
fn read_certificate(path: &str) -> Result<Vec<u8>> {
    let ext = match path.rfind(['.', '/']) {
        Some(i) if path.as_bytes().get(i) == Some(&b'.') => path[i..].to_lowercase(),
        _ => String::new(),
    };
    let read = |p: &str| {
        std::fs::read(p).map_err(|e| match e.raw_os_error() {
            Some(21) => Error::Go(format!("read {p}: is a directory")),
            Some(n) => Error::Go(format!("open {p}: {}", gonet::errno::errno_text(n))),
            None => Error::Unsupported(format!("open {p}: {e}")),
        })
    };
    match ext.as_str() {
        ".pem" => read(path),
        ".der" => {
            let der = read(path)?;
            // x509.ParseCertificate's asn1 texts are not reproduced.
            gohttp::x509::parse_certificate(&der)
                .map_err(|e| Error::Unsupported(format!("certificate {path}: x509 parse: {e}")))?;
            Ok(pem_encode_certificate(&der))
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
        assert!(c.trust_server_certificate);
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
        assert!(!c.trust_server_certificate);
        let c = parse("sqlserver://h:1/?TrustServerCertificate=false").unwrap();
        assert!(!c.trust_server_certificate);
        assert!(
            parse("sqlserver://[::1]:1/?encrypt=true")
                .unwrap_err()
                .is_unsupported()
        );
        assert_eq!(
            parse("sqlserver://h:1/?encrypt=true&certificate=/x/ca.crt").unwrap_err(),
            Error::Go(
                "failed to setup TLS: cannot read certificate \"/x/ca.crt\": certificate type .crt is not supported"
                    .into()
            )
        );
        assert!(
            parse("sqlserver://h:1/?encrypt=strict")
                .unwrap_err()
                .is_unsupported()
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
        assert!(
            parse("sqlserver://h:1/?Database=a&database=b")
                .unwrap_err()
                .is_unsupported()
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
        assert!(parse("sqlserver://h/inst").unwrap_err().is_unsupported());
        assert!(
            parse("sqlserver://dom%5Cu:p@h:1/")
                .unwrap_err()
                .is_unsupported()
        );
    }
}

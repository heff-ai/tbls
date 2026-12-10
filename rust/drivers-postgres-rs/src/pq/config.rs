//! lib/pq `connector.go`: `NewConfig` (defaults, environment, DSN, service file) and
//! `convertURL`, with Go's error texts. What tbls never needs and this port does not
//! reproduce (multiple hosts, `hostaddr`, service files, TLS settings, Kerberos, protocol
//! 3.2, `target_session_attrs`, `binary_parameters`) is answered `Unsupported`.

use std::collections::BTreeMap;

use datasource_rs::neturl;
use schema_rs::Result;

use crate::pq::strconv::{parse_bool, parse_int64, parse_uint};
use crate::pq::{go, quote, unsupported};

const SSL_MODES: &[&str] = &[
    "disable",
    "allow",
    "prefer",
    "require",
    "verify-full",
    "verify-ca",
];
const SSL_NEGOTIATIONS: &[&str] = &["postgres", "direct"];
const TARGET_SESSION_ATTRS: &[&str] = &[
    "any",
    "read-write",
    "read-only",
    "primary",
    "standby",
    "prefer-standby",
];
const LOAD_BALANCE_HOSTS: &[&str] = &["disable", "random"];
const PROTOCOL_VERSIONS: &[&str] = &["3.0", "3.2", "latest"];
const SSL_PROTOCOL_VERSIONS: &[&str] = &["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Str,
    Addr,
    Port,
    Bool,
    Timeout,
}

/// One field of lib/pq's `Config`, in struct order (errors are reported in that order).
struct Field {
    pg: &'static str,
    env: &'static str,
    kind: Kind,
    values: Option<&'static [&'static str]>,
}

const fn f(pg: &'static str, env: &'static str, kind: Kind) -> Field {
    Field {
        pg,
        env,
        kind,
        values: None,
    }
}

const fn v(pg: &'static str, env: &'static str, values: &'static [&'static str]) -> Field {
    Field {
        pg,
        env,
        kind: Kind::Str,
        values: Some(values),
    }
}

const FIELDS: &[Field] = &[
    f("host", "PGHOST", Kind::Str),
    f("hostaddr", "PGHOSTADDR", Kind::Addr),
    f("port", "PGPORT", Kind::Port),
    f("dbname", "PGDATABASE", Kind::Str),
    f("user", "PGUSER", Kind::Str),
    f("password", "PGPASSWORD", Kind::Str),
    f("passfile", "PGPASSFILE", Kind::Str),
    f("options", "PGOPTIONS", Kind::Str),
    f("application_name", "PGAPPNAME", Kind::Str),
    f("fallback_application_name", "-", Kind::Str),
    v("sslmode", "PGSSLMODE", SSL_MODES),
    v("sslnegotiation", "PGSSLNEGOTIATION", SSL_NEGOTIATIONS),
    f("sslcert", "PGSSLCERT", Kind::Str),
    f("sslkey", "PGSSLKEY", Kind::Str),
    f("sslrootcert", "PGSSLROOTCERT", Kind::Str),
    f("sslsni", "PGSSLSNI", Kind::Bool),
    v(
        "ssl_min_protocol_version",
        "SSLPGMINPROTOCOLVERSION",
        SSL_PROTOCOL_VERSIONS,
    ),
    v(
        "ssl_max_protocol_version",
        "SSLPGMAXPROTOCOLVERSION",
        SSL_PROTOCOL_VERSIONS,
    ),
    f("sslinline", "-", Kind::Bool),
    f("krbsrvname", "PGKRBSRVNAME", Kind::Str),
    f("krbspn", "-", Kind::Str),
    f("connect_timeout", "PGCONNECT_TIMEOUT", Kind::Timeout),
    f("binary_parameters", "-", Kind::Bool),
    f("disable_prepared_binary_result", "-", Kind::Bool),
    f("client_encoding", "PGCLIENTENCODING", Kind::Str),
    f("datestyle", "PGDATESTYLE", Kind::Str),
    f("tz", "PGTZ", Kind::Str),
    f("geqo", "PGGEQO", Kind::Str),
    v(
        "target_session_attrs",
        "PGTARGETSESSIONATTRS",
        TARGET_SESSION_ATTRS,
    ),
    v(
        "load_balance_hosts",
        "PGLOADBALANCEHOSTS",
        LOAD_BALANCE_HOSTS,
    ),
    v(
        "min_protocol_version",
        "PGMINPROTOCOLVERSION",
        PROTOCOL_VERSIONS,
    ),
    v(
        "max_protocol_version",
        "PGMAXPROTOCOLVERSION",
        PROTOCOL_VERSIONS,
    ),
    f("service", "PGSERVICE", Kind::Str),
    f("-", "PGSERVICEFILE", Kind::Str),
];

/// lib/pq `Config` (the fields this port uses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub user: String,
    pub password: String,
    pub passfile: String,
    pub options: String,
    pub application_name: String,
    pub ssl_mode: String,
    pub ssl_negotiation: String,
    pub ssl_cert: String,
    pub ssl_key: String,
    pub ssl_root_cert: String,
    pub ssl_inline: bool,
    /// `sslsni` (default true).
    pub ssl_sni: bool,
    /// `connect_timeout` in seconds (Go keeps a `time.Duration`; zero or negative: none).
    pub connect_timeout_secs: i64,
    pub binary_parameters: bool,
    pub client_encoding: String,
    pub datestyle: String,
    pub target_session_attrs: String,
    pub min_protocol_version: String,
    pub max_protocol_version: String,
    /// Unrecognized DSN keys: sent as run-time parameters in the startup message.
    pub runtime: BTreeMap<String, String>,
    /// Names given (Go `set`).
    set: Vec<String>,
    // Values only validated or only needed to decide `Unsupported`.
    hostaddr: bool,
    multi: bool,
    service: String,
    fallback_application_name: String,
    other: BTreeMap<&'static str, String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            host: "localhost".into(),
            port: 5432,
            database: String::new(),
            user: String::new(),
            password: String::new(),
            passfile: String::new(),
            options: String::new(),
            application_name: String::new(),
            ssl_mode: String::new(),
            ssl_negotiation: String::new(),
            ssl_cert: String::new(),
            ssl_key: String::new(),
            ssl_root_cert: String::new(),
            ssl_inline: false,
            ssl_sni: true,
            connect_timeout_secs: 0,
            binary_parameters: false,
            client_encoding: String::new(),
            datestyle: String::new(),
            target_session_attrs: String::new(),
            min_protocol_version: "3.0".into(),
            max_protocol_version: "3.0".into(),
            runtime: BTreeMap::new(),
            set: Vec::new(),
            hostaddr: false,
            multi: false,
            service: String::new(),
            fallback_application_name: String::new(),
            other: BTreeMap::new(),
        }
    }
}

/// What `NewConfig` needs from the process (Go reads `os.Environ()` and `$USER`).
#[derive(Debug, Clone, Default)]
pub struct Env {
    /// `os.Environ()` in order.
    pub vars: Vec<(String, String)>,
}

impl Env {
    /// The current process environment. A variable lib/pq reads whose name or value is
    /// not UTF-8 makes the configuration `Unsupported`.
    pub fn current() -> Result<Self> {
        let mut vars = Vec::new();
        for (k, v) in std::env::vars_os() {
            let Some(k) = k.to_str() else { continue };
            let relevant = k.starts_with("PG") || k.starts_with("SSLPG") || k == "USER";
            match v.into_string() {
                Ok(v) => vars.push((k.to_string(), v)),
                Err(_) if relevant => {
                    return Err(unsupported(format!(
                        "environment variable ${k} is not UTF-8"
                    )));
                }
                Err(_) => {}
            }
        }
        Ok(Env { vars })
    }

    fn get(&self, k: &str) -> &str {
        self.vars
            .iter()
            .rev()
            .find(|(kk, _)| kk == k)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    }
}

impl Config {
    /// `ssl_min_protocol_version` / `ssl_max_protocol_version` as `tls.Config` versions
    /// (`SSLProtocolVersion.tlsconf`; 0 when unset).
    pub fn ssl_protocol_versions(&self) -> (u16, u16) {
        let v = |k: &str| match self.other.get(k).map(String::as_str) {
            Some("TLSv1.0") => 0x0301,
            Some("TLSv1.1") => 0x0302,
            Some("TLSv1.2") => 0x0303,
            Some("TLSv1.3") => 0x0304,
            _ => 0,
        };
        (v("ssl_min_protocol_version"), v("ssl_max_protocol_version"))
    }

    fn isset(&self, name: &str) -> bool {
        self.set.iter().any(|s| s == name)
    }

    /// lib/pq `Config.network()`: ("tcp" | "unix", address).
    pub fn network(&self) -> (&'static str, String) {
        if self.host.starts_with('/') || self.host.starts_with('@') {
            let sock =
                datasource_rs::gopath::join(&[&self.host, &format!(".s.PGSQL.{}", self.port)]);
            return ("unix", sock);
        }
        ("tcp", join_host_port(&self.host, &self.port.to_string()))
    }

    /// Whether the host is a UNIX socket in the abstract name space (`@...`).
    pub fn abstract_socket(&self) -> bool {
        self.host.starts_with('@')
    }
}

/// Go `net.JoinHostPort`.
pub fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// lib/pq `NewConfig(dsn)` with the given environment.
pub fn new_config(dsn: &str, env: &Env) -> Result<Config> {
    let mut cfg = Config::default();
    from_env(&mut cfg, env)?;
    from_dsn(&mut cfg, dsn)?;
    if !cfg.service.is_empty() {
        return Err(unsupported("lib/pq service files are not ported"));
    }
    if cfg.hostaddr {
        return Err(unsupported("lib/pq hostaddr is not ported"));
    }
    if cfg.multi {
        return Err(unsupported("lib/pq multiple hosts are not ported"));
    }
    if cfg.isset("fallback_application_name") && !cfg.isset("application_name") {
        cfg.application_name = cfg.fallback_application_name.clone();
    }
    if cfg.isset("client_encoding") && !is_utf8(&cfg.client_encoding) {
        return Err(go(format!(
            "pq: unsupported client_encoding {}: must be absent or \"UTF8\"",
            quote(&cfg.client_encoding)?
        )));
    }
    if cfg.isset("datestyle") && cfg.datestyle != "ISO, MDY" {
        return Err(go(format!(
            "pq: unsupported datestyle {}: must be absent or \"ISO, MDY\"",
            quote(&cfg.datestyle)?
        )));
    }
    cfg.client_encoding = "UTF8".into();
    cfg.datestyle = "ISO, MDY".into();
    if !cfg.isset("user") {
        // pqutil.User: $USER, else os/user.Current().Username.
        let u = env.get("USER");
        cfg.user = if u.is_empty() {
            current_user_name()?
        } else {
            u.to_string()
        };
    }
    if cfg.network().0 == "unix" || cfg.abstract_socket() {
        cfg.ssl_mode = "disable".into();
    }
    if cfg.min_protocol_version > cfg.max_protocol_version {
        return Err(go(format!(
            "pq: min_protocol_version {} cannot be greater than max_protocol_version {}",
            quote(&cfg.min_protocol_version)?,
            quote(&cfg.max_protocol_version)?
        )));
    }
    if cfg.ssl_negotiation == "direct" {
        if matches!(cfg.ssl_mode.as_str(), "disable" | "allow" | "prefer") {
            return Err(go(format!(
                "pq: weak sslmode {} may not be used with sslnegotiation=direct (use \"require\", \"verify-ca\", or \"verify-full\")",
                quote(&cfg.ssl_mode)?
            )));
        }
        return Err(unsupported("sslnegotiation=direct needs TLS (not ported)"));
    }
    if cfg.ssl_root_cert == "system" {
        if !cfg.isset("sslmode") {
            cfg.ssl_mode = "verify-full".into();
        }
        if cfg.ssl_mode != "verify-full" {
            return Err(go(format!(
                "pq: weak sslmode {} may not be used with sslrootcert=system (use \"verify-full\")",
                quote(&cfg.ssl_mode)?
            )));
        }
    }
    if cfg.max_protocol_version != "3.0" {
        return Err(unsupported("PostgreSQL protocol 3.2 is not ported"));
    }
    if !matches!(cfg.target_session_attrs.as_str(), "" | "any") {
        return Err(unsupported("target_session_attrs is not ported"));
    }
    if cfg.binary_parameters {
        return Err(unsupported("binary_parameters is not ported"));
    }
    if cfg.runtime.contains_key("") || cfg.runtime.keys().any(|k| k.contains('\0')) {
        return Err(unsupported("empty run-time parameter name"));
    }
    let _ = &cfg.other;
    Ok(cfg)
}

/// Go `user.Current().Username` for the process's uid, read from `/etc/passwd` (what the
/// pure-Go `os/user` does; the cgo build asks NSS, whose `files` source is the same file).
/// A uid not found there is `Unsupported` (NSS may know it from elsewhere).
fn current_user_name() -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata("/proc/self")
        .map_err(|e| unsupported(format!("uid of the process: {e}")))?
        .uid();
    let passwd = std::fs::read_to_string("/etc/passwd")
        .map_err(|e| unsupported(format!("/etc/passwd: {e}")))?;
    for line in passwd.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 3 && f[2].parse::<u32>().ok() == Some(uid) && !f[0].is_empty() {
            return Ok(f[0].to_string());
        }
    }
    Err(unsupported(format!("uid {uid} is not in /etc/passwd")))
}

/// lib/pq `isUTF8`.
fn is_utf8(name: &str) -> bool {
    let s: String = name
        .chars()
        .filter_map(|c| match c {
            'A'..='Z' => Some(c.to_ascii_lowercase()),
            'a'..='z' | '0'..='9' => Some(c),
            _ => None,
        })
        .collect();
    s == "utf8" || s == "unicode"
}

fn from_env(cfg: &mut Config, env: &Env) -> Result<()> {
    let mut e: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &env.vars {
        match k.as_str() {
            "PGREQUIRESSL" | "PGSSLCOMPRESSION" | "PGREALM" | "PGGSSENCMODE"
            | "PGGSSDELEGATION" | "PGGSSLIB" | "PGREQUIREAUTH" | "PGCHANNELBINDING"
            | "PGSSLCERTMODE" | "PGSSLCRL" | "PGSSLCRLDIR" | "PGREQUIREPEER" => {
                return Err(go(format!(
                    "pq: environment variable ${k} is not supported"
                )));
            }
            // tbls does not import github.com/lib/pq/auth/kerberos.
            "PGKRBSRVNAME" => {
                return Err(go(format!(
                    "pq: environment variable ${k} is not supported as Kerberos is not enabled"
                )));
            }
            _ => {}
        }
        e.insert(k.clone(), v.clone());
    }
    set_from_tag(cfg, e, false)
}

/// lib/pq `fromDSN`.
fn from_dsn(cfg: &mut Config, dsn: &str) -> Result<()> {
    let converted;
    let dsn = if dsn.starts_with("postgres://") || dsn.starts_with("postgresql://") {
        converted = convert_url(dsn)?;
        converted.as_str()
    } else {
        dsn
    };
    let opt = parse_kv(dsn)?;
    set_from_tag(cfg, opt, true)
}

/// The key=value parser of lib/pq `fromDSN` (after libpq's `conninfo_parse`).
pub fn parse_kv(dsn: &str) -> Result<BTreeMap<String, String>> {
    let s: Vec<char> = dsn.chars().collect();
    let mut i = 0usize;
    let mut opt = BTreeMap::new();
    let next = |i: &mut usize| -> Option<char> {
        let r = s.get(*i).copied();
        if r.is_some() {
            *i += 1;
        }
        r
    };
    // Go's `next` returns (0, false) at the end; `unicode.IsSpace(0)` is false.
    let skip_spaces = |i: &mut usize| -> (char, bool) {
        let mut r = next(i);
        while let Some(c) = r {
            if !go_is_space(c) {
                break;
            }
            r = next(i);
        }
        match r {
            Some(c) => (c, true),
            None => ('\0', false),
        }
    };
    loop {
        let mut key = String::new();
        let mut val = String::new();
        let (mut r, mut ok) = skip_spaces(&mut i);
        if !ok {
            break;
        }
        // Scan the key
        while !go_is_space(r) && r != '=' {
            key.push(r);
            match next(&mut i) {
                Some(c) => r = c,
                None => {
                    r = '\0';
                    break;
                }
            }
        }
        // Skip any whitespace if we're not at the = yet
        if r != '=' {
            (r, ok) = skip_spaces(&mut i);
        }
        if r != '=' || !ok {
            return Err(go(format!(
                "missing \"=\" after {} in connection info string",
                quote(&key)?
            )));
        }
        (r, ok) = skip_spaces(&mut i);
        if !ok {
            opt.insert(key, String::new());
            break;
        }
        if r != '\'' {
            while !go_is_space(r) {
                if r == '\\' {
                    match next(&mut i) {
                        Some(c) => r = c,
                        None => return Err(go("missing character after backslash")),
                    }
                }
                val.push(r);
                match next(&mut i) {
                    Some(c) => r = c,
                    None => break,
                }
            }
        } else {
            loop {
                let Some(c) = next(&mut i) else {
                    return Err(go(
                        "unterminated quoted string literal in connection string",
                    ));
                };
                match c {
                    '\'' => break,
                    '\\' => {
                        // Go: `r, _ = next()` then fallthrough: at the end r is 0.
                        val.push(next(&mut i).unwrap_or('\0'));
                    }
                    other => val.push(other),
                }
            }
        }
        opt.insert(key, val);
    }
    Ok(opt)
}

/// Go `unicode.IsSpace`.
fn go_is_space(c: char) -> bool {
    match c {
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{85}' | '\u{A0}' => true,
        c if (c as u32) < 0x80 => false,
        c => c.is_whitespace(),
    }
}

/// lib/pq `setFromTag` (tag "postgres" when `dsn`, else "env"; never a service file).
fn set_from_tag(cfg: &mut Config, mut o: BTreeMap<String, String>, dsn: bool) -> Result<()> {
    let prefix = |k: &str| -> Result<String> {
        Ok(if dsn {
            format!("pq: wrong value for {}: ", quote(k)?)
        } else {
            format!("pq: wrong value for ${k}: ")
        })
    };
    for field in FIELDS {
        let k = if dsn { field.pg } else { field.env };
        if k.is_empty() || k == "-" {
            continue;
        }
        let Some(val) = o.remove(k) else { continue };
        let set_name = if field.pg != "-" { field.pg } else { field.env };
        cfg.set.push(set_name.to_string());
        match field.kind {
            Kind::Addr => {
                cfg.hostaddr = true;
            }
            Kind::Str => {
                if let Some(allowed) = field.values
                    && !allowed.contains(&val.as_str())
                {
                    // `pqgo-<key>` sslmodes need a registered tls.Config; tbls registers none.
                    return Err(go(format!(
                        "{}{} is not supported; supported values are {}",
                        prefix(k)?,
                        quote(&val)?,
                        join(allowed)
                    )));
                }
                let mut val = val;
                if field.pg == "host" {
                    let mut parts = val.split(',');
                    let first = parts.next().unwrap_or("").to_string();
                    if parts.next().is_some() {
                        cfg.multi = true;
                    }
                    val = first;
                }
                set_str(cfg, field.pg, val);
            }
            Kind::Port => {
                let mut parts = val.split(',');
                let first = parts.next().unwrap_or("");
                for p in parts {
                    let p = if p.is_empty() { "5432" } else { p };
                    if let Err(e) = parse_uint("ParseUint", p, 16)? {
                        return Err(go(format!("{}{e}", prefix(k)?)));
                    }
                    cfg.multi = true;
                }
                match parse_uint("ParseUint", first, 16)? {
                    Ok(n) => cfg.port = u16::try_from(n).unwrap_or(u16::MAX),
                    Err(e) => return Err(go(format!("{}{e}", prefix(k)?))),
                }
            }
            Kind::Timeout => match parse_int64(&val)? {
                Ok(n) => cfg.connect_timeout_secs = n,
                Err(e) => return Err(go(format!("{}{e}", prefix(k)?))),
            },
            Kind::Bool => match parse_bool(&val)? {
                Ok(b) => match field.pg {
                    "sslinline" => cfg.ssl_inline = b,
                    "sslsni" => cfg.ssl_sni = b,
                    "binary_parameters" => cfg.binary_parameters = b,
                    _ => {}
                },
                Err(e) => return Err(go(format!("{}{e}", prefix(k)?))),
            },
        }
    }
    if dsn {
        if let Some(d) = o.remove("database") {
            cfg.database = d;
        }
        cfg.runtime = o;
    }
    Ok(())
}

fn set_str(cfg: &mut Config, pg: &'static str, val: String) {
    match pg {
        "host" => cfg.host = val,
        "dbname" => cfg.database = val,
        "user" => cfg.user = val,
        "password" => cfg.password = val,
        "passfile" => cfg.passfile = val,
        "options" => cfg.options = val,
        "application_name" => cfg.application_name = val,
        "fallback_application_name" => cfg.fallback_application_name = val,
        "sslmode" => cfg.ssl_mode = val,
        "sslnegotiation" => cfg.ssl_negotiation = val,
        "sslcert" => cfg.ssl_cert = val,
        "sslkey" => cfg.ssl_key = val,
        "sslrootcert" => cfg.ssl_root_cert = val,
        "client_encoding" => cfg.client_encoding = val,
        "datestyle" => cfg.datestyle = val,
        "target_session_attrs" => cfg.target_session_attrs = val,
        "min_protocol_version" => cfg.min_protocol_version = val,
        "max_protocol_version" => cfg.max_protocol_version = val,
        "service" => cfg.service = val,
        other => {
            cfg.other.insert(other, val);
        }
    }
}

/// lib/pq `pqutil.Join`.
fn join(s: &[&str]) -> String {
    let mut b = String::new();
    for (i, v) in s.iter().enumerate() {
        if i > 0 {
            b.push_str(", ");
        }
        if i == s.len() - 1 {
            b.push_str("or ");
        }
        b.push_str(v);
    }
    b
}

/// Go `net.SplitHostPort`, success only.
pub fn split_host_port(hostport: &str) -> Option<(String, String)> {
    let i = hostport.rfind(':')?;
    let (host, j, k);
    if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        if end + 1 != i {
            return None;
        }
        host = &hostport[1..end];
        j = 1;
        k = end + 1;
    } else {
        host = &hostport[..i];
        if host.contains(':') {
            return None;
        }
        j = 0;
        k = 0;
    }
    if hostport[j..].contains('[') || hostport[k..].contains(']') {
        return None;
    }
    Some((host.to_string(), hostport[i + 1..].to_string()))
}

/// lib/pq `convertURL`.
pub fn convert_url(url: &str) -> Result<String> {
    let u = neturl::parse(url).map_err(|e| match e {
        datasource_rs::Error::Go(m) => go(m),
        datasource_rs::Error::Unsupported(m) => unsupported(m),
    })?;
    if u.scheme != "postgres" && u.scheme != "postgresql" {
        return Err(go(format!("invalid connection protocol: {}", u.scheme)));
    }
    let mut kvs: Vec<String> = Vec::new();
    let mut accrue = |k: &str, v: &str| {
        if !v.is_empty() {
            // strings.NewReplacer(`'`, `\'`, `\`, `\\`)
            let mut e = String::with_capacity(v.len());
            for c in v.chars() {
                if c == '\'' || c == '\\' {
                    e.push('\\');
                }
                e.push(c);
            }
            kvs.push(format!("{k}='{e}'"));
        }
    };
    if let Some(ui) = &u.user {
        accrue("user", &ui.username);
        accrue("password", &ui.password);
    }
    match split_host_port(&u.host) {
        None => accrue("host", &u.host),
        Some((h, p)) => {
            accrue("host", &h);
            accrue("port", &p);
        }
    }
    if !u.path.is_empty() {
        accrue("dbname", u.path.get(1..).unwrap_or(""));
    }
    let (q, _) = neturl::parse_query(&u.raw_query).map_err(|e| match e {
        datasource_rs::Error::Go(m) => go(m),
        datasource_rs::Error::Unsupported(m) => unsupported(m),
    })?;
    for (k, vs) in &q {
        accrue(k, vs.first().map(String::as_str).unwrap_or(""));
    }
    kvs.sort();
    Ok(kvs.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(vars: &[(&str, &str)]) -> Env {
        Env {
            vars: vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn kv_parse_like_lib_pq() {
        let o =
            parse_kv("dbname=testdb host=localhost password='pg pass' port=55413 user=a\\ b x= ")
                .unwrap_or_default();
        assert_eq!(o.get("password").map(String::as_str), Some("pg pass"));
        assert_eq!(o.get("user").map(String::as_str), Some("a b"));
        assert_eq!(o.get("x").map(String::as_str), Some(""));
        assert_eq!(
            parse_kv("foo").err().map(|e| e.to_string()),
            Some("missing \"=\" after \"foo\" in connection info string".into())
        );
        assert_eq!(
            parse_kv("a='b").err().map(|e| e.to_string()),
            Some("unterminated quoted string literal in connection string".into())
        );
        assert_eq!(
            parse_kv("a=b\\").err().map(|e| e.to_string()),
            Some("missing character after backslash".into())
        );
    }

    #[test]
    fn url_conversion_like_lib_pq() {
        assert_eq!(
            convert_url("postgres://u:p'w@localhost:5439/db?sslmode=disable&x=")
                .unwrap_or_default(),
            "dbname='db' host='localhost' password='p\\'w' port='5439' sslmode='disable' user='u'"
        );
        assert_eq!(convert_url("postgres://h/").unwrap_or_default(), "host='h'");
        let cfg = new_config(
            "postgres://u:p%5Cw@localhost:5439/db?sslmode=disable&search_path=s",
            &env(&[]),
        );
        let cfg = cfg.unwrap_or_default();
        assert_eq!(cfg.password, "p\\w");
        assert_eq!(cfg.port, 5439);
        assert_eq!(
            cfg.runtime.get("search_path").map(String::as_str),
            Some("s")
        );
    }

    #[test]
    fn config_errors_like_lib_pq() {
        let e = |dsn: &str, vars: &[(&str, &str)]| {
            new_config(dsn, &env(vars)).err().map(|e| e.to_string())
        };
        assert_eq!(
            e("port=x user=u", &[]),
            Some(
                "pq: wrong value for \"port\": strconv.ParseUint: parsing \"x\": invalid syntax"
                    .into()
            )
        );
        assert_eq!(
            e("user=u", &[("PGPORT", "99999")]),
            Some("pq: wrong value for $PGPORT: strconv.ParseUint: parsing \"99999\": value out of range".into())
        );
        assert_eq!(
            e("user=u sslmode=bogus", &[]),
            Some("pq: wrong value for \"sslmode\": \"bogus\" is not supported; supported values are disable, allow, prefer, require, verify-full, or verify-ca".into())
        );
        assert_eq!(
            e("user=u", &[("PGREQUIRESSL", "1")]),
            Some("pq: environment variable $PGREQUIRESSL is not supported".into())
        );
        assert_eq!(
            e("user=u client_encoding=latin1", &[]),
            Some("pq: unsupported client_encoding \"latin1\": must be absent or \"UTF8\"".into())
        );
        assert_eq!(
            e("user=u sslinline=maybe", &[]),
            Some("pq: wrong value for \"sslinline\": strconv.ParseBool: parsing \"maybe\": invalid syntax".into())
        );
        assert!(matches!(
            new_config("host=a,b user=u", &env(&[])),
            Err(schema_rs::Error::Unsupported(_))
        ));
        let cfg = new_config("dbname=d", &env(&[("USER", "me"), ("PGPASSWORD", "pw")]))
            .unwrap_or_default();
        assert_eq!(cfg.user, "me");
        assert_eq!(cfg.password, "pw");
        assert_eq!(cfg.datestyle, "ISO, MDY");
        assert_eq!(
            new_config("host=/tmp port=5 user=u", &env(&[]))
                .map(|c| (c.network(), c.ssl_mode))
                .unwrap_or_default(),
            (
                ("unix", "/tmp/.s.PGSQL.5".to_string()),
                "disable".to_string()
            )
        );
    }
}

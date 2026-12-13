//! lib/pq `connector.go`: `NewConfig` (defaults, environment, DSN, service file
//! `pgservice.FindService`), several hosts / `hostaddr` / ports (`Multi`), and `convertURL`,
//! with Go's error texts.

use std::collections::BTreeMap;

use datasource_rs::neturl;
use schema_rs::{Error, Result};

use crate::pq::netip::{Addr, parse_addr};
use crate::pq::strconv::{parse_bool, parse_int64, parse_uint};
use crate::pq::{go, go_text, quote};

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

/// lib/pq `ConfigMultihost`: one more server to try.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MultiHost {
    pub host: String,
    pub hostaddr: Option<Addr>,
    pub port: u16,
}

/// lib/pq `Config` (the fields this port uses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub host: String,
    /// `hostaddr` (Go's zero `netip.Addr` is `None`).
    pub hostaddr: Option<Addr>,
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
    /// `connect_timeout` as Go's `time.Duration` (nanoseconds, wrapping like Go's
    /// `time.Duration(n) * time.Second`); zero or negative: none.
    pub connect_timeout_ns: i64,
    pub binary_parameters: bool,
    /// lib/pq `disable_prepared_binary_result`.
    pub disable_prepared_binary_result: bool,
    pub client_encoding: String,
    pub datestyle: String,
    pub target_session_attrs: String,
    pub load_balance_hosts: String,
    pub min_protocol_version: String,
    pub max_protocol_version: String,
    /// Unrecognized DSN keys: sent as run-time parameters in the startup message.
    pub runtime: BTreeMap<String, String>,
    /// The other hosts (lib/pq `Multi`).
    pub multi: Vec<MultiHost>,
    /// Names given (Go `set`).
    set: Vec<String>,
    multi_host: Vec<String>,
    multi_hostaddr: Vec<Option<Addr>>,
    multi_port: Vec<u16>,
    service: String,
    service_file: String,
    fallback_application_name: String,
    other: BTreeMap<&'static str, String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            host: "localhost".into(),
            hostaddr: None,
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
            connect_timeout_ns: 0,
            binary_parameters: false,
            disable_prepared_binary_result: false,
            client_encoding: String::new(),
            datestyle: String::new(),
            target_session_attrs: String::new(),
            load_balance_hosts: String::new(),
            min_protocol_version: "3.0".into(),
            max_protocol_version: "3.0".into(),
            runtime: BTreeMap::new(),
            multi: Vec::new(),
            set: Vec::new(),
            multi_host: Vec::new(),
            multi_hostaddr: Vec::new(),
            multi_port: Vec::new(),
            service: String::new(),
            service_file: String::new(),
            fallback_application_name: String::new(),
            other: BTreeMap::new(),
        }
    }
}

/// Go's string of an OS string: unix bytes as they are (escaped where not UTF-8); windows
/// UTF-16 as Go's `syscall.UTF16ToString` (unpaired surrogates are U+FFFD).
fn os_text(s: &std::ffi::OsStr) -> String {
    #[cfg(unix)]
    {
        go_text(std::os::unix::ffi::OsStrExt::as_bytes(s))
    }
    #[cfg(not(unix))]
    {
        s.to_string_lossy().into_owned()
    }
}

/// What `NewConfig` needs from the process (Go reads `os.Environ()` and `$USER`).
#[derive(Debug, Clone, Default)]
pub struct Env {
    /// `os.Environ()` in order.
    pub vars: Vec<(String, String)>,
}

impl Env {
    /// The current process environment, as Go's `os.Environ()` holds it: names and values
    /// that are not UTF-8 are Go's bytes, carried as `schema_rs::gostr` escapes (ADR-018).
    pub fn current() -> Result<Self> {
        let mut vars = Vec::new();
        for (k, v) in std::env::vars_os() {
            vars.push((os_text(&k), os_text(&v)));
        }
        Ok(Env { vars })
    }

    pub(crate) fn get(&self, k: &str) -> &str {
        self.vars
            .iter()
            .rev()
            .find(|(kk, _)| kk == k)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    }

    /// `os.Getenv(k)`: on windows the name matches without regard to case (the system's
    /// `GetEnvironmentVariableW`); lib/pq's `PG*` variables come from `os.Environ()` and
    /// match exactly ([`Env::get`]).
    pub(crate) fn getenv(&self, k: &str) -> &str {
        if !cfg!(windows) {
            return self.get(k);
        }
        self.vars
            .iter()
            .rev()
            .find(|(kk, _)| kk.eq_ignore_ascii_case(k))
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
        if let Some(a) = &self.hostaddr {
            return (
                "tcp",
                join_host_port(&a.go_string(), &self.port.to_string()),
            );
        }
        if gosys::filepath::is_abs(&self.host) || self.host.starts_with('@') {
            let sock = gosys::filepath::join(&[&self.host, &format!(".s.PGSQL.{}", self.port)]);
            return ("unix", sock);
        }
        ("tcp", join_host_port(&self.host, &self.port.to_string()))
    }

    /// lib/pq `Config.hosts()`: one copy per host, in order; `load_balance_hosts=random`
    /// shuffles them at random each time, as Go's `rand.Shuffle` does (the documented
    /// behaviour; the OS random source picks the order).
    pub fn hosts(&self) -> Vec<Config> {
        let mut out = vec![self.clone()];
        for m in &self.multi {
            let mut c = self.clone();
            c.host.clone_from(&m.host);
            c.hostaddr.clone_from(&m.hostaddr);
            c.port = m.port;
            out.push(c);
        }
        if self.load_balance_hosts == "random" {
            // rand.Shuffle: Fisher-Yates from the end.
            for i in (1..out.len()).rev() {
                let mut b = [0u8; 8];
                let r = getrandom::fill(&mut b).map(|()| u64::from_le_bytes(b));
                let j = (r.unwrap_or(0) % (i as u64 + 1)) as usize;
                out.swap(i, j);
            }
        }
        out
    }

    /// `max_protocol_version` as the startup protocol number (`ProtocolVersion.proto`).
    pub fn max_protocol(&self) -> i32 {
        proto_of(&self.max_protocol_version)
    }

    /// `min_protocol_version` as a protocol number.
    pub fn min_protocol(&self) -> i32 {
        proto_of(&self.min_protocol_version)
    }
}

fn proto_of(v: &str) -> i32 {
    match v {
        "3.2" | "latest" => 196_610,
        _ => 196_608,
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
    from_service(&mut cfg, env)?;

    // Need to have exactly the same number of host and hostaddr, or only specify one.
    if cfg.isset("host")
        && !cfg.host.is_empty()
        && cfg.hostaddr.is_some()
        && cfg.multi_host.len() != cfg.multi_hostaddr.len()
    {
        return Err(go(format!(
            "pq: could not match {} host names to {} hostaddr values",
            cfg.multi_host.len() + 1,
            cfg.multi_hostaddr.len() + 1
        )));
    }
    // Need one port that applies to all or exactly the same number of ports as hosts.
    let (l, ll) = (
        cfg.multi_host.len().max(cfg.multi_hostaddr.len()),
        cfg.multi_port.len(),
    );
    if l > 0 && ll > 0 && l != ll {
        return Err(go(format!(
            "pq: could not match {} port numbers to {} hosts",
            ll + 1,
            l + 1
        )));
    }
    if cfg.multi_hostaddr.len() > cfg.multi_host.len() {
        cfg.multi_host = vec![String::new(); cfg.multi_hostaddr.len()];
    }
    for (i, h) in cfg.multi_host.iter().enumerate() {
        let port = cfg.multi_port.get(i).copied().unwrap_or(cfg.port);
        let hostaddr = cfg.multi_hostaddr.get(i).cloned().flatten();
        cfg.multi.push(MultiHost {
            host: h.clone(),
            hostaddr,
            port,
        });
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
        cfg.user = pq_user(env)?;
    }
    if cfg.network().0 == "unix" {
        cfg.ssl_mode = "disable".into();
    }
    if cfg.min_protocol_version > cfg.max_protocol_version {
        return Err(go(format!(
            "pq: min_protocol_version {} cannot be greater than max_protocol_version {}",
            quote(&cfg.min_protocol_version)?,
            quote(&cfg.max_protocol_version)?
        )));
    }
    if cfg.ssl_negotiation == "direct"
        && matches!(cfg.ssl_mode.as_str(), "disable" | "allow" | "prefer")
    {
        return Err(go(format!(
            "pq: weak sslmode {} may not be used with sslnegotiation=direct (use \"require\", \"verify-ca\", or \"verify-full\")",
            quote(&cfg.ssl_mode)?
        )));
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
    let _ = &cfg.other;
    Ok(cfg)
}

/// lib/pq `pqutil.User()`: on windows `GetUserNameExW(NameSamCompatible)` without the
/// domain; elsewhere `$USER`, else `user.Current().Username` (its error is the answer).
fn pq_user(env: &Env) -> Result<String> {
    if cfg!(windows) {
        return gosys::user::windows_sam_compatible_base().map_err(user_error);
    }
    let u = env.getenv("USER");
    if !u.is_empty() {
        return Ok(u.to_string());
    }
    Ok(current_user()?.0)
}

fn user_error(e: gosys::user::UserError) -> Error {
    match e {
        gosys::user::UserError::Go(t) => go(t),
        // gosys' own site (P1), passed on unchanged.
        gosys::user::UserError::Unsupported(t) => Error::Unsupported(t),
    }
}

/// Go `user.Current()` for the process's uid: (`Username`, `HomeDir`). The reference build
/// has cgo, so Go asks NSS through `getpwuid_r` (`crate::pq::passwd`, Go's buffer sizes and
/// errors: `user: unknown userid N`); darwin asks libSystem the same way (`gosys::user`).
#[cfg(not(any(target_os = "macos", windows)))]
pub(crate) fn current_user() -> Result<(String, String)> {
    crate::pq::passwd::current_user().map_err(go)
}

/// See the Linux variant; darwin asks libSystem like Go, windows never gets here (lib/pq
/// reads `GetUserNameExW` and `%APPDATA%` there).
#[cfg(any(target_os = "macos", windows))]
pub(crate) fn current_user() -> Result<(String, String)> {
    let u = gosys::user::current().map_err(user_error)?;
    Ok((u.username, u.home_dir))
}

/// lib/pq `pqutil.Home(subdir)`. windows: `%APPDATA%\postgresql` (for both values of
/// `subdir`), empty without `APPDATA`. Elsewhere `$HOME` (`os.UserHomeDir`), else
/// `user.Current().HomeDir` (empty when that fails), then `.postgresql` for `subdir`.
pub(crate) fn pq_home(env: &Env, subdir: bool) -> Result<String> {
    if cfg!(windows) {
        let ad = env.getenv("APPDATA");
        if ad.is_empty() {
            return Ok(String::new());
        }
        return Ok(gosys::filepath::join(&[ad, "postgresql"]));
    }
    let mut home = env.getenv("HOME").to_string();
    if home.is_empty() {
        home = match current_user() {
            Ok(u) => u.1,
            // `user.Current()` failed: lib/pq ignores the error.
            Err(Error::Go(_)) => return Ok(String::new()),
            Err(e) => return Err(e),
        };
        if home.is_empty() {
            return Ok(String::new());
        }
    }
    if subdir {
        home = gosys::filepath::join(&[&home, ".postgresql"]);
    }
    Ok(home)
}

/// lib/pq `fromService`.
fn from_service(cfg: &mut Config, env: &Env) -> Result<()> {
    if cfg.service.is_empty() {
        return Ok(());
    }
    if !cfg.isset("PGSERVICEFILE") {
        let home = pq_home(env, false)?;
        if !home.is_empty() {
            cfg.service_file = gosys::filepath::join(&[&home, ".pg_service.conf"]);
        }
    }
    let opts = match find_service(&cfg.service_file, &cfg.service)? {
        Ok(o) => o,
        Err(e) => return Err(go(format!("pq: {e}"))),
    };
    set_from_tag(cfg, opts, Tag::Service)
}

/// Go `bufio.Scanner` with `ScanLines` over a whole file: the lines up to the first one that
/// does not fit in the scanner's 64 KiB buffer, and then Go's error (`scan.Err()`).
pub(crate) fn scan_lines(data: &[u8]) -> (Vec<&[u8]>, Option<String>) {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let (line, next) = match rest.iter().position(|&b| b == b'\n') {
            Some(i) => (&rest[..i], &rest[i + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        // The token (with its `\r`) and its newline must fit in the 64 KiB buffer.
        if line.len() >= 64 * 1024 {
            return (out, Some("bufio.Scanner: token too long".into()));
        }
        out.push(line.strip_suffix(b"\r").unwrap_or(line));
        rest = next;
    }
    (out, None)
}

/// Go `strings.TrimSpace`.
fn trim_space(s: &str) -> &str {
    s.trim_matches(go_is_space)
}

/// lib/pq `pgservice.FindService`; the inner error is what lib/pq wraps with `pq: `. The
/// file's bytes are Go's (text that is not UTF-8 is carried as `schema_rs::gostr` escapes).
fn find_service(
    path: &str,
    service: &str,
) -> Result<std::result::Result<BTreeMap<String, String>, String>> {
    let data = match std::fs::File::open(path) {
        Err(e) if gosys::osfile::is_enoent_or_enotdir(&e) => {
            return Ok(Err(format!("service file {} not found", quote(path)?)));
        }
        // `os.Open`, then the scanner's reads (a directory fails at the first read).
        _ => match gosys::osfile::read_file(path) {
            Ok(d) => d,
            Err(gosys::osfile::FileError::Go(t)) => return Ok(Err(t)),
            Err(gosys::osfile::FileError::Unsupported(r)) => {
                return Ok(Err(format!("open {path}: {r}")));
            }
        },
    };
    let (lines, scan_err) = scan_lines(&data);
    let header = |line: &str| line.starts_with('[') && line.ends_with(']');
    let mut i = 0usize;
    let mut it = lines.iter();
    while let Some(raw) = it.next() {
        i += 1;
        let owned = go_text(raw);
        let line = trim_space(&owned);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if header(line) && line.len() >= 2 && trim_space(&line[1..line.len() - 1]) == service {
            let mut opts = BTreeMap::new();
            for raw in it.by_ref() {
                i += 1;
                let owned = go_text(raw);
                let line = trim_space(&owned);
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if header(line) {
                    return Ok(Ok(opts));
                }
                let Some((k, v)) = line.split_once('=') else {
                    return Ok(Err(format!("line {i}: missing '=' in {}", quote(line)?)));
                };
                let (k, v) = (trim_space(k), trim_space(v));
                if k.is_empty() {
                    return Ok(Err(format!(
                        "line {i}: no value before '=' in {}",
                        quote(line)?
                    )));
                }
                opts.insert(k.to_string(), v.to_string());
            }
            if let Some(e) = scan_err {
                return Ok(Err(e));
            }
            return Ok(Ok(opts));
        }
    }
    if let Some(e) = scan_err {
        return Ok(Err(e));
    }
    Ok(Err(format!(
        "definition of service {} not found",
        quote(service)?
    )))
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
    set_from_tag(cfg, e, Tag::Env)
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
    set_from_tag(cfg, opt, Tag::Dsn)
}

/// The key=value parser of lib/pq `fromDSN` (after libpq's `conninfo_parse`).
pub fn parse_kv(dsn: &str) -> Result<BTreeMap<String, String>> {
    // lib/pq's scanner reads runes: each byte of Go's DSN that is not UTF-8 (a `gostr`
    // escape, e.g. from `%FF` in the URL) is one U+FFFD (`utf8.RuneError`).
    let s: Vec<char> = go_runes_lossy(dsn);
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

/// `[]rune(s)` of Go's bytes of `s` (escapes are bytes): each invalid byte is U+FFFD.
fn go_runes_lossy(s: &str) -> Vec<char> {
    if !schema_rs::gostr::has_escapes(s) {
        return s.chars().collect();
    }
    let b = schema_rs::gostr::unescape(s);
    let mut out = Vec::with_capacity(b.len());
    let mut rest: &[u8] = &b;
    while !rest.is_empty() {
        let n = match std::str::from_utf8(rest) {
            Ok(v) => v.len(),
            Err(e) => e.valid_up_to(),
        };
        out.extend(std::str::from_utf8(&rest[..n]).unwrap_or_default().chars());
        rest = &rest[n..];
        if !rest.is_empty() {
            out.push('\u{FFFD}');
            rest = &rest[1..];
        }
    }
    out
}

/// Go `unicode.IsSpace`.
fn go_is_space(c: char) -> bool {
    match c {
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{85}' | '\u{A0}' => true,
        c if (c as u32) < 0x80 => false,
        c => c.is_whitespace(),
    }
}

/// Which struct tag `setFromTag` reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tag {
    /// `env` tag (`$PGHOST`, ...).
    Env,
    /// `postgres` tag from the DSN (unknown keys become run-time parameters).
    Dsn,
    /// `postgres` tag from a service file (unknown keys are an error).
    Service,
}

/// lib/pq `setFromTag`.
fn set_from_tag(cfg: &mut Config, mut o: BTreeMap<String, String>, tag: Tag) -> Result<()> {
    let prefix = |k: &str| -> Result<String> {
        Ok(if tag == Tag::Env {
            format!("pq: wrong value for ${k}: ")
        } else {
            format!("pq: wrong value for {}: ", quote(k)?)
        })
    };
    for field in FIELDS {
        let k = if tag == Tag::Env { field.env } else { field.pg };
        if k.is_empty() || k == "-" {
            continue;
        }
        let Some(val) = o.remove(k) else { continue };
        let set_name = if field.pg != "-" { field.pg } else { field.env };
        cfg.set.push(set_name.to_string());
        match field.kind {
            Kind::Addr => {
                let mut parts = val.split(',');
                let first = parts.next().unwrap_or("").to_string();
                for p in parts {
                    if p.is_empty() {
                        cfg.multi_hostaddr.push(None);
                    } else {
                        match parse_addr(p)? {
                            Ok(a) => cfg.multi_hostaddr.push(Some(a)),
                            Err(e) => return Err(go(format!("{}{e}", prefix(k)?))),
                        }
                    }
                }
                match parse_addr(&first)? {
                    Ok(a) => cfg.hostaddr = Some(a),
                    Err(e) => return Err(go(format!("{}{e}", prefix(k)?))),
                }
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
                    for p in parts {
                        cfg.multi_host.push(if p.is_empty() {
                            "localhost".to_string()
                        } else {
                            p.to_string()
                        });
                    }
                    val = first;
                }
                set_str(cfg, field.pg, field.env, val);
            }
            Kind::Port => {
                let mut parts = val.split(',');
                let first = parts.next().unwrap_or("");
                for p in parts {
                    let p = if p.is_empty() { "5432" } else { p };
                    match parse_uint("ParseUint", p, 16)? {
                        Ok(n) => cfg.multi_port.push(u16::try_from(n).unwrap_or(u16::MAX)),
                        Err(e) => return Err(go(format!("{}{e}", prefix(k)?))),
                    }
                }
                match parse_uint("ParseUint", first, 16)? {
                    Ok(n) => cfg.port = u16::try_from(n).unwrap_or(u16::MAX),
                    Err(e) => return Err(go(format!("{}{e}", prefix(k)?))),
                }
            }
            Kind::Timeout => match parse_int64(&val)? {
                Ok(n) => cfg.connect_timeout_ns = n.wrapping_mul(1_000_000_000),
                Err(e) => return Err(go(format!("{}{e}", prefix(k)?))),
            },
            Kind::Bool => match parse_bool(&val)? {
                Ok(b) => match field.pg {
                    "sslinline" => cfg.ssl_inline = b,
                    "sslsni" => cfg.ssl_sni = b,
                    "binary_parameters" => cfg.binary_parameters = b,
                    "disable_prepared_binary_result" => cfg.disable_prepared_binary_result = b,
                    _ => {}
                },
                Err(e) => return Err(go(format!("{}{e}", prefix(k)?))),
            },
        }
    }
    match tag {
        Tag::Service if !o.is_empty() => {
            // Go names whichever unknown key its map iteration yields first (random with
            // several); the port names the first in byte order (ADR-026, D8), one of Go's
            // possible answers.
            let key = o.keys().next().cloned().unwrap_or_default();
            return Err(go(format!(
                "pq: unknown setting {} in service file for service {}",
                quote(&key)?,
                quote(&cfg.service)?
            )));
        }
        Tag::Dsn => {
            if let Some(d) = o.remove("database") {
                cfg.database = d;
            }
            cfg.runtime = o;
        }
        _ => {}
    }
    Ok(())
}

fn set_str(cfg: &mut Config, pg: &'static str, env: &'static str, val: String) {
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
        "load_balance_hosts" => cfg.load_balance_hosts = val,
        "min_protocol_version" => cfg.min_protocol_version = val,
        "max_protocol_version" => cfg.max_protocol_version = val,
        "service" => cfg.service = val,
        "-" if env == "PGSERVICEFILE" => cfg.service_file = val,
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
        // datasource-rs' own site, passed on unchanged.
        datasource_rs::Error::Unsupported(m) => Error::Unsupported(m),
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
        // datasource-rs' own site, passed on unchanged.
        datasource_rs::Error::Unsupported(m) => Error::Unsupported(m),
    })?;
    for (k, vs) in &q {
        accrue(k, vs.first().map(String::as_str).unwrap_or(""));
    }
    kvs.sort();
    Ok(kvs.join(" "))
}

#[cfg(test)]
mod tests {
    /// Integration pass: lib/pq scans the DSN by runes, so a byte that is not UTF-8 (`%FF`
    /// in the URL, carried as a `gostr` escape) is U+FFFD on the wire, as in Go.
    #[test]
    fn dsn_bytes_are_runes() {
        let o = parse_kv("dbname=testdb\u{10FFFF} application_name='a\u{10FFE9}'").unwrap();
        assert_eq!(o["dbname"], "testdb\u{FFFD}");
        assert_eq!(o["application_name"], "a\u{FFFD}");
    }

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
        let multi = new_config("host=a,,c port=1,2,3 user=u", &env(&[])).unwrap_or_default();
        assert_eq!(
            multi.multi,
            vec![
                MultiHost {
                    host: "localhost".into(),
                    hostaddr: None,
                    port: 2
                },
                MultiHost {
                    host: "c".into(),
                    hostaddr: None,
                    port: 3
                }
            ]
        );
        assert_eq!(
            e("host=a,b port=1,2,3 user=u", &[]),
            Some("pq: could not match 3 port numbers to 2 hosts".into())
        );
        assert_eq!(
            e("hostaddr=1.2.3 user=u", &[]),
            Some(
                "pq: wrong value for \"hostaddr\": ParseAddr(\"1.2.3\"): IPv4 address too short"
                    .into()
            )
        );
        assert_eq!(
            e("host=a,b hostaddr=1.2.3.4 user=u", &[]),
            Some("pq: could not match 2 host names to 1 hostaddr values".into())
        );
        let ha = new_config("hostaddr=::1 port=7 user=u", &env(&[])).unwrap_or_default();
        assert_eq!(ha.network(), ("tcp", "[::1]:7".to_string()));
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

#[cfg(test)]
mod service_tests {
    use super::*;

    #[test]
    fn service_file_like_lib_pq() {
        let dir = std::env::temp_dir().join(format!("pq-svc-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("svc.conf");
        let path = f.to_string_lossy().to_string();
        let _ = std::fs::write(
            &f,
            "# c\n[a]\nhost = h1\nport=6000\n\n[ b ]\ndbname=x\nbogus\n[c]\nfoo=1\n",
        );
        let env = Env {
            vars: vec![
                ("PGSERVICEFILE".into(), path.clone()),
                ("USER".into(), "u".into()),
            ],
        };
        let cfg = new_config("service=a", &env).unwrap_or_default();
        assert_eq!((cfg.host.as_str(), cfg.port), ("h1", 6000));
        // The service file is applied after the DSN.
        let cfg = new_config("service=a port=1", &env).unwrap_or_default();
        assert_eq!(cfg.port, 6000);
        let e = |dsn: &str| new_config(dsn, &env).err().map(|e| e.to_string());
        assert_eq!(
            e("service=b"),
            Some("pq: line 8: missing '=' in \"bogus\"".into())
        );
        assert_eq!(
            e("service=c"),
            Some("pq: unknown setting \"foo\" in service file for service \"c\"".into())
        );
        assert_eq!(
            e("service=zz"),
            Some("pq: definition of service \"zz\" not found".into())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

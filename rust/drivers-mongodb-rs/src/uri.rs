//! mongo-go-driver v1.17.10's connection string parser (`x/mongo/driver/connstring`,
//! `ParseAndValidate`), with its exact error texts: the scheme (`mongodb://` and
//! `mongodb+srv://` with the DNS SRV and TXT lookups of `x/mongo/driver/dns`), user info,
//! hosts, database, every option the driver knows (unknown options are ignored as in Go;
//! tbls' own `sampleSize` and `multipleFieldType` are such options), the default auth source
//! and the validation rules.

use std::time::Duration;

use schema_rs::{Error, Result};

use crate::gostr::{atoi, quote, unescape};
use crate::srv;

/// `ConnectMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectMode {
    Auto,
    Single,
}

impl ConnectMode {
    fn name(self) -> &'static str {
        match self {
            ConnectMode::Auto => "automatic",
            ConnectMode::Single => "direct",
        }
    }
}

/// A parsed connection string (`connstring.ConnString`, the fields the port uses).
#[derive(Debug, Clone, Default)]
pub struct ConnString {
    pub original: String,
    /// `mongodb+srv`.
    pub srv: bool,
    pub app_name: String,
    pub auth_mechanism: String,
    /// `None`: not given; else the properties (a Go map: later keys replace earlier ones).
    pub auth_mechanism_properties: Option<Vec<(String, String)>>,
    pub auth_source: String,
    pub auth_source_set: bool,
    pub compressors: Vec<String>,
    pub connect: Option<ConnectMode>,
    pub direct_connection: Option<bool>,
    pub connect_timeout: Option<Duration>,
    pub database: String,
    pub heartbeat_interval: Option<Duration>,
    /// The hosts as written (`RawHosts`).
    pub raw_hosts: Vec<String>,
    /// The seed list (the SRV targets for `mongodb+srv`).
    pub hosts: Vec<String>,
    pub journal: Option<bool>,
    pub load_balanced: Option<bool>,
    pub local_threshold: Option<Duration>,
    pub max_conn_idle_time: Option<Duration>,
    pub max_pool_size: Option<u64>,
    pub min_pool_size: Option<u64>,
    pub max_connecting: Option<u64>,
    pub password: String,
    pub password_set: bool,
    pub read_concern_level: String,
    pub read_preference: String,
    /// `readPreferenceTags` sets in order; each set keeps first-seen key order (a Go map).
    pub read_preference_tag_sets: Vec<Vec<(String, String)>>,
    pub max_staleness: Option<Duration>,
    pub replica_set: String,
    pub retry_writes: Option<bool>,
    pub retry_reads: Option<bool>,
    pub server_monitoring_mode: String,
    pub server_selection_timeout: Option<Duration>,
    pub socket_timeout: Option<Duration>,
    pub srv_max_hosts: i64,
    pub srv_service_name: String,
    pub ssl: bool,
    pub ssl_set: bool,
    pub ssl_client_certificate_key_file: Option<String>,
    pub ssl_client_certificate_key_password: Option<String>,
    pub ssl_certificate_file: Option<String>,
    pub ssl_private_key_file: Option<String>,
    pub ssl_insecure: Option<bool>,
    pub ssl_ca_file: Option<String>,
    pub ssl_disable_ocsp_endpoint_check: Option<bool>,
    pub timeout: Option<Duration>,
    pub w_string: String,
    pub w_number: Option<i64>,
    pub w_timeout: Option<Duration>,
    pub username: String,
    pub username_set: bool,
    pub zlib_level: Option<i64>,
    pub zstd_level: Option<i64>,
}

impl ConnString {
    /// `HasAuthParameters`.
    pub fn has_auth_parameters(&self) -> bool {
        !self.auth_mechanism.is_empty()
            || self.auth_mechanism_properties.is_some()
            || self.username_set
            || self.password_set
    }
}

fn perr(msg: impl std::fmt::Display) -> Error {
    Error::Go(format!("error parsing uri: {msg}"))
}

fn verr(msg: impl std::fmt::Display) -> Error {
    Error::Go(format!("error validating uri: {msg}"))
}

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

fn q(s: &str) -> Result<String> {
    quote(s)
}

/// An escape failure of `url.QueryUnescape` / `url.PathUnescape` wrapped as Go does.
fn esc_err(prefix: &str, e: Option<String>) -> Error {
    match e {
        Some(t) if !t.is_empty() => perr(format!("{prefix}{t}")),
        Some(_) => unsupported("an escape error text Go quotes differently"),
        None => unsupported("a connection string part that is not UTF-8 once unescaped"),
    }
}

/// `ParseAndValidate` with the system's DNS (`mongodb+srv`).
pub fn parse(original: &str) -> Result<ConnString> {
    parse_with(original, &srv::Resolver::system())
}

/// `ParseAndValidate` with a given DNS resolver.
pub fn parse_with(original: &str, dns: &srv::Resolver) -> Result<ConnString> {
    let cs = parse_only(original, dns)?;
    validate(&cs).map_err(verr)?;
    Ok(cs)
}

/// `connstring.Parse` (no validation).
pub fn parse_only(original: &str, dns: &srv::Resolver) -> Result<ConnString> {
    let mut cs = ConnString {
        original: original.to_string(),
        ..ConnString::default()
    };
    let mut uri = if let Some(rest) = original.strip_prefix("mongodb+srv://") {
        cs.srv = true;
        rest
    } else if let Some(rest) = original.strip_prefix("mongodb://") {
        rest
    } else {
        return Err(perr(r#"scheme must be "mongodb" or "mongodb+srv""#));
    };

    if let Some(idx) = uri.find('@') {
        let user_info = &uri[..idx];
        uri = &uri[idx + 1..];
        let (username, password) = match user_info.split_once(':') {
            Some((u, p)) => {
                cs.password_set = true;
                (u, p)
            }
            None => (user_info, ""),
        };
        if username.contains('/') {
            return Err(perr("unescaped slash in username"));
        }
        cs.username = unescape(username, false).map_err(|e| esc_err("invalid username: ", e))?;
        cs.username_set = true;
        if password.contains(':') {
            return Err(perr("unescaped colon in password"));
        }
        if password.contains('/') {
            return Err(perr("unescaped slash in password"));
        }
        cs.password = unescape(password, false).map_err(|e| esc_err("invalid password: ", e))?;
    }

    let mut hosts = uri;
    if let Some(idx) = uri.find(['/', '?', '@']) {
        match uri.as_bytes().get(idx) {
            Some(b'@') => return Err(perr("unescaped @ sign in user info")),
            Some(b'?') => return Err(perr("must have a / before the query ?")),
            _ => {}
        }
        hosts = &uri[..idx];
    }
    for host in hosts.split(',') {
        let h = sanitize_host(host)?;
        if !h.is_empty() {
            cs.raw_hosts.push(h);
        }
    }
    cs.hosts = cs.raw_hosts.clone();
    let rest = &uri[hosts.len()..];

    // extractDatabaseFromURI
    let mut query = "";
    if !rest.is_empty() {
        let Some(r) = rest.strip_prefix('/') else {
            return Err(perr("must have a / separator between hosts and path"));
        };
        if !r.is_empty() {
            let (db, qs) = match r.find('?') {
                Some(i) => (&r[..i], &r[i..]),
                None => (r, ""),
            };
            cs.database = unescape(db, true).map_err(|e| {
                esc_err(
                    &format!("invalid database {}: ", q(db).unwrap_or_default()),
                    e,
                )
            })?;
            query = qs;
        }
    }

    // extractQueryArgsFromURI
    let mut from_query: Vec<&str> = Vec::new();
    if !query.is_empty() {
        let Some(qs) = query.strip_prefix('?') else {
            return Err(perr("must have a ? separator between path and query"));
        };
        from_query = qs.split([';', '&']).filter(|p| !p.is_empty()).collect();
    }

    let mut from_txt: Vec<String> = Vec::new();
    if cs.srv {
        from_txt = dns.connection_args_from_txt(hosts)?;
        cs.ssl = true;
        cs.ssl_set = true;
    }
    let mut pairs: Vec<&str> = from_txt.iter().map(String::as_str).collect();
    pairs.extend(from_query);
    add_options(&mut cs, &pairs)?;

    if cs.srv {
        let mut parsed = dns.parse_hosts(hosts, &cs.srv_service_name)?;
        if let Ok(max) = usize::try_from(cs.srv_max_hosts)
            && max > 0
            && max < parsed.len()
        {
            // random.Shuffle then truncate: a random subset, as in Go.
            shuffle(&mut parsed)?;
            parsed.truncate(max);
        }
        let mut out = Vec::new();
        for h in parsed.drain(..) {
            let h = sanitize_host(&h)?;
            if !h.is_empty() {
                out.push(h);
            }
        }
        cs.hosts = out;
    }
    if cs.hosts.is_empty() {
        return Err(perr("must have at least 1 host"));
    }
    let db = cs.database.clone();
    set_default_auth_params(&mut cs, &db).map_err(perr)?;
    Ok(cs)
}

/// Fisher-Yates shuffle (Go's `rand.Shuffle`, with the OS random source).
fn shuffle(v: &mut [String]) -> Result<()> {
    for i in (1..v.len()).rev() {
        let mut b = [0u8; 8];
        getrandom::getrandom(&mut b)
            .map_err(|e| unsupported(format!("no OS random source: {e}")))?;
        let j = usize::try_from(u64::from_le_bytes(b) % (i as u64 + 1)).unwrap_or(0);
        v.swap(i, j);
    }
    Ok(())
}

/// `sanitizeHost`, with the caller's `invalid host %q: %w` wrapping (Go prints the
/// assignment's zero value, so the outer quote is always `""`).
fn sanitize_host(host: &str) -> Result<String> {
    if host.is_empty() {
        return Ok(String::new());
    }
    let wrap = |inner: String| perr(format!("invalid host \"\": {inner}"));
    let unescaped = match unescape(host, true) {
        Ok(u) => u,
        Err(Some(t)) if !t.is_empty() => {
            return Err(wrap(format!("invalid host {}: {t}", q(host)?)));
        }
        Err(_) => return Err(unsupported("a host that is not UTF-8 once unescaped")),
    };
    let port = match gonet::dial::split_host_port(&unescaped) {
        Ok((_, port)) => port,
        Err(e) => {
            if e == format!("address {unescaped}: missing port in address") {
                String::new()
            } else {
                return Err(wrap(e));
            }
        }
    };
    if !port.is_empty() {
        let d = match atoi(&port) {
            Ok(d) => d,
            Err(t) if !t.is_empty() => {
                return Err(wrap(format!("port must be an integer: {t}")));
            }
            Err(_) => return Err(unsupported("a port Go quotes differently")),
        };
        if d <= 0 || d >= 65536 {
            return Err(wrap("port must be in the range [1, 65535]".to_string()));
        }
    }
    Ok(unescaped)
}

fn invalid_value(key: &str, value: &str) -> Result<Error> {
    Ok(perr(format!(
        "invalid value for {}: {}",
        q(key)?,
        q(value)?
    )))
}

/// A non-negative `strconv.Atoi` option value.
fn non_negative(key: &str, value: &str) -> Result<i64> {
    match atoi(value) {
        Ok(n) if n >= 0 => Ok(n),
        _ => Err(invalid_value(key, value)?),
    }
}

/// `time.Duration(n) * unit`, declining values whose product Go would wrap around.
fn duration(n: i64, unit_nanos: i64) -> Result<Duration> {
    let nanos = n
        .checked_mul(unit_nanos)
        .ok_or_else(|| unsupported("a duration option Go would overflow"))?;
    Ok(Duration::from_nanos(u64::try_from(nanos).unwrap_or(0)))
}

fn bool_value(key: &str, value: &str) -> Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(invalid_value(key, value)?),
    }
}

/// `ConnString.addOptions`.
fn add_options(cs: &mut ConnString, pairs: &[&str]) -> Result<()> {
    let mut tlsssl: Option<bool> = None;
    for pair in pairs {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(perr("invalid option"));
        };
        if k.is_empty() {
            return Err(perr("invalid option"));
        }
        let key = unescape(k, true).map_err(|e| {
            esc_err(
                &format!("invalid option key {}: ", q(k).unwrap_or_default()),
                e,
            )
        })?;
        let value = unescape(v, true).map_err(|e| {
            esc_err(
                &format!("invalid option value {}: ", q(v).unwrap_or_default()),
                e,
            )
        })?;
        if !key.is_ascii() {
            // strings.ToLower is Unicode-aware (e.g. U+212A KELVIN SIGN lowers to 'k').
            return Err(unsupported("a non-ASCII connection string option key"));
        }
        let lower = key.to_ascii_lowercase();
        match lower.as_str() {
            "appname" => cs.app_name = value,
            "authmechanism" => cs.auth_mechanism = value,
            "authmechanismproperties" => {
                let mut props: Vec<(String, String)> = Vec::new();
                for p in value.split(',') {
                    let Some((pk, pv)) = p.split_once(':') else {
                        return Err(perr("invalid authMechanism property"));
                    };
                    if pk.is_empty() {
                        return Err(perr("invalid authMechanism property"));
                    }
                    match props.iter_mut().find(|(k2, _)| k2 == pk) {
                        Some(e) => e.1 = pv.to_string(),
                        None => props.push((pk.to_string(), pv.to_string())),
                    }
                }
                cs.auth_mechanism_properties = Some(props);
            }
            "authsource" => {
                cs.auth_source = value;
                cs.auth_source_set = true;
            }
            "compressors" => cs.compressors = value.split(',').map(str::to_string).collect(),
            "connect" => {
                let mode = match value.to_lowercase().as_str() {
                    "automatic" => ConnectMode::Auto,
                    "direct" => ConnectMode::Single,
                    _ => return Err(perr(format!("invalid 'connect' value: {}", q(&value)?))),
                };
                // Go keeps the previous mode for "automatic" (the zero value is Auto).
                let mode = if mode == ConnectMode::Auto {
                    cs.connect.unwrap_or(ConnectMode::Auto)
                } else {
                    mode
                };
                if let Some(dc) = cs.direct_connection
                    && dc != (mode == ConnectMode::Single)
                {
                    return Err(perr(format!(
                        "options connect={} and directConnection={dc} conflict",
                        q(&value)?
                    )));
                }
                cs.connect = Some(mode);
            }
            "directconnection" => {
                let dc = match value.to_lowercase().as_str() {
                    "true" => true,
                    "false" => cs.direct_connection.unwrap_or(false),
                    _ => {
                        return Err(perr(format!(
                            "invalid 'directConnection' value: {}",
                            q(&value)?
                        )));
                    }
                };
                if let Some(mode) = cs.connect {
                    let expected = if dc {
                        ConnectMode::Single
                    } else {
                        ConnectMode::Auto
                    };
                    if mode != expected {
                        return Err(perr(format!(
                            "options connect={} and directConnection={} conflict",
                            q(mode.name())?,
                            q(&value)?
                        )));
                    }
                }
                cs.direct_connection = Some(dc);
            }
            "connecttimeoutms" => {
                cs.connect_timeout = Some(duration(non_negative(&key, &value)?, 1_000_000)?)
            }
            "heartbeatintervalms" | "heartbeatfrequencyms" => {
                cs.heartbeat_interval = Some(duration(non_negative(&key, &value)?, 1_000_000)?)
            }
            "journal" => cs.journal = Some(bool_value(&key, &value)?),
            "loadbalanced" => cs.load_balanced = Some(bool_value(&key, &value)?),
            "localthresholdms" => {
                cs.local_threshold = Some(duration(non_negative(&key, &value)?, 1_000_000)?)
            }
            "maxidletimems" => {
                cs.max_conn_idle_time = Some(duration(non_negative(&key, &value)?, 1_000_000)?)
            }
            "maxpoolsize" => cs.max_pool_size = Some(non_negative(&key, &value)?.unsigned_abs()),
            "minpoolsize" => cs.min_pool_size = Some(non_negative(&key, &value)?.unsigned_abs()),
            "maxconnecting" => cs.max_connecting = Some(non_negative(&key, &value)?.unsigned_abs()),
            "readconcernlevel" => cs.read_concern_level = value,
            "readpreference" => cs.read_preference = value,
            "readpreferencetags" => {
                if value.is_empty() {
                    cs.read_preference_tag_sets.push(Vec::new());
                } else {
                    let mut tags: Vec<(String, String)> = Vec::new();
                    for item in value.split(',') {
                        let parts: Vec<&str> = item.split(':').collect();
                        let [name, val] = parts.as_slice() else {
                            return Err(invalid_value(&key, &value)?);
                        };
                        match tags.iter_mut().find(|(n, _)| n == name) {
                            Some(t) => t.1 = (*val).to_string(),
                            None => tags.push(((*name).to_string(), (*val).to_string())),
                        }
                    }
                    cs.read_preference_tag_sets.push(tags);
                }
            }
            "maxstaleness" | "maxstalenessseconds" => {
                cs.max_staleness = Some(duration(non_negative(&key, &value)?, 1_000_000_000)?)
            }
            "replicaset" => cs.replica_set = value,
            "retrywrites" => cs.retry_writes = Some(bool_value(&key, &value)?),
            "retryreads" => cs.retry_reads = Some(bool_value(&key, &value)?),
            "servermonitoringmode" => {
                if !matches!(value.as_str(), "auto" | "stream" | "poll") {
                    return Err(invalid_value(&key, &value)?);
                }
                cs.server_monitoring_mode = value;
            }
            "serverselectiontimeoutms" => {
                cs.server_selection_timeout =
                    Some(duration(non_negative(&key, &value)?, 1_000_000)?)
            }
            "sockettimeoutms" => {
                cs.socket_timeout = Some(duration(non_negative(&key, &value)?, 1_000_000)?)
            }
            "srvmaxhosts" => {
                if !cs.srv {
                    return Err(perr("cannot specify srvMaxHosts on non-SRV URI"));
                }
                cs.srv_max_hosts = non_negative(&key, &value)?;
            }
            "srvservicename" => {
                if !cs.srv {
                    return Err(perr("cannot specify srvServiceName on non-SRV URI"));
                }
                if value.is_empty() || value.len() > 62 {
                    return Err(perr(
                        "srvServiceName value must be between 1 and 62 characters",
                    ));
                }
                cs.srv_service_name = value;
            }
            "ssl" | "tls" => {
                cs.ssl = bool_value(&key, &value)?;
                match tlsssl {
                    None => tlsssl = Some(cs.ssl),
                    Some(prev) if prev != cs.ssl => {
                        return Err(perr(
                            "tls and ssl options, when both specified, must be equivalent",
                        ));
                    }
                    Some(_) => {}
                }
                cs.ssl_set = true;
            }
            "sslclientcertificatekeyfile" | "tlscertificatekeyfile" => {
                cs.ssl = true;
                cs.ssl_set = true;
                cs.ssl_client_certificate_key_file = Some(value);
            }
            "sslclientcertificatekeypassword" | "tlscertificatekeyfilepassword" => {
                cs.ssl_client_certificate_key_password = Some(value);
            }
            "tlscertificatefile" => {
                cs.ssl = true;
                cs.ssl_set = true;
                cs.ssl_certificate_file = Some(value);
            }
            "tlsprivatekeyfile" => {
                cs.ssl = true;
                cs.ssl_set = true;
                cs.ssl_private_key_file = Some(value);
            }
            "sslinsecure" | "tlsinsecure" => cs.ssl_insecure = Some(bool_value(&key, &value)?),
            "sslcertificateauthorityfile" | "tlscafile" => {
                cs.ssl = true;
                cs.ssl_set = true;
                cs.ssl_ca_file = Some(value);
            }
            "timeoutms" => cs.timeout = Some(duration(non_negative(&key, &value)?, 1_000_000)?),
            "tlsdisableocspendpointcheck" => {
                cs.ssl = true;
                cs.ssl_set = true;
                cs.ssl_disable_ocsp_endpoint_check = Some(bool_value(&key, &value)?);
            }
            "w" => match atoi(&value) {
                Ok(w) => {
                    if w < 0 {
                        return Err(invalid_value(&key, &value)?);
                    }
                    cs.w_number = Some(w);
                    cs.w_string.clear();
                }
                Err(_) => {
                    cs.w_string = value;
                    cs.w_number = None;
                }
            },
            "wtimeoutms" => cs.w_timeout = Some(duration(non_negative(&key, &value)?, 1_000_000)?),
            "wtimeout" => {
                if cs.w_timeout.is_none() {
                    // Go parses it but never marks WTimeoutSet from this key.
                    non_negative(&key, &value)?;
                }
            }
            "zlibcompressionlevel" => {
                let level = match atoi(&value) {
                    Ok(l) if (-1..=9).contains(&l) => l,
                    _ => return Err(invalid_value(&key, &value)?),
                };
                cs.zlib_level = Some(if level == -1 { 6 } else { level });
            }
            "zstdcompressionlevel" => {
                let level = match atoi(&value) {
                    Ok(l) if (-1..=22).contains(&l) => l,
                    _ => return Err(invalid_value(&key, &value)?),
                };
                cs.zstd_level = Some(if level == -1 { 6 } else { level });
            }
            _ => {} // unknown options are kept aside and ignored by the driver
        }
    }
    Ok(())
}

/// `setDefaultAuthParams` (its error, unwrapped).
fn set_default_auth_params(cs: &mut ConnString, db: &str) -> std::result::Result<(), String> {
    if cs.auth_source_set && cs.auth_source.is_empty() {
        return Err("authSource must be non-empty when supplied in a URI".into());
    }
    let mech = cs.auth_mechanism.to_lowercase();
    match mech.as_str() {
        "plain" => {
            if cs.auth_source.is_empty() {
                cs.auth_source = if db.is_empty() { "$external" } else { db }.to_string();
            }
        }
        "gssapi" | "mongodb-aws" | "mongodb-x509" | "mongodb-oidc" => {
            if mech == "gssapi" {
                let props = cs.auth_mechanism_properties.get_or_insert_with(Vec::new);
                match props.iter_mut().find(|(k, _)| k == "SERVICE_NAME") {
                    Some(p) if !p.1.is_empty() => {}
                    Some(p) => p.1 = "mongodb".into(),
                    None => props.push(("SERVICE_NAME".into(), "mongodb".into())),
                }
            }
            if cs.auth_source.is_empty() {
                cs.auth_source = "$external".into();
            } else if cs.auth_source != "$external" {
                return Err("auth source must be $external".into());
            }
        }
        "mongodb-cr" | "scram-sha-1" | "scram-sha-256" => {
            if cs.auth_source.is_empty() {
                cs.auth_source = if db.is_empty() { "admin" } else { db }.to_string();
            }
        }
        "" => {
            if cs.auth_source.is_empty()
                && (cs.auth_mechanism_properties.is_some()
                    || !cs.username.is_empty()
                    || cs.password_set)
            {
                cs.auth_source = if db.is_empty() { "admin" } else { db }.to_string();
            }
        }
        _ => return Err("invalid auth mechanism".into()),
    }
    Ok(())
}

fn has_props(cs: &ConnString) -> bool {
    cs.auth_mechanism_properties.is_some()
}

/// `ConnString.Validate` (its error, unwrapped).
pub fn validate(cs: &ConnString) -> std::result::Result<(), String> {
    validate_auth(cs)?;
    validate_ssl(cs)?;
    if cs.w_number == Some(0) && cs.journal == Some(true) {
        return Err("a write concern cannot have both w=0 and j=true".into());
    }
    if cs.connect == Some(ConnectMode::Single) || cs.direct_connection == Some(true) {
        if cs.hosts.len() > 1 {
            return Err(
                "a direct connection cannot be made if multiple hosts are specified".into(),
            );
        }
        if cs.srv {
            return Err("a direct connection cannot be made if an SRV URI is used".into());
        }
        if cs.load_balanced == Some(true) {
            return Err(
                "loadBalanced cannot be set to true if the direct connection option is specified"
                    .into(),
            );
        }
    }
    if cs.load_balanced == Some(true) {
        if cs.hosts.len() > 1 {
            return Err(
                "loadBalanced cannot be set to true if multiple hosts are specified".into(),
            );
        }
        if !cs.replica_set.is_empty() {
            return Err(
                "loadBalanced cannot be set to true if a replica set name is specified".into(),
            );
        }
    }
    if cs.srv_max_hosts > 0 {
        if !cs.replica_set.is_empty() {
            return Err(
                "srvMaxHosts cannot be a positive value if a replica set name is specified".into(),
            );
        }
        if cs.load_balanced == Some(true) {
            return Err(
                "srvMaxHosts cannot be a positive value if loadBalanced is set to true".into(),
            );
        }
    }
    if cs.auth_mechanism == "MONGODB-OIDC"
        && cs
            .auth_mechanism_properties
            .as_ref()
            .is_some_and(|p| p.iter().any(|(k, _)| k == "ALLOWED_HOSTS"))
    {
        return Err("ALLOWED_HOSTS cannot be specified in the URI connection string for the \"MONGODB-OIDC\" auth mechanism, it must be specified through the ClientOptions directly".into());
    }
    Ok(())
}

fn validate_auth(cs: &ConnString) -> std::result::Result<(), String> {
    let props = cs.auth_mechanism_properties.as_deref().unwrap_or_default();
    match cs.auth_mechanism.to_lowercase().as_str() {
        "mongodb-cr" => {
            if cs.username.is_empty() {
                return Err("username required for MONGO-CR".into());
            }
            if cs.password.is_empty() {
                return Err("password required for MONGO-CR".into());
            }
            if has_props(cs) {
                return Err("MONGO-CR cannot have mechanism properties".into());
            }
        }
        "mongodb-x509" => {
            if !cs.password.is_empty() {
                return Err("password cannot be specified for MONGO-X509".into());
            }
            if has_props(cs) {
                return Err("MONGO-X509 cannot have mechanism properties".into());
            }
        }
        "mongodb-aws" => {
            if !cs.username.is_empty() && cs.password.is_empty() {
                return Err("username without password is invalid for MONGODB-AWS".into());
            }
            if cs.username.is_empty() && !cs.password.is_empty() {
                return Err("password without username is invalid for MONGODB-AWS".into());
            }
            let mut token = false;
            for (k, _) in props {
                if k != "AWS_SESSION_TOKEN" {
                    return Err("invalid auth property for MONGODB-AWS".into());
                }
                token = true;
            }
            if token && cs.username.is_empty() && cs.password.is_empty() {
                return Err(
                    "token without username and password is invalid for MONGODB-AWS".into(),
                );
            }
        }
        "gssapi" => {
            if cs.username.is_empty() {
                return Err("username required for GSSAPI".into());
            }
            for (k, _) in props {
                if !matches!(
                    k.as_str(),
                    "SERVICE_NAME" | "CANONICALIZE_HOST_NAME" | "SERVICE_REALM" | "SERVICE_HOST"
                ) {
                    return Err("invalid auth property for GSSAPI".into());
                }
            }
        }
        "plain" => {
            if cs.username.is_empty() {
                return Err("username required for PLAIN".into());
            }
            if cs.password.is_empty() {
                return Err("password required for PLAIN".into());
            }
            if has_props(cs) {
                return Err("PLAIN cannot have mechanism properties".into());
            }
        }
        m @ ("scram-sha-1" | "scram-sha-256") => {
            let name = if m == "scram-sha-1" {
                "SCRAM-SHA-1"
            } else {
                "SCRAM-SHA-256"
            };
            if cs.username.is_empty() {
                return Err(format!("username required for {name}"));
            }
            if cs.password.is_empty() {
                return Err(format!("password required for {name}"));
            }
            if has_props(cs) {
                return Err(format!("{name} cannot have mechanism properties"));
            }
        }
        "mongodb-oidc" => {
            if !cs.password.is_empty() {
                return Err("password cannot be specified for MONGODB-OIDC".into());
            }
        }
        "" => {
            if cs.username_set && cs.username.is_empty() {
                return Err("username required if URI contains user info".into());
            }
        }
        _ => return Err("invalid auth mechanism".into()),
    }
    Ok(())
}

fn validate_ssl(cs: &ConnString) -> std::result::Result<(), String> {
    if !cs.ssl {
        return Ok(());
    }
    if cs.ssl_client_certificate_key_file.is_some() {
        if cs.ssl_certificate_file.is_some() || cs.ssl_private_key_file.is_some() {
            return Err("the sslClientCertificateKeyFile/tlsCertificateKeyFile URI option cannot be provided along with tlsCertificateFile or tlsPrivateKeyFile".into());
        }
        return Ok(());
    }
    if cs.ssl_certificate_file.is_some() && cs.ssl_private_key_file.is_none() {
        return Err("the tlsPrivateKeyFile URI option must be provided if the tlsCertificateFile option is specified".into());
    }
    if cs.ssl_private_key_file.is_some() && cs.ssl_certificate_file.is_none() {
        return Err("the tlsCertificateFile URI option must be provided if the tlsPrivateKeyFile option is specified".into());
    }
    if cs.ssl_insecure.is_some() && cs.ssl_disable_ocsp_endpoint_check.is_some() {
        return Err("the sslInsecure/tlsInsecure URI option cannot be provided along with tlsDisableOCSPEndpointCheck ".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(u: &str) -> Result<ConnString> {
        parse_with(u, &srv::Resolver::none())
    }

    fn e(u: &str) -> String {
        match p(u) {
            Err(Error::Go(m)) => m,
            other => panic!("{u}: {other:?}"),
        }
    }

    #[test]
    fn compose_dsn() {
        let c = p("mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin&sampleSize=3")
            .unwrap();
        assert_eq!(c.hosts, vec!["localhost:27017"]);
        assert_eq!(
            (
                c.username.as_str(),
                c.password.as_str(),
                c.auth_source.as_str()
            ),
            ("mongoadmin", "secret", "admin")
        );
        assert_eq!(c.auth_mechanism, "");
    }

    #[test]
    fn defaults() {
        let c = p("mongodb://u:p%40ss@db/mydb").unwrap();
        assert_eq!(c.hosts, vec!["db"]);
        assert_eq!(c.password, "p@ss");
        assert_eq!(c.auth_source, "mydb");
        let c = p("mongodb://u:p@db/?authMechanism=SCRAM-SHA-1").unwrap();
        assert_eq!(c.auth_source, "admin");
        let c = p("mongodb://u@db/?authMechanism=MONGODB-X509").unwrap();
        assert_eq!(c.auth_source, "$external");
        assert!(!p("mongodb://db:1/x").unwrap().has_auth_parameters());
    }

    #[test]
    fn go_errors() {
        assert_eq!(
            e("mongo://a/b"),
            r#"error parsing uri: scheme must be "mongodb" or "mongodb+srv""#
        );
        assert_eq!(
            e("mongodb://a/b:c@h/d"),
            "error parsing uri: unescaped slash in username"
        );
        assert_eq!(
            e("mongodb://h?x=1"),
            "error parsing uri: must have a / before the query ?"
        );
        assert_eq!(e("mongodb://h/d?x"), "error parsing uri: invalid option");
        assert_eq!(
            e("mongodb://h:0/d"),
            "error parsing uri: invalid host \"\": port must be in the range [1, 65535]"
        );
        assert_eq!(
            e("mongodb://h:x/d"),
            "error parsing uri: invalid host \"\": port must be an integer: strconv.Atoi: parsing \"x\": invalid syntax"
        );
        assert_eq!(
            e("mongodb://h/d?maxPoolSize=-1"),
            "error parsing uri: invalid value for \"maxPoolSize\": \"-1\""
        );
        assert_eq!(
            e("mongodb://h/d?tls=true&ssl=false"),
            "error parsing uri: tls and ssl options, when both specified, must be equivalent"
        );
        assert_eq!(
            e("mongodb://h1,h2/d?directConnection=true"),
            "error validating uri: a direct connection cannot be made if multiple hosts are specified"
        );
        assert_eq!(
            e("mongodb://u:p@h/d?authMechanism=foo"),
            "error parsing uri: invalid auth mechanism"
        );
        assert_eq!(
            e("mongodb://u@h/d?authMechanism=PLAIN"),
            "error validating uri: password required for PLAIN"
        );
        assert_eq!(
            e("mongodb:///d"),
            "error parsing uri: must have at least 1 host"
        );
    }
}

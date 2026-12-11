//! `options.Client().ApplyURI(uri)` and `ClientOptions.Validate` of mongo-go-driver v1.17.10,
//! plus the client creation steps of `mongo.NewClient` that can fail before any I/O
//! (`auth.CreateAuthenticator`), with Go's error texts and their order.

use std::time::Duration;

use schema_rs::{Error, Result};

use crate::readpref::{Mode, ReadPref};
use crate::srv;
use crate::uri::{self, ConnString};

/// `options.Credential`.
#[derive(Debug, Clone, Default)]
pub struct Credential {
    pub mechanism: String,
    pub properties: Option<Vec<(String, String)>>,
    pub source: String,
    pub username: String,
    pub password: String,
    pub password_set: bool,
}

impl Credential {
    /// A mechanism property (`Props[key]`).
    pub fn prop(&self, key: &str) -> Option<&str> {
        self.properties
            .as_ref()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// The TLS settings of `ClientOptions.TLSConfig` the driver uses.
#[derive(Debug, Clone)]
pub struct Tls {
    pub config: gohttp::tls::Config,
    /// `DisableOCSPEndpointCheck`.
    pub disable_ocsp_endpoint_check: bool,
    /// The client's OCSP cache and HTTP client (set by `Client::connect_env`; `None`: OCSP
    /// verification declines).
    pub ocsp: Option<std::sync::Arc<crate::ocsp::State>>,
}

/// What the port needs from `ClientOptions` after `ApplyURI`.
#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub cs: ConnString,
    pub app_name: String,
    pub auth: Option<Credential>,
    pub direct: Option<bool>,
    pub connect_timeout: Duration,
    pub compressors: Vec<String>,
    pub heartbeat_interval: Duration,
    pub hosts: Vec<String>,
    pub load_balanced: bool,
    pub local_threshold: Duration,
    pub read_concern_level: Option<String>,
    pub read_preference: ReadPref,
    pub replica_set: Option<String>,
    pub server_selection_timeout: Duration,
    pub socket_timeout: Option<Duration>,
    pub tls: Option<Tls>,
    pub zlib_level: Option<i64>,
    pub zstd_level: Option<i64>,
    pub retry_reads: bool,
}

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

/// Go's `*fs.PathError` text for a failed `os.ReadFile`.
fn read_file(path: &str) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| match e.raw_os_error() {
        Some(21) => Error::Go(format!("read {path}: is a directory")),
        Some(n) => Error::Go(format!("open {path}: {}", gonet::errno::errno_text(n))),
        None => unsupported(format!("reading {path}: {e}")),
    })
}

/// `addCACertFromFile`. A certificate gohttp's parser declines makes the outcome unknown.
fn add_ca_cert_from_file(cfg: &mut gohttp::tls::Config, file: &str) -> Result<()> {
    let data = read_file(file)?;
    let mut rest: &[u8] = &data;
    while !rest.is_empty() {
        let (block, r) = gohttp::pem::decode(rest);
        rest = r;
        let Some(block) = block else { break };
        if block.type_ == "CERTIFICATE"
            && block.headers.is_empty()
            && gohttp::x509::parse_certificate(&block.bytes).is_err()
        {
            return Err(unsupported(
                "a CA file certificate Go's x509 parser may judge differently",
            ));
        }
    }
    let pool = cfg.root_cas.get_or_insert_with(gohttp::x509::CertPool::new);
    if !pool.append_certs_from_pem(&data) {
        return Err(Error::Go(
            "the specified CA file does not contain any valid certificates".into(),
        ));
    }
    Ok(())
}

fn add_client_cert_from_separate_files(
    cfg: &mut gohttp::tls::Config,
    key_file: &str,
    cert_file: &str,
    password: &str,
) -> Result<()> {
    let key = read_file(key_file)?;
    let cert = read_file(cert_file)?;
    if key.len() > 64 * 1024 * 1024 {
        return Err(Error::Go("X.509 key must be less than 64 MiB".into()));
    }
    if cert.len() > 64 * 1024 * 1024 {
        return Err(Error::Go(
            "X.509 certificate must be less than 64 MiB".into(),
        ));
    }
    let mut data = key;
    data.push(b'\n');
    data.extend_from_slice(&cert);
    add_client_cert_from_bytes(cfg, &data, password)
}

/// `addClientCertFromBytes`: the certificate blocks and key blocks (with the text before
/// each, sliced as Go does), `tls.X509KeyPair`, and the leaf's `x509.ParseCertificate` (its
/// subject only names an X.509 user the driver never sends).
fn add_client_cert_from_bytes(
    cfg: &mut gohttp::tls::Config,
    data: &[u8],
    password: &str,
) -> Result<()> {
    let mut cert_blocks: Vec<&[u8]> = Vec::new();
    let mut key_blocks: Vec<std::borrow::Cow<'_, [u8]>> = Vec::new();
    let mut first_cert: Option<Vec<u8>> = None;
    let mut remaining: &[u8] = data;
    let mut start = 0usize;
    loop {
        let (block, rest) = gohttp::pem::decode(remaining);
        remaining = rest;
        let Some(block) = block else { break };
        let end = data.len() - remaining.len();
        if block.type_ == "CERTIFICATE" {
            let b = data.get(start..end).unwrap_or_default();
            cert_blocks.push(b);
            if first_cert.is_none() {
                first_cert = Some(block.bytes.clone());
            }
            start += b.len();
        } else if block.type_.ends_with("PRIVATE KEY") {
            let dek = block.headers.get("DEK-Info");
            let encrypted = dek.is_some() || block.type_.contains("ENCRYPTED PRIVATE KEY");
            if encrypted {
                if password.is_empty() {
                    return Err(Error::Go(
                        "no password provided to decrypt private key".into(),
                    ));
                }
                // x509.DecryptPEMBlock / pkcs8.ParsePKCS8PrivateKey, then pem.Encode of the
                // plaintext under the block's own type.
                let key = match dek {
                    Some(dek) => {
                        crate::pemkey::decrypt_pem_block(dek, &block.bytes, password.as_bytes())?
                    }
                    None => crate::pemkey::decrypt_pkcs8(&block.bytes, password.as_bytes())?,
                };
                key_blocks.push(crate::pemkey::pem_encode(&block.type_, &key).into());
                start = end;
            } else {
                let b = data.get(start..end).unwrap_or_default();
                key_blocks.push(b.into());
                start += b.len();
            }
        }
    }
    if cert_blocks.is_empty() {
        return Err(Error::Go("failed to find CERTIFICATE".into()));
    }
    if key_blocks.is_empty() {
        return Err(Error::Go("failed to find PRIVATE KEY".into()));
    }
    let certs = cert_blocks.join(&b'\n');
    let keys = key_blocks
        .iter()
        .map(|k| k.as_ref())
        .collect::<Vec<&[u8]>>()
        .join(&b'\n');
    let cert = gohttp::tls::x509_key_pair(&certs, &keys).map_err(from_gohttp)?;
    cfg.certificates.push(cert);
    if let Some(der) = first_cert
        && gohttp::x509::parse_certificate(&der).is_err()
    {
        return Err(unsupported(
            "a client certificate Go's x509 parser may judge differently",
        ));
    }
    Ok(())
}

/// A gohttp error as this crate's.
pub fn from_gohttp(e: gohttp::Error) -> Error {
    match e {
        gohttp::Error::Go(s) => Error::Go(s),
        gohttp::Error::Unsupported(s) => Error::Unsupported(s),
    }
}

/// `ApplyURI`: the options, and the error it records (Go keeps the options set before the
/// error, which `NewClient` uses first, e.g. to create the authenticator).
pub fn apply_uri(uri_text: &str, dns: &srv::Resolver) -> (Option<ClientOptions>, Option<Error>) {
    let cs = match uri::parse_with(uri_text, dns) {
        Ok(cs) => cs,
        Err(e) => return (None, Some(e)),
    };
    let mut o = ClientOptions {
        app_name: cs.app_name.clone(),
        auth: None,
        direct: None,
        connect_timeout: Duration::from_secs(30),
        compressors: Vec::new(),
        heartbeat_interval: Duration::from_secs(10),
        hosts: cs.hosts.clone(),
        load_balanced: false,
        local_threshold: Duration::from_millis(15),
        read_concern_level: None,
        read_preference: ReadPref::primary(),
        replica_set: None,
        server_selection_timeout: Duration::from_secs(30),
        socket_timeout: None,
        tls: None,
        zlib_level: None,
        zstd_level: None,
        retry_reads: true,
        cs: cs.clone(),
    };
    if cs.has_auth_parameters() {
        o.auth = Some(Credential {
            mechanism: cs.auth_mechanism.clone(),
            properties: cs.auth_mechanism_properties.clone(),
            source: cs.auth_source.clone(),
            username: cs.username.clone(),
            password: cs.password.clone(),
            password_set: cs.password_set,
        });
    }
    if let Some(c) = cs.connect {
        o.direct = Some(c == uri::ConnectMode::Single);
    }
    if let Some(d) = cs.direct_connection {
        o.direct = Some(d);
    }
    if let Some(t) = cs.connect_timeout {
        o.connect_timeout = t;
    }
    if !cs.compressors.is_empty() {
        o.compressors = cs.compressors.clone();
    }
    if let Some(h) = cs.heartbeat_interval {
        o.heartbeat_interval = h;
    }
    if let Some(lb) = cs.load_balanced {
        o.load_balanced = lb;
    }
    if let Some(l) = cs.local_threshold {
        o.local_threshold = l;
    }
    if !cs.read_concern_level.is_empty() {
        o.read_concern_level = Some(cs.read_concern_level.clone());
    }
    if !cs.read_preference.is_empty()
        || !cs.read_preference_tag_sets.is_empty()
        || cs.max_staleness.is_some()
    {
        let mode = match Mode::parse(&cs.read_preference) {
            Ok(m) => m,
            Err(e) => return (Some(o), Some(e)),
        };
        let staleness = cs.max_staleness.filter(|d| !d.is_zero());
        let has_opts = !cs.read_preference_tag_sets.is_empty() || staleness.is_some();
        if mode == Mode::Primary && has_opts {
            return (
                Some(o),
                Some(Error::Go(
                    "can not specify tags, max staleness, or hedge with mode primary".into(),
                )),
            );
        }
        o.read_preference = ReadPref {
            mode,
            tag_sets: cs.read_preference_tag_sets.clone(),
            max_staleness: staleness,
        };
    }
    if let Some(r) = cs.retry_reads {
        o.retry_reads = r;
    }
    if !cs.replica_set.is_empty() {
        o.replica_set = Some(cs.replica_set.clone());
    }
    if let Some(t) = cs.server_selection_timeout {
        o.server_selection_timeout = t;
    }
    if let Some(t) = cs.socket_timeout {
        o.socket_timeout = Some(t);
    }
    if cs.ssl {
        let mut cfg = gohttp::tls::Config::default();
        if let Some(ca) = &cs.ssl_ca_file
            && let Err(e) = add_ca_cert_from_file(&mut cfg, ca)
        {
            return (Some(o), Some(e));
        }
        if cs.ssl_insecure == Some(true) {
            cfg.insecure_skip_verify = true;
        }
        let password = cs
            .ssl_client_certificate_key_password
            .clone()
            .unwrap_or_default();
        let r = if let Some(f) = &cs.ssl_client_certificate_key_file {
            read_file(f).and_then(|d| add_client_cert_from_bytes(&mut cfg, &d, &password))
        } else if cs.ssl_certificate_file.is_some() || cs.ssl_private_key_file.is_some() {
            add_client_cert_from_separate_files(
                &mut cfg,
                cs.ssl_certificate_file.as_deref().unwrap_or_default(),
                cs.ssl_private_key_file.as_deref().unwrap_or_default(),
                &password,
            )
        } else {
            Ok(())
        };
        if let Err(e) = r {
            return (Some(o), Some(e));
        }
        o.tls = Some(Tls {
            config: cfg,
            disable_ocsp_endpoint_check: false,
            ocsp: None,
        });
    }
    if let Some(l) = cs.zlib_level {
        o.zlib_level = Some(l);
    }
    if let Some(l) = cs.zstd_level {
        o.zstd_level = Some(l);
    }
    if let (Some(d), Some(t)) = (cs.ssl_disable_ocsp_endpoint_check, o.tls.as_mut()) {
        t.disable_ocsp_endpoint_check = d;
    }
    (Some(o), None)
}

impl ClientOptions {
    /// `ClientOptions.validate()`.
    pub fn validate(&self) -> Result<()> {
        let go = |s: &str| Err(Error::Go(s.to_string()));
        if self.direct == Some(true) {
            if self.hosts.len() > 1 {
                return go("a direct connection cannot be made if multiple hosts are specified");
            }
            if self.cs.srv {
                return go("a direct connection cannot be made if an SRV URI is used");
            }
        }
        if let (Some(max), Some(min)) = (self.cs.max_pool_size, self.cs.min_pool_size)
            && max != 0
            && min > max
        {
            return Err(Error::Go(format!(
                "minPoolSize must be less than or equal to maxPoolSize, got minPoolSize={min} maxPoolSize={max}"
            )));
        }
        if self.load_balanced {
            if self.hosts.len() > 1 {
                return go("loadBalanced cannot be set to true if multiple hosts are specified");
            }
            if self.replica_set.is_some() {
                return go("loadBalanced cannot be set to true if a replica set name is specified");
            }
            if self.direct == Some(true) {
                return go(
                    "loadBalanced cannot be set to true if the direct connection option is specified",
                );
            }
        }
        if self.cs.srv_max_hosts > 0 {
            if self.replica_set.is_some() {
                return go(
                    "srvMaxHosts cannot be a positive value if a replica set name is specified",
                );
            }
            if self.load_balanced {
                return go("srvMaxHosts cannot be a positive value if loadBalanced is set to true");
            }
        }
        if let Some(a) = &self.auth
            && a.mechanism == "MONGODB-OIDC"
        {
            if !a.password.is_empty() {
                return go("password must not be set for the MONGODB-OIDC auth mechanism");
            }
            if a.prop("ALLOWED_HOSTS").is_some_and(|v| !v.is_empty()) {
                return go("Cannot specify ALLOWED_HOSTS without an OIDCHumanCallback");
            }
            if let Some(env) = a.prop("ENVIRONMENT") {
                let resource = a.prop("TOKEN_RESOURCE").unwrap_or_default();
                match env {
                    "gcp" | "azure" => {
                        if resource.is_empty() {
                            return Err(Error::Go(format!(
                                "\"TOKEN_RESOURCE\" must be set for the {env} \"ENVIRONMENT\""
                            )));
                        }
                    }
                    _ => {
                        if !resource.is_empty() {
                            return Err(Error::Go(format!(
                                "\"TOKEN_RESOURCE\" must not be set for the {env} \"ENVIRONMENT\""
                            )));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// The authenticator `auth.CreateAuthenticator` builds (the registry is keyed by the exact
/// mechanism name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    Default,
    ScramSha1,
    ScramSha256,
    MongoDbCr,
    Plain,
    X509,
    Aws,
    Oidc,
}

/// `auth.CreateAuthenticator(name, cred)`: the authenticator, or the error `NewClient` wraps
/// in `error creating authenticator: `.
pub fn create_authenticator(cred: &Credential) -> Result<Mechanism> {
    let wrap = |m: String| Error::Go(format!("error creating authenticator: {m}"));
    // newScramSHA256Authenticator (also inside the default authenticator) SASLprep's the
    // password here.
    if matches!(cred.mechanism.as_str(), "" | "SCRAM-SHA-256")
        && let Err(f) = crate::saslprep::prepare(&cred.password)
    {
        return Err(match f {
            crate::saslprep::Failure::Unsupported(u) => unsupported(u),
            crate::saslprep::Failure::Go(e) if cred.mechanism.is_empty() => wrap(format!(
                "failed to create internal authenticator: error SASLprepping password: {e}"
            )),
            crate::saslprep::Failure::Go(e) => wrap(format!("error SASLprepping password: {e}")),
        });
    }
    match cred.mechanism.as_str() {
        "" => Ok(Mechanism::Default),
        "SCRAM-SHA-1" => Ok(Mechanism::ScramSha1),
        "SCRAM-SHA-256" => Ok(Mechanism::ScramSha256),
        "MONGODB-CR" => Ok(Mechanism::MongoDbCr),
        "PLAIN" => Ok(Mechanism::Plain),
        "GSSAPI" => Err(wrap(
            "GSSAPI support not enabled during build (-tags gssapi)".into(),
        )),
        "MONGODB-X509" => Ok(Mechanism::X509),
        "MONGODB-AWS" => {
            if !cred.source.is_empty() && cred.source != "$external" {
                return Err(wrap("MONGODB-AWS source must be empty or $external".into()));
            }
            Ok(Mechanism::Aws)
        }
        "MONGODB-OIDC" => {
            if !cred.source.is_empty() && cred.source != "$external" {
                return Err(wrap(
                    "MONGODB-OIDC source must be empty or $external".into(),
                ));
            }
            if !cred.password.is_empty() {
                return Err(wrap(
                    "password cannot be specified for \"MONGODB-OIDC\"".into(),
                ));
            }
            if let Some(env) = cred.prop("ENVIRONMENT") {
                let l = env.to_lowercase();
                if (l == "azure" || l == "gcp") && cred.prop("TOKEN_RESOURCE").is_none() {
                    return Err(wrap(format!(
                        "\"TOKEN_RESOURCE\" must be specified for {} \"ENVIRONMENT\"",
                        crate::gostr::quote(env)?
                    )));
                }
            }
            Ok(Mechanism::Oidc)
        }
        other => Err(wrap(format!("unknown authenticator: {other}"))),
    }
}

/// What `mongo.NewClient` decides before any I/O: the options and the authenticator, or the
/// error `mongo.Connect` returns.
pub fn new_client(
    uri_text: &str,
    dns: &srv::Resolver,
) -> Result<(ClientOptions, Option<Mechanism>)> {
    let (opts, err) = apply_uri(uri_text, dns);
    let mut mech = None;
    if let Some(o) = &opts
        && let Some(cred) = &o.auth
    {
        mech = Some(create_authenticator(cred)?);
    }
    if let Some(e) = err {
        return Err(e);
    }
    let Some(opts) = opts else {
        return Err(unsupported("ApplyURI without options or error"));
    };
    opts.validate()?;
    Ok((opts, mech))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(u: &str) -> String {
        match new_client(u, &srv::Resolver::none()) {
            Err(Error::Go(m)) => m,
            other => panic!("{u}: {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn error_order() {
        assert_eq!(
            err("mongodb://u:p@h/d?authMechanism=GSSAPI&readPreference=bogus"),
            "error creating authenticator: GSSAPI support not enabled during build (-tags gssapi)"
        );
        assert_eq!(
            err("mongodb://h/d?readPreference=bogus"),
            "unknown read preference bogus"
        );
        assert_eq!(
            err("mongodb://h/d?readPreferenceTags=dc:a"),
            "unknown read preference "
        );
        assert_eq!(
            err("mongodb://h/d?readPreference=primary&readPreferenceTags=dc:a"),
            "can not specify tags, max staleness, or hedge with mode primary"
        );
        assert_eq!(
            err("mongodb://u:p@h/d?authMechanism=scram-sha-1"),
            "error creating authenticator: unknown authenticator: scram-sha-1"
        );
        assert_eq!(
            err("mongodb://h/d?minPoolSize=5&maxPoolSize=2"),
            "minPoolSize must be less than or equal to maxPoolSize, got minPoolSize=5 maxPoolSize=2"
        );
        assert_eq!(
            err("mongodb://h/d?tls=true&tlsCAFile=/nonexistent/ca.pem"),
            "open /nonexistent/ca.pem: no such file or directory"
        );
    }
}

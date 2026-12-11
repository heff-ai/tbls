//! TLS for the MySQL connection: go-sql-driver's `tls` DSN parameter (`true`, `skip-verify`,
//! `preferred`, a registered config name) and tbls' `dsn.tls` registration
//! (`datasource/ssl.go` `registerMySQLTLS`), on `gohttp`'s ports of Go's `crypto/tls` and
//! `crypto/x509`.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use gohttp::tls;
use gohttp::x509::CertPool;
use schema_rs::{Error, Result};

/// A `tls.Config` as go-sql-driver uses it.
#[derive(Clone)]
pub struct TlsSetup {
    /// The Go `tls.Config` fields this port reproduces.
    pub cfg: tls::Config,
    /// `VerifyConnection = verifyServerCertificate(pool)` (chain check, no host name).
    pub verify_ca: Option<CertPool>,
    /// `AllowFallbackToPlaintext` (`tls=preferred`).
    pub fallback: bool,
}

impl std::fmt::Debug for TlsSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsSetup")
            .field("server_name", &self.cfg.server_name)
            .field("insecure_skip_verify", &self.cfg.insecure_skip_verify)
            .field("verify_ca", &self.verify_ca.is_some())
            .field("fallback", &self.fallback)
            .finish_non_exhaustive()
    }
}

static REGISTRY: Mutex<Vec<(String, TlsSetup)>> = Mutex::new(Vec::new());
static COUNTER: AtomicU64 = AtomicU64::new(0);

/// `mysql.RegisterTLSConfig(name, cfg)`.
fn register(name: &str, setup: TlsSetup) {
    let mut r = REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    r.retain(|(n, _)| n != name);
    r.push((name.to_string(), setup));
}

/// `getTLSConfigClone(name)`.
pub(crate) fn registered(name: &str) -> Option<TlsSetup> {
    let r = REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    r.iter().find(|(n, _)| n == name).map(|(_, s)| s.clone())
}

pub(crate) fn from_http(e: gohttp::Error) -> Error {
    match e {
        gohttp::Error::Go(t) => Error::Go(t),
        // gohttp's own site, passed on unchanged.
        gohttp::Error::Unsupported(r) => Error::Unsupported(format!("gohttp: {r}")),
    }
}

/// `os.ReadFile`'s `*PathError` text on the running OS (`gosys`).
fn read_file(path: &str) -> Result<Vec<u8>> {
    gosys::osfile::read_file(path).map_err(|e| match e {
        gosys::osfile::FileError::Go(t) => Error::Go(t),
        // No errno (an error the OS layer made itself): Go's `op path: err` shape.
        gosys::osfile::FileError::Unsupported(r) => Error::Go(format!("open {path}: {r}")),
    })
}

/// tbls `registerMySQLTLS` after its `tls` parameter check: `identity` is
/// `verify: identity` or an explicit `tls=true`. Returns the registered name.
pub fn register_dsn_tls(ca: &str, cert: &str, key: &str, identity: bool) -> Result<String> {
    let mut cfg = tls::Config::default();
    let mut pool = None;
    if !ca.is_empty() {
        let pem = read_file(ca).map_err(|e| match e {
            Error::Go(t) => Error::Go(format!("failed to read dsn.tls.ca: {t}")),
            u => u,
        })?;
        let mut p = CertPool::new();
        if !p.append_certs_from_pem(&pem) {
            return Err(Error::Go(format!(
                "failed to parse CA certificate from dsn.tls.ca: {ca}"
            )));
        }
        pool = Some(p);
    }
    let mut verify_ca = None;
    if identity {
        cfg.root_cas = pool;
    } else if pool.is_some() {
        cfg.insecure_skip_verify = true;
        verify_ca = pool;
    } else {
        cfg.insecure_skip_verify = true;
    }
    if !cert.is_empty() {
        let pair = tls::load_x509_key_pair(cert, key).map_err(|e| match e {
            gohttp::Error::Go(t) => {
                Error::Go(format!("failed to load dsn.tls.cert/dsn.tls.key: {t}"))
            }
            u => from_http(u),
        })?;
        cfg.certificates = vec![pair];
        cfg.get_client_certificate = true;
    }
    let name = format!("tbls-dsn-{}", COUNTER.fetch_add(1, Ordering::SeqCst) + 1);
    register(
        &name,
        TlsSetup {
            cfg,
            verify_ca,
            fallback: false,
        },
    );
    Ok(name)
}

/// The `tls` DSN parameter (`cfg.TLSConfig`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TlsParam {
    /// `false` or unset.
    #[default]
    Off,
    True,
    SkipVerify,
    Preferred,
    /// A registered config name.
    Named(String),
}

impl TlsParam {
    /// The `TLSConfig` string as `Config.normalize` reads it.
    pub fn from_config(s: &str) -> TlsParam {
        match s {
            "false" | "" => TlsParam::Off,
            "true" => TlsParam::True,
            "skip-verify" => TlsParam::SkipVerify,
            "preferred" => TlsParam::Preferred,
            n => TlsParam::Named(n.to_string()),
        }
    }

    /// `Config.normalize`: the `tls.Config` (`None`: no TLS), with `ServerName` set to the
    /// host of `addr` unless verification is skipped.
    pub(crate) fn setup(&self, addr: &str) -> Result<Option<TlsSetup>> {
        let mut s = match self {
            TlsParam::Off => return Ok(None),
            TlsParam::True => TlsSetup {
                cfg: tls::Config::default(),
                verify_ca: None,
                fallback: false,
            },
            TlsParam::SkipVerify | TlsParam::Preferred => TlsSetup {
                cfg: tls::Config {
                    insecure_skip_verify: true,
                    ..tls::Config::default()
                },
                verify_ca: None,
                fallback: *self == TlsParam::Preferred,
            },
            TlsParam::Named(n) => registered(n)
                .ok_or_else(|| Error::Go(format!("invalid value / unknown config name: {n}")))?,
        };
        if s.cfg.server_name.is_empty()
            && !s.cfg.insecure_skip_verify
            && let Some((host, _)) = crate::dsn::split_host_port(addr)
        {
            s.cfg.server_name = host;
        }
        Ok(Some(s))
    }
}

/// `verifyServerCertificate(pool)` on the peer chain (leaf first).
pub(crate) fn verify_server_certificate(pool: &CertPool, certs: &[Vec<u8>]) -> Result<()> {
    let Some((leaf, rest)) = certs.split_first() else {
        return Err(Error::Go("no server certificate presented".into()));
    };
    let mut opts = gohttp::x509::VerifyOptions {
        roots: Some(pool.clone()),
        ..Default::default()
    };
    for der in rest {
        opts.intermediates
            .add_cert(gohttp::x509::parse_certificate(der).map_err(from_http)?);
    }
    let leaf = gohttp::x509::parse_certificate(leaf).map_err(from_http)?;
    gohttp::x509::verify(&leaf, &opts).map_err(|e| match e {
        gohttp::Error::Go(t) => Error::Go(format!(
            "failed to verify server certificate against dsn.tls.ca: {t}"
        )),
        u => from_http(u),
    })
}

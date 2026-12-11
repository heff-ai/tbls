//! lib/pq v1.12.3 `ssl.go`: the `tls.Config` for an sslmode (`ssl`, `sslClientCertificates`,
//! `sslCertificateAuthority`, `sslAppendIntermediates`) and `pqutil.SSLKeyPermissions`, on
//! `gohttp`'s ports of Go's `crypto/tls` and `crypto/x509`.
//!
//! Not reproduced (`Unsupported`): renegotiation requests from the server (lib/pq sets
//! `RenegotiateFreelyAsClient`; PostgreSQL 9.5+ never renegotiates), and whatever `gohttp`
//! declines (TLS below 1.2, key types the RustCrypto provider lacks, ...).

use gohttp::tls;
use gohttp::x509::CertPool;
use schema_rs::{Error, Result};

use crate::pq::config::{Config, Env, pq_home};
use crate::pq::{go, unsupported};

/// What lib/pq's upgrade function does: `tls.Client(conn, cfg)` and, for verify-ca (or
/// require with a root certificate), a handshake and a chain check without host name.
pub(crate) struct Upgrade {
    pub cfg: tls::Config,
    pub verify_ca_only: bool,
}

pub(crate) fn from_http(e: gohttp::Error) -> Error {
    match e {
        gohttp::Error::Go(t) => Error::Go(t),
        gohttp::Error::Unsupported(r) => Error::Unsupported(format!("gohttp: {r}")),
    }
}

/// Go's `*os.PathError` text (`op path: errno text`) on the running OS.
fn path_error(op: &str, path: &str, e: &std::io::Error) -> Error {
    match gosys::oserror::path_error_any(op, path, e) {
        Ok(t) => go(t),
        Err(r) => unsupported(r),
    }
}

/// `pqutil.ErrNotExists`: ENOENT or ENOTDIR (windows: file or path not found).
fn not_exists(e: &std::io::Error) -> bool {
    gosys::osfile::is_enoent_or_enotdir(e)
}

/// `os.ReadFile`.
fn read_file(path: &str) -> Result<Vec<u8>> {
    gosys::osfile::read_file(path).map_err(|e| match e {
        gosys::osfile::FileError::Go(t) => go(t),
        gosys::osfile::FileError::Unsupported(r) => unsupported(r),
    })
}

#[cfg(unix)]
const ERR_SSL_KEY_HAS_WORLD_PERMISSIONS: &str = "pq: private key has world access; permissions should be u=rw,g=r (0640) if owned by root, or u=rw (0600), or less";

/// `pqutil.SSLKeyPermissions`: nothing to check on windows (`perm_unsupported.go`).
#[cfg(windows)]
fn ssl_key_permissions(_key: &str) -> Result<()> {
    Ok(())
}

/// `pqutil.SSLKeyPermissions`.
#[cfg(unix)]
fn ssl_key_permissions(key: &str) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let m = std::fs::metadata(key).map_err(|e| path_error("stat", key, &e))?;
    let perm = m.permissions().mode() & 0o777;
    if perm & !0o600 == 0 {
        return Ok(());
    }
    if m.uid() == 0 && perm & !0o640 == 0 {
        return Ok(());
    }
    Err(go(ERR_SSL_KEY_HAS_WORLD_PERMISSIONS))
}

/// lib/pq `ssl(cfg, mode)`: `None` when no upgrade takes place.
pub(crate) fn tls_upgrade(cfg: &Config, mode: &str, env: &Env) -> Result<Option<Upgrade>> {
    if matches!(mode, "disable" | "allow") {
        return Ok(None);
    }
    let home = pq_home(env, true)?;
    let mut cfg = cfg.clone();
    let mut t = tls::Config::default();
    let mut verify_ca_only = false;
    let use_ssl = matches!(mode, "prefer" | "require" | "verify-ca" | "verify-full");
    if use_ssl && !cfg.ssl_inline && cfg.ssl_root_cert.is_empty() && !home.is_empty() {
        let f = gosys::filepath::join(&[&home, "root.crt"]);
        if std::fs::metadata(&f).is_ok() {
            cfg.ssl_root_cert = f;
        }
    }
    match mode {
        "disable" | "allow" => return Ok(None),
        "" | "require" | "prefer" => {
            t.insecure_skip_verify = true;
            if !cfg.ssl_root_cert.is_empty() {
                if cfg.ssl_inline || std::fs::metadata(&cfg.ssl_root_cert).is_ok() {
                    verify_ca_only = true;
                } else if cfg.ssl_root_cert != "system" {
                    cfg.ssl_root_cert.clear();
                }
            }
        }
        "verify-ca" => {
            t.insecure_skip_verify = true;
            verify_ca_only = true;
        }
        "verify-full" => t.server_name = cfg.host.clone(),
        m => return Err(unsupported(format!("sslmode {m}"))),
    }
    (t.min_version, t.max_version) = cfg.ssl_protocol_versions();
    if cfg.ssl_sni {
        t.server_name = cfg.host.clone();
    }
    let client = ssl_client_certificates(&cfg, &home)?;
    let root_pem = ssl_certificate_authority(&mut t, &cfg)?;
    if let Some(mut c) = client {
        if !cfg.ssl_root_cert.is_empty()
            && let Some(pem) = &root_pem
        {
            c.certificate.extend(intermediates(pem)?);
        }
        t.certificates = vec![c];
        t.get_client_certificate = true;
    }
    Ok(Some(Upgrade {
        cfg: t,
        verify_ca_only,
    }))
}

/// `sslClientCertificates`.
fn ssl_client_certificates(cfg: &Config, home: &str) -> Result<Option<tls::Certificate>> {
    if cfg.ssl_inline {
        return tls::x509_key_pair(cfg.ssl_cert.as_bytes(), cfg.ssl_key.as_bytes())
            .map(Some)
            .map_err(from_http);
    }
    // Only load client certificate and key if the setting is not blank, like libpq.
    let cert = if cfg.ssl_cert.is_empty() && !home.is_empty() {
        gosys::filepath::join(&[home, "postgresql.crt"])
    } else {
        cfg.ssl_cert.clone()
    };
    if cert.is_empty() {
        return Ok(None);
    }
    if let Err(e) = std::fs::metadata(&cert) {
        if not_exists(&e) {
            return Ok(None);
        }
        return Err(path_error("stat", &cert, &e));
    }
    let key = if cfg.ssl_key.is_empty() && !home.is_empty() {
        gosys::filepath::join(&[home, "postgresql.key"])
    } else {
        cfg.ssl_key.clone()
    };
    if !key.is_empty() {
        ssl_key_permissions(&key)?;
    }
    tls::load_x509_key_pair(&cert, &key)
        .map(Some)
        .map_err(from_http)
}

/// `sslCertificateAuthority`: the root PEM when one was loaded.
fn ssl_certificate_authority(t: &mut tls::Config, cfg: &Config) -> Result<Option<Vec<u8>>> {
    if cfg.ssl_root_cert.is_empty() || cfg.ssl_root_cert == "system" {
        return Ok(None);
    }
    let pem = if cfg.ssl_inline {
        cfg.ssl_root_cert.as_bytes().to_vec()
    } else {
        read_file(&cfg.ssl_root_cert)?
    };
    let mut pool = CertPool::new();
    if !pool.append_certs_from_pem(&pem) {
        return Err(go("pq: couldn't parse pem from sslrootcert"));
    }
    t.root_cas = Some(pool);
    Ok(Some(pem))
}

/// `sslAppendIntermediates`: the CA certificates in the root PEM that are not self-issued.
fn intermediates(pem: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut rest = pem;
    loop {
        let (block, r) = gohttp::pem::decode(rest);
        rest = r;
        let Some(block) = block else { break };
        if block.type_ != "CERTIFICATE" {
            continue;
        }
        // Go skips what `x509.ParseCertificate` rejects; this parser may reject more.
        let c = gohttp::x509::parse_certificate(&block.bytes).map_err(|e| {
            unsupported(format!(
                "sslrootcert certificate the port cannot parse: {e}"
            ))
        })?;
        if c.is_ca && c.raw_issuer != c.raw_subject {
            out.push(block.bytes);
        }
    }
    Ok(out)
}

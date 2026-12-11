//! gosnowflake v2.4.0's CRL checks (`crl.go`, `certRevocationCheckMode=ADVISORY|ENABLED`): a
//! `VerifyPeerCertificate` callback on every gosnowflake transport that checks each
//! non-root certificate of the verified chains against the CRLs of its distribution points,
//! with the process-wide in-memory cache, the on-disk cache (`SNOWFLAKE_CRL_ON_DISK_CACHE_DIR`
//! or `~/.cache/snowflake/crls`), the hourly cache cleaner and Go's outcome rules. CRLs are
//! parsed as `x509.ParseRevocationList` does (`crypto/x509` of Go 1.27.3) and their
//! signatures checked with `crates/gohttp` (`Certificate.CheckSignature`).
//!
//! What Go does at warn/debug level only (every download and validation failure) is not
//! printed, as in Go at the default level. Declines: CRL DER this parser is not sure Go
//! judges the same way (non-canonical times, T61/BMP strings, unusual name attributes, RSA-PSS
//! parameters), `SNOWFLAKE_CRL_CACHE_VALIDITY_TIME` and `SNOWFLAKE_CRL_ON_DISK_CACHE_REMOVAL_DELAY`
//! (`time.ParseDuration`). ADR-019: gosnowflake's `client_crl_stats` telemetry event (URL,
//! size, timings of each download) is not produced.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gohttp::x509::Certificate;

use crate::config::{CertRevocationCheckMode, Config};
use crate::errors::{Error, Result, go, unsupported};
use crate::log::Logger;
use crate::transport::{DsnProxy, HttpRequest, Transport};

/// `defaultCrlCacheValidityTime` (nanoseconds; a Go `time.Duration` may be negative).
const DEFAULT_VALIDITY: i64 = 24 * 3600 * 1_000_000_000;
/// `defaultCrlOnDiskCacheRemovalDelay`.
const DEFAULT_REMOVAL_DELAY: i64 = 7 * 24 * 3600 * 1_000_000_000;

/// `t.Add(d)` for a signed duration in nanoseconds.
fn add_ns(t: SystemTime, ns: i64) -> SystemTime {
    let d = Duration::from_nanos(ns.unsigned_abs());
    if ns >= 0 {
        t.checked_add(d).unwrap_or(t)
    } else {
        t.checked_sub(d).unwrap_or(UNIX_EPOCH)
    }
}
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MAX_SIZE: i64 = 20 * 1024 * 1024;
const TICK: Duration = Duration::from_secs(3600);

/// A parsed `x509.RevocationList` (the fields gosnowflake reads).
#[derive(Debug, Clone)]
struct Crl {
    raw: Vec<u8>,
    raw_tbs: Vec<u8>,
    /// The AlgorithmIdentifier's content.
    sig_alg: Vec<u8>,
    signature: Vec<u8>,
    raw_issuer: Vec<u8>,
    this_update: i64,
    /// `None`: absent (Go's zero time).
    next_update: Option<i64>,
    /// Serial numbers (INTEGER content, minimal).
    revoked: Vec<Vec<u8>>,
    /// (OID content, value) of the CRL extensions.
    extensions: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Crl {
    /// `NextUpdate` as Unix seconds (Go's zero time when absent).
    fn next(&self) -> i64 {
        self.next_update.unwrap_or(ZERO_TIME)
    }
}

const ZERO_TIME: i64 = -62_135_596_800;

/// The process-wide cache state (`crlInMemoryCache`, `crlCacheCleaner`).
struct State {
    cleaner: Option<Cleaner>,
    memory: HashMap<String, (Crl, SystemTime)>,
    cleanup_started: bool,
}

#[derive(Clone)]
struct Cleaner {
    validity: i64,
    removal_delay: i64,
    dir: String,
}

static STATE: std::sync::LazyLock<Mutex<State>> = std::sync::LazyLock::new(|| {
    Mutex::new(State {
        cleaner: None,
        memory: HashMap::new(),
        cleanup_started: false,
    })
});

fn lock() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|p| p.into_inner())
}

/// `crlValidator`.
pub struct Validator {
    enabled: bool,
    allow_without_url: bool,
    memory_disabled: bool,
    disk_disabled: bool,
    max_size: i64,
    transport: Arc<dyn Transport>,
    timeout: Duration,
}

/// The revocation check `createTransport` puts on gosnowflake's transports: CRL when
/// `certRevocationCheckMode` is not DISABLED, else OCSP when enabled, else none.
pub fn revocation_hook(
    cfg: &Config,
    logger: &Logger,
) -> Result<Option<gohttp::tls::VerifyPeerCertificate>> {
    if cfg.cert_revocation_check_mode != CertRevocationCheckMode::Disabled {
        let v = Validator::for_config(cfg, logger)?;
        return Ok(Some(v.hook()));
    }
    Ok(crate::ocsp::Validator::for_config(cfg, logger)?.map(|v| v.hook()))
}

impl Validator {
    /// `createCRLValidator` (and `newCrlValidator`'s `initCrlCacheCleaner`), then
    /// `startPeriodicCacheCleanup`.
    pub fn for_config(cfg: &Config, logger: &Logger) -> Result<Arc<Validator>> {
        init_cleaner(logger)?;
        let transport: Arc<dyn Transport> = Arc::new(crate::transport::GoHttp::with(
            crate::transport::TransportKind::Ocsp,
            DsnProxy::from_config(cfg).as_ref(),
        )?);
        let v = Arc::new(Validator {
            enabled: cfg.cert_revocation_check_mode == CertRevocationCheckMode::Enabled,
            allow_without_url: cfg.crl_allow_certificates_without_crl_url
                == crate::config::Bool::True,
            memory_disabled: cfg.crl_in_memory_cache_disabled,
            disk_disabled: cfg.crl_on_disk_cache_disabled,
            max_size: if cfg.crl_download_max_size != 0 {
                cfg.crl_download_max_size
            } else {
                DEFAULT_MAX_SIZE
            },
            transport,
            timeout: if cfg.crl_http_client_timeout.is_zero() {
                DEFAULT_TIMEOUT
            } else {
                cfg.crl_http_client_timeout
            },
        });
        start_cleanup(None);
        Ok(v)
    }

    /// The `tls.Config.VerifyPeerCertificate` hook (`verifyPeerCertificates`).
    pub fn hook(self: &Arc<Self>) -> gohttp::tls::VerifyPeerCertificate {
        let v = Arc::clone(self);
        gohttp::tls::VerifyPeerCertificate(Arc::new(move |_raw, chains| {
            v.verify(chains).map_err(|e| match e {
                Error::Go(m) => gohttp::Error::Go(m),
                Error::Unsupported(r) => gohttp::Error::Unsupported(r),
            })
        }))
    }

    fn verify(&self, chains: &[Vec<Vec<u8>>]) -> Result<()> {
        let mut parsed = Vec::with_capacity(chains.len());
        for ch in chains {
            let mut certs = Vec::with_capacity(ch.len());
            for der in ch {
                certs.push(gohttp::x509::parse_certificate(der).map_err(|e| match e {
                    gohttp::Error::Go(m) | gohttp::Error::Unsupported(m) => {
                        unsupported(format!("re-parsing a verified certificate: {m}"))
                    }
                })?);
            }
            parsed.push(certs);
        }
        let results = self.validate_chains(&parsed)?;
        let mut all_revoked = true;
        for r in &results {
            if *r == ChainResult::Unrevoked {
                return Ok(());
            }
            if *r != ChainResult::Revoked {
                all_revoked = false;
            }
        }
        if all_revoked {
            return Err(go(
                "every verified certificate chain contained revoked certificates",
            ));
        }
        if !self.enabled {
            return Ok(());
        }
        Err(go("certificate revocation check failed"))
    }

    /// `validateChains`.
    fn validate_chains(&self, chains: &[Vec<Certificate>]) -> Result<Vec<ChainResult>> {
        // make([]crlValidationResult, n): the zero value is crlRevoked.
        let mut results = vec![ChainResult::Revoked; chains.len()];
        for (i, chain) in chains.iter().enumerate() {
            results[i] = ChainResult::Unrevoked;
            for (j, cert) in chain.iter().enumerate() {
                if j == chain.len() - 1 {
                    continue;
                }
                if is_short_lived(cert) {
                    continue;
                }
                let dps = crl_distribution_points(cert)?;
                if dps.is_empty() {
                    if self.allow_without_url {
                        continue;
                    }
                    results[i] = ChainResult::Error;
                    continue;
                }
                match self.validate_certificate(cert, &dps, &chain[j + 1])? {
                    CertResult::Revoked => {
                        results[i] = ChainResult::Revoked;
                        break;
                    }
                    CertResult::Error => {
                        results[i] = ChainResult::Error;
                        continue;
                    }
                    CertResult::Unrevoked => {}
                }
            }
            if results[i] == ChainResult::Unrevoked {
                break;
            }
        }
        Ok(results)
    }

    /// `validateCertificate`.
    fn validate_certificate(
        &self,
        cert: &Certificate,
        dps: &[String],
        parent: &Certificate,
    ) -> Result<CertResult> {
        let mut any_error = false;
        for url in dps {
            match self.validate_against_url(cert, url, parent)? {
                CertResult::Revoked => return Ok(CertResult::Revoked),
                CertResult::Error => any_error = true,
                CertResult::Unrevoked => {}
            }
        }
        Ok(if any_error {
            CertResult::Error
        } else {
            CertResult::Unrevoked
        })
    }

    /// `validateCrlAgainstCrlURL`.
    fn validate_against_url(
        &self,
        cert: &Certificate,
        url: &str,
        parent: &Certificate,
    ) -> Result<CertResult> {
        let now = SystemTime::now();
        let now_s = unix(now);
        let validity = lock()
            .cleaner
            .as_ref()
            .map_or(DEFAULT_VALIDITY, |c| c.validity);
        let (mut crl, mut download) = match self.cached(url)? {
            Some((c, t)) => (Some(c), Some(t)),
            None => (None, None),
        };
        let needs_fresh = match (&crl, download) {
            (Some(c), Some(t)) => c.next() < now_s || add_ns(t, validity) < now,
            _ => true,
        };
        let mut should_update = false;
        if needs_fresh {
            let (mut new_crl, new_time) = match self.download(url)? {
                Some((c, t)) => (Some(c), Some(t)),
                None => (None, None),
            };
            if new_crl.as_ref().is_some_and(|c| c.next() < now_s) {
                new_crl = None;
                if crl.is_none() {
                    return Ok(CertResult::Error);
                }
            }
            should_update = match (&new_crl, &crl) {
                (Some(_), None) => true,
                (Some(n), Some(c)) => n.this_update > c.this_update,
                _ => false,
            };
            if should_update {
                crl = new_crl;
                download = new_time;
            } else if !crl.as_ref().is_some_and(|c| c.next() > now_s) {
                return Ok(CertResult::Error);
            }
        }
        let Some(crl) = crl else {
            return Ok(CertResult::Error);
        };
        if !validate_crl(&crl, parent, url)? {
            return Ok(CertResult::Error);
        }
        if should_update {
            self.update_cache(url, &crl, download.unwrap_or(now))?;
        }
        if crl.revoked.contains(&cert.serial) {
            return Ok(CertResult::Revoked);
        }
        Ok(CertResult::Unrevoked)
    }

    /// `getFromCache`.
    fn cached(&self, url: &str) -> Result<Option<(Crl, SystemTime)>> {
        if !self.memory_disabled
            && let Some((c, t)) = lock().memory.get(url)
        {
            return Ok(Some((c.clone(), *t)));
        }
        if self.disk_disabled {
            return Ok(None);
        }
        let path = url_to_path(url);
        let Ok(md) = std::fs::metadata(&path) else {
            return Ok(None);
        };
        let Ok(bytes) = std::fs::read(&path) else {
            return Ok(None);
        };
        let Some(crl) = parse_revocation_list(&bytes)? else {
            return Ok(None);
        };
        let Ok(modified) = md.modified() else {
            return Err(unsupported("a CRL file without a modification time"));
        };
        if !self.memory_disabled {
            lock()
                .memory
                .insert(url.to_string(), (crl.clone(), modified));
        }
        Ok(Some((crl, modified)))
    }

    /// `updateCache`.
    fn update_cache(&self, url: &str, crl: &Crl, download: SystemTime) -> Result<()> {
        if !self.memory_disabled {
            lock()
                .memory
                .insert(url.to_string(), (crl.clone(), download));
        }
        if self.disk_disabled {
            return Ok(());
        }
        let path = url_to_path(url);
        let dir = gosys::filepath::dir(&path);
        let parent = gosys::filepath::dir(&dir);
        if mkdir_all(&parent, 0o755).is_err() {
            return Ok(());
        }
        match mkdir(&dir, 0o700) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                        .is_err()
                    {
                        return Ok(());
                    }
                }
            }
            Err(_) => return Ok(()),
        }
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        if let Ok(mut f) = o.open(&path) {
            use std::io::Write;
            let _ = f.write_all(&crl.raw);
        }
        Ok(())
    }

    /// `downloadCrl`: the CRL and the time the download started, or `None` (Go logs the
    /// error at warn level).
    fn download(&self, url: &str) -> Result<Option<(Crl, SystemTime)>> {
        let now = SystemTime::now();
        let req = HttpRequest {
            method: "GET".into(),
            url: url.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout: self.timeout,
        };
        let resp = match self.transport.round_trip(&req) {
            Ok(r) => r,
            Err(crate::transport::TransportError::Unsupported(r)) => return Err(unsupported(r)),
            Err(_) => return Ok(None),
        };
        if resp.status >= 400 {
            return Ok(None);
        }
        let cl = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
            .and_then(|(_, v)| v.trim().parse::<i64>().ok())
            .unwrap_or(-1);
        let mut max = cl;
        if max <= 0 || max > self.max_size {
            max = self.max_size;
        }
        let limit = usize::try_from(max.max(0)).unwrap_or(usize::MAX);
        let body = if resp.body.len() >= limit {
            &resp.body[..limit]
        } else {
            match &resp.body_err {
                None => &resp.body[..],
                Some(Error::Go(_)) => return Ok(None),
                Some(e) => return Err(e.clone()),
            }
        };
        if self.max_size > 0 && body.len() as i64 >= self.max_size {
            return Ok(None);
        }
        Ok(parse_revocation_list(body)?.map(|c| (c, now)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainResult {
    Revoked,
    Unrevoked,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CertResult {
    Revoked,
    Unrevoked,
    Error,
}

fn unix(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64) - 1,
    }
}

/// `isShortLivedCertificate`.
fn is_short_lived(cert: &Certificate) -> bool {
    const MAR_15_2024: i64 = 1_710_460_800;
    const MAR_15_2026: i64 = 1_773_532_800;
    if cert.not_before < MAR_15_2024 {
        return false;
    }
    let mut max = 7 * 24 * 3600;
    if cert.not_before < MAR_15_2026 {
        max = 10 * 24 * 3600;
    }
    max += 60;
    max > cert.not_after - cert.not_before
}

/// `filepath.Join(onDiskCacheDir, url.QueryEscape(crlURL))`.
fn url_to_path(url: &str) -> String {
    let dir = lock()
        .cleaner
        .as_ref()
        .map(|c| c.dir.clone())
        .unwrap_or_default();
    gosys::filepath::join(&[&dir, &datasource_rs::neturl::query_escape(url)])
}

fn mkdir(p: &str, mode: u32) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    b.create(if p.is_empty() { "." } else { p })
}

/// `os.MkdirAll(path, perm)`: Go's error for the path that failed.
fn mkdir_all(path: &str, perm: u32) -> std::result::Result<(), (String, std::io::Error)> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_dir() => return Ok(()),
        Ok(_) => {
            return Err((
                path.to_string(),
                std::io::Error::from_raw_os_error(20), // ENOTDIR
            ));
        }
        Err(_) => {}
    }
    // Slow path: make sure the parent exists, then create path.
    let trimmed = path.trim_end_matches('/');
    if let Some(i) = trimmed.rfind('/') {
        let parent = &trimmed[..i];
        if !parent.is_empty() {
            mkdir_all(parent, perm)?;
        }
    }
    match mkdir(path, perm) {
        Ok(()) => Ok(()),
        Err(e) => match std::fs::symlink_metadata(path) {
            Ok(m) if m.is_dir() => Ok(()),
            _ => Err((path.to_string(), e)),
        },
    }
}

/// `initCrlCacheCleaner` (once per process).
fn init_cleaner(logger: &Logger) -> Result<()> {
    let mut st = lock();
    if st.cleaner.is_some() {
        return Ok(());
    }
    // os.Getenv: Go's bytes (escaped where not UTF-8).
    let env = |k: &str| -> Result<String> {
        Ok(std::env::var_os(k)
            .map(|v| schema_rs::gostr::from_go_bytes(v.as_encoded_bytes()).into_owned())
            .unwrap_or_default())
    };
    let parse = |k: &str| -> Option<std::result::Result<i64, String>> {
        let v = env(k).ok()?;
        if v.is_empty() {
            return None;
        }
        Some(crate::godur::parse_duration(&schema_rs::gostr::unescape(&v)))
    };
    let mut validity = DEFAULT_VALIDITY;
    if let Some(r) = parse("SNOWFLAKE_CRL_CACHE_VALIDITY_TIME") {
        match r {
            Ok(d) => validity = d,
            Err(e) => logger.info(
                "crl.go:92",
                &format!(
                    "failed to parse SNOWFLAKE_CRL_CACHE_VALIDITY_TIME: {e}, using default value 24h0m0s"
                ),
                None,
            ),
        }
    }
    let mut removal_delay = DEFAULT_REMOVAL_DELAY;
    if let Some(r) = parse("SNOWFLAKE_CRL_ON_DISK_CACHE_REMOVAL_DELAY") {
        match r {
            Ok(d) => removal_delay = d,
            Err(e) => logger.info(
                "crl.go:100",
                &format!(
                    "failed to parse SNOWFLAKE_CRL_ON_DISK_CACHE_REMOVAL_DELAY: {e}, using default value 168h0m0s"
                ),
                None,
            ),
        }
    }
    let mut dir = env("SNOWFLAKE_CRL_ON_DISK_CACHE_DIR")?;
    if dir.is_empty() {
        dir = match crate::rest::goos() {
            "windows" => gosys::filepath::join(&[
                &env("USERPROFILE")?,
                "AppData",
                "Local",
                "Snowflake",
                "Caches",
                "crls",
            ]),
            goos => {
                let home = env("HOME")?;
                if home.is_empty() {
                    logger.info(
                        "crl.go:108",
                        "failed to get default CRL on-disk cache directory: HOME is blank",
                        None,
                    );
                    String::new()
                } else if goos == "darwin" {
                    gosys::filepath::join(&[&home, "Library", "Caches", "Snowflake", "crls"])
                } else {
                    gosys::filepath::join(&[&home, ".cache", "snowflake", "crls"])
                }
            }
        };
    }
    if !dir.is_empty()
        && let Err((p, e)) = mkdir_all(&dir, 0o755)
    {
        let text = crate::easylog::path_error("mkdir", &p, &e);
        logger.error(
            "crl.go:114",
            &format!("error while preparing cache dir for CRLs: {text}"),
            None,
        );
    }
    st.cleaner = Some(Cleaner {
        validity,
        removal_delay,
        dir,
    });
    Ok(())
}

/// `newCrlValidator` (`initCrlCacheCleaner`) and `startPeriodicCacheCleanup` as
/// `createTransport` runs them, with their log lines.
pub fn log_validator_setup(lg: &Logger) -> Result<()> {
    init_cleaner(lg)?;
    start_cleanup(Some(lg));
    Ok(())
}

/// `startPeriodicCacheCleanup`: an hourly cleanup of both caches while the process runs.
fn start_cleanup(lg: Option<&Logger>) {
    let mut st = lock();
    if st.cleanup_started {
        if let Some(lg) = lg {
            lg.debug(
                "crl.go:540",
                "CRL cache cleaner is already running, not starting again",
                None,
            );
        }
        return;
    }
    if let Some(lg) = lg {
        lg.debug(
            "crl.go:543",
            "starting periodic CRL cache cleanup with tick rate 1h0m0s",
            None,
        );
    }
    st.cleanup_started = true;
    drop(st);
    let _ = std::thread::Builder::new()
        .name("crl-cache-cleaner".into())
        .spawn(|| {
            loop {
                std::thread::sleep(TICK);
                cleanup_memory();
                cleanup_disk();
            }
        });
}

/// `cleanupInMemoryCache`.
fn cleanup_memory() {
    let now = SystemTime::now();
    let mut st = lock();
    let validity = st.cleaner.as_ref().map_or(DEFAULT_VALIDITY, |c| c.validity);
    st.memory
        .retain(|_, (c, t)| !(c.next() < unix(now) || add_ns(*t, validity) < now));
}

/// `cleanupOnDiskCache`.
fn cleanup_disk() {
    let now = unix(SystemTime::now());
    let Some(c) = lock().cleaner.clone() else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(if c.dir.is_empty() { "." } else { &c.dir }) else {
        return;
    };
    for e in entries.flatten() {
        if !e.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let path = e.path();
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(Some(crl)) = parse_revocation_list(&bytes) else {
            continue;
        };
        if crl.next().saturating_add(c.removal_delay.div_euclid(1_000_000_000)) < now {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// `validateCrl`: issuer, signature, IDP; `false` where Go returns an error.
fn validate_crl(crl: &Crl, parent: &Certificate, url: &str) -> Result<bool> {
    if crate::ocsp::name_string(&crl.raw_issuer)? != crate::ocsp::name_string(&parent.raw_subject)?
    {
        return Ok(false);
    }
    // RevocationList.CheckSignatureFrom
    if (parent.version == 3 && !parent.basic_constraints_valid)
        || (parent.basic_constraints_valid && !parent.is_ca)
    {
        return Ok(false);
    }
    const KEY_USAGE_CRL_SIGN: u32 = 1 << 6;
    if parent.key_usage != 0 && parent.key_usage & KEY_USAGE_CRL_SIGN == 0 {
        return Ok(false);
    }
    if parent.public_key_algorithm == gohttp::x509::PublicKeyAlgorithm::Unknown {
        return Ok(false);
    }
    let mut holder = parent.clone();
    holder.signature_alg = crl.sig_alg.clone();
    let algo = gohttp::ocsp::certificate_signature_algorithm(&holder).map_err(|e| match e {
        gohttp::Error::Go(m) | gohttp::Error::Unsupported(m) => unsupported(m),
    })?;
    match gohttp::ocsp::check_signature(parent, algo, &crl.raw_tbs, &crl.signature) {
        Ok(()) => {}
        Err(gohttp::Error::Go(_)) => return Ok(false),
        Err(gohttp::Error::Unsupported(r)) => return Err(unsupported(r)),
    }
    // verifyAgainstIdpExtension
    const IDP: &[u8] = &[0x55, 0x1d, 0x1c];
    for (id, value) in &crl.extensions {
        if id != IDP {
            continue;
        }
        let decline = || unsupported("a CRL IDP extension encoding/asn1 may judge differently");
        let Some((0x30, idp, rest)) = tlv(value) else {
            return Err(decline());
        };
        if !rest.is_empty() {
            return Err(decline());
        }
        let mut names: Vec<&[u8]> = Vec::new();
        if let Some((0xa0, dpn, _)) = tlv(idp)
            && let Some((0xa0, mut full, _)) = tlv(dpn)
        {
            while !full.is_empty() {
                let Some((_, content, r)) = tlv(full) else {
                    return Err(decline());
                };
                names.push(content);
                full = r;
            }
        } else if idp.first().is_some_and(|t| *t == 0xa0) {
            return Err(decline());
        }
        return Ok(names.contains(&url.as_bytes()));
    }
    Ok(true)
}

/// `Certificate.CRLDistributionPoints` from the extension (2.5.29.31).
fn crl_distribution_points(cert: &Certificate) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for e in &cert.extensions {
        if e.id != [0x55, 0x1d, 0x1f] {
            continue;
        }
        let decline = || unsupported("a CRL distribution points extension Go's parser judges");
        let Some((0x30, mut val, _)) = tlv(&e.value) else {
            return Err(decline());
        };
        while !val.is_empty() {
            let Some((0x30, dp, r)) = tlv(val) else {
                return Err(decline());
            };
            val = r;
            let Some((tag, name, _)) = tlv(dp) else {
                continue;
            };
            if tag != 0xa0 {
                continue;
            }
            let Some((0xa0, mut full, _)) = tlv(name) else {
                return Err(decline());
            };
            while let Some((tag, uri, r)) = tlv(full) {
                if tag != 0x86 {
                    break;
                }
                out.push(
                    String::from_utf8(uri.to_vec())
                        .map_err(|_| unsupported("a non-UTF-8 CRL distribution point"))?,
                );
                full = r;
            }
        }
    }
    Ok(out)
}

/// One DER TLV at the start of `b` (cryptobyte's rules: minimal definite lengths, low tag
/// numbers): (tag, content, rest).
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let l0 = *b.get(1)?;
    let (len, hdr) = if l0 < 0x80 {
        (usize::from(l0), 2)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = b.get(2..2 + n)?;
        if bytes[0] == 0 {
            return None;
        }
        let len = bytes.iter().fold(0usize, |a, &x| (a << 8) | usize::from(x));
        if len < 0x80 {
            return None;
        }
        (len, 2 + n)
    };
    let content = b.get(hdr..hdr.checked_add(len)?)?;
    Some((tag, content, &b[hdr + len..]))
}

/// cryptobyte's `ReadASN1ObjectIdentifier` validity.
fn valid_oid(c: &[u8]) -> bool {
    if c.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < c.len() {
        let mut ret: u64 = 0;
        let mut n = 0;
        loop {
            if n == 5 || ret >= 1 << (31 - 7) {
                return false;
            }
            let Some(&b) = c.get(i) else {
                return false;
            };
            if n == 0 && b == 0x80 {
                return false;
            }
            ret = (ret << 7) | u64::from(b & 0x7f);
            i += 1;
            n += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        if ret > i32::MAX as u64 {
            return false;
        }
    }
    true
}

/// `checkASN1Integer`.
fn valid_integer(b: &[u8]) -> bool {
    match b {
        [] => false,
        [_] => true,
        [0, x, ..] if x & 0x80 == 0 => false,
        [0xff, x, ..] if x & 0x80 != 0 => false,
        _ => true,
    }
}

fn digits(s: &[u8]) -> Option<i64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `readASN1Time` for the canonical forms (`YYMMDDHHMMSSZ`, `YYYYMMDDHHMMSSZ`): Unix
/// seconds; `Ok(None)` for a time Go certainly rejects; other forms decline.
fn read_time(b: &[u8]) -> Result<Option<(i64, &[u8])>> {
    let Some((tag, c, rest)) = tlv(b) else {
        return Ok(None);
    };
    let (y, body) = match (tag, c.len()) {
        (0x17, 13) => {
            let yy = digits(&c[..2]).unwrap_or(-1);
            if yy < 0 {
                return Err(unsupported("a UTCTime Go may parse differently"));
            }
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &c[2..])
        }
        (0x18, 15) => match digits(&c[..4]) {
            Some(y) => (y, &c[4..]),
            None => return Err(unsupported("a GeneralizedTime Go may parse differently")),
        },
        (0x17 | 0x18, _) => return Err(unsupported("a CRL time in a non-canonical form")),
        _ => return Ok(None),
    };
    if body.len() != 11 || body[10] != b'Z' {
        return Err(unsupported("a CRL time in a non-canonical form"));
    }
    let f = |i: usize| digits(&body[i..i + 2]);
    let (Some(mo), Some(d), Some(h), Some(mi), Some(s)) = (f(0), f(2), f(4), f(6), f(8)) else {
        return Err(unsupported("a CRL time Go may parse differently"));
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mo)
        || d < 1
        || d > mdays[(mo - 1) as usize]
        || h > 23
        || mi > 59
        || s > 59
    {
        return Err(unsupported("a CRL time Go may parse differently"));
    }
    Ok(Some((
        days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s,
        rest,
    )))
}

/// `parseExtension`: (OID content, critical, value), `None` where Go fails.
fn parse_extension(b: &[u8]) -> Option<(Vec<u8>, bool, Vec<u8>)> {
    let (tag, oid, mut r) = tlv(b)?;
    if tag != 0x06 || !valid_oid(oid) {
        return None;
    }
    let mut critical = false;
    if r.first() == Some(&0x01) {
        let (_, v, r2) = tlv(r)?;
        critical = match v {
            [0x00] => false,
            [0xff] => true,
            _ => return None,
        };
        r = r2;
    }
    let (tag, val, _) = tlv(r)?;
    if tag != 0x04 {
        return None;
    }
    Some((oid.to_vec(), critical, val.to_vec()))
}

/// pkix string attribute values Go's `parseASN1String` accepts; `Ok(false)` where it
/// certainly fails; T61/BMP strings decline.
fn valid_name(raw: &[u8]) -> Result<bool> {
    let Some((0x30, mut rdns, _)) = tlv(raw) else {
        return Ok(false);
    };
    while !rdns.is_empty() {
        let Some((0x31, mut set, r)) = tlv(rdns) else {
            return Ok(false);
        };
        rdns = r;
        while !set.is_empty() {
            let Some((0x30, atv, r2)) = tlv(set) else {
                return Ok(false);
            };
            set = r2;
            let Some((0x06, oid, r3)) = tlv(atv) else {
                return Ok(false);
            };
            if !valid_oid(oid) {
                return Ok(false);
            }
            let Some((tag, v, _)) = tlv(r3) else {
                return Ok(false);
            };
            let ok = match tag {
                0x13 => v.iter().all(|&c| {
                    c.is_ascii_alphanumeric()
                        || (b'\''..=b')').contains(&c)
                        || (b'+'..=b'/').contains(&c)
                        || matches!(c, b' ' | b':' | b'=' | b'?' | b'*' | b'&')
                }),
                0x0c => std::str::from_utf8(v).is_ok(),
                0x16 => v.is_ascii(),
                0x12 => v.iter().all(|&c| c.is_ascii_digit() || c == b' '),
                0x14 | 0x1e => return Err(unsupported("a T61String/BMPString in a CRL issuer")),
                _ => false,
            };
            if !ok {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// `x509.ParseRevocationList`: `Ok(None)` where Go returns an error.
fn parse_revocation_list(der: &[u8]) -> Result<Option<Crl>> {
    macro_rules! need {
        ($e:expr) => {
            match $e {
                Some(v) => v,
                None => return Ok(None),
            }
        };
    }
    let (tag, outer, _) = need!(tlv(der));
    if tag != 0x30 {
        return Ok(None);
    }
    let raw_len = der.len() - need!(tlv(der)).2.len();
    let raw = der[..raw_len].to_vec();
    let mut input = outer;
    // tbs
    let (tag, tbs, r) = need!(tlv(input));
    if tag != 0x30 {
        return Ok(None);
    }
    let raw_tbs = input[..input.len() - r.len()].to_vec();
    input = r;
    let mut t = tbs;
    if t.first() != Some(&0x02) {
        return Ok(None);
    }
    let (_, ver, r) = need!(tlv(t));
    if !valid_integer(ver) || ver.len() > 8 {
        return Ok(None);
    }
    if ver != [1] {
        return Ok(None);
    }
    t = r;
    let (tag, sig_ai, r) = need!(tlv(t));
    if tag != 0x30 {
        return Ok(None);
    }
    t = r;
    let (tag, outer_ai, r) = need!(tlv(input));
    if tag != 0x30 || outer_ai != sig_ai {
        return Ok(None);
    }
    input = r;
    // parseAI
    let (tag, oid, params) = need!(tlv(sig_ai));
    if tag != 0x06 || !valid_oid(oid) {
        return Ok(None);
    }
    if !params.is_empty() {
        need!(tlv(params));
    }
    // signature BIT STRING
    let (tag, bits, _) = need!(tlv(input));
    if tag != 0x03 || bits.is_empty() {
        return Ok(None);
    }
    let pad = bits[0];
    if pad > 7
        || (bits.len() == 1 && pad > 0)
        || (pad > 0 && bits[bits.len() - 1] & ((1 << pad) - 1) != 0)
    {
        return Ok(None);
    }
    if pad != 0 {
        return Err(unsupported(
            "a CRL signature with padding bits (RightAlign)",
        ));
    }
    let signature = bits[1..].to_vec();
    // issuer
    let (tag, _, r) = need!(tlv(t));
    if tag != 0x30 {
        return Ok(None);
    }
    let raw_issuer = t[..t.len() - r.len()].to_vec();
    if !valid_name(&raw_issuer)? {
        return Ok(None);
    }
    t = r;
    let Some((this_update, r)) = read_time(t)? else {
        return Ok(None);
    };
    t = r;
    let mut next_update = None;
    if matches!(t.first(), Some(0x17 | 0x18)) {
        let Some((n, r)) = read_time(t)? else {
            return Ok(None);
        };
        next_update = Some(n);
        t = r;
    }
    let mut revoked = Vec::new();
    if t.first() == Some(&0x30) {
        let (_, mut seq, r) = need!(tlv(t));
        t = r;
        while !seq.is_empty() {
            let (tag, entry, r) = need!(tlv(seq));
            if tag != 0x30 {
                return Ok(None);
            }
            seq = r;
            let (tag, serial, r) = need!(tlv(entry));
            if tag != 0x02 || !valid_integer(serial) {
                return Ok(None);
            }
            let Some((_, r)) = read_time(r)? else {
                return Ok(None);
            };
            if r.first() == Some(&0x30) {
                let (_, mut exts, _) = need!(tlv(r));
                while !exts.is_empty() {
                    let (tag, ext, rest) = need!(tlv(exts));
                    if tag != 0x30 {
                        return Ok(None);
                    }
                    exts = rest;
                    let (id, _, value) = need!(parse_extension(ext));
                    if id == [0x55, 0x1d, 0x15] {
                        // reasonCode: ReadASN1Enum
                        let (tag, e, _) = need!(tlv(&value));
                        if tag != 0x0a || !valid_integer(e) || e.len() > 8 {
                            return Ok(None);
                        }
                    }
                }
            }
            revoked.push(serial.to_vec());
        }
    }
    let mut extensions = Vec::new();
    if t.first() == Some(&0xa0) {
        let (_, wrapped, _) = need!(tlv(t));
        let (tag, mut exts, _) = need!(tlv(wrapped));
        if tag != 0x30 {
            return Ok(None);
        }
        while !exts.is_empty() {
            let (tag, ext, rest) = need!(tlv(exts));
            if tag != 0x30 {
                return Ok(None);
            }
            exts = rest;
            let (id, critical, value) = need!(parse_extension(ext));
            if id == [0x55, 0x1d, 0x23] {
                // parseAuthorityKeyIdentifier
                if critical {
                    return Ok(None);
                }
                let (tag, akid, _) = need!(tlv(&value));
                if tag != 0x30 {
                    return Ok(None);
                }
                if akid.first() == Some(&0x80) {
                    need!(tlv(akid));
                }
            } else if id == [0x55, 0x1d, 0x14] {
                let (tag, n, _) = need!(tlv(&value));
                if tag != 0x02 || !valid_integer(n) {
                    return Ok(None);
                }
            }
            extensions.push((id, value));
        }
    }
    Ok(Some(Crl {
        raw,
        raw_tbs,
        sig_alg: sig_ai.to_vec(),
        signature,
        raw_issuer,
        this_update,
        next_update,
        revoked,
        extensions,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let utc = [
            0x17, 13, b'2', b'6', b'1', b'2', b'1', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z',
        ];
        assert_eq!(read_time(&utc).unwrap().unwrap().0, 1_796_947_200);
        let bad = [
            0x17, 13, b'2', b'6', b'1', b'3', b'1', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z',
        ];
        assert!(read_time(&bad).is_err());
        assert!(read_time(&[0x02, 1, 0]).unwrap().is_none());
    }

    #[test]
    fn oids() {
        assert!(valid_oid(&[0x55, 0x1d, 0x1f]));
        assert!(!valid_oid(&[0x55, 0x80, 0x01]));
        assert!(!valid_oid(&[0x55, 0x81]));
        assert!(!valid_oid(&[]));
    }
}

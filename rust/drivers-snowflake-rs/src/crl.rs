//! gosnowflake v2.4.0's CRL checks (`crl.go`, `certRevocationCheckMode=ADVISORY|ENABLED`): a
//! `VerifyPeerCertificate` callback on every gosnowflake transport that checks each
//! non-root certificate of the verified chains against the CRLs of its distribution points,
//! with the process-wide in-memory cache, the on-disk cache (`SNOWFLAKE_CRL_ON_DISK_CACHE_DIR`
//! or `~/.cache/snowflake/crls`), the hourly cache cleaner and Go's outcome rules. CRLs are
//! parsed as `x509.ParseRevocationList` does (`crypto/x509` of Go 1.27.3) and their
//! signatures checked with `crates/gohttp` (`Certificate.CheckSignature`).
//!
//! What Go does at warn/debug level only (every download and validation failure) is not
//! printed, as in Go at the default level. CRL DER is judged as Go 1.27.3's parser judges it
//! (every time form it accepts, T61/BMP strings, name attributes); a signature algorithm
//! gohttp cannot check is a shared crate's decline, passed through. ADR-019: gosnowflake's
//! `client_crl_stats` telemetry event (URL, size, timings of each download) is not produced.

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
    /// (`RevocationTime` in Unix seconds, `ReasonCode`) of each entry of `revoked`.
    revoked_info: Vec<(i64, i64)>,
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
    /// gosnowflake's global logger.
    logger: Logger,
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
                // A negative timeout is none (http.Client).
                cfg.crl_http_client_timeout.std()
            },
            logger: logger.clone(),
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
                    // gohttp parsed these same DER bytes to verify the chain.
                    gohttp::Error::Go(m) | gohttp::Error::Unsupported(m) => {
                        crate::errors::internal(format!("re-parsing a verified certificate: {m}"))
                    }
                })?);
            }
            parsed.push(certs);
        }
        let results = self.validate_chains(&parsed)?;
        let mut all_revoked = true;
        for r in &results {
            if *r == ChainResult::Unrevoked {
                self.logger.debug(
                    "crl.go:174",
                    "found certificate chain with no revoked certificates",
                    None,
                );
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
        self.logger.warn(
            "crl.go:186",
            "some certificate chains didn't pass or driver wasn't able to peform the checks",
            None,
        );
        if !self.enabled {
            self.logger.warn(
                "crl.go:188",
                "certificate revocation check is set to CERT_REVOCATION_CHECK_ADVISORY, so assuming that certificates are not revoked",
                None,
            );
            return Ok(());
        }
        Err(go("certificate revocation check failed"))
    }

    /// `validateChains`.
    fn validate_chains(&self, chains: &[Vec<Certificate>]) -> Result<Vec<ChainResult>> {
        // make([]crlValidationResult, n): the zero value is crlRevoked.
        let mut results = vec![ChainResult::Revoked; chains.len()];
        let lg = &self.logger;
        for (i, chain) in chains.iter().enumerate() {
            results[i] = ChainResult::Unrevoked;
            let chain_str: String = chain
                .iter()
                .map(|c| format!("{} -> ", subject(c)))
                .collect();
            lg.debug(
                "crl.go:202",
                &format!("validating certificate chain {i}: {chain_str}"),
                None,
            );
            for (j, cert) in chain.iter().enumerate() {
                if j == chain.len() - 1 {
                    lg.debug(
                        "crl.go:205",
                        &format!(
                            "skipping root certificate {} for CRL validation",
                            subject(cert)
                        ),
                        None,
                    );
                    continue;
                }
                if is_short_lived(cert) {
                    lg.debug(
                        "crl.go:210",
                        &format!(
                            "certificate {} is short-lived, skipping CRL validation",
                            subject(cert)
                        ),
                        None,
                    );
                    continue;
                }
                let dps = crl_distribution_points(cert)?;
                if dps.is_empty() {
                    if self.allow_without_url {
                        lg.debug(
                            "crl.go:216",
                            &format!(
                                "certificate {} has no CRL distribution points, skipping CRL validation",
                                subject(cert)
                            ),
                            None,
                        );
                        continue;
                    }
                    lg.warn(
                        "crl.go:219",
                        &format!(
                            "certificate {} has no CRL distribution points, skipping CRL validation, but marking as error",
                            subject(cert)
                        ),
                        None,
                    );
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
                lg.debug(
                    "crl.go:237",
                    &format!("certificate chain {i} is unrevoked, skipping remaining chains"),
                    None,
                );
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
        let lg = &self.logger;
        let mut should_update = false;
        if needs_fresh {
            let (mut new_crl, new_time) = match self.download(url)? {
                Ok((c, t)) => (Some(c), Some(t)),
                Err(e) => {
                    lg.warn(
                        "crl.go:274",
                        &format!("failed to download CRL from {url}: {e}"),
                        None,
                    );
                    (None, None)
                }
            };
            if let Some(n) = new_crl.as_ref().filter(|c| c.next() < now_s) {
                lg.warn(
                    "crl.go:277",
                    &format!(
                        "downloaded CRL from {url} is already expired (next update at {})",
                        utc_string(n.next())
                    ),
                    None,
                );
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
                lg.debug("crl.go:285", &format!("Found updated CRL for {url}"), None);
                crl = new_crl;
                download = new_time;
            } else if crl.as_ref().is_some_and(|c| c.next() > now_s) {
                lg.debug(
                    "crl.go:290",
                    &format!("CRL for {url} is up-to-date, using cached version"),
                    None,
                );
            } else {
                lg.warn(
                    "crl.go:292",
                    &format!("CRL for {url} is not available or outdated"),
                    None,
                );
                return Ok(CertResult::Error);
            }
        }
        let Some(crl) = crl else {
            return Ok(CertResult::Error);
        };
        lg.debug(
            "crl.go:298",
            &format!(
                "CRL has {} entries, next update at {}",
                crl.revoked.len(),
                utc_string(crl.next())
            ),
            None,
        );
        if !validate_crl(&crl, parent, url, lg)? {
            return Ok(CertResult::Error);
        }
        if should_update {
            lg.debug(
                "crl.go:304",
                &format!("CRL for {url} is valid, updating cache"),
                None,
            );
            self.update_cache(url, &crl, download.unwrap_or(now))?;
        }
        if let Some(k) = crl.revoked.iter().position(|s| *s == cert.serial) {
            let (when, reason) = crl.revoked_info.get(k).copied().unwrap_or_default();
            lg.warn(
                "crl.go:310",
                &format!(
                    "certificate for {} (serial number {}) has been revoked at {}, reason: {reason}",
                    subject(cert),
                    big_decimal(&crl.revoked[k]),
                    utc_string(when)
                ),
                None,
            );
            return Ok(CertResult::Revoked);
        }
        Ok(CertResult::Unrevoked)
    }

    /// `getFromCache`.
    fn cached(&self, url: &str) -> Result<Option<(Crl, SystemTime)>> {
        let lg = &self.logger;
        if self.memory_disabled {
            lg.debug("crl.go:337", "in-memory cache is disabled", None);
        } else if let Some((c, t)) = lock().memory.get(url) {
            lg.debug("crl.go:343", &format!("found CRL in cache for {url}"), None);
            return Ok(Some((c.clone(), *t)));
        }
        if self.disk_disabled {
            lg.debug(
                "crl.go:348",
                &format!("CRL cache is disabled, not checking disk for {url}"),
                None,
            );
            return Ok(None);
        }
        let path = url_to_path(url);
        let mut f = match std::fs::File::open(crate::easylog::go_path(&path)) {
            Ok(f) => f,
            Err(e) => {
                lg.debug(
                    "crl.go:354",
                    &format!(
                        "cannot open CRL from disk for {url} ({path}): {}",
                        crate::easylog::path_error("open", &path, &e)
                    ),
                    None,
                );
                return Ok(None);
            }
        };
        let md = match f.metadata() {
            Ok(m) => m,
            Err(e) => {
                lg.debug(
                    "crl.go:364",
                    &format!(
                        "cannot stat CRL file for {url} ({path}): {}",
                        crate::easylog::path_error("stat", &path, &e)
                    ),
                    None,
                );
                return Ok(None);
            }
        };
        let mut bytes = Vec::new();
        if let Err(e) = std::io::Read::read_to_end(&mut f, &mut bytes) {
            lg.debug(
                "crl.go:369",
                &format!(
                    "cannot read CRL from disk for {url} ({path}): {}",
                    crate::easylog::path_error("read", &path, &e)
                ),
                None,
            );
            return Ok(None);
        }
        let Some(crl) = parse_revocation_list(&bytes)? else {
            lg.warn(
                "crl.go:374",
                &format!("cannot parse CRL from disk for {url} ({path}): {PARSE_ERROR}"),
                None,
            );
            return Ok(None);
        };
        let Ok(modified) = md.modified() else {
            // Every platform tbls ships for records modification times (Go's ModTime).
            return Err(crate::errors::internal(
                "a CRL file without a modification time",
            ));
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
        let lg = &self.logger;
        if self.memory_disabled {
            lg.debug(
                "crl.go:395",
                "in-memory cache is disabled, not updating",
                None,
            );
        } else {
            lock()
                .memory
                .insert(url.to_string(), (crl.clone(), download));
        }
        if self.disk_disabled {
            lg.debug(
                "crl.go:405",
                &format!("CRL cache is disabled, not writing to disk for {url}"),
                None,
            );
            return Ok(());
        }
        let path = url_to_path(url);
        let dir = gosys::filepath::dir(&path);
        let parent = gosys::filepath::dir(&dir);
        let mkdir_failed = |line: &str, op: &str, p: &str, e: &std::io::Error| {
            lg.warn(
                line,
                &format!(
                    "failed to {op} for CRL file {path}: {}",
                    crate::easylog::path_error(
                        if op.starts_with("chmod") {
                            "chmod"
                        } else {
                            "mkdir"
                        },
                        p,
                        e
                    )
                ),
                None,
            );
        };
        if let Err((p, e)) = mkdir_all(&parent, 0o755) {
            mkdir_failed("crl.go:412", "create directory", &p, &e);
            return Ok(());
        }
        match mkdir(&dir, 0o700) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(e) = std::fs::set_permissions(
                        crate::easylog::go_path(&dir),
                        std::fs::Permissions::from_mode(0o700),
                    ) {
                        mkdir_failed("crl.go:421", "chmod existing directory", &dir, &e);
                        return Ok(());
                    }
                }
            }
            Err(e) => {
                mkdir_failed("crl.go:417", "create directory", &dir, &e);
                return Ok(());
            }
        }
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        // os.WriteFile: the open's error, else the write's.
        let failed = match o.open(crate::easylog::go_path(&path)) {
            Err(e) => Some(crate::easylog::path_error("open", &path, &e)),
            Ok(mut f) => std::io::Write::write_all(&mut f, &crl.raw)
                .err()
                .map(|e| crate::easylog::path_error("write", &path, &e)),
        };
        if let Some(e) = failed {
            lg.warn(
                "crl.go:426",
                &format!("failed to write CRL to disk for {url} ({path}): {e}"),
                None,
            );
        }
        Ok(())
    }

    /// `downloadCrl`: the CRL and the time the download started, or Go's error text (the
    /// caller logs it at warn level).
    fn download(&self, url: &str) -> Result<std::result::Result<(Crl, SystemTime), String>> {
        let lg = &self.logger;
        lg.debug("crl.go:443", &format!("downloading CRL from {url}"), None);
        let r = self.download_inner(url);
        // The deferred `telemetry.addLog`: gosnowflake's telemetry is disabled while the
        // connection is being built and in diagnostics (ADR-019: no event is ever sent).
        if !matches!(r, Err(Error::Unsupported(_))) {
            lg.debug(
                "telemetry.go:88",
                "telemetry disabled; not adding log",
                None,
            );
        }
        r
    }

    fn download_inner(&self, url: &str) -> Result<std::result::Result<(Crl, SystemTime), String>> {
        let lg = &self.logger;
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
            Err(crate::transport::TransportError::Go { text, .. }) => return Ok(Err(text)),
        };
        if resp.status >= 400 {
            return Ok(Err(format!(
                "failed to download CRL from {url}, status code: {}",
                resp.status
            )));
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
                Some(Error::Go(m)) => return Ok(Err(m.clone())),
                Some(e) => return Err(e.clone()),
            }
        };
        if self.max_size > 0 && body.len() as i64 >= self.max_size {
            return Ok(Err(format!(
                "CRL from {url} exceeds maximum size of {} bytes",
                self.max_size
            )));
        }
        lg.debug(
            "crl.go:471",
            &format!("downloaded {} bytes for CRL {url}", body.len()),
            None,
        );
        let crl = parse_revocation_list(body)?;
        lg.debug(
            "crl.go:474",
            &format!(
                "parsed CRL from {url}, error: {}",
                if crl.is_some() { "<nil>" } else { PARSE_ERROR }
            ),
            None,
        );
        let Some(crl) = crl else {
            return Ok(Err(PARSE_ERROR.to_string()));
        };
        lg.debug(
            "crl.go:478",
            &format!(
                "parsed CRL from {url}, next update at {}",
                utc_string(crl.next())
            ),
            None,
        );
        Ok(Ok((crl, now)))
    }
}

/// `x509.ParseRevocationList`'s error, in one text: Go's texts name the part of the DER it
/// rejected (`x509: malformed crl`, `x509: malformed tbs crl`, ...), an internal detail.
const PARSE_ERROR: &str = "x509: malformed crl";

/// `cert.Subject` printed with `%v` (`pkix.Name.String()`).
fn subject(cert: &Certificate) -> String {
    crate::ocsp::name_string(&cert.raw_subject).unwrap_or_else(|e| match e {
        Error::Go(m) | Error::Unsupported(m) => m,
    })
}

/// `time.Time.String()` of a time x509 parsed (UTC), given in Unix seconds.
pub(crate) fn utc_string(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let s = unix.rem_euclid(86_400);
    // civil_from_days (proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} +0000 UTC",
        s / 3600,
        s % 3600 / 60,
        s % 60
    )
}

/// The magnitude and sign of an INTEGER's two's-complement content.
pub(crate) fn int_magnitude(b: &[u8]) -> (bool, Vec<u8>) {
    let neg = b.first().is_some_and(|x| x & 0x80 != 0);
    if !neg {
        return (false, b.to_vec());
    }
    let mut m: Vec<u8> = b.iter().map(|x| !x).collect();
    for x in m.iter_mut().rev() {
        let (v, carry) = x.overflowing_add(1);
        *x = v;
        if !carry {
            break;
        }
    }
    (true, m)
}

/// `fmt.Sprint(*big.Int)` (decimal) of an INTEGER's two's-complement content.
fn big_decimal(b: &[u8]) -> String {
    let (neg, mut mag) = int_magnitude(b);
    let mut digits = Vec::new();
    while mag.iter().any(|&x| x != 0) {
        let mut rem = 0u32;
        for x in mag.iter_mut() {
            let cur = (rem << 8) | u32::from(*x);
            *x = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
    }
    if digits.is_empty() {
        digits.push(b'0');
    }
    digits.reverse();
    let d = String::from_utf8(digits).unwrap_or_default();
    if neg { format!("-{d}") } else { d }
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
    #[cfg_attr(not(unix), allow(unused_mut))]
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
        Some(crate::godur::parse_duration(&schema_rs::gostr::unescape(
            &v,
        )))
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
        if crl
            .next()
            .saturating_add(c.removal_delay.div_euclid(1_000_000_000))
            < now
        {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// `validateCrl`: issuer, signature, IDP; `false` where Go returns an error (logged at warn
/// level, as Go logs it).
fn validate_crl(crl: &Crl, parent: &Certificate, url: &str, lg: &Logger) -> Result<bool> {
    let issuer = crate::ocsp::name_string(&crl.raw_issuer)?;
    let parent_subject = crate::ocsp::name_string(&parent.raw_subject)?;
    if issuer != parent_subject {
        lg.warn(
            "crl.go:321",
            &format!(
                "CRL issuer {issuer} does not match parent certificate subject {parent_subject} for {url}"
            ),
            None,
        );
        return Ok(false);
    }
    let sig_failed = |e: &str| {
        lg.warn(
            "crl.go:325",
            &format!("CRL signature verification failed for {url}: {e}"),
            None,
        );
        Ok(false)
    };
    // RevocationList.CheckSignatureFrom
    const CONSTRAINT: &str =
        "x509: invalid signature: parent certificate cannot sign this kind of certificate";
    if (parent.version == 3 && !parent.basic_constraints_valid)
        || (parent.basic_constraints_valid && !parent.is_ca)
    {
        return sig_failed(CONSTRAINT);
    }
    const KEY_USAGE_CRL_SIGN: u32 = 1 << 6;
    if parent.key_usage != 0 && parent.key_usage & KEY_USAGE_CRL_SIGN == 0 {
        return sig_failed(CONSTRAINT);
    }
    if parent.public_key_algorithm == gohttp::x509::PublicKeyAlgorithm::Unknown {
        return sig_failed("x509: cannot verify signature: algorithm unimplemented");
    }
    let mut holder = parent.clone();
    holder.signature_alg = crl.sig_alg.clone();
    let algo = match gohttp::ocsp::certificate_signature_algorithm(&holder) {
        Ok(a) => a,
        // CheckSignatureFrom's error: the CRL does not verify.
        Err(gohttp::Error::Go(m)) => return sig_failed(&m),
        // A shared crate's decline (gohttp), passed through.
        Err(gohttp::Error::Unsupported(r)) => return Err(unsupported(r)),
    };
    match gohttp::ocsp::check_signature(parent, algo, &crl.raw_tbs, &crl.signature) {
        Ok(()) => {}
        Err(gohttp::Error::Go(m)) => return sig_failed(&m),
        Err(gohttp::Error::Unsupported(r)) => return Err(unsupported(r)),
    }
    let idp_failed = |e: String| {
        lg.warn(
            "crl.go:329",
            &format!("CRL IDP extension verification failed for {url}: {e}"),
            None,
        );
        Ok(false)
    };
    // asn1.Unmarshal's error texts are an internal detail: one text for every such DER.
    let unmarshal = || idp_failed("failed to unmarshal IDP extension: asn1: malformed DER".into());
    // verifyAgainstIdpExtension
    const IDP: &[u8] = &[0x55, 0x1d, 0x1c];
    for (id, value) in &crl.extensions {
        if id != IDP {
            continue;
        }
        // asn1.Unmarshal into issuingDistributionPoint{DistributionPoint
        // distributionPointName `optional,tag:0`{FullName []asn1.RawValue `optional,tag:0`}}:
        // a SEQUENCE (bytes after it ignored); a first element that is not [0] constructed
        // leaves the optional field empty; later elements are ignored; malformed DER is an
        // error ("failed to unmarshal IDP extension", a verification failure like a miss).
        use crate::ocsp::go_tlv;
        let Some((0, true, 16, idp, _)) = go_tlv(value) else {
            return unmarshal();
        };
        let mut names: Vec<&[u8]> = Vec::new();
        if !idp.is_empty() {
            let Some((class, compound, tag, dpn, _)) = go_tlv(idp) else {
                return unmarshal();
            };
            if (class, compound, tag) == (2, true, 0) && !dpn.is_empty() {
                let Some((class, compound, tag, mut full, _)) = go_tlv(dpn) else {
                    return unmarshal();
                };
                if (class, compound, tag) == (2, true, 0) {
                    while !full.is_empty() {
                        let Some((_, _, _, content, r)) = go_tlv(full) else {
                            return unmarshal();
                        };
                        names.push(content);
                        full = r;
                    }
                }
            }
        }
        if names.contains(&url.as_bytes()) {
            lg.debug(
                "crl.go:499",
                &format!("distribution point {url} matches CRL IDP extension"),
                None,
            );
            return Ok(true);
        }
        return idp_failed(format!(
            "distribution point {url} not found in CRL IDP extension"
        ));
    }
    Ok(true)
}

/// (raw issuer Name, `ThisUpdate`, `NextUpdate`, revoked entries).
pub(crate) type CrlSummary = (Vec<u8>, i64, i64, usize);

/// What gosnowflake's connectivity diagnosis prints of an `x509.ParseRevocationList`
/// result: the raw issuer Name, `ThisUpdate` and `NextUpdate` (Unix seconds, Go's zero time
/// when absent) and the number of revoked certificate entries; `None` where Go's parser
/// fails.
pub(crate) fn diagnosis_summary(der: &[u8]) -> Result<Option<CrlSummary>> {
    Ok(parse_revocation_list(der)?.map(|c| {
        let next = c.next();
        (c.raw_issuer, c.this_update, next, c.revoked.len())
    }))
}

/// `Certificate.CRLDistributionPoints` from the extension (2.5.29.31).
pub(crate) fn crl_distribution_points(cert: &Certificate) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for e in &cert.extensions {
        if e.id != [0x55, 0x1d, 0x1f] {
            continue;
        }
        // gohttp parsed this certificate; x509 would have rejected it for a malformed
        // extension, so these cannot happen.
        let malformed =
            || crate::errors::internal("a CRL distribution points extension x509 rejects");
        let Some((0x30, mut val, _)) = tlv(&e.value) else {
            return Err(malformed());
        };
        while !val.is_empty() {
            let Some((0x30, dp, r)) = tlv(val) else {
                return Err(malformed());
            };
            val = r;
            let Some((tag, name, _)) = tlv(dp) else {
                continue;
            };
            if tag != 0xa0 {
                continue;
            }
            let Some((0xa0, mut full, _)) = tlv(name) else {
                return Err(malformed());
            };
            while full.first() == Some(&0x86) {
                let Some((_, uri, r)) = tlv(full) else {
                    return Err(malformed());
                };
                // string(uri): the URI's bytes (ADR-018 Go-bytes string).
                out.push(schema_rs::gostr::from_go_bytes(uri).into_owned());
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

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// cryptobyte's `ReadASN1UTCTime` / `ReadASN1GeneralizedTime` as x509 uses them: Unix
/// seconds and the rest, `Ok(None)` where Go fails. `time.Parse` with
/// `060102150405Z0700` (UTCTime, falling back to `0601021504Z0700`) or
/// `20060102150405Z0700`, then the round trip `Format(layout) == input`: so only canonical
/// text is accepted (`Z`, or a non-zero `±hhmm` offset; no fractional seconds), and a
/// UTCTime year from 2050 on is moved back a century.
fn read_time(b: &[u8]) -> Result<Option<(i64, &[u8])>> {
    let Some((tag, c, rest)) = tlv(b) else {
        return Ok(None);
    };
    let two = |s: &[u8]| -> Option<i64> {
        match s {
            [a @ b'0'..=b'9', b @ b'0'..=b'9'] => {
                Some(i64::from(a - b'0') * 10 + i64::from(b - b'0'))
            }
            _ => None,
        }
    };
    // (year, body after the year) per layout; UTCTime tries seconds, then minutes.
    let attempts: Vec<(i64, &[u8], bool, bool)> = match tag {
        0x17 => {
            let Some(yy) = c.get(..2).and_then(two) else {
                return Ok(None);
            };
            // "06": 69..99 -> 19yy, 00..68 -> 20yy; then years >= 2050 go back 100 years.
            let y = if yy >= 69 { 1900 + yy } else { 2000 + yy };
            let y = if y >= 2050 { y - 100 } else { y };
            vec![(y, &c[2..], true, true), (y, &c[2..], false, true)]
        }
        0x18 => {
            let y = match c.get(..4) {
                Some(d) if d.iter().all(u8::is_ascii_digit) => {
                    d.iter().fold(0i64, |a, x| a * 10 + i64::from(x - b'0'))
                }
                _ => return Ok(None),
            };
            vec![(y, &c[4..], true, false)]
        }
        _ => return Ok(None),
    };
    for (y, body, with_secs, utc) in attempts {
        let n = if with_secs { 10 } else { 8 };
        let Some(fields) = body.get(..n) else {
            continue;
        };
        let f = |i: usize| two(&fields[i..i + 2]);
        let (Some(mo), Some(d), Some(h), Some(mi)) = (f(0), f(2), f(4), f(6)) else {
            continue;
        };
        let sec = if with_secs {
            match f(8) {
                Some(s) => s,
                None => continue,
            }
        } else {
            0
        };
        let zone = &body[n..];
        let offset = match zone {
            [b'Z'] => 0,
            [sign @ (b'+' | b'-'), hh @ ..] if hh.len() == 4 => {
                let (Some(oh), Some(om)) = (two(&hh[..2]), two(&hh[2..])) else {
                    continue;
                };
                // Parse accepts hours up to 24 and minutes below 60; Format writes "Z" for
                // a zero offset, so "+0000" does not round-trip.
                if oh > 24 || om > 59 || (oh == 0 && om == 0) {
                    continue;
                }
                let o = oh * 3600 + om * 60;
                if *sign == b'-' { -o } else { o }
            }
            _ => continue,
        };
        // The year Parse validated the day against (before the century shift).
        let parse_year = if utc && y < 1969 { y + 100 } else { y };
        let pleap = (parse_year % 4 == 0 && parse_year % 100 != 0) || parse_year % 400 == 0;
        let feb = if pleap { 29 } else { 28 };
        let mdays = [31, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        if !(1..=12).contains(&mo)
            || d < 1
            || d > mdays[(mo - 1) as usize]
            || h > 23
            || mi > 59
            || sec > 59
        {
            continue;
        }
        let local = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + sec;
        return Ok(Some((local - offset, rest)));
    }
    Ok(None)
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

/// pkix string attribute values Go's `parseASN1String` accepts (`Ok(false)` where it
/// fails), T61 and BMP strings included.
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
                // x509's parseASN1String: T61String is any bytes (Latin-1); BMPString
                // an even length without noncharacters or surrogates.
                0x14 => true,
                0x1e => {
                    let v = match v {
                        [rest @ .., 0, 0] => rest,
                        _ => v,
                    };
                    v.len() % 2 == 0
                        && v.chunks_exact(2).all(|c| {
                            let p = u16::from(c[0]) << 8 | u16::from(c[1]);
                            !(p == 0xfffe
                                || p == 0xffff
                                || (0xfdd0..=0xfdef).contains(&p)
                                || (0xd800..=0xdfff).contains(&p))
                        })
                }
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
    // BitString.RightAlign: the bits shifted right by the padding.
    let sig_bits = &bits[1..];
    let signature = if pad == 0 || sig_bits.is_empty() {
        sig_bits.to_vec()
    } else {
        let mut a = vec![0u8; sig_bits.len()];
        a[0] = sig_bits[0] >> pad;
        for i in 1..sig_bits.len() {
            a[i] = (sig_bits[i - 1] << (8 - pad)) | (sig_bits[i] >> pad);
        }
        a
    };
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
    let mut revoked_info = Vec::new();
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
            let Some((when, r)) = read_time(r)? else {
                return Ok(None);
            };
            let mut reason = 0i64;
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
                        // Sign-extended big-endian two's complement.
                        let neg = e.first().is_some_and(|b| b & 0x80 != 0);
                        reason = e.iter().fold(if neg { -1i64 } else { 0 }, |acc, b| {
                            (acc << 8) | i64::from(*b)
                        });
                    }
                }
            }
            revoked.push(serial.to_vec());
            revoked_info.push((when, reason));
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
        revoked_info,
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
        // Month 13: time.Parse fails, so x509 rejects the CRL.
        assert!(read_time(&bad).unwrap().is_none());
        assert!(read_time(&[0x02, 1, 0]).unwrap().is_none());
        let t = |tag: u8, s: &str| {
            let mut v = vec![tag, s.len() as u8];
            v.extend_from_slice(s.as_bytes());
            read_time(&v).unwrap().map(|(t, _)| t)
        };
        // A non-zero offset is canonical; "+0000" does not round-trip (Format writes "Z").
        assert_eq!(t(0x17, "261211010000+0100"), Some(1_796_947_200));
        assert_eq!(t(0x17, "261211000000+0000"), None);
        // UTCTime minute precision is the fallback layout.
        assert_eq!(t(0x17, "2612110000Z"), Some(1_796_947_200));
        // 50..68 are 1950..1968; 69..99 are 1969..1999.
        assert_eq!(t(0x17, "500101000000Z"), Some(-631_152_000));
        assert_eq!(t(0x17, "690101000000Z"), Some(-31_536_000));
        // GeneralizedTime: four-digit years, no fractional seconds.
        assert_eq!(t(0x18, "20261211000000Z"), Some(1_796_947_200));
        assert_eq!(t(0x18, "20261211000000.5Z"), None);
        // Day 29 of February in a leap year only.
        assert_eq!(t(0x18, "20230229000000Z"), None);
        assert!(t(0x18, "20240229000000Z").is_some());
    }

    #[test]
    fn oids() {
        assert!(valid_oid(&[0x55, 0x1d, 0x1f]));
        assert!(!valid_oid(&[0x55, 0x80, 0x01]));
        assert!(!valid_oid(&[0x55, 0x81]));
        assert!(!valid_oid(&[]));
    }
}

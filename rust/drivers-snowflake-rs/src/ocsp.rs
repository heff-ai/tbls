//! gosnowflake v2.4.0's OCSP checks (`ocsp.go`), opted into with `ocspFailOpen=true|false`
//! or `SF_DISABLE_OCSP_CHECKS` set to a boolean: a `VerifyPeerCertificate` callback on every
//! gosnowflake transport (Snowflake, result storage, OAuth, WIF) that checks each pair of
//! every verified chain with the process-wide response cache, the OCSP response cache server
//! (`SF_OCSP_RESPONSE_CACHE_SERVER_URL`, else `http://ocsp.snowflakecomputing.com/...` or
//! `http://ocsp.<host>/...`), the certificate's OCSP responder (POST, GET fallback) and the
//! cache file (`ocsp_response_cache.json` in `SF_OCSP_RESPONSE_CACHE_DIR` or the user cache
//! directory), in fail-open or fail-closed mode, with Go's error texts and error-level log
//! lines. OCSP parsing and signatures are `crates/gohttp`'s port of `x/crypto/ocsp`.
//!
//! An OCSP response Go's `encoding/asn1` rejects is retried with GET as gosnowflake does
//! (gohttp reports malformed DER with one `asn1: structure error` text in place of asn1's
//! detailed one). Cache server answers, cache keys (including unknown hashes,
//! logged with `%#v`), PrivateLink retry URLs and certificate subjects follow Go. FIPS 140
//! mode (SHA-256 requests) needs `GODEBUG=fips140`, which tbls ignores (D6).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use gohttp::ocsp::{self as xocsp, GoTime, Hash};
use gohttp::x509::Certificate;

use crate::config::{Config, OcspFailOpen};
use crate::errors::{Error, Result, SnowflakeError, go, unsupported};
use crate::log::Logger;
use crate::rest::RetryCfg;
use crate::rng::Rand;
use crate::transport::{DsnProxy, GoHttp, TransportKind};

const CACHE_FILE_BASE_NAME: &str = "ocsp_response_cache.json";
const DEFAULT_CACHE_SERVER_HOST: &str = "http://ocsp.snowflakecomputing.com";
const CACHE_EXPIRE: f64 = 24.0 * 60.0 * 60.0;
const CACHE_SERVER_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONDER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RETRY_COUNT: i64 = 2;
const MAX_CLOCK_SKEW_NS: i64 = 900 * 1_000_000_000;

const ERR_OCSP_STATUS_REVOKED: i64 = 269001;
const ERR_OCSP_STATUS_UNKNOWN: i64 = 269002;
const ERR_OCSP_INVALID_VALIDITY: i64 = 269003;
const ERR_OCSP_NO_OCSP_RESPONDER_URL: i64 = 269004;

/// `ocspStatusCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Code {
    Success,
    Good,
    Revoked,
    Unknown,
    Others,
    NoServer,
    FailedParseOcspHost,
    FailedSubmit,
    FailedResponse,
    FailedExtractResponse,
    FailedParseResponse,
    InvalidValidity,
    MissedCache,
    CacheExpired,
    FailedDecodeResponse,
    FailedComposeRequest,
}

/// `ocspStatus`: the code and `err.Error()`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Status {
    code: Code,
    err: Option<String>,
}

impl Status {
    fn new(code: Code, err: impl Into<String>) -> Status {
        Status {
            code,
            err: Some(err.into()),
        }
    }

    fn ok(code: Code) -> Status {
        Status { code, err: None }
    }

    /// `isValidOCSPStatus`.
    fn valid(&self) -> bool {
        matches!(self.code, Code::Good | Code::Revoked | Code::Unknown)
    }
}

/// `certIDKey`: hash, issuer name hash, issuer key hash, serial (INTEGER content bytes,
/// minimal: the same as `SerialNumber.String()`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct CertIdKey {
    hash: Hash,
    name_hash: Vec<u8>,
    key_hash: Vec<u8>,
    serial: Vec<u8>,
}

impl std::hash::Hash for CertIdKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        hash_oid(self.hash).hash(state);
        self.name_hash.hash(state);
        self.key_hash.hash(state);
        self.serial.hash(state);
    }
}

/// `certCacheValue`.
#[derive(Debug, Clone, PartialEq)]
struct CacheValue {
    ts: f64,
    resp_base64: String,
}

/// gosnowflake's package state (`ocspModuleInitialized`, `ocspCacheServerEnabled`,
/// `cacheDir`, `cacheFileName`, `cacheUpdated`, the response caches).
struct State {
    initialized: bool,
    cache_server_enabled: bool,
    cache_file_name: String,
    cache_updated: bool,
    response_cache: HashMap<CertIdKey, CacheValue>,
    parsed_cache: HashMap<(String, String), Status>,
}

static STATE: std::sync::LazyLock<Mutex<State>> = std::sync::LazyLock::new(|| {
    Mutex::new(State {
        initialized: false,
        cache_server_enabled: true,
        cache_file_name: String::new(),
        cache_updated: true,
        response_cache: HashMap::new(),
        parsed_cache: HashMap::new(),
    })
});

/// `ocspValidator`.
pub struct Validator {
    fail_closed: bool,
    cache_server_url: String,
    retry_url: Option<String>,
    proxy: Option<DsnProxy>,
    logger: Logger,
    rand: Rand,
    /// `ov.cfg` (the base transports' proxy log lines).
    cfg: Config,
}

fn now() -> (i64, u32) {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (d.as_secs() as i64, d.subsec_nanos())
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireCanonical),
    )
}

/// `base64.StdEncoding.DecodeString` (which skips `\r` and `\n`): `None` on error.
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    b64().decode(clean.as_bytes()).ok()
}

fn b64_encode(b: &[u8]) -> String {
    b64().encode(b)
}

/// `ocspCacheServerURLForHost` / the prefix of `ocspRetryURLTemplateForHost`:
/// `url.URL{Scheme: "http", Host: "ocsp." + host, Path: path}.String()` (the host
/// percent-escaped the way `net/url` does).
fn ocsp_host_url(host: &str, path: &str) -> String {
    gohttp::url::Url {
        scheme: "http".into(),
        host: format!("ocsp.{host}"),
        path: path.into(),
        ..Default::default()
    }
    .string()
}

/// `checkIsPrivateLink` (for the connectivity diagnosis).
pub(crate) fn is_private_link_host(host: &str) -> bool {
    is_private_link(host)
}

/// `checkIsPrivateLink`.
fn is_private_link(host: &str) -> bool {
    let n = crate::config::normalize_host(host);
    crate::config::is_ldh_host(&n)
        && crate::config::is_snowflake_host(&n)
        && n.contains(".privatelink.")
}

impl Validator {
    /// `newOcspValidator(cfg)`; `None` when OCSP is off (`OCSPEnabled`).
    pub fn for_config(cfg: &Config, logger: &Logger) -> Result<Option<Arc<Validator>>> {
        if !crate::config::ocsp_enabled(cfg) {
            return Ok(None);
        }
        Ok(Some(Self::new(cfg, logger, &Logger::capture().0)))
    }

    /// `newOcspValidator`'s log lines (`createTransport` prints them before the base
    /// transport's).
    pub fn log_new(cfg: &Config, lg: &Logger) {
        let _ = Self::new(cfg, lg, lg);
    }

    fn new(cfg: &Config, logger: &Logger, lines: &Logger) -> Arc<Validator> {
        let private_link = is_private_link(&cfg.host);
        let mut retry_url = None;
        let lg = |line: u32, msg: String| lines.debug(&format!("ocsp.go:{line}"), &msg, None);
        lg(179, "initializing OCSP module".into());
        let cache_server_url =
            if let Some(u) = std::env::var_os("SF_OCSP_RESPONSE_CACHE_SERVER_URL") {
                let u = schema_rs::gostr::from_go_bytes(&u.into_encoded_bytes()).into_owned();
                lg(
                    181,
                    format!(
                        "OCSP Cache Server already set by user for {}: {u}",
                        cfg.host
                    ),
                );
                u
            } else if private_link {
                let u = ocsp_host_url(&cfg.host, &format!("/{CACHE_FILE_BASE_NAME}"));
                lg(
                    184,
                    format!(
                        "Using PrivateLink host ({}), setting up OCSP cache server to {u}",
                        cfg.host
                    ),
                );
                // The template is `strings.ReplaceAll(u.String(), "%", "%%") + "%v/%v"`, filled
                // by `fmt.Sprintf` later: the prefix (lowered) followed by the two values.
                let prefix = ocsp_host_url(&cfg.host, "/retry/");
                lg(
                    186,
                    format!(
                        "Using PrivateLink retry proxy {}%v/%v",
                        prefix.replace('%', "%%")
                    ),
                );
                retry_url = Some(crate::gofmt::to_lower(&prefix));
                u
            } else if !cfg.host.ends_with(".snowflakecomputing.com") {
                let u = ocsp_host_url(&cfg.host, &format!("/{CACHE_FILE_BASE_NAME}"));
                lg(
                    189,
                    format!(
                        "Using not global host ({}), setting up OCSP cache server to {u}",
                        cfg.host
                    ),
                );
                u
            } else {
                let u = format!("{DEFAULT_CACHE_SERVER_HOST}/{CACHE_FILE_BASE_NAME}");
                lg(
                    192,
                    format!(
                        "OCSP Cache Server not set by user for {}, setting it up to {u}",
                        cfg.host
                    ),
                );
                u
            };
        Arc::new(Validator {
            fail_closed: cfg.ocsp_fail_open == OcspFailOpen::False,
            cache_server_url: crate::gofmt::to_lower(&cache_server_url),
            retry_url,
            proxy: DsnProxy::from_config(cfg),
            logger: logger.clone(),
            rand: Rand::default(),
            cfg: cfg.clone(),
        })
    }

    /// The `tls.Config.VerifyPeerCertificate` hook (`verifyPeerCertificateSerial`).
    pub fn hook(self: &Arc<Self>) -> gohttp::tls::VerifyPeerCertificate {
        let v = Arc::clone(self);
        gohttp::tls::VerifyPeerCertificate(Arc::new(move |_raw, chains| {
            v.verify_peer_certificate_serial(chains)
                .map_err(|e| match e {
                    Error::Go(m) => gohttp::Error::Go(m),
                    Error::Unsupported(r) => gohttp::Error::Unsupported(r),
                })
        }))
    }

    fn verify_peer_certificate_serial(&self, chains: &[Vec<Vec<u8>>]) -> Result<()> {
        let mut st = STATE.lock().unwrap_or_else(|p| p.into_inner());
        if !st.initialized {
            init_module(&mut st)?;
        }
        // overrideCacheDir
        if std::env::var_os("SF_OCSP_RESPONSE_CACHE_DIR").is_some_and(|v| !v.is_empty()) {
            create_cache_dir(&mut st)?;
        }
        let mut parsed = Vec::with_capacity(chains.len());
        for ch in chains {
            let mut certs = Vec::with_capacity(ch.len());
            for der in ch {
                let c = gohttp::x509::parse_certificate(der).map_err(|e| match e {
                    // gohttp parsed these same DER bytes to verify the chain.
                    gohttp::Error::Go(m) | gohttp::Error::Unsupported(m) => {
                        crate::errors::internal(format!("re-parsing a verified certificate: {m}"))
                    }
                })?;
                certs.push(c);
            }
            parsed.push(certs);
        }
        for chain in &parsed {
            let results = self.all_revocation_status(&mut st, chain)?;
            if let Some(err) = self.early_exit(&results) {
                return Err(go(err));
            }
        }
        if st.cache_updated {
            write_cache_file(&st)?;
        }
        st.cache_updated = false;
        Ok(())
    }

    /// `canEarlyExitForOCSP`: the error ending the connection, if any.
    fn early_exit(&self, results: &[Option<Status>]) -> Option<String> {
        if self.fail_closed {
            for r in results.iter().flatten() {
                if let Some(e) = &r.err {
                    return Some(e.clone());
                }
            }
        } else {
            let mut msg = String::new();
            for r in results.iter().flatten() {
                if matches!(r.code, Code::Revoked | Code::FailedParseResponse) {
                    return Some(r.err.clone().unwrap_or_default());
                }
                if r.code != Code::Good
                    && let Some(e) = &r.err
                {
                    msg.push('\n');
                    msg.push_str(e);
                }
            }
            if !msg.is_empty() {
                self.logger.debug(
                    "ocsp.go:808",
                    &format!(
                        "OCSP responder didn't respond correctly. Assuming certificate is not revoked. Detail: {}",
                        &msg[1..]
                    ),
                    None,
                );
            }
        }
        None
    }

    /// `getAllRevocationStatus`.
    fn all_revocation_status(
        &self,
        st: &mut State,
        chain: &[Certificate],
    ) -> Result<Vec<Option<Status>>> {
        let n = chain.len().saturating_sub(1);
        let mut cached = true;
        for j in 0..n {
            let (status, _) = validate_with_cache(st, &chain[j], &chain[j + 1])?;
            if !status.valid() {
                cached = false;
                break;
            }
        }
        if !cached {
            self.download_cache_server(st)?;
        }
        let mut results = vec![None; n];
        for j in 0..n {
            let s = self.revocation_status(st, &chain[j], &chain[j + 1])?;
            let valid = s.valid();
            results[j] = Some(s);
            if !valid {
                break;
            }
        }
        Ok(results)
    }

    /// The transport and client of OCSP requests (`createNoRevocationTransport` with the
    /// OCSP transport config).
    fn transport(&self) -> Result<GoHttp> {
        GoHttp::with(TransportKind::Ocsp, self.proxy.as_ref())
    }

    /// `downloadOCSPCacheServer`.
    fn download_cache_server(&self, st: &mut State) -> Result<()> {
        let lg = &self.logger;
        if !st.cache_server_enabled {
            lg.debug(
                "ocsp.go:855",
                "OCSP Cache Server is disabled by user. Skipping download.",
                None,
            );
            return Ok(());
        }
        let Ok(u) = datasource_rs::neturl::parse(&self.cache_server_url) else {
            return Ok(());
        };
        lg.info(
            "ocsp.go:864",
            &format!(
                "downloading OCSP Cache from server {}",
                self.cache_server_url
            ),
            None,
        );
        if let Err(e) =
            crate::transport::log_base_transport(lg, Some(&self.cfg), TransportKind::Ocsp)
        {
            lg.error(
                "ocsp.go:868",
                &format!(
                    "failed to create transport for OCSP cache download: {}",
                    match e {
                        Error::Go(m) | Error::Unsupported(m) => m,
                    }
                ),
                None,
            );
            return Ok(());
        }
        let t = self.transport()?;
        let res = crate::rest::retry_execute(
            &t,
            &self.rand,
            &self.logger,
            None,
            "GET",
            u,
            &[],
            &|| Ok(Vec::new()),
            crate::godur::GoDur::from_std(CACHE_SERVER_TIMEOUT),
            MAX_RETRY_COUNT,
            crate::godur::GoDur::from_std(CACHE_SERVER_TIMEOUT),
            RetryCfg::Nil,
        );
        let res = match res {
            Ok(r) => r,
            Err(Error::Go(m)) => {
                self.logger.error(
                    "ocsp.go:464",
                    &format!("failed to get OCSP cache from OCSP Cache Server. {m}"),
                    None,
                );
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        lg.debug(
            "ocsp.go:475",
            &format!("StatusCode from OCSP Cache Server: {}", res.status),
            None,
        );
        if res.status != 200 {
            return Ok(());
        }
        lg.debug("ocsp.go:482", "reading contents", None);
        let map = match decode_cache_json(&res.body, res.body_err.as_ref()) {
            Ok(m) => m,
            Err(Error::Go(text)) => {
                self.logger.error(
                    "ocsp.go:489",
                    &format!("failed to decode OCSP cache. {text}"),
                    None,
                );
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        for (k, v) in map {
            let Some(value) = cache_value(&v) else {
                continue;
            };
            let key = match decode_cert_id_key(&k)? {
                Some(key) => key,
                None => continue,
            };
            let status = extract_cache_value(st, Some(&key), &value, None)?;
            if !status.valid() {
                continue;
            }
            st.response_cache.insert(key, value);
        }
        st.cache_updated = true;
        Ok(())
    }

    /// `getRevocationStatus`.
    fn revocation_status(
        &self,
        st: &mut State,
        subject: &Certificate,
        issuer: &Certificate,
    ) -> Result<Status> {
        let lg = &self.logger;
        if lg.enabled(crate::log::TRACE) {
            lg.trace(
                "ocsp.go:671",
                &format!(
                    "Subject: {}, Issuer: {}",
                    name_string(&subject.raw_subject)?,
                    name_string(&issuer.raw_subject)?
                ),
                None,
            );
        }
        let (status, req_key) = validate_with_cache(st, subject, issuer)?;
        if status.valid() {
            return Ok(status);
        }
        let Some((req, key)) = req_key else {
            return Ok(status);
        };
        lg.info("ocsp.go:680", "cache missed", None);
        lg.info(
            "ocsp.go:681",
            &format!("OCSP Server: [{}]", subject.ocsp_server.join(" ")),
            None,
        );
        let test_url = std::env::var("SF_OCSP_TEST_RESPONDER_URL").unwrap_or_default();
        let no_url = std::env::var("SF_OCSP_TEST_NO_OCSP_RESPONDER_URL")
            .is_ok_and(|v| v.eq_ignore_ascii_case("true"));
        if (subject.ocsp_server.is_empty() || no_url) && test_url.is_empty() {
            return Ok(Status::new(
                Code::NoServer,
                SnowflakeError::new(
                    ERR_OCSP_NO_OCSP_RESPONDER_URL,
                    format!(
                        "no OCSP server is attached to the certificate. {}",
                        name_string(&subject.raw_subject)?
                    ),
                )
                .text(),
            ));
        }
        let host = if test_url.is_empty() {
            subject.ocsp_server[0].clone()
        } else {
            test_url
        };
        let mut u = match datasource_rs::neturl::parse(&host) {
            Ok(u) => u,
            Err(_) => {
                return Ok(Status::new(
                    Code::FailedParseOcspHost,
                    format!("failed to parse OCSP server host. {host}"),
                ));
            }
        };
        let hostname;
        if let Some(prefix) = &self.retry_url {
            let full = format!("{prefix}{}/{}", full_ocsp_url(&u), b64_encode(&req));
            match datasource_rs::neturl::parse(&full) {
                Ok(u0) => {
                    hostname = u0.hostname().to_string();
                    u = u0;
                }
                Err(_) => hostname = full,
            }
        } else {
            hostname = full_ocsp_url(&u);
        }
        lg.debug(
            "ocsp.go:716",
            &format!("Fetching OCSP response from server: {}", u.string()),
            None,
        );
        lg.debug("ocsp.go:717", &format!("Host in headers: {hostname}"), None);
        // createNoRevocationTransport for the responder requests.
        crate::transport::log_base_transport(lg, Some(&self.cfg), TransportKind::Ocsp)?;
        let (resp, bytes, s) = self.retry_ocsp(u, &req, subject, issuer)?;
        if s.code != Code::Success {
            return Ok(s);
        }
        let Some(resp) = resp else {
            return Ok(s);
        };
        let ret = validate_ocsp(&resp);
        if !ret.valid() {
            return Ok(ret);
        }
        let (secs, _) = now();
        st.response_cache.insert(
            key,
            CacheValue {
                ts: secs as f64,
                resp_base64: b64_encode(&bytes),
            },
        );
        st.cache_updated = true;
        Ok(ret)
    }

    /// `retryOCSP` (POST) with its GET fallback.
    fn retry_ocsp(
        &self,
        u: datasource_rs::neturl::Url,
        req: &[u8],
        subject: &Certificate,
        issuer: &Certificate,
    ) -> Result<(Option<xocsp::Response>, Vec<u8>, Status)> {
        let headers = vec![
            (
                "Content-Type".to_string(),
                "application/ocsp-request".to_string(),
            ),
            (
                "Accept".to_string(),
                "application/ocsp-response".to_string(),
            ),
        ];
        let bytes = match self.ocsp_request(
            &u,
            &headers,
            Some(req),
            "ocsp.go:542",
            "StatusCode from OCSP Server: {}\n",
        )? {
            Ok(b) => b,
            Err(status) => return Ok((None, Vec::new(), status)),
        };
        match xocsp::parse_response_for_cert(&bytes, Some(subject), Some(issuer)) {
            Ok(r) => {
                self.logger.debug(
                    "ocsp.go:580",
                    &format!("OCSP Status from server: {}", print_status(&r)),
                    None,
                );
                Ok((Some(r), bytes, Status::ok(Code::Success)))
            }
            // An `encoding/asn1` error (StructuralError / SyntaxError, texts `asn1: structure
            // error: ...` / `asn1: syntax error: ...`; gohttp reports malformed DER with one
            // such text, or as `Unsupported` with its own reason): gosnowflake retries the
            // request with GET.
            Err(gohttp::Error::Go(r))
                if r.starts_with("asn1: structure error")
                    || r.starts_with("asn1: syntax error") =>
            {
                self.logger.warn(
                    "ocsp.go:565",
                    &format!("error when parsing ocsp response: {r}"),
                    None,
                );
                self.logger.warn(
                    "ocsp.go:566",
                    "performing GET fallback request to OCSP",
                    None,
                );
                self.fallback_get(&u, &headers, subject, issuer)
            }
            Err(gohttp::Error::Unsupported(r)) => {
                self.logger.warn(
                    "ocsp.go:565",
                    &format!("error when parsing ocsp response: {r}"),
                    None,
                );
                self.logger.warn(
                    "ocsp.go:566",
                    "performing GET fallback request to OCSP",
                    None,
                );
                self.fallback_get(&u, &headers, subject, issuer)
            }
            Err(gohttp::Error::Go(m)) => {
                self.logger.warn(
                    "ocsp.go:573",
                    &format!("OCSP response did not validate: {m}"),
                    None,
                );
                Ok((None, Vec::new(), Status::new(Code::FailedParseResponse, m)))
            }
        }
    }

    /// `fallbackRetryOCSPToGETRequest`.
    fn fallback_get(
        &self,
        u: &datasource_rs::neturl::Url,
        headers: &[(String, String)],
        subject: &Certificate,
        issuer: &Certificate,
    ) -> Result<(Option<xocsp::Response>, Vec<u8>, Status)> {
        let bytes = match self.ocsp_request(
            u,
            headers,
            None,
            "ocsp.go:617",
            "GET fallback StatusCode from OCSP Server: {}",
        )? {
            Ok(b) => b,
            Err(status) => return Ok((None, Vec::new(), status)),
        };
        match xocsp::parse_response_for_cert(&bytes, Some(subject), Some(issuer)) {
            Ok(r) => {
                self.logger.debug(
                    "ocsp.go:639",
                    &format!("GET fallback OCSP Status from server: {}", print_status(&r)),
                    None,
                );
                Ok((Some(r), bytes, Status::ok(Code::Success)))
            }
            Err(gohttp::Error::Go(m) | gohttp::Error::Unsupported(m)) => {
                Ok((None, bytes, Status::new(Code::FailedParseResponse, m)))
            }
        }
    }

    /// One `newRetryHTTP(...)` to the responder (POST with `body`, else GET), its status-code
    /// debug line (`fmt` holds `{}` for the code) and the body, or the failure status.
    fn ocsp_request(
        &self,
        u: &datasource_rs::neturl::Url,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        source: &str,
        fmt: &str,
    ) -> Result<std::result::Result<Vec<u8>, Status>> {
        let multiplier = if self.fail_closed { 3 } else { 1 };
        let t = self.transport()?;
        let payload = body.map(<[u8]>::to_vec).unwrap_or_default();
        let res = match crate::rest::retry_execute(
            &t,
            &self.rand,
            &self.logger,
            None,
            if body.is_some() { "POST" } else { "GET" },
            u.clone(),
            headers,
            &|| Ok(payload.clone()),
            crate::godur::GoDur::from_std(RESPONDER_TIMEOUT * multiplier),
            MAX_RETRY_COUNT,
            crate::godur::GoDur::from_std(RESPONDER_TIMEOUT),
            RetryCfg::Nil,
        ) {
            Ok(r) => r,
            Err(Error::Go(m)) => return Ok(Err(Status::new(Code::FailedSubmit, m))),
            Err(e) => return Err(e),
        };
        self.logger.debug(
            source,
            &fmt.replacen("{}", &res.status.to_string(), 1),
            None,
        );
        if res.status != 200 {
            return Ok(Err(Status::new(
                Code::FailedResponse,
                format!("HTTP code is not OK. {}: {}", res.status, res.status_text),
            )));
        }
        match &res.body_err {
            None => Ok(Ok(res.body.clone())),
            Some(Error::Go(m)) => Ok(Err(Status::new(Code::FailedExtractResponse, m))),
            Some(e) => Err(e.clone()),
        }
    }
}

/// `printStatus`.
fn print_status(r: &xocsp::Response) -> String {
    match r.status {
        xocsp::GOOD => "Good".into(),
        xocsp::REVOKED => "Revoked".into(),
        xocsp::UNKNOWN => "Unknown".into(),
        n => n.to_string(),
    }
}

/// `fullOCSPURL`.
fn full_ocsp_url(u: &datasource_rs::neturl::Url) -> String {
    let mut s = u.hostname().to_string();
    if !u.path.is_empty() {
        if !u.path.starts_with('/') {
            s.push('/');
        }
        s.push_str(&u.path);
    }
    s
}

/// `initOcspModule`.
fn init_module(st: &mut State) -> Result<()> {
    create_cache_dir(st)?;
    init_cache(st)?;
    if let Some(v) = std::env::var_os("SF_OCSP_RESPONSE_CACHE_SERVER_ENABLED") {
        st.cache_server_enabled = v.to_str().is_some_and(|v| v.eq_ignore_ascii_case("true"));
    }
    st.initialized = true;
    Ok(())
}

/// `createOCSPCacheDir`.
fn create_cache_dir(st: &mut State) -> Result<()> {
    let lg = crate::log::global();
    if !st.cache_server_enabled {
        lg.info(
            "ocsp.go:1167",
            "OCSP Cache Server disabled. All further access and use of\n\t\t\tOCSP Cache will be disabled for this OCSP Status Query",
            None,
        );
        return Ok(());
    }
    // os.Getenv: the variable's bytes (ADR-018 Go-bytes strings; paths are rebuilt from
    // them with `easylog::go_path`).
    let env = |k: &str| -> Result<String> {
        Ok(std::env::var_os(k)
            .map(|v| schema_rs::gostr::from_go_bytes(&v.into_encoded_bytes()).into_owned())
            .unwrap_or_default())
    };
    let mut dir = env("SF_OCSP_RESPONSE_CACHE_DIR")?;
    if dir.is_empty() {
        dir = env("SNOWFLAKE_TEST_WORKSPACE")?;
    }
    if dir.is_empty() {
        dir = match crate::rest::goos() {
            "windows" => gosys::filepath::join(&[
                &env("USERPROFILE")?,
                "AppData",
                "Local",
                "Snowflake",
                "Caches",
            ]),
            "darwin" => {
                let home = env("HOME")?;
                if home.is_empty() {
                    lg.info("ocsp.go:1182", "HOME is blank.", None);
                }
                gosys::filepath::join(&[&home, "Library", "Caches", "Snowflake"])
            }
            _ => {
                let home = env("HOME")?;
                if home.is_empty() {
                    lg.info("ocsp.go:1188", "HOME is blank", None);
                }
                gosys::filepath::join(&[&home, ".cache", "snowflake"])
            }
        };
    }
    if matches!(std::fs::metadata(crate::easylog::go_path(&dir)), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        && let Err(e) = mkdir_all(&dir)
    {
        lg.debug(
            "ocsp.go:1196",
            &format!(
                "failed to create cache directory. {dir}, err: {}. ignored\n",
                crate::easylog::path_error("mkdir", &dir, &e)
            ),
            None,
        );
    }
    st.cache_file_name = gosys::filepath::join(&[&dir, CACHE_FILE_BASE_NAME]);
    lg.info(
        "ocsp.go:1200",
        &format!("reset OCSP cache file. {}", st.cache_file_name),
        None,
    );
    Ok(())
}

/// `os.MkdirAll(dir, os.ModePerm)`.
fn mkdir_all(dir: &str) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o777);
    }
    b.create(crate::easylog::go_path(if dir.is_empty() {
        "."
    } else {
        dir
    }))
}

/// `initOCSPCache`.
fn init_cache(st: &mut State) -> Result<()> {
    if !st.cache_server_enabled {
        return Ok(());
    }
    st.response_cache.clear();
    st.parsed_cache.clear();
    let lg = crate::log::global();
    lg.info(
        "ocsp.go:952",
        &format!("reading OCSP Response cache file. {}\n", st.cache_file_name),
        None,
    );
    let open_failed = |e: &std::io::Error| {
        lg.debug(
            "ocsp.go:955",
            &format!(
                "failed to open. Ignored. {}\n",
                crate::easylog::path_error("open", &st.cache_file_name, e)
            ),
            None,
        );
    };
    // os.OpenFile(name, O_CREATE|O_RDONLY, 0666)
    let data = match std::fs::read(crate::easylog::go_path(&st.cache_file_name)) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut c = std::fs::OpenOptions::new();
            c.write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                c.mode(0o666);
            }
            // Go opens with O_CREATE|O_RDONLY: the file is created empty.
            if let Err(e) = c.open(crate::easylog::go_path(&st.cache_file_name)) {
                open_failed(&e);
                return Ok(());
            }
            Vec::new()
        }
        Err(e) => {
            open_failed(&e);
            return Ok(());
        }
    };
    let map = match decode_cache_json(&data, None) {
        Ok(m) => m,
        Err(e) => {
            if let Error::Go(m) = &e {
                crate::log::global().debug(
                    "ocsp.go:971",
                    &format!("failed to read. Ignored. {m}\n"),
                    None,
                );
            }
            return Ok(());
        }
    };
    for (k, v) in map {
        let Some(value) = cache_value(&v) else {
            continue;
        };
        let Some(key) = decode_cert_id_key(&k)? else {
            continue;
        };
        if extract_cache_value(st, Some(&key), &value, None)?.valid() {
            st.response_cache.insert(key, value);
        }
    }
    st.cache_updated = false;
    Ok(())
}

/// A decoded `map[string][]any` member value.
#[derive(Debug, Clone)]
enum AnyVal {
    Number(f64),
    String(String),
    /// Any other JSON value, as `%v` prints it.
    Other(String),
}

/// `%v` of a decoded JSON value held in an `any` (objects: `map[k:v ...]`, keys sorted, the
/// last duplicate winning).
fn node_v(n: &gojsonc::Node) -> String {
    match &n.kind {
        gojsonc::Kind::Null => "<nil>".into(),
        gojsonc::Kind::Bool(b) => b.to_string(),
        gojsonc::Kind::Number(t) => crate::gofmt::float_v(t.parse::<f64>().unwrap_or(f64::NAN)),
        gojsonc::Kind::String(t) => t.clone(),
        gojsonc::Kind::Array(items) => {
            let parts: Vec<String> = items.iter().map(node_v).collect();
            format!("[{}]", parts.join(" "))
        }
        gojsonc::Kind::Object(members) => {
            let mut m: BTreeMap<&str, String> = BTreeMap::new();
            for (k, v) in members {
                m.insert(k, node_v(v));
            }
            let parts: Vec<String> = m.iter().map(|(k, v)| format!("{k}:{v}")).collect();
            format!("map[{}]", parts.join(" "))
        }
    }
}

/// `map[string][]any`, the type gosnowflake decodes OCSP cache documents into.
static CACHE_JSON_TYPE: crate::gojson::GoType = crate::gojson::GoType::Map(
    &crate::gojson::GoType::Slice(&crate::gojson::GoType::Any, "[]interface {}"),
    "map[string][]interface {}",
);

/// `json.NewDecoder(r)` + `Decode(&map[string][]any)` until EOF: the merged map, or the
/// error Go's decoder returns (`Error::Go` with Go's text: a syntax error, a type error, or
/// `read_err` — the body's read error — once the decoder needs bytes past `data`).
fn decode_cache_json(
    data: &[u8],
    read_err: Option<&Error>,
) -> std::result::Result<BTreeMap<String, Option<Vec<AnyVal>>>, Error> {
    let mut out: BTreeMap<String, Option<Vec<AnyVal>>> = BTreeMap::new();
    let mut pos = 0usize;
    loop {
        let rest = data.get(pos..).unwrap_or_default();
        let (start, end) = match gojsonc::decoder_first_value(rest) {
            Ok(r) => r,
            Err(e) if e == "EOF" || e == "unexpected EOF" => match read_err {
                Some(re) => return Err(re.clone()),
                None if e == "EOF" => break,
                None => return Err(Error::Go(e)),
            },
            Err(e) => return Err(Error::Go(e)),
        };
        let value = rest.get(start..end).unwrap_or_default();
        crate::gojson::decode_typed(value, &CACHE_JSON_TYPE)?;
        let node = gojsonc::parse_valid(value);
        match node.kind {
            gojsonc::Kind::Null => out.clear(),
            gojsonc::Kind::Object(members) => {
                for (k, v) in members {
                    let val = match v.kind {
                        gojsonc::Kind::Array(items) => Some(
                            items
                                .into_iter()
                                .map(|it| match it.kind {
                                    gojsonc::Kind::Number(n) => {
                                        AnyVal::Number(n.parse::<f64>().unwrap_or(f64::NAN))
                                    }
                                    gojsonc::Kind::String(s) => AnyVal::String(s),
                                    _ => AnyVal::Other(node_v(&it)),
                                })
                                .collect(),
                        ),
                        // `null` (the type check rejected every other kind).
                        _ => None,
                    };
                    out.insert(k, val);
                }
            }
            // The type check accepts only an object or null at the top.
            _ => {}
        }
        pos += end;
    }
    Ok(out)
}

/// `extractTsAndOcspRespBase64`.
fn cache_value(v: &Option<Vec<AnyVal>>) -> Option<CacheValue> {
    let lg = crate::log::global();
    let v: &[AnyVal] = v.as_deref().unwrap_or_default();
    let any_v = |a: &AnyVal| match a {
        AnyVal::Number(f) => crate::gofmt::float_v(*f),
        AnyVal::String(s) | AnyVal::Other(s) => s.clone(),
    };
    if v.len() < 2 {
        lg.warn(
            "ocsp.go:1005",
            &format!(
                "malformed OCSP cache entry: expected 2 elements, got {}",
                v.len()
            ),
            None,
        );
        return None;
    }
    let AnyVal::Number(ts) = v[0] else {
        lg.warn(
            "ocsp.go:1010",
            &format!("cannot cast {} as float64", any_v(&v[0])),
            None,
        );
        return None;
    };
    let AnyVal::String(s) = &v[1] else {
        lg.warn(
            "ocsp.go:1015",
            &format!("cannot cast {} as string", any_v(&v[1])),
            None,
        );
        return None;
    };
    Some(CacheValue {
        ts,
        resp_base64: s.clone(),
    })
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

fn hash_oid(h: Hash) -> &'static [u8] {
    match h {
        Hash::Sha1 => &[0x2b, 0x0e, 0x03, 0x02, 0x1a],
        Hash::Sha256 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
        Hash::Sha384 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
        Hash::Sha512 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
    }
}

/// `encodeCertIDKey`.
fn encode_cert_id_key(k: &CertIdKey) -> String {
    let mut alg = der(0x06, hash_oid(k.hash));
    alg.extend_from_slice(&[0x05, 0x00]);
    let mut c = der(0x30, &alg);
    c.extend(der(0x04, &k.name_hash));
    c.extend(der(0x04, &k.key_hash));
    c.extend(der(0x02, &k.serial));
    b64_encode(&der(0x30, &c))
}

/// (class, compound, tag, content, rest) of one DER element.
pub(crate) type Tlv<'a> = (u8, bool, u32, &'a [u8], &'a [u8]);

/// One DER element header as Go's `encoding/asn1` reads it (`parseTagAndLength`):
/// (class, compound, tag, content, rest), `None` where Go returns an error.
pub(crate) fn go_tlv(b: &[u8]) -> Option<Tlv<'_>> {
    let b0 = *b.first()?;
    let class = b0 >> 6;
    let compound = b0 & 0x20 != 0;
    let mut tag = u32::from(b0 & 0x1f);
    let mut off = 1usize;
    if tag == 0x1f {
        // High-tag-number form: base-128, minimal, at most 31 bits, and >= 31.
        tag = 0;
        let mut n = 0;
        loop {
            let c = *b.get(off)?;
            off += 1;
            if n == 0 && c == 0x80 {
                return None;
            }
            n += 1;
            if n > 4 {
                return None;
            }
            tag = (tag << 7) | u32::from(c & 0x7f);
            if c & 0x80 == 0 {
                break;
            }
        }
        if tag > i32::MAX as u32 || tag < 0x1f {
            return None;
        }
    }
    // Length octets (DER: no indefinite form, no leading zeros, long form only from 128).
    let l0 = *b.get(off)?;
    off += 1;
    let len = if l0 < 0x80 {
        usize::from(l0)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = b.get(off..off + n)?;
        off += n;
        if bytes.first() == Some(&0) {
            return None;
        }
        let len = bytes.iter().fold(0usize, |a, &x| (a << 8) | usize::from(x));
        if len < 0x80 || len > i32::MAX as usize {
            return None;
        }
        len
    };
    let content = b.get(off..off.checked_add(len)?)?;
    let rest = b.get(off + len..)?;
    Some((class, compound, tag, content, rest))
}

/// `asn1.ObjectIdentifier` parsing (`parseObjectIdentifier`): `None` where Go errors.
fn parse_oid(b: &[u8]) -> Option<Vec<i64>> {
    if b.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut first = true;
    while off < b.len() {
        let mut v: i64 = 0;
        let mut n = 0;
        loop {
            let c = *b.get(off)?;
            if n == 0 && c == 0x80 {
                return None;
            }
            off += 1;
            n += 1;
            if n > 5 {
                return None;
            }
            v = (v << 7) | i64::from(c & 0x7f);
            if c & 0x80 == 0 {
                break;
            }
        }
        if v > i64::from(i32::MAX) {
            return None;
        }
        if first {
            if v < 80 {
                out.push(v / 40);
                out.push(v % 40);
            } else {
                out.push(2);
                out.push(v - 80);
            }
            first = false;
        } else {
            out.push(v);
        }
    }
    Some(out)
}

/// `%#v` of a `[]uint8` (`[]uint8(nil)` / `[]uint8{0x5, 0x0}`).
fn sharp_bytes(b: Option<&[u8]>) -> String {
    match b {
        None => "[]uint8(nil)".into(),
        Some(b) => format!(
            "[]uint8{{{}}}",
            b.iter()
                .map(|x| format!("{x:#x}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// `decodeCertIDKey`: `Ok(None)` where Go returns an error (the entry is skipped).
/// `asn1.Unmarshal` into `certID`: a SEQUENCE of AlgorithmIdentifier (an OID and an
/// optional parameter of any type; later elements ignored), two OCTET STRINGs and a
/// minimally encoded INTEGER (elements after it ignored); bytes after the SEQUENCE are an
/// error. An unknown hash OID is logged (`%#v` of the AlgorithmIdentifier) and falls back
/// to SHA-1.
fn decode_cert_id_key(s: &str) -> Result<Option<CertIdKey>> {
    let Some(b) = b64_decode(s) else {
        return Ok(None);
    };
    let Some((0, true, 16, seq, rest)) = go_tlv(&b) else {
        return Ok(None);
    };
    if !rest.is_empty() {
        // "extra bytes after ASN.1 certID structure"
        return Ok(None);
    }
    let Some((0, true, 16, alg, r)) = go_tlv(seq) else {
        return Ok(None);
    };
    let Some((0, false, 6, oid, params)) = go_tlv(alg) else {
        return Ok(None);
    };
    let Some(oid_v) = parse_oid(oid) else {
        return Ok(None);
    };
    let param = if params.is_empty() {
        None
    } else {
        match go_tlv(params) {
            Some((class, compound, tag, content, rest)) => {
                let full = &params[..params.len() - rest.len()];
                Some((class, compound, tag, content, full))
            }
            None => return Ok(None),
        }
    };
    let hash = match [Hash::Sha1, Hash::Sha256, Hash::Sha384, Hash::Sha512]
        .into_iter()
        .find(|h| hash_oid(*h) == oid)
    {
        Some(h) => h,
        None => {
            let (class, compound, tag, bytes, full) = match param {
                Some((c, k, t, b, f)) => (c, k, t, Some(b), Some(f)),
                None => (0, false, 0, None, None),
            };
            crate::log::global().error(
                "ocsp.go:278",
                &format!(
                    "no valid hash algorithm is found for the oid. Falling back to SHA1: \
                     pkix.AlgorithmIdentifier{{Algorithm:asn1.ObjectIdentifier{{{}}}, \
                     Parameters:asn1.RawValue{{Class:{class}, Tag:{tag}, IsCompound:{compound}, \
                     Bytes:{}, FullBytes:{}}}}}",
                    oid_v
                        .iter()
                        .map(i64::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                    sharp_bytes(bytes),
                    sharp_bytes(full),
                ),
                None,
            );
            Hash::Sha1
        }
    };
    let Some((0, false, 4, name_hash, r)) = go_tlv(r) else {
        return Ok(None);
    };
    let Some((0, false, 4, key_hash, r)) = go_tlv(r) else {
        return Ok(None);
    };
    let Some((0, false, 2, serial, _)) = go_tlv(r) else {
        return Ok(None);
    };
    if serial.is_empty()
        || (serial.len() > 1
            && ((serial[0] == 0 && serial[1] & 0x80 == 0)
                || (serial[0] == 0xff && serial[1] & 0x80 != 0)))
    {
        return Ok(None);
    }
    Ok(Some(CertIdKey {
        hash,
        name_hash: name_hash.to_vec(),
        key_hash: key_hash.to_vec(),
        serial: serial.to_vec(),
    }))
}

/// An OCSP request and its cache key.
type RequestAndKey = (Vec<u8>, CertIdKey);

/// `validateWithCache`: the cache status, the OCSP request and its key (`None` when Go
/// returns a nil request or key: the status is then final).
fn validate_with_cache(
    st: &mut State,
    subject: &Certificate,
    issuer: &Certificate,
) -> Result<(Status, Option<RequestAndKey>)> {
    let req = match xocsp::create_request(subject, issuer, None) {
        Ok(r) => r,
        Err(gohttp::Error::Go(_)) => {
            crate::log::global().error(
                "ocsp.go:834",
                "failed to create OCSP request from the certificates.\n",
                None,
            );
            return Ok((
                Status::new(
                    Code::FailedComposeRequest,
                    "failed to create a OCSP request",
                ),
                None,
            ));
        }
        // A shared crate's decline, passed through.
        Err(gohttp::Error::Unsupported(r)) => return Err(unsupported(r)),
    };
    let r = match xocsp::parse_request(&req) {
        Ok(r) => r,
        Err(gohttp::Error::Go(_)) => {
            crate::log::global().error(
                "ocsp.go:842",
                "failed to extract CertID from OCSP Request.\n",
                None,
            );
            return Ok((
                Status::new(Code::FailedComposeRequest, "failed to extract cert ID Key"),
                None,
            ));
        }
        Err(gohttp::Error::Unsupported(r)) => return Err(unsupported(r)),
    };
    let key = CertIdKey {
        hash: r.hash_algorithm,
        name_hash: r.issuer_name_hash,
        key_hash: r.issuer_key_hash,
        serial: r.serial_number,
    };
    let status = check_response_cache(st, &key, subject, issuer)?;
    Ok((status, Some((req, key))))
}

/// `checkOCSPResponseCache`.
fn check_response_cache(
    st: &mut State,
    key: &CertIdKey,
    subject: &Certificate,
    issuer: &Certificate,
) -> Result<Status> {
    if !st.cache_server_enabled {
        return Ok(Status::ok(Code::NoServer));
    }
    let Some(v) = st.response_cache.get(key).cloned() else {
        return Ok(Status::new(Code::MissedCache, "miss cache data"));
    };
    let status = extract_cache_value(st, Some(key), &v, Some((subject, issuer)))?;
    if !status.valid() {
        st.response_cache.remove(key);
        st.cache_updated = true;
    }
    Ok(status)
}

/// `extractOCSPCacheResponseValue` (`certs`: subject and issuer, or none when loading).
fn extract_cache_value(
    st: &mut State,
    key: Option<&CertIdKey>,
    v: &CacheValue,
    certs: Option<(&Certificate, &Certificate)>,
) -> Result<Status> {
    let subject_name = match certs {
        Some((s, _)) => s.subject_common_name.clone(),
        None => "Unknown".to_string(),
    };
    let (secs, _) = now();
    let current = secs as f64;
    if current - v.ts >= CACHE_EXPIRE {
        return Ok(Status::new(Code::CacheExpired, "cache expired"));
    }
    let cache_key = (
        v.resp_base64.clone(),
        key.map(encode_cert_id_key).unwrap_or_default(),
    );
    if certs.is_some()
        && let Some(s) = st.parsed_cache.get(&cache_key)
    {
        return Ok(s.clone());
    }
    let Some(b) = b64_decode(&v.resp_base64) else {
        return Ok(Status::new(
            Code::FailedDecodeResponse,
            format!("failed to decode OCSP Response value in a cache. subject: {subject_name}"),
        ));
    };
    let parsed = match certs {
        Some((s, i)) => xocsp::parse_response_for_cert(&b, Some(s), Some(i)),
        None => xocsp::parse_response(&b, None),
    };
    let resp = match parsed {
        Ok(r) => r,
        Err(gohttp::Error::Go(m)) => {
            return Ok(Status::new(
                Code::FailedParseResponse,
                format!("failed to parse OCSP Respose. subject: {subject_name}, err: {m}"),
            ));
        }
        // A shared crate's decline (gohttp), passed through.
        Err(gohttp::Error::Unsupported(r)) => return Err(unsupported(r)),
    };
    let status = validate_ocsp(&resp);
    if certs.is_some() {
        st.parsed_cache.insert(cache_key, status.clone());
    }
    Ok(status)
}

/// Nanoseconds of `t` since the Unix epoch (i128: Go's times span more than i64 ns).
fn ns(t: &GoTime) -> i128 {
    i128::from(t.secs) * 1_000_000_000 + i128::from(t.nanos)
}

/// `time.Time.Sub`: saturating at the `time.Duration` range.
fn sub(a: i128, b: i128) -> i64 {
    (a - b).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// `isInValidityRange`.
fn in_validity_range(cur: i128, this: &GoTime, next: &GoTime) -> bool {
    if sub(cur, ns(this) - i128::from(MAX_CLOCK_SKEW_NS)) < 0 {
        return false;
    }
    let tol = (sub(ns(next), ns(this)) / 100).max(MAX_CLOCK_SKEW_NS);
    if sub(ns(next) + i128::from(tol), cur) < 0 {
        return false;
    }
    true
}

/// `validateOCSP`.
fn validate_ocsp(r: &xocsp::Response) -> Status {
    let (s, n) = now();
    let cur = i128::from(s) * 1_000_000_000 + i128::from(n);
    if !in_validity_range(cur, &r.this_update, &r.next_update) {
        return Status::new(
            Code::InvalidValidity,
            SnowflakeError::new(
                ERR_OCSP_INVALID_VALIDITY,
                format!(
                    "invalid validity: producedAt: {}, thisUpdate: {}, nextUpdate: {}",
                    r.produced_at.string(),
                    r.this_update.string(),
                    r.next_update.string()
                ),
            )
            .text(),
        );
    }
    match r.status {
        xocsp::GOOD => Status::ok(Code::Good),
        xocsp::REVOKED => Status::new(
            Code::Revoked,
            SnowflakeError::new(
                ERR_OCSP_STATUS_REVOKED,
                format!(
                    "OCSP revoked: reason:{}, at:{}",
                    r.revocation_reason,
                    r.revoked_at.string()
                ),
            )
            .text(),
        ),
        xocsp::UNKNOWN => Status::new(
            Code::Unknown,
            SnowflakeError::new(ERR_OCSP_STATUS_UNKNOWN, "OCSP unknown").text(),
        ),
        other => Status::new(Code::Others, format!("OCSP others. {other}")),
    }
}

/// `encoding/json.Marshal` of a float64 (`ts`).
fn json_float(f: f64) -> Result<String> {
    if !f.is_finite() {
        // Timestamps come from decoded JSON numbers or the clock: always finite.
        return Err(crate::errors::internal("a non-finite OCSP cache timestamp"));
    }
    Ok(crate::credcache::format_json_float(f))
}

/// `writeOCSPCacheFile` (with its `.lck` directory).
fn write_cache_file(st: &State) -> Result<()> {
    if !st.cache_server_enabled {
        return Ok(());
    }
    let lock = format!("{}.lck", st.cache_file_name);
    let mkdir = |p: &str| -> std::io::Result<()> {
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o600);
        }
        b.create(crate::easylog::go_path(p))
    };
    match mkdir(&lock) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let Ok(md) = std::fs::metadata(crate::easylog::go_path(&lock)) else {
                return Ok(());
            };
            let young = md
                .modified()
                .ok()
                .and_then(|m| SystemTime::now().duration_since(m).ok())
                .is_none_or(|age| age < Duration::from_secs(15 * 60));
            if young {
                return Ok(());
            }
            if remove_all(&lock).is_err() || mkdir(&lock).is_err() {
                return Ok(());
            }
        }
        Err(_) => return Ok(()),
    }
    let mut buf: BTreeMap<String, &CacheValue> = BTreeMap::new();
    for (k, v) in &st.response_cache {
        buf.insert(encode_cert_id_key(k), v);
    }
    let mut j = String::from("{");
    for (i, (k, v)) in buf.iter().enumerate() {
        if i > 0 {
            j.push(',');
        }
        let mut w = crate::gojson::JsonWriter::new();
        w.string(k);
        j.push_str(&w.finish());
        j.push_str(":[");
        j.push_str(&json_float(v.ts)?);
        j.push(',');
        let mut w = crate::gojson::JsonWriter::new();
        w.string(&v.resp_base64);
        j.push_str(&w.finish());
        j.push(']');
    }
    j.push('}');
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o644);
    }
    if let Ok(mut f) = o.open(crate::easylog::go_path(&st.cache_file_name)) {
        use std::io::Write;
        let _ = f.write_all(j.as_bytes());
    }
    let _ = remove_all(&lock);
    Ok(())
}

/// `os.RemoveAll`.
fn remove_all(p: &str) -> std::io::Result<()> {
    let p = crate::easylog::go_path(p);
    match std::fs::symlink_metadata(&p) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(&p),
        Ok(_) => std::fs::remove_file(&p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// One parsed RDNSequence: RDN sets of (attribute type OID, Go string value bytes).
pub(crate) type RdnSequence = Vec<Vec<(Vec<i64>, Vec<u8>)>>;

/// x509's `parseName` (`crypto/x509/parser.go`): the RDNSequence, or Go's error text.
pub(crate) fn parse_name(raw: &[u8]) -> std::result::Result<RdnSequence, String> {
    const BAD: &str = "x509: invalid RDNSequence";
    let Some((0, true, 16, mut rdns, _)) = go_tlv(raw) else {
        return Err(BAD.into());
    };
    let mut out = Vec::new();
    while !rdns.is_empty() {
        let Some((0, true, 17, mut set, r)) = go_tlv(rdns) else {
            return Err(BAD.into());
        };
        rdns = r;
        let mut rdn = Vec::new();
        while !set.is_empty() {
            let Some((0, true, 16, atv, r2)) = go_tlv(set) else {
                return Err(format!("{BAD}: invalid attribute"));
            };
            set = r2;
            let oid = match go_tlv(atv) {
                Some((0, false, 6, oid, r3)) => parse_oid(oid).map(|o| (o, r3)),
                _ => None,
            };
            let Some((oid, r3)) = oid else {
                return Err(format!("{BAD}: invalid attribute type"));
            };
            let Some((class, compound, tag, val, _)) = go_tlv(r3) else {
                return Err(format!("{BAD}: invalid attribute value"));
            };
            let value = parse_asn1_string(class, compound, tag, val)
                .map_err(|e| format!("{BAD}: invalid attribute value: {e}"))?;
            rdn.push((oid, value));
        }
        out.push(rdn);
    }
    Ok(out)
}

/// x509's `parseASN1String`: the Go string's bytes.
fn parse_asn1_string(
    class: u8,
    compound: bool,
    tag: u32,
    v: &[u8],
) -> std::result::Result<Vec<u8>, String> {
    let printable = |c: u8| {
        c.is_ascii_alphanumeric()
            || (b'\''..=b')').contains(&c)
            || (b'+'..=b'/').contains(&c)
            || matches!(c, b' ' | b':' | b'=' | b'?' | b'*' | b'&')
    };
    match (class, compound, tag) {
        // T61String: read as Latin-1.
        (0, false, 20) => Ok(v
            .iter()
            .map(|&b| char::from(b))
            .collect::<String>()
            .into_bytes()),
        (0, false, 19) if v.iter().all(|&c| printable(c)) => Ok(v.to_vec()),
        (0, false, 19) => Err("invalid PrintableString".into()),
        (0, false, 12) if std::str::from_utf8(v).is_ok() => Ok(v.to_vec()),
        (0, false, 12) => Err("invalid UTF-8 string".into()),
        (0, false, 30) => {
            if !v.len().is_multiple_of(2) {
                return Err("invalid BMPString".into());
            }
            let v = match v {
                [rest @ .., 0, 0] => rest,
                _ => v,
            };
            let units: Vec<u16> = v
                .chunks_exact(2)
                .map(|c| u16::from(c[0]) << 8 | u16::from(c[1]))
                .collect();
            // UCS-2: noncharacters and surrogates are rejected.
            if units.iter().any(|&p| {
                p == 0xfffe
                    || p == 0xffff
                    || (0xfdd0..=0xfdef).contains(&p)
                    || (0xd800..=0xdfff).contains(&p)
            }) {
                return Err("invalid BMPString".into());
            }
            Ok(char::decode_utf16(units)
                .map(|r| r.unwrap_or('\u{fffd}'))
                .collect::<String>()
                .into_bytes())
        }
        (0, false, 22) if v.is_ascii() => Ok(v.to_vec()),
        (0, false, 22) => Err("invalid IA5String".into()),
        (0, false, 18) if v.iter().all(|&c| c.is_ascii_digit() || c == b' ') => Ok(v.to_vec()),
        (0, false, 18) => Err("invalid NumericString".into()),
        _ => {
            // cryptobyte's Tag: class and constructed bits on the low tag byte.
            let t = (u32::from(class) << 6) | if compound { 0x20 } else { 0 } | tag;
            Err(format!("unsupported string type: {t}"))
        }
    }
}

/// `pkix.Name.String()` of a DER Name (`x509` parses it, `FillFromRDNSequence`, then
/// `String`: attributes outside the standard nine are listed last, the standard ones in
/// `ToRDNSequence` order, multi-valued per type, CN and SERIALNUMBER last one wins).
/// Callers pass names gohttp already parsed, so a parse error is internal.
pub(crate) fn name_string(raw: &[u8]) -> Result<String> {
    let rdns = parse_name(raw).map_err(|e| crate::errors::internal(format!("pkix.Name: {e}")))?;
    Ok(rdn_names_string(&rdns))
}

/// `pkix.Name.String()` over a parsed RDNSequence.
pub(crate) fn rdn_names_string(rdns: &RdnSequence) -> String {
    // ToRDNSequence order: C, ST, L, STREET, POSTALCODE, O, OU, then CN, SERIALNUMBER.
    const ORDER: [u8; 9] = [6, 8, 7, 9, 17, 10, 11, 3, 5];
    let std_attr = |oid: &[i64]| -> Option<u8> {
        match oid {
            [2, 5, 4, x] => ORDER.iter().copied().find(|o| i64::from(*o) == *x),
            _ => None,
        }
    };
    let mut fields: Vec<Vec<&[u8]>> = vec![Vec::new(); ORDER.len()];
    let mut seq: Vec<Vec<(Vec<i64>, Vec<u8>)>> = Vec::new();
    for rdn in rdns {
        for (oid, v) in rdn {
            match std_attr(oid) {
                Some(t) => {
                    let i = ORDER.iter().position(|o| *o == t).unwrap_or(0);
                    if t == 3 || t == 5 {
                        fields[i] = vec![v.as_slice()];
                    } else {
                        fields[i].push(v.as_slice());
                    }
                }
                None => seq.push(vec![(oid.clone(), v.clone())]),
            }
        }
    }
    for (i, t) in ORDER.iter().enumerate() {
        let vals = &fields[i];
        if vals.is_empty() || ((*t == 3 || *t == 5) && vals.iter().all(|v| v.is_empty())) {
            continue;
        }
        seq.push(
            vals.iter()
                .map(|v| (vec![2, 5, 4, i64::from(*t)], v.to_vec()))
                .collect(),
        );
    }
    let type_name = |oid: &[i64]| -> Option<&'static str> {
        match oid {
            [2, 5, 4, 6] => Some("C"),
            [2, 5, 4, 10] => Some("O"),
            [2, 5, 4, 11] => Some("OU"),
            [2, 5, 4, 3] => Some("CN"),
            [2, 5, 4, 5] => Some("SERIALNUMBER"),
            [2, 5, 4, 7] => Some("L"),
            [2, 5, 4, 8] => Some("ST"),
            [2, 5, 4, 9] => Some("STREET"),
            [2, 5, 4, 17] => Some("POSTALCODE"),
            _ => None,
        }
    };
    let mut s = String::new();
    for (i, rdn) in seq.iter().rev().enumerate() {
        if i > 0 {
            s.push(',');
        }
        for (j, (oid, v)) in rdn.iter().enumerate() {
            if j > 0 {
                s.push('+');
            }
            let oid_string = oid.iter().map(i64::to_string).collect::<Vec<_>>().join(".");
            // Go 1.27: parsed values are strings, so an unknown type is written as its
            // dotted OID with the escaped string (never as hex DER).
            let type_name = type_name(oid).map_or(oid_string, str::to_string);
            s.push_str(&type_name);
            s.push('=');
            // `for k, c := range valueString` (invalid bytes as U+FFFD) into []rune.
            let mut k = 0usize;
            while k < v.len() {
                let (c, n) = gojsonc::decode_rune(&v[k..]);
                let esc = match c {
                    ',' | '+' | '"' | '\\' | '<' | '>' | ';' => true,
                    ' ' => k == 0 || k == v.len() - 1,
                    '#' => k == 0,
                    _ => false,
                };
                if esc {
                    s.push('\\');
                }
                s.push(c);
                k += n.max(1);
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `pkix.Name.String()` of a parsed Name, recorded from Go 1.27.3 (last CN wins,
    /// non-standard attributes last as dotted OID = escaped string, multi-valued O).
    #[test]
    fn name_string_matches_go() {
        let der: Vec<u8> = (0..)
            .step_by(2)
            .take_while(|i| *i < 136)
            .map(|i| {
                u8::from_str_radix(
                    &"3042310d300b060355040a1304412c20423115300806022a030c02762a3009060355040313022078310d300b060355040313046c617374310b3009060355040a0c022343"[i..i + 2],
                    16,
                )
                .unwrap()
            })
            .collect();
        assert_eq!(
            name_string(&der).unwrap(),
            "CN=last,O=A\\, B+O=\\#C,1.2.3=v*"
        );
    }

    /// `decodeCertIDKey`: Go's asn1 leniency (parameters of any type, trailing elements
    /// ignored) and its errors (skipped entries).
    #[test]
    fn cert_id_keys() {
        let b64 = |h: &str| {
            let v: Vec<u8> = (0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                .collect();
            b64_encode(&v)
        };
        let oid = "06052b0e03021a";
        let seq = |body: &str| format!("30{:02x}{body}", body.len() / 2);
        let alg = |body: &str| format!("30{:02x}{body}", body.len() / 2);
        let ok = seq(&format!("{}0401aa0401bb020101", alg(&format!("{oid}0500"))));
        assert!(decode_cert_id_key(&b64(&ok)).unwrap().is_some());
        let params_int = seq(&format!(
            "{}0401aa0401bb020101",
            alg(&format!("{oid}020105"))
        ));
        assert!(decode_cert_id_key(&b64(&params_int)).unwrap().is_some());
        let extra = seq(&format!(
            "{}0401aa0401bb0201010500",
            alg(&format!("{oid}0500"))
        ));
        assert!(decode_cert_id_key(&b64(&extra)).unwrap().is_some());
        let nonmin = seq(&format!(
            "{}0401aa0401bb02020001",
            alg(&format!("{oid}0500"))
        ));
        assert!(decode_cert_id_key(&b64(&nonmin)).unwrap().is_none());
        let utf8 = seq(&format!("{}0c01aa0401bb020101", alg(&format!("{oid}0500"))));
        assert!(decode_cert_id_key(&b64(&utf8)).unwrap().is_none());
        // An unknown hash OID falls back to SHA-1 (Go logs it at error level).
        let unknown = seq(&format!("{}0401aa0401bb020101", alg("06022a030500")));
        assert_eq!(
            decode_cert_id_key(&b64(&unknown)).unwrap().unwrap().hash,
            Hash::Sha1
        );
    }

    /// The OCSP cache server document decoded like `json.Decoder` into
    /// `map[string][]any` (texts recorded from Go 1.27.3).
    #[test]
    fn cache_json_matches_go() {
        let e = |s: &str| match decode_cache_json(s.as_bytes(), None) {
            Err(Error::Go(m)) => m,
            other => format!("{other:?}"),
        };
        assert_eq!(
            e(r#"{"a":[1,"x"]} {"b":[2]} x"#),
            "invalid character 'x' looking for beginning of value"
        );
        assert_eq!(
            e(r#"{"a":[1]} {"b":3}"#),
            "json: cannot unmarshal number into Go struct field .b of type []interface {}"
        );
        assert_eq!(
            e(r#"{"a":[1]} [1]"#),
            "json: cannot unmarshal array into Go value of type map[string][]interface {}"
        );
        assert_eq!(e(r#"{"a":[1]} {"b"#), "unexpected EOF");
        let m = decode_cache_json(br#"{"a":[1]} null {"c":[1]}"#, None).unwrap();
        assert_eq!(m.keys().collect::<Vec<_>>(), vec!["c"]);
        let read = Error::Go("read tcp: connection reset by peer".into());
        assert_eq!(
            decode_cache_json(br#"{"a":[1]} {"b"#, Some(&read)).unwrap_err(),
            read
        );
    }

    /// `ocspCacheServerURLForHost`: the host escaped by `url.URL.String`.
    #[test]
    fn ocsp_host_urls() {
        assert_eq!(
            ocsp_host_url("acct.privatelink.snowflakecomputing.com", "/retry/"),
            "http://ocsp.acct.privatelink.snowflakecomputing.com/retry/"
        );
        assert_eq!(ocsp_host_url("a/b?c", "/x"), "http://ocsp.a%2Fb%3Fc/x");
    }

    #[test]
    fn validity() {
        let t = |s: i64| GoTime { secs: s, nanos: 0 };
        let cur = i128::from(1_000_000i64) * 1_000_000_000;
        assert!(in_validity_range(cur, &t(1_000_000), &t(1_000_100)));
        assert!(!in_validity_range(cur, &t(1_000_901), &t(1_002_000)));
        assert!(in_validity_range(cur, &t(1_000_899), &t(1_002_000)));
        assert!(!in_validity_range(cur, &t(990_000), &GoTime::zero()));
        assert!(in_validity_range(cur, &t(990_000), &t(999_101)));
    }

    #[test]
    fn names() {
        // CN=mock
        let raw = der(
            0x30,
            &der(
                0x31,
                &der(
                    0x30,
                    &[der(0x06, &[0x55, 4, 3]), der(0x0c, b"mock")].concat(),
                ),
            ),
        );
        assert_eq!(name_string(&raw).unwrap(), "CN=mock");
        let o = der(
            0x31,
            &der(
                0x30,
                &[der(0x06, &[0x55, 4, 10]), der(0x13, b"A, B")].concat(),
            ),
        );
        let cn = der(
            0x31,
            &der(0x30, &[der(0x06, &[0x55, 4, 3]), der(0x0c, b" x")].concat()),
        );
        let raw = der(0x30, &[o, cn].concat());
        assert_eq!(name_string(&raw).unwrap(), "CN=\\ x,O=A\\, B");
    }

    #[test]
    fn cert_id_round_trip() {
        let k = CertIdKey {
            hash: Hash::Sha1,
            name_hash: vec![1; 20],
            key_hash: vec![2; 20],
            serial: vec![0x00, 0x80],
        };
        assert_eq!(
            decode_cert_id_key(&encode_cert_id_key(&k)).unwrap(),
            Some(k)
        );
    }
}

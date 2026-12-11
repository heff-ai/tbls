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
//! Not reproduced (declines): OCSP responses Go's `encoding/asn1` rejects (gosnowflake then
//! retries with GET; gohttp declines those bytes), a cache server answer that is not a JSON
//! object of arrays (Go logs its decoder's error text), cache keys with unusual DER or an
//! unknown hash (Go logs `%#v` of the algorithm), a PrivateLink retry URL needing escaping,
//! certificate subjects with attributes other than the ones `pkix.Name` names (in the
//! `no OCSP server is attached` text), FIPS 140 mode (SHA-256 requests).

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

/// `url.URL{Scheme: "http", Host: "ocsp." + host, Path: path}.String()` for hosts that need
/// no escaping.
fn ocsp_host_url(host: &str, path: &str) -> Result<String> {
    let h = format!("ocsp.{host}");
    if !h
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b':' | b'[' | b']'))
    {
        return Err(unsupported("an OCSP cache server host url.URL escapes"));
    }
    Ok(format!("http://{h}{path}"))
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
        let private_link = is_private_link(&cfg.host);
        let mut retry_url = None;
        let cache_server_url = if let Ok(u) = std::env::var("SF_OCSP_RESPONSE_CACHE_SERVER_URL") {
            u
        } else if std::env::var_os("SF_OCSP_RESPONSE_CACHE_SERVER_URL").is_some() {
            return Err(unsupported("a non-UTF-8 SF_OCSP_RESPONSE_CACHE_SERVER_URL"));
        } else if private_link {
            retry_url = Some(ocsp_host_url(&cfg.host, "/retry/")?.to_lowercase());
            ocsp_host_url(&cfg.host, &format!("/{CACHE_FILE_BASE_NAME}"))?
        } else if !cfg.host.ends_with(".snowflakecomputing.com") {
            ocsp_host_url(&cfg.host, &format!("/{CACHE_FILE_BASE_NAME}"))?
        } else {
            format!("{DEFAULT_CACHE_SERVER_HOST}/{CACHE_FILE_BASE_NAME}")
        };
        if !cache_server_url.is_ascii() {
            return Err(unsupported(
                "strings.ToLower of a non-ASCII cache server URL",
            ));
        }
        Ok(Some(Arc::new(Validator {
            fail_closed: cfg.ocsp_fail_open == OcspFailOpen::False,
            cache_server_url: cache_server_url.to_lowercase(),
            retry_url,
            proxy: DsnProxy::from_config(cfg),
            logger: logger.clone(),
            rand: Rand::default(),
        })))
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
                    gohttp::Error::Go(m) | gohttp::Error::Unsupported(m) => {
                        unsupported(format!("re-parsing a verified certificate: {m}"))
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
            for r in results.iter().flatten() {
                if matches!(r.code, Code::Revoked | Code::FailedParseResponse) {
                    return Some(r.err.clone().unwrap_or_default());
                }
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
            let (status, _, _) = validate_with_cache(st, &chain[j], &chain[j + 1])?;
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
        if !st.cache_server_enabled {
            return Ok(());
        }
        let Ok(u) = datasource_rs::neturl::parse(&self.cache_server_url) else {
            return Ok(());
        };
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
            CACHE_SERVER_TIMEOUT,
            MAX_RETRY_COUNT,
            CACHE_SERVER_TIMEOUT,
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
        if res.status != 200 {
            return Ok(());
        }
        let body = match &res.body_err {
            None => res.body.as_slice(),
            Some(_) => {
                return Err(unsupported(
                    "an OCSP cache server body that fails to read (json.Decoder's error text)",
                ));
            }
        };
        let map = match decode_cache_json(body) {
            Ok(m) => m,
            Err(Some(text)) => {
                self.logger.error(
                    "ocsp.go:489",
                    &format!("failed to decode OCSP cache. {text}"),
                    None,
                );
                return Ok(());
            }
            Err(None) => {
                return Err(unsupported(
                    "an OCSP cache server answer Go's json decoder rejects with a type error (its text)",
                ));
            }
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
        let (status, req, key) = validate_with_cache(st, subject, issuer)?;
        if status.valid() {
            return Ok(status);
        }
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
        if let Some(prefix) = &self.retry_url {
            if prefix.contains('%') {
                return Err(unsupported("a PrivateLink OCSP retry URL with escapes"));
            }
            let full = format!("{prefix}{}/{}", full_ocsp_url(&u), b64_encode(&req));
            if let Ok(u0) = datasource_rs::neturl::parse(&full) {
                u = u0;
            }
        }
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
        let multiplier = if self.fail_closed { 3 } else { 1 };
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
        let t = self.transport()?;
        let body = req.to_vec();
        let res = match crate::rest::retry_execute(
            &t,
            &self.rand,
            &self.logger,
            None,
            "POST",
            u,
            &headers,
            &|| Ok(body.clone()),
            RESPONDER_TIMEOUT * multiplier,
            MAX_RETRY_COUNT,
            RESPONDER_TIMEOUT,
            RetryCfg::Nil,
        ) {
            Ok(r) => r,
            Err(Error::Go(m)) => return Ok((None, Vec::new(), Status::new(Code::FailedSubmit, m))),
            Err(e) => return Err(e),
        };
        if res.status != 200 {
            return Ok((
                None,
                Vec::new(),
                Status::new(
                    Code::FailedResponse,
                    format!("HTTP code is not OK. {}: {}", res.status, res.status_text),
                ),
            ));
        }
        let bytes = match &res.body_err {
            None => res.body.clone(),
            Some(Error::Go(m)) => {
                return Ok((
                    None,
                    Vec::new(),
                    Status::new(Code::FailedExtractResponse, m),
                ));
            }
            Some(e) => return Err(e.clone()),
        };
        match xocsp::parse_response_for_cert(&bytes, Some(subject), Some(issuer)) {
            Ok(r) => Ok((Some(r), bytes, Status::ok(Code::Success))),
            // asn1 errors (gosnowflake's GET fallback) decline in gohttp.
            Err(gohttp::Error::Unsupported(r)) => Err(unsupported(format!(
                "{r} (gosnowflake would retry the OCSP request with GET)"
            ))),
            Err(gohttp::Error::Go(m)) => {
                Ok((None, Vec::new(), Status::new(Code::FailedParseResponse, m)))
            }
        }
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
    if !st.cache_server_enabled {
        return Ok(());
    }
    let env = |k: &str| -> Result<String> {
        match std::env::var(k) {
            Ok(v) => Ok(v),
            Err(std::env::VarError::NotPresent) => Ok(String::new()),
            Err(_) => Err(unsupported(format!("a non-UTF-8 {k}"))),
        }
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
            "darwin" => gosys::filepath::join(&[&env("HOME")?, "Library", "Caches", "Snowflake"]),
            _ => gosys::filepath::join(&[&env("HOME")?, ".cache", "snowflake"]),
        };
    }
    if matches!(std::fs::metadata(&dir), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        let _ = mkdir_all(&dir);
    }
    st.cache_file_name = gosys::filepath::join(&[&dir, CACHE_FILE_BASE_NAME]);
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
    b.create(if dir.is_empty() { "." } else { dir })
}

/// `initOCSPCache`.
fn init_cache(st: &mut State) -> Result<()> {
    if !st.cache_server_enabled {
        return Ok(());
    }
    st.response_cache.clear();
    st.parsed_cache.clear();
    // os.OpenFile(name, O_CREATE|O_RDONLY, 0666)
    let data = match std::fs::read(&st.cache_file_name) {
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
            if c.open(&st.cache_file_name).is_err() {
                return Ok(());
            }
            Vec::new()
        }
        Err(_) => return Ok(()),
    };
    let Ok(map) = decode_cache_json(&data) else {
        return Ok(());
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
    Other,
}

/// `json.NewDecoder(r)` + `Decode(&map[string][]any)` until EOF: the merged map, or `Err`
/// when Go's decoder fails: `Err(Some(text))` with Go's text for a syntax error in the first
/// value, `Err(None)` for the others (type errors, later values: texts not reproduced).
fn decode_cache_json(
    data: &[u8],
) -> std::result::Result<BTreeMap<String, Option<Vec<AnyVal>>>, Option<String>> {
    let mut out: BTreeMap<String, Option<Vec<AnyVal>>> = BTreeMap::new();
    let mut pos = 0usize;
    loop {
        let rest = &data[pos..];
        let (start, end) = match gojsonc::decoder_first_value(rest) {
            Ok(r) => r,
            Err(e) if e == "EOF" => break,
            Err(e) if pos == 0 && e != gojsonc::UNSUPPORTED_SYNTAX => return Err(Some(e)),
            Err(_) => return Err(None),
        };
        let node = gojsonc::parse(&rest[start..end]).map_err(|_| None)?;
        match node.kind {
            gojsonc::Kind::Null => out.clear(),
            gojsonc::Kind::Object(members) => {
                for (k, v) in members {
                    let val = match v.kind {
                        gojsonc::Kind::Null => None,
                        gojsonc::Kind::Array(items) => {
                            let mut vals = Vec::with_capacity(items.len());
                            for it in items {
                                check_numbers(&it).map_err(|()| None)?;
                                vals.push(match it.kind {
                                    gojsonc::Kind::Number(n) => {
                                        AnyVal::Number(n.parse::<f64>().map_err(|_| None)?)
                                    }
                                    gojsonc::Kind::String(s) => AnyVal::String(s),
                                    _ => AnyVal::Other,
                                });
                            }
                            Some(vals)
                        }
                        _ => return Err(None),
                    };
                    out.insert(k, val);
                }
            }
            _ => return Err(None),
        }
        pos += end;
    }
    Ok(out)
}

/// Numbers decoded into `any` must fit a float64.
fn check_numbers(n: &gojsonc::Node) -> std::result::Result<(), ()> {
    match &n.kind {
        gojsonc::Kind::Number(s) => match s.parse::<f64>() {
            Ok(f) if f.is_finite() => Ok(()),
            _ => Err(()),
        },
        gojsonc::Kind::Array(items) => items.iter().try_for_each(check_numbers),
        gojsonc::Kind::Object(m) => m.iter().try_for_each(|(_, v)| check_numbers(v)),
        _ => Ok(()),
    }
}

/// `extractTsAndOcspRespBase64`.
fn cache_value(v: &Option<Vec<AnyVal>>) -> Option<CacheValue> {
    let v = v.as_ref()?;
    if v.len() < 2 {
        return None;
    }
    let AnyVal::Number(ts) = v[0] else {
        return None;
    };
    let AnyVal::String(s) = &v[1] else {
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

/// One DER TLV at the start of `b`: (tag, content, rest); definite minimal lengths only.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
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
    let content = b.get(hdr..hdr + len)?;
    Some((tag, content, &b[hdr + len..]))
}

/// `decodeCertIDKey`: `Ok(None)` where Go returns an error (the entry is skipped).
fn decode_cert_id_key(s: &str) -> Result<Option<CertIdKey>> {
    let Some(b) = b64_decode(s) else {
        return Ok(None);
    };
    let decline =
        || unsupported("an OCSP cache key whose DER Go's encoding/asn1 may judge differently");
    let Some((0x30, seq, rest)) = tlv(&b) else {
        return Err(decline());
    };
    if !rest.is_empty() {
        // "extra bytes after ASN.1 certID structure"
        return Ok(None);
    }
    let Some((0x30, alg, r)) = tlv(seq) else {
        return Err(decline());
    };
    let Some((0x06, oid, params)) = tlv(alg) else {
        return Err(decline());
    };
    if !(params.is_empty() || params == [0x05, 0x00]) {
        return Err(decline());
    }
    let hash = [Hash::Sha1, Hash::Sha256, Hash::Sha384, Hash::Sha512]
        .into_iter()
        .find(|h| hash_oid(*h) == oid)
        .ok_or_else(|| unsupported("an OCSP cache key with an unknown hash (Go logs %#v of it)"))?;
    let Some((0x04, name_hash, r)) = tlv(r) else {
        return Err(decline());
    };
    let Some((0x04, key_hash, r)) = tlv(r) else {
        return Err(decline());
    };
    let Some((0x02, serial, r)) = tlv(r) else {
        return Err(decline());
    };
    if !r.is_empty()
        || serial.is_empty()
        || (serial.len() > 1
            && ((serial[0] == 0 && serial[1] & 0x80 == 0)
                || (serial[0] == 0xff && serial[1] & 0x80 != 0)))
    {
        return Err(decline());
    }
    Ok(Some(CertIdKey {
        hash,
        name_hash: name_hash.to_vec(),
        key_hash: key_hash.to_vec(),
        serial: serial.to_vec(),
    }))
}

/// `validateWithCache`: the cache status, the OCSP request and its key.
fn validate_with_cache(
    st: &mut State,
    subject: &Certificate,
    issuer: &Certificate,
) -> Result<(Status, Vec<u8>, CertIdKey)> {
    let req = xocsp::create_request(subject, issuer, None).map_err(|e| match e {
        gohttp::Error::Go(m) | gohttp::Error::Unsupported(m) => unsupported(format!(
            "ocsp.CreateRequest failing ({m}): gosnowflake logs it"
        )),
    })?;
    let r = xocsp::parse_request(&req).map_err(|e| match e {
        gohttp::Error::Go(m) | gohttp::Error::Unsupported(m) => {
            unsupported(format!("ocsp.ParseRequest of our own request: {m}"))
        }
    })?;
    let key = CertIdKey {
        hash: r.hash_algorithm,
        name_hash: r.issuer_name_hash,
        key_hash: r.issuer_key_hash,
        serial: r.serial_number,
    };
    let status = check_response_cache(st, &key, subject, issuer)?;
    Ok((status, req, key))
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
        Err(gohttp::Error::Unsupported(r)) => {
            return Err(unsupported(format!("a cached OCSP response: {r}")));
        }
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
    let a = f.abs();
    if !f.is_finite() || (a != 0.0 && !(1e-6..1e21).contains(&a)) {
        return Err(unsupported(
            "a cache timestamp json.Marshal writes in exponent form",
        ));
    }
    Ok(format!("{f}"))
}

/// `writeOCSPCacheFile` (with its `.lck` directory).
fn write_cache_file(st: &State) -> Result<()> {
    if !st.cache_server_enabled {
        return Ok(());
    }
    let lock = format!("{}.lck", st.cache_file_name);
    let mkdir = |p: &str| -> std::io::Result<()> {
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o600);
        }
        b.create(p)
    };
    match mkdir(&lock) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let Ok(md) = std::fs::metadata(&lock) else {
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
    if let Ok(mut f) = o.open(&st.cache_file_name) {
        use std::io::Write;
        let _ = f.write_all(j.as_bytes());
    }
    let _ = remove_all(&lock);
    Ok(())
}

/// `os.RemoveAll`.
fn remove_all(p: &str) -> std::io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(p),
        Ok(_) => std::fs::remove_file(p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// `pkix.Name.String()` of a subject made of the attributes `pkix.Name` parses (C, ST, L,
/// STREET, POSTALCODE, O, OU, CN, SERIALNUMBER) with string values; others decline.
pub(crate) fn name_string(raw: &[u8]) -> Result<String> {
    let decline = || unsupported("pkix.Name.String() of this certificate subject");
    let Some((0x30, mut rdns, rest)) = tlv(raw) else {
        return Err(decline());
    };
    if !rest.is_empty() {
        return Err(decline());
    }
    // attribute index in ToRDNSequence order -> values in input order
    const ORDER: [(u8, &str); 9] = [
        (6, "C"),
        (8, "ST"),
        (7, "L"),
        (9, "STREET"),
        (17, "POSTALCODE"),
        (10, "O"),
        (11, "OU"),
        (3, "CN"),
        (5, "SERIALNUMBER"),
    ];
    let mut vals: Vec<Vec<String>> = vec![Vec::new(); ORDER.len()];
    while !rdns.is_empty() {
        let Some((0x31, mut set, r)) = tlv(rdns) else {
            return Err(decline());
        };
        rdns = r;
        while !set.is_empty() {
            let Some((0x30, atv, r2)) = tlv(set) else {
                return Err(decline());
            };
            set = r2;
            let Some((0x06, oid, r3)) = tlv(atv) else {
                return Err(decline());
            };
            let Some((tag, val, r4)) = tlv(r3) else {
                return Err(decline());
            };
            if !r4.is_empty() || oid.len() != 3 || oid[0] != 0x55 || oid[1] != 0x04 {
                return Err(decline());
            }
            // PrintableString, UTF8String, IA5String
            if !matches!(tag, 0x13 | 0x0c | 0x16) {
                return Err(decline());
            }
            let s = std::str::from_utf8(val).map_err(|_| decline())?;
            let i = ORDER
                .iter()
                .position(|(t, _)| *t == oid[2])
                .ok_or_else(decline)?;
            // pkix.Name.FillFromRDNSequence keeps only the first SERIALNUMBER and CN.
            if (oid[2] == 3 || oid[2] == 5) && !vals[i].is_empty() {
                continue;
            }
            vals[i].push(s.to_string());
        }
    }
    let esc = |v: &str| -> String {
        let chars: Vec<char> = v.chars().collect();
        let mut out = String::new();
        for (k, &c) in chars.iter().enumerate() {
            let e = match c {
                ',' | '+' | '"' | '\\' | '<' | '>' | ';' => true,
                ' ' => k == 0 || k == chars.len() - 1,
                '#' => k == 0,
                _ => false,
            };
            if e {
                out.push('\\');
            }
            out.push(c);
        }
        out
    };
    // RDNSequence.String(): last RDN first.
    let mut parts = Vec::new();
    for (i, (_, name)) in ORDER.iter().enumerate().rev() {
        if vals[i].is_empty() {
            continue;
        }
        let atvs: Vec<String> = vals[i]
            .iter()
            .map(|v| format!("{name}={}", esc(v)))
            .collect();
        parts.push(atvs.join("+"));
    }
    Ok(parts.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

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

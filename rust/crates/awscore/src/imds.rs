//! EC2 instance metadata credentials: `credentials/ec2rolecreds` (v1.21.0) over
//! `feature/ec2/imds` (v1.20.9): the IMDSv2 session-token provider (with its IMDSv1
//! fallback), `GetMetadata`, the client's retryer (3 attempts, 1s backoff) and its error
//! texts (`operation error ec2imds: ...`).
//!
//! The Go client's transport has a 250 ms dial timeout and a 500 ms `ResponseHeaderTimeout`
//! (both reproduced through crates/gohttp). An exchange still running after the client's
//! 5 s operation timeout ends with Go's `canceled, context deadline exceeded`.

use std::cell::{Cell, RefCell};
use std::sync::mpsc;
use std::time::{Duration, SystemTime};

use gohttp::http::Request;

use crate::awscfg::{CredSpec, Credentials};
use crate::client::{OpError, OpResult};
use crate::goerr::{GoError, Layer, Leaf};
use crate::http::{BodyErr, HttpClient, Response, SendError};
use crate::retry::{AttemptOut, Backoff, Retryer};
use crate::rt::{Runtime, SECOND};

const USER_AGENT_SUFFIX: &str = "ft/ec2-imds";

pub struct ImdsProvider {
    sources: Vec<&'static str>,
    endpoint: String,
    disabled_client: bool,
    fallback_enabled: bool,
    http: HttpClient,
    retryer: Retryer,
    ua: String,
    token: RefCell<Option<(String, SystemTime)>>,
    token_disabled: Cell<bool>,
}

fn failed<T>(m: impl Into<String>) -> OpResult<T> {
    Err(crate::client::failure(m))
}

/// `path.Join` of `/iam/security-credentials/` and a role name, then `appendURIPath`.
fn metadata_path(add: &str) -> String {
    let joined = path_join("/latest/meta-data", add);
    if add.ends_with('/') && !add.is_empty() {
        joined + "/"
    } else {
        joined
    }
}

/// `path.Join(a, b)` (Clean of the joined path).
pub fn path_join(a: &str, b: &str) -> String {
    let joined = if a.is_empty() {
        b.to_string()
    } else if b.is_empty() {
        a.to_string()
    } else {
        format!("{a}/{b}")
    };
    if joined.is_empty() {
        return String::new();
    }
    let rooted = joined.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if out.last().is_some_and(|p| *p != "..") {
                    out.pop();
                } else if !rooted {
                    out.push("..");
                }
            }
            p => out.push(p),
        }
    }
    let body = out.join("/");
    match (rooted, body.is_empty()) {
        (true, _) => format!("/{body}"),
        (false, true) => ".".into(),
        (false, false) => body,
    }
}

impl ImdsProvider {
    pub fn new(spec: &CredSpec) -> OpResult<ImdsProvider> {
        let CredSpec::Imds { cfg, sources } = spec else {
            // Unreachable: every caller (`creds::Provider::from_spec`, `awscfg`'s defaults
            // mode, drivers-snowflake-rs `wif`) passes a `CredSpec::Imds`.
            return Err(crate::client::internal("not an IMDS provider"));
        };
        let env = &cfg.env;
        let sh = &cfg.shared;
        let mode = env
            .ec2_imds_endpoint_mode
            .clone()
            .or_else(|| sh.ec2_imds_endpoint_mode.clone());
        let mut endpoint = if !env.ec2_imds_endpoint.is_empty() {
            env.ec2_imds_endpoint.clone()
        } else {
            sh.ec2_imds_endpoint.clone()
        };
        if endpoint.is_empty() {
            endpoint = cfg.sources_env.get("AWS_EC2_METADATA_SERVICE_ENDPOINT");
        }
        if endpoint.is_empty() {
            endpoint = match mode.as_deref() {
                Some("IPv6") => "http://[fd00:ec2::254]".into(),
                _ => "http://169.254.169.254".into(),
            };
        }
        let mut disabled_client = env.ec2_imds_client_enable_state == Some(false);
        if env.ec2_imds_client_enable_state.is_none()
            && cfg
                .sources_env
                .get("AWS_EC2_METADATA_DISABLED")
                .eq_ignore_ascii_case("true")
        {
            disabled_client = true;
        }
        let v1_disabled = env.ec2_imds_v1_disabled.or(sh.ec2_imds_v1_disabled);
        let mut http = HttpClient::new(&cfg.sources_env, cfg.ca_bundle.as_deref(), "legacy")
            .map_err(|e| crate::client::failure(e.to_string()))?;
        http.set_dial_timeout(Duration::from_millis(250));
        http.set_response_header_timeout(Duration::from_millis(500));
        // ADR-019: the SDK's static name and version and the IMDS client's `ft/ec2-imds`;
        // Go also sends `os/`, `lang/go#`, `md/GOOS#`, `md/GOARCH#` and `exec-env/`.
        let ua = format!(
            "aws-sdk-go-v2/{} ua/2.1 {USER_AGENT_SUFFIX}",
            crate::client::SDK_VERSION
        );
        Ok(ImdsProvider {
            sources: sources.clone(),
            endpoint,
            disabled_client,
            fallback_enabled: v1_disabled != Some(true),
            http,
            retryer: Retryer::new(3, Backoff::FixedMax(SECOND)),
            ua,
            token: RefCell::new(None),
            token_disabled: Cell::new(false),
        })
    }

    pub fn sources(&self) -> Vec<&'static str> {
        self.sources.clone()
    }

    /// One HTTP exchange under Go's IMDS transport timeouts (see the module docs).
    fn exchange(&self, req: Request) -> Result<Response, OpError> {
        let http = self.http.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(http.send(req));
        });
        // The client's 5 s operation timeout (`defaultOperationTimeout`) ends a slow
        // exchange (deterministically: the whole exchange, body included).
        let r = match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(r) => r,
            Err(_) => {
                return Err(OpError::Go(GoError::text(
                    "canceled, context deadline exceeded",
                )));
            }
        };
        let resp = match r {
            Ok(resp) => resp,
            Err(SendError::Go(e)) => return Err(OpError::Go(e)),
            Err(SendError::Unsupported(u)) => return failed(u),
        };
        Ok(resp)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        attempt: usize,
        token: Option<&str>,
        ttl: bool,
    ) -> Result<Request, OpError> {
        let mut u = match gohttp::url::parse(&self.endpoint) {
            Ok(u) => u,
            Err(gohttp::Error::Go(t)) => {
                return Err(OpError::Go(GoError::text(format!(
                    "failed to parse endpoint URL: {t}"
                ))));
            }
            Err(gohttp::Error::Unsupported(u)) => return failed(u),
        };
        u.path = path.to_string();
        u.raw_path = String::new();
        // smithy sets the URL fields directly; the re-parse of Go's own String() succeeds.
        let mut req = Request::new(method, &u.string(), None).map_err(|e| {
            OpError::Go(GoError::text(match e {
                gohttp::Error::Go(t) | gohttp::Error::Unsupported(t) => t,
            }))
        })?;
        req.header.set("User-Agent", &self.ua);
        if ttl {
            req.header
                .set("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "300");
        }
        if let Some(t) = token {
            req.header.set("X-Aws-Ec2-Metadata-Token", t);
        }
        req.header.set(
            "Amz-Sdk-Request",
            &format!("attempt={attempt}; max={}", self.retryer.max_attempts),
        );
        let host = if req.host.is_empty() {
            req.url.host.clone()
        } else {
            req.host.clone()
        };
        if let Err(e) = crate::endpoints::validate_endpoint_host(&host) {
            return Err(OpError::Go(GoError::text(e)));
        }
        Ok(req)
    }

    fn body(resp: Response) -> Result<(u16, gohttp::http::Header, Vec<u8>), OpError> {
        match resp.body {
            Ok(b) => Ok((resp.status, resp.header, b)),
            // `deserializeResponse` reads the whole body before the status check.
            Err(BodyErr::Go(t)) | Err(BodyErr::Unsupported(t)) => Err(OpError::Go(GoError::text(
                format!("read response body failed, {t}"),
            ))),
        }
    }

    fn op_err(op: &str, e: OpError) -> OpError {
        match e {
            OpError::Go(g) => OpError::Go(g.wrap(Layer::Operation {
                service: "ec2imds".into(),
                op: op.into(),
            })),
            u => u,
        }
    }

    fn status_err(status: u16) -> OpError {
        OpError::Go(
            GoError::text("request to EC2 IMDS failed").wrap(Layer::SmithyResponse { status }),
        )
    }

    /// `client.getToken`: (token, ttl seconds).
    fn get_token(&self, rt: &Runtime) -> OpResult<(String, i64)> {
        if self.disabled_client {
            return Err(Self::op_err("getToken", disabled_error()));
        }
        let mut f = |attempt: usize, _| {
            let res = (|| {
                let req = self.request("PUT", "/latest/api/token", attempt, None, true)?;
                let (status, header, body) = Self::body(self.exchange(req)?)?;
                if !(200..300).contains(&status) {
                    return Err(Self::status_err(status));
                }
                let ttl_h = header
                    .get("X-Aws-Ec2-Metadata-Token-Ttl-Seconds")
                    .to_string();
                let ttl = parse_int10(&ttl_h).map_err(|why| {
                    OpError::Go(GoError::text(format!(
                        "unable to get deserialized result for response, unable to parse API token, strconv.ParseInt: parsing {}: {why}",
                        crate::awscfg::go_quote(&ttl_h).unwrap_or_default()
                    )))
                })?;
                // Header values are text here: invalid bytes become U+FFFD.
                let token = String::from_utf8_lossy(&body).into_owned();
                Ok((token, ttl))
            })();
            AttemptOut {
                res,
                skew: None,
                retry_after: None,
            }
        };
        self.retryer
            .run(rt, &[], None, &mut f)
            .map_err(|e| Self::op_err("getToken", e))
    }

    /// The token provider's `HandleFinalize` for one attempt: `Ok(Some(token))`, `Ok(None)`
    /// (bypass: IMDSv1), or the error that fails the attempt.
    fn token_for_attempt(&self, rt: &Runtime) -> Result<Option<String>, OpError> {
        if self.fallback_enabled && self.token_disabled.get() {
            return Ok(None);
        }
        if let Some((t, exp)) = self.token.borrow().as_ref()
            && SystemTime::now() <= *exp
        {
            return Ok(Some(t.clone()));
        }
        match self.get_token(rt) {
            Ok((t, ttl)) => {
                let exp = SystemTime::now() + Duration::from_secs(ttl.max(0) as u64);
                *self.token.borrow_mut() = Some((t.clone(), exp));
                Ok(Some(t))
            }
            Err(OpError::Go(e)) => {
                if let Some(s) = e.http_status() {
                    match s {
                        403..=405 => {
                            if self.fallback_enabled {
                                rt.warn(&format!("falling back to IMDSv1: {e}"));
                                self.token_disabled.set(true);
                            }
                        }
                        400 => {
                            return Err(OpError::Go(e.prefix("failed to get API token, ")));
                        }
                        _ => {}
                    }
                }
                if e.connection_error() {
                    self.token_disabled.set(true);
                }
                if !self.fallback_enabled {
                    // retryableError{isRetryable: false}
                    return Err(OpError::Go(
                        e.wrap(Layer::NotRetryable)
                            .prefix("failed to get API token, "),
                    ));
                }
                Ok(None)
            }
            Err(u) => Err(u),
        }
    }

    /// `client.GetMetadata(path)`: the content.
    fn get_metadata(&self, rt: &Runtime, path: &str) -> OpResult<Vec<u8>> {
        if self.disabled_client {
            return Err(Self::op_err("GetMetadata", disabled_error()));
        }
        let path = metadata_path(path);
        let mut f = |attempt: usize, _| {
            let res = (|| {
                let token = self.token_for_attempt(rt)?;
                let req = self.request("GET", &path, attempt, token.as_deref(), false)?;
                let (status, _, body) = Self::body(self.exchange(req)?)?;
                if !(200..300).contains(&status) {
                    let e = Self::status_err(status);
                    if status == 401 {
                        *self.token.borrow_mut() = None;
                        self.token_disabled.set(false);
                        if let OpError::Go(g) = e {
                            return Err(OpError::Go(g.wrap(Layer::Retryable)));
                        }
                    }
                    return Err(e);
                }
                Ok(body)
            })();
            AttemptOut {
                res,
                skew: None,
                retry_after: None,
            }
        };
        self.retryer
            .run(rt, &[], None, &mut f)
            .map_err(|e| Self::op_err("GetMetadata", e))
    }

    /// `client.GetRegion` (the instance identity document's region).
    pub fn get_region(&self, rt: &Runtime) -> OpResult<String> {
        if self.disabled_client {
            return Err(Self::op_err("GetRegion", disabled_error()));
        }
        let path = "/latest/dynamic/instance-identity/document";
        let mut f = |attempt: usize, _| {
            let res = (|| {
                let token = self.token_for_attempt(rt)?;
                let req = self.request("GET", path, attempt, token.as_deref(), false)?;
                let (status, _, body) = Self::body(self.exchange(req)?)?;
                if !(200..300).contains(&status) {
                    let e = Self::status_err(status);
                    if status == 401 {
                        *self.token.borrow_mut() = None;
                        self.token_disabled.set(false);
                        if let OpError::Go(g) = e {
                            return Err(OpError::Go(g.wrap(Layer::Retryable)));
                        }
                    }
                    return Err(e);
                }
                match identity_document_region(&body) {
                    Ok(r) if !r.is_empty() => Ok(r),
                    Ok(_) => Err(OpError::Go(GoError::text(
                        "unable to get deserialized result for response, instance metadata did not return a region value",
                    ))),
                    Err(t) => Err(OpError::Go(GoError::text(format!(
                        "unable to get deserialized result for response, deserialization failed, failed to decode instance identity document, {t}"
                    )))),
                }
            })();
            AttemptOut {
                res,
                skew: None,
                retry_after: None,
            }
        };
        self.retryer
            .run(rt, &[], None, &mut f)
            .map_err(|e| Self::op_err("GetRegion", e))
    }

    /// `ec2rolecreds.Provider.Retrieve`.
    pub fn retrieve(&self, rt: &Runtime) -> OpResult<Credentials> {
        let list = match self.get_metadata(rt, "/iam/security-credentials/") {
            Ok(b) => b,
            Err(OpError::Go(e)) => return Err(OpError::Go(e.prefix("no EC2 IMDS role found, "))),
            Err(u) => return Err(u),
        };
        let lines = scan_lines(&list)?;
        let Some(name) = lines.first() else {
            return Err(OpError::Go(GoError::text(
                "unexpected empty EC2 IMDS role list",
            )));
        };
        let body = match self.get_metadata(rt, &path_join("/iam/security-credentials/", name)) {
            Ok(b) => b,
            Err(OpError::Go(e)) => {
                return Err(OpError::Go(e.prefix(format!(
                    "failed to get {name} EC2 IMDS role credentials, "
                ))));
            }
            Err(u) => return Err(u),
        };
        let rec = decode_role_creds(&body).map_err(|e| match e {
            OpError::Go(g) => OpError::Go(g.prefix(format!(
                "failed to decode {name} EC2 IMDS role credentials, "
            ))),
            u => u,
        })?;
        let (exp, akid, secret, token, code, message) = rec;
        if !code.eq_ignore_ascii_case("Success") {
            return Err(OpError::Go(
                GoError::leaf(Leaf::Api {
                    code,
                    message,
                    modeled: false,
                })
                .prefix(format!("failed to get {name} EC2 IMDS role credentials, ")),
            ));
        }
        let hour = rt.now() + 3600 * SECOND;
        Ok(Credentials {
            access_key_id: akid,
            secret_access_key: secret,
            session_token: token,
            account_id: String::new(),
            expires: Some(if exp > hour { hour } else { exp }),
        })
    }

    /// `HandleFailToRefresh` (the cache calls it when a refresh fails).
    pub fn handle_fail_to_refresh(
        &self,
        rt: &Runtime,
        prev: Option<&Credentials>,
        err: OpError,
    ) -> OpResult<Credentials> {
        let Some(prev) = prev.filter(|p| p.expires.is_some()) else {
            return Err(err);
        };
        let now = rt.now();
        if prev.expires.is_some_and(|e| e > now + 5 * 60 * SECOND) {
            return Ok(prev.clone());
        }
        let f = rt.float64();
        let offset = (f * (10 * 60 * SECOND) as f64) as i64 + 5 * 60 * SECOND;
        let mut c = prev.clone();
        c.expires = Some(now + offset);
        let minutes = (offset as f64 / (60 * SECOND) as f64).floor();
        rt.warn(&format!(
            "Attempting credential expiration extension due to a credential service availability issue. A refresh of these credentials will be attempted again in {minutes} minutes."
        ));
        Ok(c)
    }
}

fn disabled_error() -> OpError {
    OpError::Go(GoError::text(
        "access disabled to EC2 IMDS via client option, or \"AWS_EC2_METADATA_DISABLED\" environment variable",
    ))
}

/// The instance identity document's region, or the decode error text.
fn identity_document_region(body: &[u8]) -> Result<String, String> {
    use gcpauth::gojson::{self, FieldDef, StructDef, Ty};
    const fn f(name: &'static str, ty: Ty) -> FieldDef {
        FieldDef {
            name,
            ty,
            embedded_in: None,
        }
    }
    static DEF: StructDef = StructDef {
        name: "InstanceIdentityDocument",
        type_string: "imds.InstanceIdentityDocument",
        fields: &[
            f("devpayProductCodes", Ty::StrSlice),
            f("marketplaceProductCodes", Ty::StrSlice),
            f("availabilityZone", Ty::Str),
            f("privateIp", Ty::Str),
            f("version", Ty::Str),
            f("region", Ty::Str),
            f("instanceId", Ty::Str),
            f("billingProducts", Ty::StrSlice),
            f("instanceType", Ty::Str),
            f("accountId", Ty::Str),
            f("pendingTime", Ty::Time),
            f("imageId", Ty::Str),
            f("kernelId", Ty::Str),
            f("ramdiskId", Ty::Str),
            f("architecture", Ty::Str),
        ],
    };
    let rec = match gojson::decoder_decode_struct(body, &DEF) {
        Ok(r) => r,
        Err(gojson::DecodeError::Go(t)) | Err(gojson::DecodeError::Unsupported(t)) => {
            return Err(t);
        }
    };
    Ok(rec.str("region"))
}

/// `strconv.ParseInt(s, 10, 64)`: the error reason.
fn parse_int10(s: &str) -> Result<i64, &'static str> {
    let d = s.strip_prefix(['+', '-']).unwrap_or(s);
    if d.is_empty() || !d.bytes().all(|c| c.is_ascii_digit()) {
        return Err("invalid syntax");
    }
    s.parse().map_err(|_| "value out of range")
}

/// `bufio.Scanner` with `ScanLines`.
fn scan_lines(b: &[u8]) -> OpResult<Vec<String>> {
    let mut out = Vec::new();
    let mut rest = b;
    while !rest.is_empty() {
        let (line, next) = match rest.iter().position(|c| *c == b'\n') {
            Some(i) => (&rest[..i], &rest[i + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        if line.len() >= 64 * 1024 {
            // bufio.Scanner's default buffer (64 KiB) holds no longer line: ErrTooLong.
            return Err(OpError::Go(GoError::text(
                "failed to read EC2 IMDS role, bufio.Scanner: token too long",
            )));
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        // A role name only goes into the next request path: invalid bytes become U+FFFD.
        out.push(String::from_utf8_lossy(line).into_owned());
        rest = next;
    }
    Ok(out)
}

type RoleCreds = (i64, String, String, String, String, String);

/// `json.NewDecoder(r).Decode(&respCreds)` into `ec2RoleCredRespBody`.
fn decode_role_creds(body: &[u8]) -> OpResult<RoleCreds> {
    use gcpauth::gojson::{self, FieldDef, StructDef, Ty};
    static DEF: StructDef = StructDef {
        name: "ec2RoleCredRespBody",
        type_string: "ec2rolecreds.ec2RoleCredRespBody",
        fields: &[
            FieldDef {
                name: "Expiration",
                ty: Ty::Time,
                embedded_in: None,
            },
            FieldDef {
                name: "AccessKeyID",
                ty: Ty::Str,
                embedded_in: None,
            },
            FieldDef {
                name: "SecretAccessKey",
                ty: Ty::Str,
                embedded_in: None,
            },
            FieldDef {
                name: "Token",
                ty: Ty::Str,
                embedded_in: None,
            },
            FieldDef {
                name: "Code",
                ty: Ty::Str,
                embedded_in: None,
            },
            FieldDef {
                name: "Message",
                ty: Ty::Str,
                embedded_in: None,
            },
        ],
    };
    let rec = match gojson::decoder_decode_struct(body, &DEF) {
        Ok(r) => r,
        Err(gojson::DecodeError::Go(t)) | Err(gojson::DecodeError::Unsupported(t)) => {
            return Err(OpError::Go(GoError::text(t)));
        }
    };
    // ec2RoleCredRespBody.Expiration is a time.Time: absent or null is the zero time.
    let exp =
        crate::endpointcreds::decoded_time(&rec.str("Expiration")).unwrap_or(crate::sts::ZERO_TIME);
    Ok((
        exp,
        rec.str("AccessKeyID"),
        rec.str("SecretAccessKey"),
        rec.str("Token"),
        rec.str("Code"),
        rec.str("Message"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(
            metadata_path("/iam/security-credentials/"),
            "/latest/meta-data/iam/security-credentials/"
        );
        assert_eq!(
            metadata_path(&path_join("/iam/security-credentials/", "role")),
            "/latest/meta-data/iam/security-credentials/role"
        );
        assert_eq!(
            path_join("/iam/security-credentials/", ""),
            "/iam/security-credentials"
        );
        assert_eq!(path_join("/iam/security-credentials/", "../x"), "/iam/x");
    }

    #[test]
    fn lines() {
        assert_eq!(scan_lines(b"a\r\nb\n").expect("lines"), vec!["a", "b"]);
        assert_eq!(scan_lines(b"").expect("lines"), Vec::<String>::new());
        assert_eq!(scan_lines(b"\n").expect("lines"), vec![""]);
    }

    /// bufio.Scanner's ErrTooLong (64 KiB lines) and lossy role names.
    #[test]
    fn role_list_limits_as_go() {
        let long = vec![b'r'; 64 * 1024];
        match scan_lines(&long) {
            Err(OpError::Go(g)) => assert_eq!(
                g.to_string(),
                "failed to read EC2 IMDS role, bufio.Scanner: token too long"
            ),
            other => panic!("{other:?}"),
        }
        let ok = vec![b'r'; 64 * 1024 - 1];
        assert_eq!(scan_lines(&ok).expect("fits").len(), 1);
        assert_eq!(scan_lines(b"r\xff\n").expect("lossy"), vec!["r\u{FFFD}"]);
    }

    /// time.Time members under json/v2's legacy semantics.
    #[test]
    fn times_as_go() {
        match decode_role_creds(br#"{"Code":"Success","Expiration":"tomorrow"}"#) {
            Err(OpError::Go(g)) => assert_eq!(
                g.to_string(),
                "parsing time \"tomorrow\" as \"2006-01-02T15:04:05Z07:00\": cannot parse \"tomorrow\" as \"2006\""
            ),
            other => panic!("{other:?}"),
        }
        match decode_role_creds(br#"{"Expiration":5}"#) {
            Err(OpError::Go(g)) => assert_eq!(
                g.to_string(),
                "json: cannot unmarshal number into Go struct field ec2RoleCredRespBody.Expiration of type time.Time"
            ),
            other => panic!("{other:?}"),
        }
        let ok = decode_role_creds(br#"{"Code":"Success","Expiration":"2030-01-02T03:04:05Z"}"#)
            .expect("valid");
        assert_eq!(ok.0, 1_893_553_445 * crate::rt::SECOND);
        assert_eq!(
            identity_document_region(br#"{"region":"r","pendingTime":"x"}"#),
            Err("parsing time \"x\" as \"2006-01-02T15:04:05Z07:00\": cannot parse \"x\" as \"2006\"".into())
        );
        assert_eq!(
            identity_document_region(br#"{"region":"r"}"#),
            Ok("r".into())
        );
    }
}

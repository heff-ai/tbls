//! One aws-sdk-go-v2 service client (`<svc>.NewFromConfig(cfg)`) and its operation pipeline
//! (`invokeOperation` with the middleware stack the generated code builds): invocation id,
//! user agent, recursion detection, the standard retryer (attempts, retry quota token
//! bucket, jittered exponential backoff, `X-Amz-Retry-After`, clock-skew correction), auth
//! scheme selection, identity, endpoint resolution, SigV4 signing, sending, the request-id /
//! response-error wrappers and the error texts (`operation error <svc>: <op>, ...`).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use gohttp::http::{Header, Request};
use schema_rs::Error;

use crate::awscfg::{ClientCfg, Credentials};
use crate::creds::Provider;
use crate::endpoints::{self, DdbParams, Params};
use crate::goerr::{GoError, Layer};
use crate::http::{BodyErr, HttpClient, SendError};
use crate::retry::{AttemptOut, Backoff, Retryer};
use crate::rt::{Nanos, Runtime, SECOND};
use crate::sigv4;

pub const SDK_VERSION: &str = "1.48.0";

/// A service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Svc {
    DynamoDB,
    Sts,
    Sso,
    SsoOidc,
    /// AWS sign-in (`aws login` session refresh, `logincreds`).
    Signin,
}

impl Svc {
    pub fn id(self) -> &'static str {
        match self {
            Svc::DynamoDB => "DynamoDB",
            Svc::Sts => "STS",
            Svc::Sso => "SSO",
            Svc::SsoOidc => "SSO OIDC",
            Svc::Signin => "Signin",
        }
    }

    fn api(self) -> (&'static str, &'static str) {
        match self {
            Svc::DynamoDB => ("dynamodb", "1.74.0"),
            Svc::Sts => ("sts", "1.52.0"),
            Svc::Sso => ("sso", "1.39.5"),
            Svc::SsoOidc => ("ssooidc", "1.44.5"),
            Svc::Signin => ("signin", "1.13.1"),
        }
    }

    fn signing_name(self) -> &'static str {
        match self {
            Svc::DynamoDB => "dynamodb",
            Svc::Sts => "sts",
            Svc::Sso => "awsssoportal",
            Svc::SsoOidc => "sso-oauth",
            Svc::Signin => "signin",
        }
    }
}

/// A middleware at the end of the finalize step (see [`Client::invoke_with`]).
pub type Finalize<'a> = dyn Fn(&mut Request) -> Result<(), String> + 'a;

/// An operation request after serialization.
pub struct OpRequest {
    pub op: &'static str,
    pub method: &'static str,
    /// The operation path (joined to the endpoint's path).
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The operation's auth options are only `smithy.api#noAuth`.
    pub anonymous: bool,
    /// DynamoDB `ResourceArn` endpoint parameter (`DescribeTable`: the table name).
    pub resource_arn: Option<String>,
    /// `retry.AddWithErrorCodes(options.Retryer, codes...)` for this operation.
    pub retry_codes: Vec<String>,
}

/// A response the operation deserializer sees.
pub struct OpResponse<'a> {
    pub status: u16,
    pub header: &'a Header,
    pub body: &'a [u8],
}

/// Errors of an operation: a Go error, or (`Unsupported`) a recorded Go crash (D7).
#[derive(Debug, Clone, PartialEq)]
pub enum OpError {
    Go(GoError),
    Unsupported(String),
}

impl From<OpError> for Error {
    fn from(e: OpError) -> Error {
        match e {
            OpError::Go(g) => Error::Go(g.to_string()),
            OpError::Unsupported(u) => Error::Unsupported(u),
        }
    }
}

pub type OpResult<T> = std::result::Result<T, OpError>;

/// A client.
pub struct Client {
    pub svc: Svc,
    pub region: String,
    base_endpoint: Option<String>,
    use_fips: bool,
    use_dual_stack: bool,
    app_id: String,
    retryer: Retryer,
    disable_clock_skew: bool,
    account_id_endpoint_mode: String,
    auth_scheme_preference: Vec<String>,
    http: HttpClient,
    skew: Cell<Nanos>,
    pub credentials: Option<Rc<Provider>>,
    trace: Option<String>,
    env: crate::env::Env,
    /// Endpoint discovery enabled (`EnableEndpointDiscovery == aws.EndpointDiscoveryEnabled`:
    /// `AWS_ENABLE_ENDPOINT_DISCOVERY` / `endpoint_discovery_enabled` = `true`).
    discovery: bool,
    /// The client's `endpointCache` entry for `DynamoDB.map[sdk#Region:<region>]` (the only
    /// key one client uses): the discovered addresses' hosts with their expiry, in order.
    discovered: RefCell<Option<Vec<(String, Nanos)>>>,
}

/// A failure whose Go text is an internal diagnostic of the Go libraries (both fail): a
/// meaningful text.
pub(crate) fn failure(m: impl Into<String>) -> OpError {
    // After a recorded Go crash (D7) the error only carries the crash to the front door.
    if godiag::crash::raised() {
        return OpError::Unsupported(m.into());
    }
    OpError::Go(GoError::text(m))
}

fn failed<T>(m: impl Into<String>) -> OpResult<T> {
    Err(failure(m))
}

/// An invariant of this port failed (a bug, never a Go behaviour): a plain error (exit 1),
/// never a Go fallback and never a crash record.
pub(crate) fn internal(what: &str) -> OpError {
    OpError::Go(GoError::text(format!("awscore: internal error: {what}")))
}

/// `smithytime.ParseHTTPDate`: the five layouts in order, or Go's joined error text.
fn parse_http_date_go(v: &str) -> std::result::Result<Nanos, String> {
    if let Some(n) = parse_http_date(v) {
        return Ok(n);
    }
    crate::sjson::try_parse(v, crate::sjson::HTTP_DATE_LAYOUTS)
        .map(|t| crate::sjson::time_nanos(&t))
}

/// `smithyhttp.ParseTime` of a `Date` header in the common http-date form.
fn parse_http_date(v: &str) -> Option<Nanos> {
    // "Mon, 02 Jan 2006 15:04:05 GMT"
    let b: Vec<&str> = v.split(' ').collect();
    if b.len() != 6 || b.get(5) != Some(&"GMT") {
        return None;
    }
    let day: u32 = b.get(1)?.parse().ok()?;
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| Some(m) == b.get(2))? as u32
        + 1;
    let year: i64 = b.get(3)?.parse().ok()?;
    let t: Vec<&str> = b.get(4)?.split(':').collect();
    if t.len() != 3 || b.get(1)?.len() != 2 || b.get(3)?.len() != 4 {
        return None;
    }
    let (hh, mm, ss): (i64, i64, i64) = (
        t.first()?.parse().ok()?,
        t.get(1)?.parse().ok()?,
        t.get(2)?.parse().ok()?,
    );
    if !(1..=31).contains(&day) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let days = crate::rt::days_from_civil(year, mon, day);
    Some((days * 86_400 + hh * 3600 + mm * 60 + ss) * SECOND)
}

/// `YYYYMMDD'T'HHMMSS'Z'` of a time.
pub fn amz_date(t: Nanos) -> String {
    let (y, m, d, hh, mm, ss) = crate::rt::civil(t.div_euclid(SECOND));
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

impl Client {
    /// `<svc>.NewFromConfig(cfg)`.
    pub fn new(
        svc: Svc,
        cfg: &ClientCfg,
        credentials: Option<Rc<Provider>>,
        now: Nanos,
    ) -> OpResult<Client> {
        // `resolveEnableEndpointDiscoveryFromConfigSources`: the environment, then the shared
        // config; only `true` (`EndpointDiscoveryEnabled`) runs the discovery middleware (no
        // DynamoDB operation requires it, so `auto` behaves as `false`).
        let discovery = svc == Svc::DynamoDB
            && cfg
                .env
                .enable_endpoint_discovery
                .clone()
                .or_else(|| cfg.shared.enable_endpoint_discovery.clone())
                .is_some_and(|v| v == "true");
        let default_max = if svc == Svc::DynamoDB { 4 } else { 3 };
        let max_attempts = if cfg.retry_max_attempts != 0 {
            cfg.retry_max_attempts
        } else {
            default_max
        };
        // A negative max_attempts: `maxAttempts > 0 && attempt >= maxAttempts` never stops
        // the loop; the retry quota does.
        let max_attempts = if max_attempts == 0 {
            3
        } else if max_attempts < 0 {
            usize::MAX
        } else {
            max_attempts as usize
        };
        let http = HttpClient::new(
            &cfg.sources_env,
            cfg.ca_bundle.as_deref(),
            &cfg.resolved_defaults_mode(&cfg.region),
        )
        .map_err(|e| failure(e.to_string()))?;
        let env = &cfg.sources_env;
        let trace = match (
            env.lookup("AWS_LAMBDA_FUNCTION_NAME"),
            env.lookup("_X_AMZN_TRACE_ID"),
        ) {
            (Some(_), Some(t)) => Some(percent_encode_trace(&t)),
            _ => None,
        };
        Ok(Client {
            svc,
            region: cfg.region.clone(),
            base_endpoint: cfg.client_base_endpoint(svc.id()),
            use_fips: cfg.use_fips() == Some(true),
            use_dual_stack: cfg.use_dual_stack() == Some(true),
            app_id: cfg.app_id.clone(),
            retryer: {
                let mut r = Retryer::new(
                    max_attempts,
                    Backoff::Jitter {
                        base: if svc == Svc::DynamoDB {
                            25_000_000
                        } else {
                            50_000_000
                        },
                    },
                );
                if svc == Svc::Sts {
                    r.codes.push("IDPCommunicationError".into());
                }
                if cfg.retry_mode == "adaptive" {
                    r.adaptive = Some(std::cell::RefCell::new(
                        crate::retry::AdaptiveRateLimit::new(now),
                    ));
                }
                r
            },
            disable_clock_skew: cfg.disable_clock_skew_correction,
            account_id_endpoint_mode: cfg.account_id_endpoint_mode.clone(),
            auth_scheme_preference: cfg.auth_scheme_preference.clone(),
            http,
            skew: Cell::new(0),
            credentials,
            trace,
            env: env.clone(),
            discovery,
            discovered: RefCell::new(None),
        })
    }

    /// The environment the client was configured from.
    pub fn env(&self) -> crate::env::Env {
        self.env.clone()
    }

    /// The `User-Agent` header value of an operation (ADR-019): aws-sdk-go-v2's static SDK
    /// name and version, the user-agent format version, the service client's static
    /// `api/<service>#<version>` and the user's own `app/<AppID>` (`sdk_ua_app_id` /
    /// `AWS_SDK_UA_APP_ID`). Go also sends `os/`, `lang/go#`, `md/GOOS#`, `md/GOARCH#`,
    /// `exec-env/` (`AWS_EXECUTION_ENV`) and the business-metric feature ids `m/...` (retry
    /// mode, account id endpoint mode, credential sources): usage analytics no AWS service
    /// needs (the header is not signed and not required), dropped.
    fn user_agent(&self) -> String {
        let (api, ver) = self.svc.api();
        let mut out = format!("aws-sdk-go-v2/{SDK_VERSION} ua/2.1 api/{api}#{ver}");
        if !self.app_id.is_empty() {
            out.push_str(&format!(" app/{}", ua_rules(&self.app_id)));
        }
        out
    }

    /// `invokeOperation`: the operation's result or its error (`operation error ...`).
    pub fn invoke<T>(
        &self,
        rt: &Runtime,
        req: &OpRequest,
        de: &dyn Fn(&OpResponse<'_>) -> OpResult<T>,
    ) -> OpResult<T> {
        self.invoke_with(rt, req, de, None)
    }

    /// [`Client::invoke`] with a middleware added at the end of the finalize step (after
    /// signing, once per attempt), e.g. logincreds' `signDPOP`; its error text fails the
    /// attempt as Go's `HandleFinalize` error does.
    pub fn invoke_with<T>(
        &self,
        rt: &Runtime,
        req: &OpRequest,
        de: &dyn Fn(&OpResponse<'_>) -> OpResult<T>,
        finalize: Option<&Finalize>,
    ) -> OpResult<T> {
        let wrap_op = |e: OpError| match e {
            OpError::Go(g) => OpError::Go(g.wrap(Layer::Operation {
                service: self.svc.id().into(),
                op: req.op.into(),
            })),
            u => u,
        };
        // Build step: invocation id, user agent, recursion detection.
        let invocation_id = rt.uuid();
        let ua = self.user_agent();
        // Finalize step: the retry loop.
        let skew = (!self.disable_clock_skew).then_some(&self.skew);
        let mut f = |attempt: usize, attempt_skew: Nanos| {
            self.attempt(
                rt,
                req,
                attempt,
                attempt_skew,
                &invocation_id,
                &ua,
                de,
                finalize,
            )
        };
        self.retryer
            .run(rt, &req.retry_codes, skew, &mut f)
            .map_err(wrap_op)
    }

    /// One attempt, then the endpoint discovery its `DiscoverEndpoint` middleware started (see
    /// [`Client::discover`]).
    #[allow(clippy::too_many_arguments)]
    fn attempt<T>(
        &self,
        rt: &Runtime,
        req: &OpRequest,
        attempt: usize,
        attempt_skew: Nanos,
        invocation_id: &str,
        ua: &str,
        de: &dyn Fn(&OpResponse<'_>) -> OpResult<T>,
        finalize: Option<&Finalize>,
    ) -> AttemptOut<T> {
        let discover = Cell::new(false);
        let out = self.attempt_inner(
            rt,
            req,
            attempt,
            attempt_skew,
            invocation_id,
            ua,
            de,
            finalize,
            &discover,
        );
        if discover.get() {
            self.discover(rt);
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn attempt_inner<T>(
        &self,
        rt: &Runtime,
        req: &OpRequest,
        attempt: usize,
        attempt_skew: Nanos,
        invocation_id: &str,
        ua: &str,
        de: &dyn Fn(&OpResponse<'_>) -> OpResult<T>,
        finalize: Option<&Finalize>,
        discover: &Cell<bool>,
    ) -> AttemptOut<T> {
        let none = |res: OpResult<T>| AttemptOut {
            res,
            skew: None,
            retry_after: None,
        };
        // ResolveAuthScheme: sigv4 (only with credentials) or anonymous, by preference.
        let sigv4 = !req.anonymous && self.credentials.is_some() && self.prefers_sigv4();
        // GetIdentity
        let provider = self.credentials.as_ref().filter(|_| sigv4);
        let creds: Option<Credentials> = if let Some(p) = provider {
            match p.retrieve(rt) {
                Ok(c) => Some(c),
                Err(OpError::Go(e)) => {
                    return none(Err(OpError::Go(
                        e.prefix("get credentials: ").prefix("get identity: "),
                    )));
                }
                Err(u) => return none(Err(u)),
            }
        } else {
            None
        };
        // ResolveEndpointV2
        let ep = match self.resolve_endpoint(req, creds.as_ref()) {
            Ok(ep) => ep,
            Err(e) => return none(Err(e)),
        };
        let base = match gohttp::url::parse(&ep.url) {
            Ok(u) => u,
            // Unreachable: every endpoint the rules return was parsed by the same parser
            // there (`endpoints::ep`, Go's `Failed to parse uri: ...`) or is a fixed valid URL.
            Err(_) => {
                return none(Err(internal(&format!(
                    "endpoint {} does not parse",
                    ep.url
                ))));
            }
        };
        // resolveEndpointV2Middleware copies only Scheme, Host, Path and RawPath from the
        // endpoint into the operation's (empty) request URL: an opaque endpoint such as
        // `localhost:8000` becomes `localhost:///`, an escaped endpoint path is kept.
        let mut url = gohttp::url::Url {
            scheme: base.scheme.clone(),
            host: base.host.clone(),
            ..Default::default()
        };
        url.path = endpoints::join_path(&base.path, &req.path);
        url.raw_path = endpoints::join_path(&base.raw_path, "");
        url.raw_query = req
            .query
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    gohttp::url::query_escape(k),
                    gohttp::url::query_escape(v)
                )
            })
            .collect::<Vec<_>>()
            .join("&");
        url.user = None;
        url.fragment = String::new();
        url.raw_fragment = String::new();
        // DiscoverEndpoint (after ResolveEndpointV2, before signing): a cached address's host
        // replaces the request's when it is in the region's partition; a cache miss starts
        // the discovery (run after this attempt, see `discover`) and keeps the endpoint.
        if self.discovery && req.op != "DescribeEndpoints" {
            match self.discovered_host(rt.now()) {
                Some(host) => {
                    let pt = endpoints::get_partition(&self.region);
                    if host.ends_with(&format!(".{}", pt.dns_suffix))
                        || host.ends_with(&format!(".{}", pt.dual_stack_dns_suffix))
                    {
                        url.host = host;
                    }
                }
                None => discover.set(true),
            }
        }
        let url_text = url.string();
        let mut hreq = match Request::new(
            req.method,
            &url_text,
            (!req.body.is_empty()).then(|| req.body.clone()),
        ) {
            Ok(r) => r,
            // smithy sets the URL fields directly; the re-parse of Go's own String()
            // succeeds.
            Err(gohttp::Error::Go(t)) | Err(gohttp::Error::Unsupported(t)) => {
                return none(failed(t));
            }
        };
        for (k, v) in &req.headers {
            hreq.header.set(k, v);
        }
        if let Some(t) = &self.trace {
            hreq.header.set("X-Amzn-Trace-Id", t);
        }
        hreq.header.set("Amz-Sdk-Invocation-Id", invocation_id);
        hreq.header.set("User-Agent", ua);
        hreq.header.set(
            "Amz-Sdk-Request",
            &format!("attempt={attempt}; max={}", self.retryer.max_attempts),
        );
        // Signing
        let host_raw = url.host.clone();
        let host_for_sig = sanitize_host(&url.scheme, &host_raw);
        if host_for_sig != host_raw {
            hreq.host = host_for_sig.clone();
        }
        if let Some(c) = &creds {
            let signing_region = ep
                .signing_region
                .clone()
                .unwrap_or_else(|| self.region.clone());
            let now = rt.now() + attempt_skew;
            let date = amz_date(now);
            hreq.header.set("X-Amz-Date", &date);
            if !c.session_token.is_empty() {
                hreq.header.set("X-Amz-Security-Token", &c.session_token);
            }
            let headers: Vec<(String, Vec<String>)> = hreq
                .header
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_vec()))
                .collect();
            let uri = sigv4::escape_path(&if url.path.is_empty() {
                "/".to_string()
            } else {
                url.escaped_path()
            });
            let query = sigv4::encode_query(&req.query);
            let hash = sigv4::payload_hash(&req.body);
            let auth = sigv4::authorization(&sigv4::SignInput {
                access_key_id: &c.access_key_id,
                secret_access_key: &c.secret_access_key,
                region: &signing_region,
                service: self.svc.signing_name(),
                amz_date: &date,
                method: req.method,
                uri: &uri,
                query: &query,
                headers: &headers,
                host: &host_for_sig,
                content_length: req.body.len() as i64,
                payload_hash: &hash,
            });
            hreq.header.set("Authorization", &auth);
        }
        if let Some(f) = finalize
            && let Err(e) = f(&mut hreq)
        {
            return none(Err(OpError::Go(GoError::text(e))));
        }
        // Client handler: ValidateEndpointHost, then Do.
        let host_hdr = if hreq.host.is_empty() {
            host_raw.clone()
        } else {
            hreq.host.clone()
        };
        if let Err(e) = endpoints::validate_endpoint_host(&host_hdr) {
            return none(Err(OpError::Go(GoError::text(e))));
        }
        let req_at = rt.now();
        let sent = self.http.send(hreq);
        let resp_at = rt.now();
        let resp = match sent {
            Ok(r) => r,
            Err(SendError::Unsupported(u)) => return none(failed(u)),
            Err(SendError::Go(e)) => {
                return none(Err(OpError::Go(e.wrap(Layer::AwsResponse {
                    status: 0,
                    request_id: String::new(),
                }))));
            }
        };
        // RecordResponseTiming
        let date = resp.header.get("Date").to_string();
        let mut skew = None;
        if !date.is_empty() {
            match parse_http_date_go(&date) {
                Ok(server) => {
                    let has_age = !resp.header.get("Age").is_empty();
                    if !self.disable_clock_skew && !has_age && resp_at - req_at <= 15 * 60 * SECOND
                    {
                        skew = Some(server - resp_at);
                    }
                }
                Err(e) => {
                    rt.warn(&format!(
                        "failed to parse response Date header value, got {e}"
                    ));
                }
            }
        }
        // RequestIDRetriever
        let mut request_id = resp.header.get("X-Amzn-Requestid").to_string();
        if request_id.is_empty() {
            request_id = resp.header.get("X-Amz-Requestid").to_string();
        }
        let retry_after =
            Some(resp.header.get("X-Amz-Retry-After").to_string()).filter(|s| !s.is_empty());
        let body = match resp.body {
            Ok(b) => b,
            Err(BodyErr::Go(t)) | Err(BodyErr::Unsupported(t)) => {
                // The operation deserializers: a JSON/XML decoder over the body on success,
                // `io.Copy` of the error body otherwise; `smithy.DeserializationError`, then
                // `awshttp.ResponseErrorWrapper` (retried by status code or a reset text).
                let what = if (200..300).contains(&resp.status) {
                    "failed to decode response body, "
                } else {
                    "failed to copy error response body, "
                };
                let e = GoError::text(format!("{what}{t}"))
                    .wrap(Layer::Deserialization)
                    .wrap(Layer::AwsResponse {
                        status: resp.status,
                        request_id: request_id.clone(),
                    });
                return AttemptOut {
                    res: Err(OpError::Go(e)),
                    skew,
                    retry_after,
                };
            }
        };
        let res = de(&OpResponse {
            status: resp.status,
            header: &resp.header,
            body: &body,
        });
        let res = match res {
            Err(OpError::Go(e)) => Err(OpError::Go(e.wrap(Layer::AwsResponse {
                status: resp.status,
                request_id: request_id.clone(),
            }))),
            other => other,
        };
        let res = if self.svc == Svc::DynamoDB {
            // DynamoDB:ResponseChecksumValidation (inside the deserializer): a header that is
            // not a uint32 fails the attempt; otherwise the body's CRC is checked when the
            // deserializer closes the body, and a mismatch is only logged.
            let expect = resp.header.get("X-Amz-Crc32");
            let want: Result<u32, String> = if expect.is_empty() {
                Ok(0)
            } else if !expect.bytes().all(|c| c.is_ascii_digit()) {
                Err("invalid syntax".into())
            } else {
                expect
                    .parse::<u32>()
                    .map_err(|_| "value out of range".into())
            };
            match want {
                Err(why) => Err(OpError::Go(
                    GoError::text(format!(
                        "unable to parse checksum header {expect}, strconv.ParseUint: parsing {}: {why}",
                        crate::awscfg::go_quote(expect).unwrap_or_default()
                    ))
                    .wrap(Layer::Deserialization)
                    .wrap(Layer::AwsResponse {
                        status: resp.status,
                        request_id: request_id.clone(),
                    }),
                )),
                Ok(w) => {
                    let actual = crate::http::crc32(&body);
                    if actual != w {
                        rt.warn(&format!(
                            "failed to close HTTP response body, this may affect connection reuse: response did not match expected checksum, {w}, {actual}"
                        ));
                    }
                    res
                }
            }
        } else {
            res
        };
        AttemptOut {
            res,
            skew,
            retry_after,
        }
    }

    /// `fetchOp<Op>DiscoverEndpoint`'s cache lookup (`EndpointCache.Get`): the first address
    /// that has not expired. The entry is pruned of expired addresses on the way (`get`).
    fn discovered_host(&self, now: Nanos) -> Option<String> {
        let mut cache = self.discovered.borrow_mut();
        let entry = cache.as_mut()?;
        // `WeightedAddress.HasExpired`: `Expired.Before(time.Now())`. Go's clock has always
        // moved on since the address was stored, so an expiry equal to now has passed (a
        // `CachePeriodInMinutes` of 0 is never used).
        entry.retain(|(_, expires)| *expires > now);
        entry.first().map(|(h, _)| h.clone())
    }

    /// `handleEndpointDiscoveryFromService`: `DescribeEndpoints` (the client's own pipeline:
    /// retries, signing, the regular endpoint) and, on success, the addresses it returned
    /// into the cache (an address without a scheme gets `https://`, one that does not parse
    /// is skipped, each expires `CachePeriodInMinutes` from now). Its error is dropped: the
    /// next operation that misses the cache discovers again, and requests keep the regular
    /// endpoint until an address is cached.
    ///
    /// Go runs this in a goroutine started by the operation's `DiscoverEndpoint` middleware
    /// and routes later requests through the result once it has arrived. Here it runs
    /// synchronously right after the attempt that started it (ADR-026): the request
    /// sequence is the one Go produces when the discovery finishes before the next request.
    fn discover(&self, rt: &Runtime) {
        let Some(model) = crate::schema::model() else {
            return;
        };
        let req = OpRequest {
            op: "DescribeEndpoints",
            method: "POST",
            path: "/".into(),
            query: Vec::new(),
            headers: vec![
                (
                    "X-Amz-Target".into(),
                    "DynamoDB_20120810.DescribeEndpoints".into(),
                ),
                ("Content-Type".into(), "application/x-amz-json-1.0".into()),
                ("Accept-Encoding".into(), "identity".into()),
            ],
            body: b"{}".to_vec(),
            anonymous: false,
            resource_arn: None,
            retry_codes: Vec::new(),
        };
        let de = |r: &OpResponse<'_>| {
            if !(200..300).contains(&r.status) {
                return Err(crate::proto::json_error(model, "dynamodb", r, false));
            }
            crate::proto::json_output(
                model,
                "com.amazonaws.dynamodb#DescribeEndpointsResponse",
                r.body,
                false,
            )
        };
        let Ok(out) = self.invoke(rt, &req, &de) else {
            return;
        };
        let now = rt.now();
        let mut addresses = Vec::new();
        for e in out.list("Endpoints").unwrap_or_default() {
            let Some(address) = e.str("Address") else {
                continue;
            };
            let has_scheme = address.find("://").is_some_and(|i| i > 0);
            let address = if has_scheme {
                address.to_string()
            } else {
                // `opt.DisableHTTPS` is never set by tbls.
                format!("https://{address}")
            };
            let Ok(u) = gohttp::url::parse(&address) else {
                continue;
            };
            // `time.Now().Add(time.Duration(m) * time.Minute)`: int64 wrap-around in the
            // multiplication, as Go.
            let minutes = e.int("CachePeriodInMinutes").unwrap_or(0);
            let expires = now.saturating_add(minutes.wrapping_mul(60 * SECOND));
            addresses.push((u.host, expires));
        }
        // `EndpointCache.Add`: an entry that still has an unexpired address is kept.
        let mut cache = self.discovered.borrow_mut();
        if cache
            .as_ref()
            .is_some_and(|c| c.iter().any(|(_, expires)| *expires > now))
        {
            return;
        }
        *cache = Some(addresses);
    }

    /// The auth scheme `selectScheme` picks: sigv4 unless the preference list names
    /// `noAuth` before `sigv4`.
    fn prefers_sigv4(&self) -> bool {
        for p in &self.auth_scheme_preference {
            match p.as_str() {
                "sigv4" => return true,
                "noAuth" => return false,
                _ => {}
            }
        }
        true
    }

    fn resolve_endpoint(
        &self,
        req: &OpRequest,
        creds: Option<&Credentials>,
    ) -> OpResult<endpoints::Endpoint> {
        let go_err = |t: String| Err(OpError::Go(GoError::text(t)));
        // finalizeClientEndpointResolverOptions
        let mut use_fips = self.use_fips;
        if self.region.contains("-fips-")
            || self.region.contains("fips-")
            || self.region.contains("-fips")
        {
            use_fips = true;
        }
        let region = if self.region.is_empty() {
            None
        } else if !endpoints::is_valid_host_label(&self.region, true) {
            return go_err(format!(
                "failed to bind endpoint params, invalid input region {}",
                self.region
            ));
        } else {
            Some(endpoints::map_fips_region(&self.region))
        };
        let res = match self.svc {
            Svc::DynamoDB => {
                let mode = self.account_id_endpoint_mode.as_str();
                match mode {
                    "" | "preferred" | "disabled" => {}
                    "required" => {
                        if creds.is_none_or(|c| c.account_id.is_empty()) {
                            return go_err(
                                "invalid accountID set: accountID is required but not set".into(),
                            );
                        }
                    }
                    m => {
                        return go_err(format!(
                            "invalid accountID set: invalid accountID endpoint mode {m}, must be preferred/required/disabled"
                        ));
                    }
                }
                let account_id = if mode == "disabled" {
                    None
                } else {
                    creds
                        .filter(|c| !c.account_id.is_empty())
                        .map(|c| c.account_id.clone())
                };
                endpoints::resolve_dynamodb(&DdbParams {
                    region,
                    use_dual_stack: self.use_dual_stack,
                    use_fips,
                    endpoint: self.base_endpoint.clone(),
                    account_id,
                    account_id_endpoint_mode: Some(mode.to_string()),
                    resource_arn: req.resource_arn.clone(),
                })
            }
            svc => {
                let p = Params {
                    region,
                    use_dual_stack: self.use_dual_stack,
                    use_fips,
                    endpoint: self.base_endpoint.clone(),
                };
                match svc {
                    Svc::Sts => endpoints::resolve_sts(&p),
                    Svc::Sso => endpoints::resolve_sso_like("portal.sso", &p),
                    Svc::Signin => endpoints::resolve_signin(&p),
                    _ => endpoints::resolve_sso_like("oidc", &p),
                }
            }
        };
        res.or_else(|e| go_err(format!("failed to resolve service endpoint, {e}")))
    }
}

/// `v4Internal.SanitizeHostForHeader`: drop a default port.
fn sanitize_host(scheme: &str, host: &str) -> String {
    let port = match host.find(':') {
        None => return host.to_string(),
        Some(_) if host.contains("]:") => host.rsplit("]:").next().unwrap_or_default(),
        Some(_) if host.contains(']') => return host.to_string(),
        Some(i) => &host[i + 1..],
    };
    let s = scheme.to_ascii_lowercase();
    let default =
        port.is_empty() || (s == "http" && port == "80") || (s == "https" && port == "443");
    if !default {
        return host.to_string();
    }
    if let Some(i) = host.find(']') {
        return host[..i].trim_start_matches('[').to_string();
    }
    host.split(':').next().unwrap_or_default().to_string()
}

/// The user agent's `rules` character mapping.
pub(crate) fn ua_rules(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// `percentEncode` of the recursion-detection trace id.
fn percent_encode_trace(s: &str) -> String {
    let mut out = String::new();
    for &c in s.as_bytes() {
        let keep = c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'-' | b'='
                    | b';'
                    | b':'
                    | b'+'
                    | b'&'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'"'
                    | b'\''
                    | b','
            );
        if keep {
            out.push(char::from(c));
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(
            parse_http_date("Sun, 06 Dec 2025 05:46:40 GMT"),
            Some(1_764_999_999_999_999_999 / SECOND * SECOND + SECOND)
        );
        assert_eq!(amz_date(1_765_000_000 * SECOND), "20251206T054640Z");
        assert_eq!(parse_http_date("garbage"), None);
    }

    #[test]
    fn hosts() {
        assert_eq!(sanitize_host("https", "h:443"), "h");
        assert_eq!(sanitize_host("https", "h:8443"), "h:8443");
        assert_eq!(sanitize_host("http", "h:80"), "h");
        assert_eq!(sanitize_host("http", "[::1]:80"), "::1");
    }

    /// smithy-go `ParseHTTPDate`'s joined error (the `Date` header warning text).
    #[test]
    fn http_date_errors_as_go() {
        let e = parse_http_date_go("garbage").expect_err("garbage");
        assert!(e.starts_with(
            "unable to parse time string, parse errors:\n * \"Mon, 02 Jan 2006 15:04:05 GMT\": parsing time \"garbage\""
        ));
        assert_eq!(e.matches("\n * ").count(), 5);
        assert!(parse_http_date_go("Monday, 06-Dec-25 05:46:40 GMT").is_ok());
    }
}

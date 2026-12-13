//! Google credentials exactly as tbls' Go build obtains them for `bq://` (BigQuery) and
//! `spanner://` (Spanner): `datasource/gcp.go` (`GOOGLE_APPLICATION_CREDENTIALS[_JSON]`,
//! the `creds=` DSN parameter, `GOOGLE_IMPERSONATE_SERVICE_ACCOUNT[_LIFETIME]`) on top of
//! `golang.org/x/oauth2/google` v0.38.0, `cloud.google.com/go/auth` (the new auth library
//! both clients use by default), `google.golang.org/api/impersonate` v0.304.0 and
//! `cloud.google.com/go/compute/metadata` v0.10.0.
//!
//! Entry point: [`client_auth`] (what `bigquery.NewClient` / Spanner's
//! `gtransport.DialPool` do with credentials when tbls builds the client), then
//! [`ClientAuth::authorization`] before every API request (what the auth transport does
//! per request). Errors are Go's texts; nothing declines to Go.

#[cfg(feature = "gohttp")]
pub mod alts;
pub mod apiimpersonate;
pub mod authlib;
pub mod awssubject;
pub mod cert;
pub mod duration;
pub mod ecp;
pub mod execsubject;
pub mod external;
pub mod gofs;
pub mod gojson;
pub mod goquote;
pub mod gotime;
#[cfg(feature = "gohttp")]
pub mod h2bidi;
pub mod http;
pub mod internallog;
pub mod keys;
pub mod metadata;
pub mod oauth2lib;
pub mod pb;
pub mod rab;
#[cfg(feature = "gohttp")]
pub mod s2a;
pub mod structs;
pub mod token;
pub mod x509subject;
#[cfg(feature = "gohttp")]
pub mod xds;

#[cfg(feature = "gohttp")]
pub mod gohttp_transport;

use std::sync::{Arc, Mutex, OnceLock};

pub use gofs::{Env, MapEnv, ProcessEnv};
pub use gotime::{Clock, Instant, SystemClock};
pub use http::{ClientProfile, HttpError, Request, Response, Transport};
pub use schema_rs::error::Error;
pub use token::Token;

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn go(s: impl Into<String>) -> Error {
    Error::Go(s.into())
}

/// Process-wide state Go keeps in package variables (`metadata.OnGCE`'s `sync.Once`,
/// the cached `project/project-id`). Use [`ProcessState::global`] in the CLI.
pub struct ProcessState {
    pub(crate) on_gce: OnceLock<bool>,
    pub(crate) project_id: Mutex<Option<String>>,
    /// Linux DMI product name file read by `systemInfoSuggestsGCE`.
    pub product_name_path: String,
    /// Where `GOOGLE_SDK_GO_LOGGING_LEVEL` lines go (stderr; tests capture them).
    pub log_sink: goslog::Sink,
    /// The time of a log line (`time.RFC3339`, local zone).
    pub log_time: goslog::internallog::TimeFn,
    /// `cert.DefaultProvider()` of cloud.google.com/go/auth (`sync.Once`).
    pub(crate) cert_auth: OnceLock<std::result::Result<Option<cert::ClientCert>, String>>,
    /// `cert.DefaultSource()` of google.golang.org/api (`sync.Once`).
    pub(crate) cert_api: OnceLock<std::result::Result<Option<cert::ClientCert>, String>>,
}

impl ProcessState {
    pub fn new() -> Self {
        ProcessState {
            on_gce: OnceLock::new(),
            project_id: Mutex::new(None),
            product_name_path: "/sys/class/dmi/id/product_name".into(),
            log_sink: goslog::Sink::Stderr,
            log_time: internallog::default_time(),
            cert_auth: OnceLock::new(),
            cert_api: OnceLock::new(),
        }
    }

    /// The one state of this process.
    pub fn global() -> Arc<ProcessState> {
        static G: OnceLock<Arc<ProcessState>> = OnceLock::new();
        G.get_or_init(|| Arc::new(ProcessState::new())).clone()
    }
}

impl Default for ProcessState {
    fn default() -> Self {
        Self::new()
    }
}

/// Everything the libraries take from the process: HTTP/DNS, environment, clock.
#[derive(Clone)]
pub struct Ctx {
    pub http: Arc<dyn Transport>,
    pub env: Arc<dyn Env>,
    pub clock: Arc<dyn Clock>,
    pub process: Arc<ProcessState>,
}

/// Which tbls datasource builds the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// `bq://` — `bigquery.NewClient` (HTTP/JSON API, `cloud.google.com/go/auth/httptransport`).
    Bigquery,
    /// `spanner://` — `cloudspanner.NewClient` (gRPC, `cloud.google.com/go/auth/grpctransport`).
    Spanner,
}

/// `bigquery.Scope`.
pub const BIGQUERY_SCOPE: &str = "https://www.googleapis.com/auth/bigquery";
/// `cloudspanner.Scope`.
pub const SPANNER_SCOPE: &str = "https://www.googleapis.com/auth/spanner.data";

/// The credentials of a built client.
pub struct ClientAuth {
    service: Service,
    creds: Option<authlib::Creds>,
    quota_project: String,
    client_universe: String,
    ctx: Ctx,
    plan: TransportPlan,
}

/// Environment variables read on these paths (checked for non-UTF-8 values).
const ENV_KEYS: &[&str] = &[
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_APPLICATION_CREDENTIALS_JSON",
    "GOOGLE_IMPERSONATE_SERVICE_ACCOUNT",
    "GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME",
    "GOOGLE_CLOUD_QUOTA_PROJECT",
    "GOOGLE_CLOUD_UNIVERSE_DOMAIN",
    "GOOGLE_API_USE_CLIENT_CERTIFICATE",
    "GOOGLE_API_CERTIFICATE_CONFIG",
    "GOOGLE_API_USE_MTLS_ENDPOINT",
    "GOOGLE_API_USE_MTLS",
    "EXPERIMENTAL_GOOGLE_API_USE_S2A",
    "GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB",
    "GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB",
    "GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED",
    "GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS",
    "SPANNER_EMULATOR_HOST",
    "GCE_METADATA_HOST",
    "HOME",
];

/// Go `strconv.ParseBool` (Ok(None) on a parse error).
pub(crate) fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

fn env_true(ctx: &Ctx, k: &str) -> bool {
    parse_bool(&ctx.env.get(k)) == Some(true)
}

/// Go's standard logger (`log.Printf`): `2006/01/02 15:04:05 <msg>` in the local zone on
/// stderr.
fn std_log(msg: &str) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    let rfc = (internallog::default_time())();
    // RFC 3339 local time `2006-01-02T15:04:05±hh:mm` → `2006/01/02 15:04:05`.
    let stamp = rfc
        .get(..19)
        .map(|t| t.replacen('-', "/", 2).replacen('T', " ", 1))
        .unwrap_or_else(|| secs.to_string());
    goslog::Sink::Stderr.write(format!("{stamp} {msg}\n").as_bytes());
}

/// `compute.OnComputeEngine()` (DirectPath): the DMI product name is "Google" or "Google
/// Compute Engine"; a read failure is logged as Go logs it.
/// grpc-go's `googlecloud.OnGCE()` (the DMI product name on Linux; the ALTS credentials and
/// the c2p resolver read it).
pub fn grpc_on_gce(ctx: &Ctx) -> bool {
    on_compute_engine(ctx)
}

fn on_compute_engine(ctx: &Ctx) -> bool {
    static ONCE: OnceLock<bool> = OnceLock::new();
    *ONCE.get_or_init(|| match manufacturer(ctx) {
        Ok(Some(b)) => is_running_on_gce(&b, cfg!(windows)),
        // Neither Linux nor Windows: `manufacturer()` returns nil, nil (not GCE, no log).
        Ok(None) => false,
        Err(t) => {
            std_log(&format!("Failed to read manufacturer, vmOnGCE=false: {t}"));
            false
        }
    })
}

/// `internal/compute.manufacturer()`: the DMI product name on Linux; on Windows the BIOS
/// manufacturer, which Go reads from the `Manufacturer` line of `powershell.exe
/// "Get-WmiObject -Class Win32_BIOS"` and the port reads in-process from the registry value
/// that `Win32_BIOS.Manufacturer` reports (`HKLM\HARDWARE\DESCRIPTION\System\BIOS`
/// `BIOSVendor`; built-in features run no external programs: ADR-032, same answer);
/// nothing elsewhere.
fn manufacturer(ctx: &Ctx) -> std::result::Result<Option<Vec<u8>>, String> {
    if cfg!(windows) {
        let _ = ctx;
        return windows_manufacturer(gosys::registry::local_machine_string(
            WINDOWS_BIOS_KEY,
            WINDOWS_BIOS_VENDOR,
        ))
        .map(Some);
    }
    if !cfg!(target_os = "linux") {
        return Ok(None);
    }
    match std::fs::read(&ctx.process.product_name_path) {
        Ok(b) => Ok(Some(b)),
        Err(e) => Err(gofs::read_file(&ctx.process.product_name_path, None)
            .err()
            .map(|gofs::FsError::Go(t)| t)
            .unwrap_or_else(|| e.to_string())),
    }
}

/// The registry key of the BIOS values `Win32_BIOS` reports on Windows.
const WINDOWS_BIOS_KEY: &str = r"HARDWARE\DESCRIPTION\System\BIOS";
/// The value `Win32_BIOS.Manufacturer` reports: the SMBIOS type 0 (BIOS information) vendor,
/// not the type 1 `SystemManufacturer`.
const WINDOWS_BIOS_VENDOR: &str = "BIOSVendor";

/// The Windows `manufacturer()` answer from the registry read: the value's text, or Go's
/// `cannot determine the machine's manufacturer` when there is none (Go's answer for output
/// without a `Manufacturer` line); a failed read is reported with the system's text.
fn windows_manufacturer(
    v: std::result::Result<String, gosys::registry::RegError>,
) -> std::result::Result<Vec<u8>, String> {
    use gosys::registry::RegError;
    match v {
        Ok(name) => Ok(name.into_bytes()),
        Err(RegError::Os(2)) => Err("cannot determine the machine's manufacturer".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// `isRunningOnGCE`: Linux trims spaces and accepts "Google" or "Google Compute Engine";
/// Windows drops spaces, `\n` and `\r` and accepts "Google".
fn is_running_on_gce(name: &[u8], windows: bool) -> bool {
    if windows {
        let n: Vec<u8> = name
            .iter()
            .copied()
            .filter(|c| !matches!(c, b' ' | b'\n' | b'\r'))
            .collect();
        return n == b"Google";
    }
    let n = String::from_utf8_lossy(name);
    let n = n.trim();
    n == "Google" || n == "Google Compute Engine"
}

/// `getMetadataMTLSAutoConfig` (EXPERIMENTAL_GOOGLE_API_USE_S2A): the S2A addresses from
/// the metadata server, once per process; a failure is logged and the default transport is
/// used.
fn s2a_addresses(ctx: &Ctx) -> Option<(String, String)> {
    static ONCE: OnceLock<Option<(String, String)>> = OnceLock::new();
    ONCE.get_or_init(|| {
        let r = metadata::get(
            ctx,
            "instance/platform-security/auto-mtls-configuration",
            http::ClientProfile::Metadata,
        );
        let fail = |e: String| {
            std_log(&format!("Getting MTLS config failed: {e}"));
            None
        };
        let body = match r {
            Ok(b) => b,
            Err(e) => {
                return fail(format!(
                    "querying MTLS config from MDS endpoint failed: {}",
                    e.text().unwrap_or_default()
                ));
            }
        };
        let node = match gojson::parse(body.as_bytes()) {
            Ok(n) => n,
            Err(e) => {
                return fail(format!(
                    "unmarshalling MTLS config from MDS endpoint failed: {e}"
                ));
            }
        };
        let gojson::Kind::Object(m) = &node.kind else {
            return fail("returned MTLS config from MDS endpoint is invalid: {<nil>}".into());
        };
        let Some((_, s2a)) = m.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case("s2a")) else {
            return fail("returned MTLS config from MDS endpoint is invalid: {<nil>}".into());
        };
        let gojson::Kind::Object(a) = &s2a.kind else {
            return fail("returned MTLS config from MDS endpoint is invalid: {<nil>}".into());
        };
        let get = |k: &str| {
            a.iter()
                .rev()
                .find(|(n, _)| n.eq_ignore_ascii_case(k))
                .and_then(|(_, v)| match &v.kind {
                    gojson::Kind::String(s) => Some(s.clone()),
                    _ => None,
                })
                .unwrap_or_default()
        };
        Some((get("plaintext_address"), get("mtls_address")))
    })
    .clone()
}

/// What the client's API transport uses (`GetHTTPTransportConfig` /
/// `GetGRPCTransportCredsAndEndpoint` and, for BigQuery, google.golang.org/api's
/// `GetHTTPTransportConfigAndEndpoint`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportPlan {
    /// BigQuery: the service base path (`Service.BasePath`: the default endpoint, or the
    /// mTLS endpoint `https://bigquery.mtls.googleapis.com/bigquery/v2/`). Spanner: the gRPC
    /// target (`spanner.<universe>:443`, or `spanner.mtls.googleapis.com:443`).
    pub endpoint: String,
    /// The client certificate the API transport presents when the server asks for one
    /// (`tls.Config.GetClientCertificate`), if a certificate source is enabled and found.
    pub client_cert: Option<cert::ClientCert>,
    /// The S2A service the transport's connections are secured through
    /// (`EXPERIMENTAL_GOOGLE_API_USE_S2A`), if Go uses it.
    pub s2a: Option<S2aPlan>,
    /// DirectPath (Spanner with `GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS` on Compute Engine or
    /// over Interconnect): the `google-c2p` target the channels resolve through xDS, with
    /// `google_default` transport credentials (ALTS or TLS per cluster).
    pub direct_path: Option<DirectPathPlan>,
}

/// What DirectPath dials (grpctransport `configureDirectPath`'s rewritten target).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectPathPlan {
    /// The host the xDS Listener is named after (`google-c2p:///<host>`).
    pub target: String,
    /// The channel's authority (`grpc.WithAuthority` over Interconnect, else the target):
    /// the `:authority`, the xDS virtual host and the TLS/ALTS target name.
    pub authority: String,
    /// `?force-xds` (over Interconnect): xDS off Compute Engine, no zone lookup.
    pub force_xds: bool,
}

/// `configureDirectPath`'s target and authority for `endpoint` (`host:port`), with
/// `interconnect` (`isDirectPathXdsOverInterconnectUsed`).
fn direct_path_plan(endpoint: &str, interconnect: bool) -> DirectPathPlan {
    // parseTarget: the host without the port.
    let mut clean = gonet::dial::split_host_port(endpoint)
        .map(|(h, _)| h)
        .unwrap_or_else(|_| endpoint.to_string());
    let mut authority = None;
    if interconnect {
        if clean.ends_with(".googleapis.com") && !clean.contains("-direct.") {
            authority = Some(clean.clone());
            clean = format!(
                "{}-direct.googleapis.com",
                clean.strip_suffix(".googleapis.com").unwrap_or(&clean)
            );
        } else if clean.contains("-direct.") {
            authority = Some(clean.replacen("-direct.", ".", 1));
        }
    }
    DirectPathPlan {
        authority: authority.unwrap_or_else(|| clean.clone()),
        target: clean,
        force_xds: interconnect,
    }
}

/// Where the S2A service is and how to reach it (`s2a.ClientOptions`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S2aPlan {
    /// `S2AAddress`.
    pub address: String,
    /// The mTLS address with the MDS credentials (`loadMTLSMDSTransportCreds` succeeded).
    pub mtls: bool,
}

impl S2aPlan {
    /// The client options (the MDS credentials loaded again, as the transport does).
    #[cfg(feature = "gohttp")]
    pub fn options(&self) -> std::result::Result<s2a::Options, String> {
        let creds = if self.mtls {
            Some(s2a::load_mtls_mds_creds(
                s2a::MTLS_MDS_ROOT,
                s2a::MTLS_MDS_KEY,
            )?)
        } else {
            None
        };
        Ok(s2a::Options {
            address: self.address.clone(),
            creds,
        })
    }
}

/// `GetGRPCTransportCredsAndEndpoint` / `GetHTTPTransportConfig`: which S2A address the
/// transport uses (the mTLS one when the MDS credentials load, else the plaintext one; a
/// load failure is logged), None for the default transport.
fn s2a_plan(plain: &str, mtls_addr: &str) -> Option<S2aPlan> {
    if !mtls_addr.is_empty() {
        #[cfg(feature = "gohttp")]
        let loaded = s2a::load_mtls_mds_creds(s2a::MTLS_MDS_ROOT, s2a::MTLS_MDS_KEY).map(|_| ());
        #[cfg(not(feature = "gohttp"))]
        let loaded: std::result::Result<(), String> =
            Err("the MDS credentials need the gohttp feature of gcpauth".into());
        match loaded {
            Ok(()) => {
                return Some(S2aPlan {
                    address: mtls_addr.into(),
                    mtls: true,
                });
            }
            Err(e) => {
                std_log(&format!("Loading MTLS MDS credentials failed: {e}"));
                if plain.is_empty() {
                    return None;
                }
            }
        }
    }
    (!plain.is_empty()).then(|| S2aPlan {
        address: plain.into(),
        mtls: false,
    })
}

/// `transport.Options.defaultEndpoint` / `defaultMTLSEndpoint` of each client.
fn endpoints(service: Service, universe: &str) -> (String, String) {
    match service {
        Service::Bigquery => (
            format!("https://bigquery.{universe}/bigquery/v2/"),
            "https://bigquery.mtls.googleapis.com/bigquery/v2/".into(),
        ),
        Service::Spanner => (
            format!("spanner.{universe}:443"),
            "spanner.mtls.googleapis.com:443".into(),
        ),
    }
}

/// `errUniverseNotSupportedMTLS` (google.golang.org/api).
const UNIVERSE_NOT_SUPPORTED_MTLS: &str =
    "mTLS is not supported in any universe other than googleapis.com";

/// google.golang.org/api `GetS2AAddress`: the plaintext S2A address from the metadata
/// server; a failure is logged (every call: the default configuration is never cached).
fn api_s2a_address(ctx: &Ctx) -> String {
    let fail = |m: String| {
        std_log(&m);
        String::new()
    };
    let body = match metadata::get(
        ctx,
        "instance/platform-security/auto-mtls-configuration",
        http::ClientProfile::Metadata,
    ) {
        Ok(b) => b,
        Err(e) => {
            return fail(format!(
                "querying MTLS config from MDS endpoint failed: {}",
                e.text().unwrap_or_default()
            ));
        }
    };
    match mtls_config(&body) {
        Ok(Some((plain, _))) => plain,
        Ok(None) => fail("returned MTLS config from MDS endpoint is invalid: {<nil> 0001-01-01 00:00:00 +0000 UTC}".into()),
        Err(e) => fail(format!(
            "unmarshalling MTLS config from MDS endpoint failed: {e}"
        )),
    }
}

/// `json.Unmarshal` into `mtlsConfig`: Ok(None) when `s2a` is missing or null.
fn mtls_config(body: &str) -> std::result::Result<Option<(String, String)>, String> {
    let node = gojson::parse(body.as_bytes())?;
    let gojson::Kind::Object(m) = &node.kind else {
        return Ok(None);
    };
    let Some((_, s2a)) = m.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case("s2a")) else {
        return Ok(None);
    };
    let gojson::Kind::Object(a) = &s2a.kind else {
        return Ok(None);
    };
    let get = |k: &str| {
        a.iter()
            .rev()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .and_then(|(_, v)| match &v.kind {
                gojson::Kind::String(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_default()
    };
    Ok(Some((get("plaintext_address"), get("mtls_address"))))
}

/// cloud.google.com/go/auth `getTransportConfig` for the client's transport: the client
/// certificate (`GetClientCertificateProvider`), the endpoint (`getEndpoint`), and whether S2A
/// would be used.
fn auth_transport_config(
    ctx: &Ctx,
    service: Service,
    direct_path: bool,
) -> Result<(Option<cert::ClientCert>, String, Option<S2aPlan>)> {
    let universe = client_universe(ctx);
    let src = if cert::auth_cert_enabled(ctx, &universe) {
        cert::auth_default_provider(ctx).map_err(go)?
    } else {
        None
    };
    let (default_ep, mtls_ep) = endpoints(service, &universe);
    let mode = cert::mtls_mode(ctx);
    let endpoint = if mode == "always" || (src.is_some() && mode == "auto") {
        mtls_ep
    } else {
        default_ep
    };
    // shouldUseS2A: no client certificate, EXPERIMENTAL_GOOGLE_API_USE_S2A (ParseBool), a
    // default mTLS endpoint (both clients), no endpoint/HTTP client option, no DirectPath.
    if src.is_none()
        && env_true(ctx, "EXPERIMENTAL_GOOGLE_API_USE_S2A")
        && !direct_path
        && let Some((plain, mtls_addr)) = s2a_addresses(ctx)
        && (!plain.is_empty() || !mtls_addr.is_empty())
        && let Some(plan) = s2a_plan(&plain, &mtls_addr)
    {
        // S2A's connections go to the default mTLS endpoint (`s2aMTLSEndpoint`).
        let (_, s2a_endpoint) = endpoints(service, &universe);
        return Ok((None, s2a_endpoint, Some(plan)));
    }
    Ok((src, endpoint, None))
}

/// BigQuery's endpoint as google.golang.org/api resolves it before handing over to the auth
/// library (`GetHTTPTransportConfigAndEndpoint`, `Service.BasePath`).
fn api_bigquery_endpoint(ctx: &Ctx) -> Result<String> {
    let universe = client_universe(ctx);
    let gdu = universe == "googleapis.com";
    let src = if cert::api_cert_enabled(ctx) {
        cert::api_default_source(ctx).map_err(go)?
    } else {
        None
    };
    let (default_ep, mtls_ep) = endpoints(Service::Bigquery, &universe);
    let mode = cert::mtls_mode(ctx);
    let mut endpoint = if mode == "always" || (src.is_some() && mode == "auto") {
        if !gdu {
            return Err(go(UNIVERSE_NOT_SUPPORTED_MTLS));
        }
        mtls_ep.clone()
    } else {
        default_ep
    };
    // shouldUseS2A (google.golang.org/api: the variable must be "true", any case).
    if src.is_none()
        && ctx
            .env
            .get("EXPERIMENTAL_GOOGLE_API_USE_S2A")
            .eq_ignore_ascii_case("true")
    {
        if !gdu {
            return Err(go(UNIVERSE_NOT_SUPPORTED_MTLS));
        }
        if !api_s2a_address(ctx).is_empty() {
            endpoint = mtls_ep;
        }
    }
    Ok(endpoint)
}

/// The client's transport (see [`TransportPlan`]), with Go's construction errors, logs and
/// order.
fn transport_plan(ctx: &Ctx, service: Service) -> Result<TransportPlan> {
    // GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB selects the old google.golang.org/api
    // auth path inside the Go clients, which obtains and sends the same credentials: an
    // internal code-path switch (G), not reproduced.
    let direct_path =
        service == Service::Spanner && env_true(ctx, "GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS");
    let api_endpoint = match service {
        Service::Bigquery => Some(api_bigquery_endpoint(ctx)?),
        Service::Spanner => None,
    };
    let (client_cert, auth_endpoint, s2a) = auth_transport_config(ctx, service, direct_path)?;
    if direct_path && spanner_direct_path(ctx).0 {
        // DirectPath replaces the transport's dial options (no client certificate, no S2A).
        let interconnect = direct_path_interconnect(ctx, &auth_endpoint);
        return Ok(TransportPlan {
            direct_path: Some(direct_path_plan(&auth_endpoint, interconnect)),
            endpoint: auth_endpoint,
            client_cert: None,
            s2a: None,
        });
    }
    Ok(TransportPlan {
        endpoint: api_endpoint.unwrap_or(auth_endpoint),
        client_cert,
        s2a,
        direct_path: None,
    })
}

/// `logDirectPathMisconfig` warning texts (grpctransport).
pub const DIRECTPATH_NOT_ENABLED: &str = "DirectPath is disabled. To enable, please set the EnableDirectPath option along with the EnableDirectPathXds option.";
pub const DIRECTPATH_NOT_GCE: &str =
    "DirectPath is disabled. DirectPath is only available in a GCE environment.";
pub const DIRECTPATH_INTERCONNECT_UNIVERSE: &str =
    "DirectPath over Interconnect is disabled. Non-default universe domain is not supported.";

/// Spanner's DirectPath decision for its authenticated channels (cloud.google.com/go/spanner
/// `allClientOpts`: `GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS` enables DirectPath + xDS and allows
/// any service account; grpctransport `canUseDirectPath` / `logDirectPathMisconfig`):
/// (whether Go dials through DirectPath, the warning `logDirectPathMisconfig` logs).
pub fn spanner_direct_path(ctx: &Ctx) -> (bool, Option<&'static str>) {
    let v = ctx.env.get("GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS");
    let enabled = !v.is_empty() && parse_bool(&v) == Some(true);
    // isDirectPathXdsOverInterconnectUsed: the variable when it parses, else the endpoint
    // (`spanner.<universe>:443`; the mTLS one only in googleapis.com) with the `-direct.`
    // infix or `force-xds`.
    let universe = client_universe(ctx);
    let interconnect = direct_path_interconnect(ctx, &format!("spanner.{universe}:443"));
    let gdu = universe == "googleapis.com";
    // isDirectPathEnabled (the endpoint is spanner.<googleapis.com>:443 whenever the
    // universe is the default one).
    let dp_enabled = enabled && gdu && !env_true(ctx, "GOOGLE_CLOUD_DISABLE_DIRECT_PATH");
    if interconnect {
        let warn = if !gdu {
            Some(DIRECTPATH_INTERCONNECT_UNIVERSE)
        } else if !dp_enabled {
            Some(DIRECTPATH_NOT_ENABLED)
        } else {
            None
        };
        return (dp_enabled, warn);
    }
    if !dp_enabled {
        return (false, Some(DIRECTPATH_NOT_ENABLED));
    }
    // AllowNonDefaultServiceAccount: every token provider is compatible.
    if !on_compute_engine(ctx) {
        return (false, Some(DIRECTPATH_NOT_GCE));
    }
    (true, None)
}

/// `isDirectPathXdsOverInterconnectUsed`: the variable when it parses, else the endpoint's
/// `-direct.` infix or `force-xds`.
fn direct_path_interconnect(ctx: &Ctx, endpoint: &str) -> bool {
    ctx.env
        .lookup("GOOGLE_CLOUD_ENABLE_DIRECT_PATH_XDS_OVER_INTERCONNECT")
        .and_then(|v| parse_bool(&v))
        .unwrap_or_else(|| endpoint.contains("-direct.") || endpoint.contains("force-xds"))
}

/// The `authorization` value of grpc-go's `google_default` channel credentials for the
/// Traffic Director channel (`oauth.NewApplicationDefault` with the cloud-platform scope):
/// None when Application Default Credentials are not available (grpc-go then sends none).
pub fn adc_authorization(ctx: &Ctx) -> Option<String> {
    let opts = authlib::DetectOptions {
        scopes: vec![authlib::CLOUD_PLATFORM_SCOPE.into()],
        ..Default::default()
    };
    let creds = authlib::detect_default(ctx, &opts).ok()?;
    let tok = creds.tp.token().ok()?;
    Some(format!("{} {}", tok.oauth2_type(), tok.value))
}

fn client_universe(ctx: &Ctx) -> String {
    let v = ctx.env.get("GOOGLE_CLOUD_UNIVERSE_DOMAIN");
    if v.is_empty() {
        "googleapis.com".into()
    } else {
        v
    }
}

/// The impersonation client (`impersonate.CredentialsTokenSource` →
/// google.golang.org/api `transport/http.NewClient`, old auth path): its client certificate
/// (google.golang.org/api's source when `GOOGLE_API_USE_CLIENT_CERTIFICATE=true`; with
/// `GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB=true` the auth library's), and the mTLS
/// universe check. It has no default mTLS endpoint, so S2A is never used.
pub(crate) fn impersonation_client_cert(ctx: &Ctx) -> Result<Option<cert::ClientCert>> {
    let src = if cert::api_cert_enabled(ctx) {
        cert::api_default_source(ctx).map_err(go)?
    } else {
        None
    };
    let mode = cert::mtls_mode(ctx);
    if (mode == "always" || (src.is_some() && mode == "auto"))
        && client_universe(ctx) != "googleapis.com"
    {
        return Err(go(UNIVERSE_NOT_SUPPORTED_MTLS));
    }
    let new_auth = !env_true(ctx, "GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB")
        && env_true(ctx, "GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB");
    if new_auth {
        let universe = client_universe(ctx);
        return Ok(if cert::auth_cert_enabled(ctx, &universe) {
            cert::auth_default_provider(ctx).map_err(go)?
        } else {
            None
        });
    }
    Ok(src)
}
/// What tbls' `NewBigqueryClient` / `NewSpannerClient` do with credentials, after
/// `setEnvGoogleApplicationCredentials` (pass its result in `ctx.env`, e.g. a
/// [`ProcessEnv`] with the `env` pairs of `datasource_rs::Analysis::{Bigquery,Spanner}`).
///
/// Errors are the texts those functions return: for BigQuery including
/// `bigquery: constructing client: ` where `bigquery.NewClient` adds it; for Spanner the
/// text `gtransport.DialPool` returns (see the README for what `cloudspanner.NewClient`
/// does around it).
pub fn client_auth(service: Service, ctx: &Ctx) -> Result<ClientAuth> {
    // Values that are not UTF-8: read as text with U+FFFD, file paths as OS bytes.
    let _ = ENV_KEYS;
    let scope = match service {
        Service::Bigquery => BIGQUERY_SCOPE,
        Service::Spanner => SPANNER_SCOPE,
    };
    let gac = ctx.env.get("GOOGLE_APPLICATION_CREDENTIALS");
    let gac_json = ctx.env.get("GOOGLE_APPLICATION_CREDENTIALS_JSON");
    let mut json_creds = None;
    if gac.is_empty() && !gac_json.is_empty() {
        json_creds = Some(oauth2lib::credentials_from_json_with_type_and_params(
            ctx,
            gac_json.as_bytes(),
            "service_account",
            &[scope.to_string()],
        )?);
    }
    let mut imp_ts = None;
    let imp = ctx.env.get("GOOGLE_IMPERSONATE_SERVICE_ACCOUNT");
    if !imp.is_empty() {
        let mut lt = ctx.env.get("GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME");
        if lt.is_empty() {
            lt = "300sec".into();
        }
        let d = duration::parse(&lt).map_err(Error::Go)?;
        imp_ts = Some(apiimpersonate::credentials_token_source(ctx, &imp, d)?);
    }

    let emulator = service == Service::Spanner && !ctx.env.get("SPANNER_EMULATOR_HOST").is_empty();
    let build = || -> Result<ClientAuth> {
        if emulator {
            // The emulator's channels are insecure, but the dial still asks the auth library
            // for its certificate source (whose errors fail the client).
            let universe = client_universe(ctx);
            if cert::auth_cert_enabled(ctx, &universe) {
                cert::auth_default_provider(ctx).map_err(go)?;
            }
            return Ok(ClientAuth {
                service,
                creds: None,
                quota_project: String::new(),
                client_universe: universe,
                ctx: ctx.clone(),
                plan: TransportPlan {
                    endpoint: String::new(),
                    client_cert: None,
                    s2a: None,
                    direct_path: None,
                },
            });
        }
        if json_creds.is_some() && imp_ts.is_some() {
            return Err(go("multiple credential options provided"));
        }
        let plan = transport_plan(ctx, service)?;
        let creds = if let Some(c) = &json_creds {
            authlib::Creds {
                json: Some(c.json.clone()),
                tp: Arc::new(oauth2lib::AuthAdapter(c.ts.clone())),
                universe: authlib::Universe::Static(c.universe_domain.clone()),
                rab: None,
            }
        } else if let Some(ts) = &imp_ts {
            authlib::Creds {
                json: None,
                tp: Arc::new(oauth2lib::AuthAdapter(ts.clone())),
                universe: authlib::Universe::Default,
                rab: None,
            }
        } else {
            let mut opts = match service {
                Service::Bigquery => authlib::DetectOptions {
                    scopes: vec![BIGQUERY_SCOPE.into()],
                    ..Default::default()
                },
                Service::Spanner => authlib::DetectOptions {
                    scopes: vec![authlib::CLOUD_PLATFORM_SCOPE.into(), SPANNER_SCOPE.into()],
                    use_self_signed_jwt: true,
                    ..Default::default()
                },
            };
            // resolveDetectOptions: with a client certificate source, the credentials' HTTP
            // client presents it and user credentials use the mTLS token endpoint.
            let detect_ctx = match &plan.client_cert {
                Some(c) => {
                    opts.token_url = authlib::GOOGLE_MTLS_TOKEN_URL.into();
                    opts.custom_client = true;
                    http::WithClientCert::ctx(ctx, c.clone())
                }
                None => ctx.clone(),
            };
            let ctx = &detect_ctx;
            authlib::detect_default(ctx, &opts)?
        };
        let quota_project = creds.quota_project_id(ctx);
        let creds = match service {
            // httptransport.newTransport wraps the provider in a cache (a no-op for an
            // already cached one).
            Service::Bigquery => authlib::Creds {
                tp: token::auth_cache(creds.tp.clone(), ctx.clock.clone()),
                ..creds
            },
            Service::Spanner => creds,
        };
        Ok(ClientAuth {
            service,
            creds: Some(creds),
            quota_project,
            client_universe: client_universe(ctx),
            ctx: ctx.clone(),
            plan,
        })
    };
    match (service, build()) {
        (Service::Bigquery, Err(Error::Go(t))) => {
            Err(Error::Go(format!("bigquery: constructing client: {t}")))
        }
        (_, r) => r,
    }
}

impl ClientAuth {
    /// True when Go sends no credentials (Spanner with `SPANNER_EMULATOR_HOST`).
    pub fn is_no_auth(&self) -> bool {
        self.creds.is_none()
    }

    pub fn service(&self) -> Service {
        self.service
    }

    /// The API transport's endpoint and client certificate (see [`TransportPlan`]).
    pub fn transport_plan(&self) -> &TransportPlan {
        &self.plan
    }

    /// The context the client was built with.
    pub fn ctx(&self) -> &Ctx {
        &self.ctx
    }

    /// The quota project sent with every request (`X-Goog-User-Project` /
    /// gRPC `x-goog-user-project`), if any.
    pub fn quota_project(&self) -> Option<&str> {
        if self.quota_project.is_empty() {
            None
        } else {
            Some(&self.quota_project)
        }
    }

    /// The `Authorization` value for one API request: token (cached/refreshed), then the
    /// universe-domain check (`authTransport.RoundTrip` /
    /// `grpcCredentialsProvider.GetRequestMetadata`). The error is the inner error Go's
    /// transport returns (see the README for how BigQuery and gRPC wrap it). None when
    /// unauthenticated.
    pub fn authorization(&self) -> Result<Option<String>> {
        self.authorization_ex().map_err(|e| e.err)
    }

    /// [`ClientAuth::authorization`] with the error chain classification BigQuery's
    /// retry policy needs ([`token::TokErr::retryable_for_bigquery`]).
    pub fn authorization_ex(&self) -> token::TResult<Option<String>> {
        let Some(creds) = &self.creds else {
            return Ok(None);
        };
        let token = creds.tp.token()?;
        if token.token_source != "compute-metadata" {
            let cud = creds.universe_domain(&self.ctx)?;
            if self.client_universe != cud {
                return Err(go(format!(
                    "the configured universe domain ({}) does not match the universe domain found in the credentials ({}). If you haven't configured the universe domain explicitly, \"googleapis.com\" is the default",
                    authlib::q(&self.client_universe)?,
                    authlib::q(&cud)?
                ))
                .into());
            }
        }
        Ok(Some(token.auth_header()))
    }

    /// The credential headers of one request, in Go's names: BigQuery `Authorization` and
    /// `X-Goog-User-Project`; Spanner gRPC metadata `authorization` and
    /// `x-goog-user-project`.
    pub fn request_headers(&self) -> Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        let Some(a) = self.authorization()? else {
            return Ok(out);
        };
        let (ka, kq) = match self.service {
            Service::Bigquery => ("Authorization", "X-Goog-User-Project"),
            Service::Spanner => ("authorization", "x-goog-user-project"),
        };
        out.push((ka.to_string(), a));
        // headers.SetAuthMetadata: the gRPC endpoint is the request URL.
        if let Some(v) = self.regional_access_boundary(match self.service {
            Service::Bigquery => "https://bigquery.googleapis.com/bigquery/v2/",
            Service::Spanner => "spanner.googleapis.com:443",
        }) {
            let k = match self.service {
                Service::Bigquery => "X-Allowed-Locations",
                Service::Spanner => "x-allowed-locations",
            };
            out.push((k.to_string(), v));
        }
        if let Some(qp) = self.quota_project() {
            out.push((kq.to_string(), qp.to_string()));
        }
        Ok(out)
    }

    /// The `x-allowed-locations` value `headers.SetAuthHeader` / `SetAuthMetadata` add for
    /// a request to `req_url` (Regional Access Boundary, `GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED`):
    /// None until the background lookup has succeeded (call after
    /// [`ClientAuth::authorization`], with the same cached token).
    pub fn regional_access_boundary(&self, req_url: &str) -> Option<String> {
        let creds = self.creds.as_ref()?;
        let rab = creds.rab.as_ref()?;
        let token = creds.tp.token().ok()?;
        Some(rab.header_value(req_url, &token)).filter(|v| !v.is_empty())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod direct_path_tests {
    use super::*;

    /// grpc-go / cloud.google.com/go/auth `manufacturer()` + `isRunningOnGCE` per OS (Go's
    /// own googlecloud_test.go cases; on Windows the registry value instead of PowerShell's
    /// `Manufacturer` line, ADR-032).
    #[test]
    fn manufacturer_parse_as_go() {
        use gosys::registry::RegError;
        assert_eq!(
            (WINDOWS_BIOS_KEY, WINDOWS_BIOS_VENDOR),
            (r"HARDWARE\DESCRIPTION\System\BIOS", "BIOSVendor")
        );
        // `Manufacturer : Google` in Win32_BIOS is the registry's `Google`.
        let m = windows_manufacturer(Ok("Google".into())).unwrap();
        assert!(is_running_on_gce(&m, true));
        assert!(is_running_on_gce(b" Google\r", true));
        assert!(!is_running_on_gce(b"Dell Inc.", true));
        assert_eq!(
            windows_manufacturer(Err(RegError::Os(2))),
            Err("cannot determine the machine's manufacturer".to_string())
        );
        assert_eq!(
            windows_manufacturer(Err(RegError::Os(5))),
            Err(RegError::Os(5).to_string())
        );
        assert!(is_running_on_gce(b"Google\n", false));
        assert!(is_running_on_gce(b"Google Compute Engine\n", false));
        assert!(!is_running_on_gce(b"Google Compute Engine", true));
        assert!(!is_running_on_gce(b"Box", false));
    }

    struct NoHttp;
    impl Transport for NoHttp {
        fn round_trip(&self, _: &Request) -> std::result::Result<Response, HttpError> {
            Err(HttpError::NewRequest("no network in this test".into()))
        }
        fn lookup_host(&self, _: &str) -> std::result::Result<Vec<String>, http::LookupFailed> {
            Err(http::LookupFailed)
        }
    }

    fn ctx(env: &[(&str, &str)]) -> Ctx {
        Ctx {
            http: Arc::new(NoHttp),
            env: Arc::new(MapEnv(
                env.iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            )),
            clock: Arc::new(SystemClock),
            process: Arc::new(ProcessState::new()),
        }
    }

    /// grpctransport's DirectPath decision and `logDirectPathMisconfig` texts for Spanner's
    /// options (paths that do not read the DMI product name).
    #[test]
    fn spanner_direct_path_as_go() {
        assert_eq!(
            spanner_direct_path(&ctx(&[])),
            (false, Some(DIRECTPATH_NOT_ENABLED))
        );
        assert_eq!(
            spanner_direct_path(&ctx(&[("GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS", "yes")])),
            (false, Some(DIRECTPATH_NOT_ENABLED))
        );
        assert_eq!(
            spanner_direct_path(&ctx(&[
                ("GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS", "true"),
                ("GOOGLE_CLOUD_DISABLE_DIRECT_PATH", "1"),
            ])),
            (false, Some(DIRECTPATH_NOT_ENABLED))
        );
        assert_eq!(
            spanner_direct_path(&ctx(&[
                ("GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS", "true"),
                ("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "example.com"),
            ])),
            (false, Some(DIRECTPATH_NOT_ENABLED))
        );
        // Over Interconnect DirectPath needs no Compute Engine.
        assert_eq!(
            spanner_direct_path(&ctx(&[
                ("GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS", "true"),
                (
                    "GOOGLE_CLOUD_ENABLE_DIRECT_PATH_XDS_OVER_INTERCONNECT",
                    "true"
                ),
            ])),
            (true, None)
        );
        assert_eq!(
            spanner_direct_path(&ctx(&[
                (
                    "GOOGLE_CLOUD_ENABLE_DIRECT_PATH_XDS_OVER_INTERCONNECT",
                    "true"
                ),
                ("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "example.com"),
            ])),
            (false, Some(DIRECTPATH_INTERCONNECT_UNIVERSE))
        );
        // Without the variable, an endpoint with the `-direct.` infix (here from the
        // universe) counts as Interconnect, as in grpctransport.
        assert_eq!(
            spanner_direct_path(&ctx(&[
                ("GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS", "true"),
                ("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "corp-direct.example"),
            ])),
            (false, Some(DIRECTPATH_INTERCONNECT_UNIVERSE))
        );
        // An unparsable variable falls back to the endpoint check.
        assert_eq!(
            spanner_direct_path(&ctx(&[
                ("GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS", "true"),
                (
                    "GOOGLE_CLOUD_ENABLE_DIRECT_PATH_XDS_OVER_INTERCONNECT",
                    "maybe"
                ),
                ("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "example.com"),
            ])),
            (false, Some(DIRECTPATH_NOT_ENABLED))
        );
    }

    #[test]
    fn s2a_plan_as_go() {
        assert_eq!(s2a_plan("", ""), None);
        assert_eq!(
            s2a_plan("127.0.0.1:1", ""),
            Some(S2aPlan {
                address: "127.0.0.1:1".into(),
                mtls: false
            })
        );
        // No MDS credentials here: logged, then the plaintext address (or none).
        assert_eq!(
            s2a_plan("127.0.0.1:1", "127.0.0.1:2"),
            Some(S2aPlan {
                address: "127.0.0.1:1".into(),
                mtls: false
            })
        );
        assert_eq!(s2a_plan("", "127.0.0.1:2"), None);
    }

    /// `configureDirectPath`'s target and authority (the c2p target drops the port; over
    /// Interconnect the `-direct.` host with the original authority).
    #[test]
    fn direct_path_plan_as_go() {
        let p = direct_path_plan("spanner.googleapis.com:443", false);
        assert_eq!(p.target, "spanner.googleapis.com");
        assert_eq!(p.authority, "spanner.googleapis.com");
        assert!(!p.force_xds);
        let p = direct_path_plan("spanner.googleapis.com:443", true);
        assert_eq!(p.target, "spanner-direct.googleapis.com");
        assert_eq!(p.authority, "spanner.googleapis.com");
        assert!(p.force_xds);
        let p = direct_path_plan("spanner-direct.googleapis.com:443", true);
        assert_eq!(p.target, "spanner-direct.googleapis.com");
        assert_eq!(p.authority, "spanner.googleapis.com");
        let p = direct_path_plan("spanner.mtls.googleapis.com:443", false);
        assert_eq!(p.target, "spanner.mtls.googleapis.com");
        // Over Interconnect the plan carries no client certificate or S2A (DirectPath
        // replaces the dial options): transport_plan.
        let plan = transport_plan(
            &ctx(&[
                ("GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS", "true"),
                (
                    "GOOGLE_CLOUD_ENABLE_DIRECT_PATH_XDS_OVER_INTERCONNECT",
                    "true",
                ),
            ]),
            Service::Spanner,
        )
        .unwrap();
        assert_eq!(
            plan.direct_path,
            Some(DirectPathPlan {
                target: "spanner-direct.googleapis.com".into(),
                authority: "spanner.googleapis.com".into(),
                force_xds: true,
            })
        );
        assert!(plan.client_cert.is_none() && plan.s2a.is_none());
    }
}

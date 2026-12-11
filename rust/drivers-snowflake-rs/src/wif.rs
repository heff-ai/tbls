//! `authenticator=WORKLOAD_IDENTITY` (gosnowflake `auth_wif.go`): the attestation for
//! `workloadIdentityProvider` AWS, GCP, AZURE or OIDC, sent as the login's `TOKEN` and
//! `PROVIDER`.
//!
//! - AWS: credentials and region from aws-sdk-go-v2's `LoadDefaultConfig` with
//!   `WithEC2IMDSRegion` (`crates/awscore`), then a SigV4-signed STS `GetCallerIdentity`
//!   request envelope (never sent; the regional endpoint from the STS endpoint rules or
//!   `workloadIdentityHost`), base64 JSON. Role chaining (`workloadIdentityImpersonationPath`)
//!   and the outbound token (`workloadIdentityAwsUseOutboundToken`, STS
//!   `GetWebIdentityToken`) are declined.
//! - GCP: the metadata server's identity token (`http://metadata.google.internal`, no proxy),
//!   or with an impersonation path the metadata access token and IAM Credentials
//!   `generateIdToken`.
//! - AZURE: the managed identity token from IMDS (`http://169.254.169.254`) or, with
//!   `IDENTITY_ENDPOINT` (App Service / Functions), from that local endpoint.
//! - OIDC: the DSN's token (or token file).
//!
//! JWT claims are read as golang-jwt v5's `ParseUnverified` reads them (its error texts).

use std::sync::Arc;

use gojsonc::{Kind, Node};

use crate::config::{Bool, Config};
use crate::errors::{Error, Result, go, unsupported};
use crate::transport::{GoHttp, HttpRequest, Transport, TransportError, TransportKind};

/// The attestation (`wifAttestation`: provider type and credential).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    pub provider_type: String,
    pub credential: String,
}

const SNOWFLAKE_AUDIENCE: &str = "snowflakecomputing.com";
const GCP_METADATA_BASE: &str = "http://metadata.google.internal";
const AZURE_METADATA_BASE: &str = "http://169.254.169.254";
const GCP_IAM_CREDENTIALS_BASE: &str = "https://iamcredentials.googleapis.com";

/// The transports: the injected one (tests), else gosnowflake's WIF transport (no proxy).
pub struct Clients {
    pub custom: Option<Arc<dyn Transport>>,
    /// gosnowflake's OCSP check on the WIF transport (`createTransport`), when enabled.
    pub revocation: Option<gohttp::tls::VerifyPeerCertificate>,
}

impl Clients {
    fn wif(&self) -> Result<Arc<dyn Transport>> {
        match &self.custom {
            Some(t) => Ok(Arc::clone(t)),
            None => Ok(Arc::new(GoHttp::with_revocation(
                TransportKind::Wif,
                None,
                self.revocation.clone(),
            )?)),
        }
    }
}

/// `getAttestation(cfg.WorkloadIdentityProvider)`.
pub fn get_attestation(cfg: &Config, clients: &Clients) -> Result<Attestation> {
    match cfg.workload_identity_provider.to_uppercase().as_str() {
        "AWS" => aws_attestation(cfg),
        "GCP" => gcp_attestation(cfg, clients),
        "AZURE" => azure_attestation(cfg, clients),
        "OIDC" => oidc_attestation(cfg),
        _ => Err(go(format!(
            "unknown WorkloadIdentityProvider specified: {}. Valid values are: AWS, GCP, AZURE, OIDC",
            cfg.workload_identity_provider
        ))),
    }
}

// ---------------------------------------------------------------------------------------
// JWT claims (golang-jwt v5 ParseUnverified with MapClaims)

/// `base64.RawURLEncoding.DecodeString` with Go's `CorruptInputError` offsets (newlines are
/// skipped, no padding accepted).
pub fn raw_url_b64_decode(s: &str) -> std::result::Result<Vec<u8>, String> {
    let map = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        })
    };
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut si = 0usize;
    loop {
        let mut buf = [0u32; 4];
        let mut j = 0usize;
        while j < 4 {
            if si == b.len() {
                break;
            }
            let c = b[si];
            si += 1;
            match map(c) {
                Some(v) => {
                    buf[j] = v;
                    j += 1;
                }
                None if c == b'\n' || c == b'\r' => {}
                None => return Err(format!("illegal base64 data at input byte {}", si - 1)),
            }
        }
        match j {
            0 => return Ok(out),
            1 => return Err(format!("illegal base64 data at input byte {}", si - 1)),
            _ => {}
        }
        let val = (buf[0] << 18) | (buf[1] << 12) | (buf[2] << 6) | buf[3];
        let bytes = [(val >> 16) as u8, (val >> 8) as u8, val as u8];
        out.extend_from_slice(&bytes[..j - 1]);
        if j < 4 {
            return Ok(out);
        }
    }
}

/// `json.Unmarshal(b, &m)` into a `map[string]any`-like type named `type_name`: the
/// (deduplicated) entries, `None` for JSON `null`.
fn unmarshal_map(
    b: &[u8],
    type_name: &str,
) -> std::result::Result<Option<Vec<(String, Node)>>, Error> {
    let node = match gojsonc::parse(b) {
        Ok(n) => n,
        Err(m) if m == gojsonc::UNSUPPORTED_SYNTAX => {
            return Err(unsupported(
                "a JSON syntax error text Go quotes with Unicode tables",
            ));
        }
        Err(m) => return Err(go(m)),
    };
    let entries = match node.kind {
        Kind::Null => return Ok(None),
        Kind::Object(o) => o,
        _ => {
            return Err(go(format!(
                "json: cannot unmarshal {} into Go value of type {type_name}",
                node.value_name()
            )));
        }
    };
    fn finite(n: &Node) -> bool {
        match &n.kind {
            Kind::Number(s) => s.parse::<f64>().is_ok_and(f64::is_finite),
            Kind::Array(a) => a.iter().all(finite),
            Kind::Object(o) => o.iter().all(|(_, v)| finite(v)),
            _ => true,
        }
    }
    if !entries.iter().all(|(_, v)| finite(v)) {
        return Err(unsupported("a JWT claim number out of float64 range"));
    }
    let mut out: Vec<(String, Node)> = Vec::new();
    for (k, v) in entries {
        out.retain(|(x, _)| *x != k);
        out.push((k, v));
    }
    Ok(Some(out))
}

const SIGNING_METHODS: [&str; 14] = [
    "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256",
    "PS384", "PS512", "EdDSA", "none",
];

/// `extractClaimsMap`: the claims, or `unable to extract JWT claims from token: ...`.
fn extract_claims(token: &str) -> Result<Option<Vec<(String, Node)>>> {
    let wrap = |m: String| go(format!("unable to extract JWT claims from token: {m}"));
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(wrap(
            "token is malformed: token contains an invalid number of segments".into(),
        ));
    }
    let header = raw_url_b64_decode(parts[0]).map_err(|e| {
        wrap(format!(
            "token is malformed: could not base64 decode header: {e}"
        ))
    })?;
    let header = match unmarshal_map(&header, "map[string]interface {}") {
        Ok(h) => h,
        Err(Error::Go(m)) => {
            return Err(wrap(format!(
                "token is malformed: could not JSON decode header: {m}"
            )));
        }
        Err(e) => return Err(e),
    };
    let claims = raw_url_b64_decode(parts[1]).map_err(|e| {
        wrap(format!(
            "token is malformed: could not base64 decode claim: {e}"
        ))
    })?;
    let claims = match unmarshal_map(&claims, "jwt.MapClaims") {
        Ok(c) => c,
        Err(Error::Go(m)) => {
            return Err(wrap(format!(
                "token is malformed: could not JSON decode claim: {m}"
            )));
        }
        Err(e) => return Err(e),
    };
    let alg = header.as_ref().and_then(|h| {
        h.iter()
            .find(|(k, _)| k == "alg")
            .map(|(_, v)| v.kind.clone())
    });
    match alg {
        Some(Kind::String(a)) => {
            if !SIGNING_METHODS.contains(&a.as_str()) {
                return Err(wrap(
                    "token is unverifiable: signing method (alg) is unavailable".into(),
                ));
            }
        }
        _ => {
            return Err(wrap(
                "token is unverifiable: signing method (alg) is unspecified".into(),
            ));
        }
    }
    raw_url_b64_decode(parts[2]).map_err(|e| {
        wrap(format!(
            "token is malformed: could not base64 decode signature: {e}"
        ))
    })?;
    Ok(claims)
}

/// `extractSubIssWithoutVerifyingSignature`: (sub, iss).
pub fn extract_sub_iss(token: &str) -> Result<(String, String)> {
    let claims = extract_claims(token)?.unwrap_or_default();
    let get = |k: &str| claims.iter().find(|(n, _)| n == k).map(|(_, v)| &v.kind);
    let iss = get("iss");
    let Some(iss) = iss else {
        return Err(go("missing issuer claim in JWT token"));
    };
    let Some(sub) = get("sub") else {
        return Err(go("missing sub claim in JWT token"));
    };
    let Kind::String(sub) = sub else {
        return Err(go("sub claim is not a string in JWT token"));
    };
    let Kind::String(iss) = iss else {
        return Err(go("iss claim is not a string in JWT token"));
    };
    Ok((sub.clone(), iss.clone()))
}

// ---------------------------------------------------------------------------------------
// OIDC

fn oidc_attestation(cfg: &Config) -> Result<Attestation> {
    let token = match crate::auth::get_token(cfg) {
        Ok(t) => t,
        Err(Error::Go(m)) => return Err(go(format!("failed to get OIDC token: {m}"))),
        Err(e) => return Err(e),
    };
    if token.is_empty() {
        return Err(go("no OIDC token was specified"));
    }
    let (sub, iss) = extract_sub_iss(&token)?;
    if sub.is_empty() || iss.is_empty() {
        return Err(go("missing sub or iss claim in JWT token"));
    }
    Ok(Attestation {
        provider_type: "OIDC".into(),
        credential: token,
    })
}

// ---------------------------------------------------------------------------------------
// Metadata services

/// `fetchTokenFromMetadataService`: the body, or "" on any failure (Go logs at debug).
fn fetch_from_metadata(t: &dyn Transport, req: &HttpRequest) -> Result<String> {
    match t.round_trip(req) {
        Ok(r) => {
            if r.body_err.is_some() {
                return Ok(String::new());
            }
            String::from_utf8(r.body).map_err(|_| unsupported("a non-UTF-8 metadata token"))
        }
        Err(TransportError::Go { .. }) => Ok(String::new()),
        Err(TransportError::Unsupported(r)) => Err(unsupported(r)),
    }
}

fn get(url: String, headers: Vec<(String, String)>) -> HttpRequest {
    HttpRequest {
        method: "GET".into(),
        url,
        headers,
        body: Vec::new(),
        timeout: std::time::Duration::ZERO,
    }
}

fn gcp_attestation(cfg: &Config, clients: &Clients) -> Result<Attestation> {
    let t = clients.wif()?;
    let token = if cfg.workload_identity_impersonation_path.is_empty() {
        let req = get(
            format!(
                "{GCP_METADATA_BASE}/computeMetadata/v1/instance/service-accounts/default/identity?audience={SNOWFLAKE_AUDIENCE}"
            ),
            vec![("Metadata-Flavor".into(), "Google".into())],
        );
        let token = fetch_from_metadata(t.as_ref(), &req)?;
        if token.is_empty() {
            return Err(go("no GCP token was found"));
        }
        token
    } else {
        gcp_impersonated_token(cfg, t.as_ref())?
    };
    match extract_sub_iss(&token) {
        Ok(_) => {}
        Err(Error::Go(m)) => return Err(go(format!("could not extract claims from token: {m}"))),
        Err(e) => return Err(e),
    }
    Ok(Attestation {
        provider_type: "GCP".into(),
        credential: token,
    })
}

/// `json.NewDecoder(resp.Body).Decode(&struct{ F string `json:"<name>"` })`: the field.
fn decode_anonymous_string_field(
    resp: &crate::transport::HttpResponse,
    name: &str,
) -> Result<String> {
    let (start, end) = match gojsonc::decoder_first_value(&resp.body) {
        Ok(r) => r,
        Err(m) if (m == "unexpected EOF" || m == "EOF") && resp.body_err.is_some() => {
            return Err(resp.body_err.clone().unwrap_or_else(|| go(m)));
        }
        Err(m) if m == gojsonc::UNSUPPORTED_SYNTAX => {
            return Err(unsupported(
                "a JSON syntax error text Go quotes with Unicode tables",
            ));
        }
        Err(m) => return Err(go(m)),
    };
    let node = gojsonc::parse_valid(&resp.body[start..end]);
    let mut out = String::new();
    match node.kind {
        Kind::Null => {}
        Kind::Object(o) => {
            // exact name first, then a case-insensitive match; later keys win.
            for (k, v) in o {
                if k == name || k.eq_ignore_ascii_case(name) {
                    match v.kind {
                        Kind::String(s) => out = s,
                        Kind::Null => {}
                        _ => {
                            return Err(unsupported(
                                "a type error into an anonymous struct (Go's text names no type)",
                            ));
                        }
                    }
                }
            }
        }
        _ => {
            return Err(unsupported(
                "a type error into an anonymous struct (Go's text names no type)",
            ));
        }
    }
    Ok(out)
}

/// `createGcpIdentityViaImpersonation`.
fn gcp_impersonated_token(cfg: &Config, t: &dyn Transport) -> Result<String> {
    let req = get(
        format!("{GCP_METADATA_BASE}/computeMetadata/v1/instance/service-accounts/default/token"),
        vec![("Metadata-Flavor".into(), "Google".into())],
    );
    let resp = t.round_trip(&req).map_err(Error::from)?;
    if resp.status != 200 {
        return Err(go(format!(
            "token response status is {}, not parsing",
            resp.status
        )));
    }
    let access = decode_anonymous_string_field(&resp, "access_token")?;
    let full: Vec<String> = cfg
        .workload_identity_impersonation_path
        .iter()
        .map(|p| format!("projects/-/serviceAccounts/{p}"))
        .collect();
    let (target, delegates) = full.split_last().ok_or_else(|| unsupported("empty path"))?;
    // json.NewEncoder(payload).Encode(body): HTML-escaped, with a trailing newline.
    let mut w = crate::gojson::JsonWriter::new();
    w.begin_object();
    if !delegates.is_empty() {
        w.key("delegates");
        w.begin_array_value();
        for d in delegates {
            w.string(d);
        }
        w.end_array();
    }
    w.key("audience");
    w.string(SNOWFLAKE_AUDIENCE);
    w.end_object();
    let mut body = w.finish().into_bytes();
    body.push(b'\n');
    let req = HttpRequest {
        method: "POST".into(),
        url: format!("{GCP_IAM_CREDENTIALS_BASE}/v1/{target}:generateIdToken"),
        headers: vec![
            ("Authorization".into(), format!("Bearer {access}")),
            ("Content-Type".into(), "application/json".into()),
        ],
        body,
        timeout: std::time::Duration::ZERO,
    };
    let resp = t.round_trip(&req).map_err(Error::from)?;
    if resp.status != 200 {
        return Err(go(format!(
            "response status is {}, not parsing",
            resp.status
        )));
    }
    decode_anonymous_string_field(&resp, "token")
}

/// `isLoopbackOrLinkLocalHost`.
fn is_loopback_or_link_local(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    // net.ParseIP: no zones; IPv4-mapped IPv6 addresses are IPv4.
    match gonet::ip::parse_addr(host) {
        Some((_, zone)) if !zone.is_empty() => false,
        Some((gonet::ip::Ip::V4(a), _)) => a[0] == 127 || (a[0] == 169 && a[1] == 254),
        Some((gonet::ip::Ip::V6(b), _)) => {
            let ip = gonet::ip::Ip::from16(b);
            match ip {
                gonet::ip::Ip::V4(a) => a[0] == 127 || (a[0] == 169 && a[1] == 254),
                gonet::ip::Ip::V6(b) => {
                    b == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                        || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
                }
            }
        }
        None => false,
    }
}

fn url_err(e: datasource_rs::Error) -> Error {
    match e {
        datasource_rs::Error::Go(m) => go(m),
        datasource_rs::Error::Unsupported(r) => unsupported(r),
    }
}

/// `url.Values.Encode` of the IMDS query.
fn imds_query(api_version: &str, resource: &str, client_id: &str) -> String {
    let mut v = datasource_rs::neturl::Values::new();
    v.insert("api-version".into(), vec![api_version.into()]);
    v.insert("resource".into(), vec![resource.into()]);
    if !client_id.is_empty() {
        v.insert("client_id".into(), vec![client_id.into()]);
    }
    datasource_rs::neturl::values_encode(&v)
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

fn azure_attestation(cfg: &Config, clients: &Clients) -> Result<Attestation> {
    let endpoint = env("IDENTITY_ENDPOINT");
    let client_id = if !cfg.workload_identity_azure_client_id.is_empty() {
        cfg.workload_identity_azure_client_id.clone()
    } else {
        env("MANAGED_IDENTITY_CLIENT_ID")
    };
    let resource = if cfg.workload_identity_entra_resource.is_empty() {
        "api://fd3f753b-eed3-462c-b6a7-a4b5bb650aad".to_string()
    } else {
        cfg.workload_identity_entra_resource.clone()
    };
    let req = if endpoint.is_empty() {
        let url = format!(
            "{AZURE_METADATA_BASE}/metadata/identity/oauth2/token?{}",
            imds_query("2018-02-01", &resource, &client_id)
        );
        // http.NewRequest parses the URL (a resource can only make the query odd).
        datasource_rs::neturl::parse(&url).map_err(|e| match url_err(e) {
            Error::Go(m) => go(format!("failed to create Azure VM identity request: {m}")),
            u => u,
        })?;
        get(url, vec![("Metadata".into(), "true".into())])
    } else {
        let header = env("IDENTITY_HEADER");
        if header.is_empty() {
            return Err(go("managed identity is not enabled on this Azure function"));
        }
        let fail = |m: String| {
            go(format!(
                "failed to create Azure Functions identity request: {m}"
            ))
        };
        let parsed = match datasource_rs::neturl::parse(&endpoint) {
            Ok(u) => u,
            Err(e) => {
                return Err(match url_err(e) {
                    Error::Go(m) => fail(format!("invalid identity endpoint URL: {m}")),
                    u => u,
                });
            }
        };
        if parsed.scheme != "http" && parsed.scheme != "https" {
            let q = gojsonc::quote::quote(&parsed.scheme)
                .ok_or_else(|| unsupported("%q of the endpoint scheme"))?;
            return Err(fail(format!(
                "identity endpoint must use http or https scheme, got {q}"
            )));
        }
        let host = parsed.hostname().to_string();
        if !is_loopback_or_link_local(&host) {
            let q = gojsonc::quote::quote(&host).ok_or_else(|| unsupported("%q of the host"))?;
            return Err(fail(format!(
                "identity endpoint host {q} is not a permitted local metadata address"
            )));
        }
        let url = format!(
            "{endpoint}?{}",
            imds_query("2019-08-01", &resource, &client_id)
        );
        datasource_rs::neturl::parse(&url).map_err(|e| match url_err(e) {
            Error::Go(m) => fail(m),
            u => u,
        })?;
        get(url, vec![("X-IDENTITY-HEADER".into(), header)])
    };
    let t = clients.wif()?;
    let json = fetch_from_metadata(t.as_ref(), &req)?;
    if json.is_empty() {
        return Err(go("could not fetch Azure token"));
    }
    let token = match gojsonc::check_valid(json.as_bytes()) {
        Err(m) if m == gojsonc::UNSUPPORTED_SYNTAX => {
            return Err(unsupported(
                "a JSON syntax error text Go quotes with Unicode tables",
            ));
        }
        Err(m) => return Err(go(format!("failed to extract token from JSON: {m}"))),
        Ok(()) => {
            let resp = crate::transport::HttpResponse {
                body: json.clone().into_bytes(),
                ..Default::default()
            };
            decode_anonymous_string_field(&resp, "access_token")?
        }
    };
    if token.is_empty() {
        return Err(go("no access token found in Azure response"));
    }
    let (sub, iss) = match extract_sub_iss(&token) {
        Ok(v) => v,
        Err(Error::Go(m)) => {
            return Err(go(format!(
                "failed to extract sub and iss claims from token: {m}"
            )));
        }
        Err(e) => return Err(e),
    };
    if sub.is_empty() || iss.is_empty() {
        return Err(go("missing sub or iss claim in JWT token"));
    }
    Ok(Attestation {
        provider_type: "AZURE".into(),
        credential: token,
    })
}

// ---------------------------------------------------------------------------------------
// AWS

/// `parseWorkloadIdentityHost` / `defaultStsEndpoint`: (authority, base URL).
fn sts_endpoint(cfg: &Config, region: &str) -> Result<(String, String)> {
    if !cfg.workload_identity_host.is_empty() {
        let mut host = crate::okta::go_trim_space(&cfg.workload_identity_host).to_string();
        if host.is_empty() {
            return Err(go("workloadIdentityHost is empty"));
        }
        if !host.contains("://") {
            host = format!("https://{host}");
        }
        let q = gojsonc::quote::quote(&host).ok_or_else(|| unsupported("%q of the host"))?;
        let u = match datasource_rs::neturl::parse(&host) {
            Ok(u) => u,
            Err(e) => {
                return Err(match url_err(e) {
                    Error::Go(m) => go(format!("workloadIdentityHost {q} is malformed: {m}")),
                    u => u,
                });
            }
        };
        if u.scheme != "https" && u.scheme != "http" {
            let qs = gojsonc::quote::quote(&u.scheme).ok_or_else(|| unsupported("%q"))?;
            return Err(go(format!(
                "workloadIdentityHost {q} must use https or http, got scheme {qs}"
            )));
        }
        if u.host.is_empty() {
            return Err(go(format!(
                "workloadIdentityHost {q} does not contain a hostname"
            )));
        }
        if u.user.is_some() || !u.raw_query.is_empty() || !u.fragment.is_empty() {
            return Err(go(format!(
                "workloadIdentityHost {q} must not contain user info, a query or a fragment"
            )));
        }
        let base = datasource_rs::neturl::Url {
            scheme: u.scheme.clone(),
            host: u.host.clone(),
            path: u.path.clone(),
            ..Default::default()
        };
        return Ok((u.host, base.string().trim_end_matches('/').to_string()));
    }
    let r = awscore::endpoints::resolve_sts(&awscore::endpoints::Params {
        region: Some(region.to_string()),
        use_dual_stack: false,
        use_fips: false,
        endpoint: None,
    });
    let q = gojsonc::quote::quote(region).ok_or_else(|| unsupported("%q of the region"))?;
    let ep = r.map_err(|e| {
        go(format!(
            "could not resolve an STS endpoint for region {q}: {e}"
        ))
    })?;
    let u = datasource_rs::neturl::parse(&ep.url).map_err(url_err)?;
    if u.host.is_empty() {
        return Err(unsupported("an STS endpoint without a host"));
    }
    let base = datasource_rs::neturl::Url {
        scheme: u.scheme.clone(),
        host: u.host.clone(),
        path: u.path.clone(),
        ..Default::default()
    };
    Ok((u.host, base.string().trim_end_matches('/').to_string()))
}

fn aws_attestation(cfg: &Config) -> Result<Attestation> {
    use awscore::awscfg;
    if !cfg.workload_identity_impersonation_path.is_empty() {
        return Err(unsupported(
            "AWS role chaining (workloadIdentityImpersonationPath: STS AssumeRole)",
        ));
    }
    let env = awscore::env::Env::process(&[]);
    let rt = awscore::rt::Runtime::system();
    // LoadDefaultConfig(ctx, WithEC2IMDSRegion()): the region from the environment and the
    // shared files, else IMDS (`imds.New(imds.Options{})`); any failure leaves no provider.
    let not_created = || go("AWS attestation service could not be created");
    let ec = match awscfg::new_env_config(&env) {
        Ok(e) => e,
        Err(Error::Go(_)) => return Err(not_created()),
        Err(e) => return Err(e),
    };
    let sc = match awscfg::load_shared_config(&env, &ec) {
        Ok(s) => s,
        Err(Error::Go(_)) => return Err(not_created()),
        Err(e) => return Err(e),
    };
    let mut region = if !ec.region.is_empty() {
        ec.region.clone()
    } else {
        sc.region.clone()
    };
    if region.is_empty() {
        let icfg = awscfg::ClientCfg {
            sources_env: env.clone(),
            ..awscfg::ClientCfg::default()
        };
        let spec = awscore::awscfg::CredSpec::Imds {
            cfg: Box::new(icfg),
            sources: Vec::new(),
        };
        let imds = awscore::imds::ImdsProvider::new(&spec).map_err(Error::from)?;
        match imds.get_region(&rt) {
            Ok(r) => region = r,
            Err(awscore::client::OpError::Go(_)) => return Err(not_created()),
            Err(awscore::client::OpError::Unsupported(u)) => return Err(unsupported(u)),
        }
    }
    let ccfg = match awscfg::load_default_config(&region, &env, &rt) {
        Ok(c) => c,
        Err(Error::Go(_)) => return Err(not_created()),
        Err(e) => return Err(e),
    };
    let creds = match &ccfg.credentials {
        Some(spec) => {
            let p = awscore::creds::Provider::from_spec(spec, rt.now()).map_err(Error::from)?;
            p.retrieve(&rt).map_err(Error::from)?
        }
        None => return Err(go("no AWS credentials were found")),
    };
    if creds.access_key_id.is_empty() || creds.secret_access_key.is_empty() {
        return Err(go("no AWS credentials were found"));
    }
    let region = ccfg.region.clone();
    if region.is_empty() {
        return Err(go("no AWS region was found"));
    }
    if cfg.workload_identity_aws_use_outbound_token == Bool::True {
        return Err(unsupported(
            "workloadIdentityAwsUseOutboundToken (STS GetWebIdentityToken)",
        ));
    }
    let (authority, base) = sts_endpoint(cfg, &region)?;
    let url = format!("{base}?Action=GetCallerIdentity&Version=2011-06-15");
    let u = datasource_rs::neturl::parse(&url).map_err(url_err)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let amz_date = awscore::sigv4::amz_date(now);
    let mut headers: Vec<(String, Vec<String>)> = vec![
        ("Host".into(), vec![authority.clone()]),
        (
            "X-Snowflake-Audience".into(),
            vec![SNOWFLAKE_AUDIENCE.into()],
        ),
        ("X-Amz-Date".into(), vec![amz_date.clone()]),
    ];
    if !creds.session_token.is_empty() {
        headers.push((
            "X-Amz-Security-Token".into(),
            vec![creds.session_token.clone()],
        ));
    }
    // SanitizeHostForHeader: the request's Host without a default port.
    let mut sign_host = u.host.clone();
    let default_port = if u.scheme == "https" { ":443" } else { ":80" };
    if let Some(h) = sign_host.strip_suffix(default_port) {
        sign_host = h.to_string();
    }
    let escaped = u.escaped_path();
    let uri = awscore::sigv4::escape_path(if escaped.is_empty() { "/" } else { &escaped });
    let (q, _) = datasource_rs::neturl::parse_query(&u.raw_query).map_err(url_err)?;
    let mut qp: Vec<(String, String)> = Vec::new();
    for (k, vs) in &q {
        for v in vs {
            qp.push((k.clone(), v.clone()));
        }
    }
    let query = awscore::sigv4::encode_query(&qp);
    let payload_hash = awscore::sigv4::payload_hash(b"");
    let auth = awscore::sigv4::authorization(&awscore::sigv4::SignInput {
        access_key_id: &creds.access_key_id,
        secret_access_key: &creds.secret_access_key,
        region: &region,
        service: "sts",
        amz_date: &amz_date,
        method: "POST",
        uri: &uri,
        query: &query,
        headers: &headers,
        host: &sign_host,
        content_length: 0,
        payload_hash: &payload_hash,
    });
    headers.push(("Authorization".into(), vec![auth]));
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    let mut w = crate::gojson::JsonWriter::new();
    w.begin_object();
    w.key("headers");
    w.begin_object_value();
    for (k, v) in &headers {
        w.key(k);
        w.string(v.first().map(String::as_str).unwrap_or(""));
    }
    w.end_object();
    w.key("method");
    w.string("POST");
    w.key("url");
    let mut signed_url = u.clone();
    signed_url.raw_query = query;
    w.string(&signed_url.string());
    w.end_object();
    use base64::Engine;
    Ok(Attestation {
        provider_type: "AWS".into(),
        credential: base64::engine::general_purpose::STANDARD.encode(w.finish()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64() {
        assert_eq!(raw_url_b64_decode("eyJhIjoxfQ").unwrap(), b"{\"a\":1}");
        assert_eq!(
            raw_url_b64_decode("ab*c").unwrap_err(),
            "illegal base64 data at input byte 2"
        );
        assert_eq!(
            raw_url_b64_decode("abcde").unwrap_err(),
            "illegal base64 data at input byte 4"
        );
        assert_eq!(
            raw_url_b64_decode("ab==").unwrap_err(),
            "illegal base64 data at input byte 2"
        );
    }

    #[test]
    fn claims() {
        let h = "eyJhbGciOiJSUzI1NiJ9"; // {"alg":"RS256"}
        let c = "eyJzdWIiOiJzIiwiaXNzIjoiaSJ9"; // {"sub":"s","iss":"i"}
        let (s, i) = extract_sub_iss(&format!("{h}.{c}.c2ln")).unwrap();
        assert_eq!((s.as_str(), i.as_str()), ("s", "i"));
        assert_eq!(
            extract_sub_iss("a.b").unwrap_err(),
            go(
                "unable to extract JWT claims from token: token is malformed: token contains an invalid number of segments"
            )
        );
    }
}

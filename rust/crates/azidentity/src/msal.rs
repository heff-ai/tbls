//! microsoft-authentication-library-for-go v1.8.0: authority info (AAD, ADFS, dSTS),
//! AAD instance discovery (`aadMetadata` for the cache, the resolver's for untrusted hosts,
//! regional authorities), tenant discovery (OpenID configuration), user realm, token
//! requests (`comm.Client` with MSAL's standard headers) and their errors (`CallErr`,
//! `InvalidJsonErr`), and the token response decoding (`TokenResponse.UnmarshalJSON`,
//! `IDToken`, `ClientInfo`, `DurationTime`, `Scopes`).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use gojson::{Kind as JKind, Node};

use crate::Error;
use crate::pipeline::{Pipeline, Req, Resp};

const AAD_TRUSTED_HOSTS: &[&str] = &[
    "login.windows.net",
    "login.partner.microsoftonline.cn",
    "login.chinacloudapi.cn",
    "login.microsoftonline.de",
    "login-us.microsoftonline.com",
    "login.microsoftonline.us",
    "login.microsoftonline.com",
    "login.microsoft.com",
    "sts.windows.net",
    "login.usgovcloudapi.net",
    "login.sovcloud-identity.fr",
    "login.sovcloud-identity.de",
    "login.sovcloud-identity.sg",
];

/// `authority.DSTSTenant`.
pub(crate) const DSTS_TENANT: &str = "7a433bfc-2514-4697-b467-e0933190487f";

pub(crate) fn trusted_host(h: &str) -> bool {
    AAD_TRUSTED_HOSTS.contains(&h)
}

/// An error on its way up to azidentity: its text, and the HTTP response of a `CallErr` in its
/// chain (what `errors.As(err, &msal.CallErr{})` finds).
#[derive(Debug, Clone)]
pub(crate) struct MsalErr {
    pub(crate) text: String,
    pub(crate) resp: Option<Box<Resp>>,
    /// `errors.InvalidJsonErr` in the chain.
    pub(crate) invalid_json: bool,
}

impl MsalErr {
    pub(crate) fn plain(text: impl Into<String>) -> MsalErr {
        MsalErr {
            text: text.into(),
            resp: None,
            invalid_json: false,
        }
    }
    /// `fmt.Errorf(prefix + "%w", err)`.
    pub(crate) fn wrap(mut self, prefix: &str) -> MsalErr {
        self.text = format!("{prefix}{}", self.text);
        self
    }
}

pub(crate) type MResult<T> = std::result::Result<T, Fail>;

/// A failure: Go's error.
#[derive(Debug, Clone)]
pub(crate) enum Fail {
    Go(MsalErr),
}

impl From<Error> for Fail {
    fn from(e: Error) -> Fail {
        match e {
            Error::Go(t) | Error::Unsupported(t) => Fail::Go(MsalErr::plain(t)),
        }
    }
}

pub(crate) fn fail<T>(t: impl Into<String>) -> MResult<T> {
    Err(Fail::Go(MsalErr::plain(t)))
}

/// A random UUID v4 (`uuid.New().String()`).
pub(crate) fn uuid4() -> String {
    let mut b = [0u8; 16];
    let _ = getrandom::fill(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// `url.QueryEscape`.
pub(crate) fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `url.Values.Encode` (sorted by key).
pub(crate) fn encode_values(v: &BTreeMap<String, String>) -> String {
    v.iter()
        .map(|(k, v)| format!("{}={}", query_escape(k), query_escape(v)))
        .collect::<Vec<_>>()
        .join("&")
}

pub(crate) fn go_os() -> &'static str {
    if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

pub(crate) fn go_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    }
}

/// `comm.addStdHeaders`.
fn std_headers() -> Vec<(&'static str, String)> {
    vec![
        ("Client-Request-Id", uuid4()),
        ("Return-Client-Request-Id", "false".to_string()),
        ("X-Client-Sku", "MSAL.Go".to_string()),
        ("X-Client-Os", go_os().to_string()),
        ("X-Client-Cpu", go_arch().to_string()),
        ("X-Client-Ver", "1.8.0".to_string()),
    ]
}

/// `comm.Client.do`'s status check: 200 and 201 pass, anything else is a `CallErr`.
fn check_status(url: &str, resp: Resp) -> MResult<Resp> {
    if resp.status_code == 200 || resp.status_code == 201 {
        return Ok(resp);
    }
    let body = String::from_utf8_lossy(&resp.body).into_owned();
    let sd = body.trim_matches(|c: char| c.is_whitespace());
    let text = if sd.is_empty() {
        format!(
            "http call({url})({}) error: reply status code was {}",
            resp.method, resp.status_code
        )
    } else {
        format!(
            "http call({url})({}) error: reply status code was {}:\n{sd}",
            resp.method, resp.status_code
        )
    };
    Err(Fail::Go(MsalErr {
        text,
        resp: Some(Box::new(resp)),
        invalid_json: false,
    }))
}

/// One MSAL HTTP call through the azcore pipeline; transport errors are
/// `server response error:\n %w`.
fn call(p: &Pipeline, req: Req<'_>) -> MResult<Resp> {
    let url = req.url.clone();
    // comm.Client.do: a 30 s context for each call.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let resp = match p.send_until(&req, Some(deadline)) {
        Ok(r) => r,
        Err(Error::Go(t)) | Err(Error::Unsupported(t)) => {
            return fail(format!("server response error:\n {t}"));
        }
    };
    check_status(&url, resp)
}

/// How a 200 body is decoded (the text after `json decode error: <err>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallKind {
    /// `JSONCall`: `\njson message bytes were: <body>`.
    Json,
    /// `URLFormCall`: `\nraw message was: <body>`.
    Form,
}

/// `errors.InvalidJsonErr{Err: fmt.Errorf("json decode error: %w\n...: %s", err, data)}`.
pub(crate) fn decode_error(resp: &Resp, kind: CallKind, err: &str) -> Fail {
    let label = match kind {
        CallKind::Json => "json message bytes were",
        CallKind::Form => "raw message was",
    };
    Fail::Go(MsalErr {
        text: format!(
            "json decode error: {err}\n{label}: {}",
            String::from_utf8_lossy(&resp.body)
        ),
        resp: None,
        invalid_json: true,
    })
}

/// `JSONCall` (GET `endpoint?qv`).
pub(crate) fn json_get(
    p: &Pipeline,
    endpoint: &str,
    qv: &BTreeMap<String, String>,
) -> MResult<Resp> {
    let url = format!("{endpoint}?{}", encode_values(qv));
    call(
        p,
        Req {
            method: "GET",
            url,
            headers: std_headers(),
            body: None,
        },
    )
}

/// `URLFormCall` (POST, form body).
pub(crate) fn form_post(
    p: &Pipeline,
    endpoint: &str,
    qv: &BTreeMap<String, String>,
) -> MResult<Resp> {
    form_post_with(p, endpoint, qv, Vec::new())
}

/// `URLFormCall` with extra headers (device code, WS-Trust).
pub(crate) fn form_post_with(
    p: &Pipeline,
    endpoint: &str,
    qv: &BTreeMap<String, String>,
    extra: Vec<(&'static str, String)>,
) -> MResult<Resp> {
    let mut headers = std_headers();
    headers.extend(extra);
    call(
        p,
        Req {
            method: "POST",
            url: endpoint.to_string(),
            headers,
            body: Some((
                encode_values(qv).into_bytes(),
                "application/x-www-form-urlencoded; charset=utf-8",
            )),
        },
    )
}

/// MSAL's `internal/json.Unmarshal` of a 200 body into a struct with `AdditionalFields`: an
/// empty body is the zero value; the first JSON value is decoded (`json.Decoder`).
pub(crate) fn custom_object(
    resp: &Resp,
    kind: CallKind,
    type_name: &str,
) -> MResult<serde_json::Map<String, serde_json::Value>> {
    if resp.body.is_empty() {
        return Ok(serde_json::Map::new());
    }
    let first = match gojson::decoder_first_value(&resp.body) {
        Ok((s, e)) => resp.body.get(s..e).unwrap_or_default(),
        Err(e) => return Err(decode_error(resp, kind, &e)),
    };
    match crate::jsonv::object(first, type_name) {
        Ok(Some(m)) => Ok(m),
        Ok(None) => Err(decode_error(
            resp,
            kind,
            "Unmarshal expected opening {, received <nil>",
        )),
        Err(_) => {
            let v: serde_json::Value = serde_json::from_slice(first).unwrap_or_default();
            Err(decode_error(
                resp,
                kind,
                &format!("Unmarshal expected opening {{, received {}", token_text(&v)),
            ))
        }
    }
}

/// `%v` of the first `json.Token` of a value that is not an object.
fn token_text(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Array(_) => "[".into(),
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => "<nil>".into(),
        other => other.to_string(),
    }
}

/// A string member of a decoded struct (Go's error on another type).
pub(crate) fn str_member(
    resp: &Resp,
    kind: CallKind,
    m: &serde_json::Map<String, serde_json::Value>,
    ty: &str,
    k: &str,
) -> MResult<String> {
    crate::jsonv::string(m, ty, k).map_err(|e| decode_error(resp, kind, &e))
}

/// `authority.Info.AuthorityType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthorityType {
    Aad,
    Adfs,
    Dsts,
}

/// `authority.Info`.
#[derive(Debug, Clone)]
pub(crate) struct Authority {
    pub(crate) host: String,
    pub(crate) canonical: String,
    pub(crate) tenant: String,
    pub(crate) kind: AuthorityType,
    pub(crate) validate: bool,
    pub(crate) discovery_disabled: bool,
    /// `Region` (`WithAzureRegion`: `AZURE_REGIONAL_AUTHORITY_NAME`).
    pub(crate) region: String,
}

/// `NewInfoFromAuthorityURI`.
pub(crate) fn new_authority(uri: &str, validate: bool, disabled: bool) -> MResult<Authority> {
    let mut canonical = uri.to_string();
    if !canonical.ends_with('/') {
        canonical.push('/');
    }
    let u = match gohttp::url::parse(&crate::gostr::to_lower(&canonical)) {
        Ok(u) => u,
        Err(gohttp::Error::Go(e)) | Err(gohttp::Error::Unsupported(e)) => {
            return fail(format!("couldn't parse authority url: {e}"));
        }
    };
    if u.scheme != "https" {
        return fail("authority url scheme must be https");
    }
    let escaped = u.escaped_path();
    let parts: Vec<&str> = escaped.split('/').collect();
    if parts.len() < 3 {
        return fail(
            r#"authority must be an URL such as "https://login.microsoftonline.com/<your tenant>""#,
        );
    }
    let mut tenant = parts.get(1).copied().unwrap_or_default().to_string();
    let mut kind = AuthorityType::Aad;
    match tenant.as_str() {
        "adfs" => kind = AuthorityType::Adfs,
        "dstsv2" => {
            if parts.len() != 4 {
                return fail(format!(
                    "dSTS authority must be an https URL such as https://<authority>/dstsv2/{DSTS_TENANT}"
                ));
            }
            if parts.get(2).copied() != Some(DSTS_TENANT) {
                return fail(format!(
                    "dSTS authority only accepts a single tenant {}",
                    crate::gostr::quote(DSTS_TENANT)
                ));
            }
            kind = AuthorityType::Dsts;
            tenant = DSTS_TENANT.to_string();
        }
        _ => {}
    }
    Ok(Authority {
        host: u.host.clone(),
        canonical,
        tenant,
        kind,
        validate,
        discovery_disabled: disabled,
        region: String::new(),
    })
}

/// `AuthParams.WithTenant`: azidentity passes its tenant with every confidential request
/// (`WithTenantID`), so an authority whose first path segment is not that tenant (an
/// `AZURE_AUTHORITY_HOST` with a path, a tenant ID with upper-case letters) is rebuilt as
/// `https://<host>/<tenant>` (host as lower-cased by `NewInfoFromAuthorityURI`).
pub(crate) fn with_tenant(a: Authority, id: &str) -> MResult<Authority> {
    if id.is_empty() || id == a.tenant {
        return Ok(a);
    }
    match a.kind {
        AuthorityType::Adfs => return fail("ADFS authority doesn't support tenants"),
        AuthorityType::Dsts => return fail("dSTS authority doesn't support tenants"),
        AuthorityType::Aad => {}
    }
    if id == "common" || id == "consumers" || id == "organizations" {
        return fail(format!(
            r#"tenant ID must be a specific tenant, not "{id}""#
        ));
    }
    if a.tenant == "consumers" {
        return fail(
            r#"client is configured to authenticate only personal Microsoft accounts, via the "consumers" endpoint"#,
        );
    }
    // (&url.URL{Scheme: "https", Host: host, Path: "/"}).ResolveReference(&url.URL{Path: ID})
    // for a valid tenant ID (letters, digits, '.', '-'): only "." and ".." are rewritten.
    let resolved = if id == "." || id == ".." {
        format!("https://{}/", a.host)
    } else {
        format!("https://{}/{}", a.host, gohttp::url::path_escape(id))
    };
    let region = a.region.clone();
    let mut b = new_authority(&resolved, a.validate, a.discovery_disabled)?;
    b.region = region;
    Ok(b)
}

/// `InstanceDiscoveryResponse`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Discovery {
    pub(crate) tenant_discovery_endpoint: String,
    pub(crate) aliases: Vec<String>,
}

const DISCOVERY_TYPE: &str = "InstanceDiscoveryResponse";

fn parse_discovery(resp: &Resp) -> MResult<Discovery> {
    let k = CallKind::Json;
    let m = custom_object(resp, k, DISCOVERY_TYPE)?;
    let mut d = Discovery {
        tenant_discovery_endpoint: str_member(
            resp,
            k,
            &m,
            DISCOVERY_TYPE,
            "tenant_discovery_endpoint",
        )?,
        aliases: Vec::new(),
    };
    match crate::jsonv::member(&m, "metadata") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Array(a)) => {
            for e in a {
                let serde_json::Value::Object(e) = e else {
                    return Err(decode_error(
                        resp,
                        k,
                        &format!("Unmarshal expected opening {{, received {}", token_text(e)),
                    ));
                };
                let t = "InstanceDiscoveryMetadata";
                str_member(resp, k, e, t, "preferred_network")?;
                str_member(resp, k, e, t, "preferred_cache")?;
                let al = crate::jsonv::strings(e, t, "aliases")
                    .map_err(|x| decode_error(resp, k, &x))?;
                d.aliases.extend(al);
            }
        }
        Some(v) => {
            return Err(decode_error(
                resp,
                k,
                &crate::jsonv::type_error(
                    v,
                    DISCOVERY_TYPE,
                    "metadata",
                    "[]authority.InstanceDiscoveryMetadata",
                ),
            ));
        }
    }
    Ok(d)
}

/// `detectRegion`: `REGION_NAME` (spaces removed, lower-cased), else IMDS's compute location
/// (a 2 s client, one retry).
fn detect_region() -> String {
    let r = std::env::var("REGION_NAME").unwrap_or_default();
    if !r.is_empty() {
        return crate::gostr::to_lower(&r.replace(' ', ""));
    }
    let client = gohttp::http::Client {
        transport: gohttp::http::Transport::default(),
        timeout: Some(std::time::Duration::from_secs(2)),
    };
    let once = || -> Option<Vec<u8>> {
        let mut req = gohttp::http::Request::new(
            "GET",
            "http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01",
            None,
        )
        .ok()?;
        req.header.set("Metadata", "true");
        let mut resp = client.do_request(req).ok()?;
        if resp.status_code != 200 {
            return None;
        }
        resp.body.read_all().ok()
    };
    let Some(body) = once().or_else(once) else {
        return String::new();
    };
    match crate::jsonv::object(&body, "authority.imdsComputeResponse") {
        Ok(Some(m)) => crate::jsonv::string(&m, "", "location").unwrap_or_default(),
        _ => String::new(),
    }
}

/// `Client.AADInstanceDiscovery`.
fn aad_instance_discovery(p: &Pipeline, a: &Authority) -> MResult<Discovery> {
    let region = if a.region == "TryAutoDetect" {
        detect_region()
    } else {
        a.region.clone()
    };
    if !region.is_empty() {
        let ok = region
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase())
            && region
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !ok {
            return fail(format!(
                "invalid region {}: region must contain only lowercase alphanumeric characters and hyphens",
                crate::gostr::quote(&region)
            ));
        }
        let environment = match a.host.as_str() {
            "login.microsoft.com"
            | "login.windows.net"
            | "sts.windows.net"
            | "login.microsoftonline.com" => "login.microsoft.com",
            h => h,
        };
        return Ok(Discovery {
            tenant_discovery_endpoint: format!(
                "https://{region}.{environment}/{}/v2.0/.well-known/openid-configuration",
                a.tenant
            ),
            aliases: vec![format!("{region}.{}", a.host), a.host.clone()],
        });
    }
    let mut qv = BTreeMap::new();
    qv.insert("api-version".to_string(), "1.1".to_string());
    qv.insert(
        "authorization_endpoint".to_string(),
        format!("https://{}/{}/oauth2/v2.0/authorize", a.host, a.tenant),
    );
    let host = if trusted_host(&a.host) {
        a.host.as_str()
    } else {
        "login.microsoftonline.com"
    };
    let endpoint = format!("https://{host}/common/discovery/instance");
    match json_get(p, &endpoint, &qv) {
        Ok(resp) => parse_discovery(&resp),
        Err(Fail::Go(e)) => {
            if let Some(r) = &e.resp
                && r.status_code == 400
                && e.text.contains("invalid_instance")
            {
                return Err(Fail::Go(
                    e.wrap("invalid_instance: the authority host is not valid: "),
                ));
            }
            Err(Fail::Go(e))
        }
    }
}

/// The per-client state MSAL keeps: the instance metadata cache (`storage.Manager.aadCache`)
/// and the resolved endpoints (`authorityEndpoint.cache`).
#[derive(Default)]
pub(crate) struct State {
    aad_cache: RefCell<BTreeSet<String>>,
    endpoints: RefCell<BTreeMap<String, Endpoints>>,
}

#[derive(Debug, Clone)]
pub(crate) struct Endpoints {
    pub(crate) authorization: String,
    pub(crate) token: String,
}

impl Endpoints {
    /// The device code endpoint (`strings.Replace(TokenEndpoint, "token", "devicecode", -1)`).
    pub(crate) fn device_code(&self) -> String {
        self.token.replace("token", "devicecode")
    }
}

impl State {
    /// `storage.Manager.Read`'s `getMetadataEntry` (only its requests and errors matter).
    pub(crate) fn cache_read(&self, p: &Pipeline, a: &Authority) -> MResult<()> {
        if a.discovery_disabled
            || a.kind != AuthorityType::Aad
            || self.aad_cache.borrow().contains(&a.host)
        {
            return Ok(());
        }
        match aad_instance_discovery(p, a) {
            Ok(d) => {
                let mut c = self.aad_cache.borrow_mut();
                c.extend(d.aliases);
                c.insert(a.host.clone());
                Ok(())
            }
            Err(Fail::Go(e)) => {
                if e.text.contains("invalid_instance") {
                    return Err(Fail::Go(e));
                }
                self.aad_cache.borrow_mut().insert(a.host.clone());
                Ok(())
            }
        }
    }

    /// `authorityEndpoint.ResolveEndpoints`, wrapped as `resolveEndpoint` does.
    pub(crate) fn resolve(&self, p: &Pipeline, a: &Authority) -> MResult<Endpoints> {
        self.resolve_inner(p, a).map_err(|f| match f {
            Fail::Go(e) => Fail::Go(e.wrap("unable to resolve an endpoint: ")),
        })
    }

    fn resolve_inner(&self, p: &Pipeline, a: &Authority) -> MResult<Endpoints> {
        if let Some(e) = self.endpoints.borrow().get(&a.canonical) {
            return Ok(e.clone());
        }
        let endpoint = match a.kind {
            AuthorityType::Adfs => {
                format!("https://{}/adfs/.well-known/openid-configuration", a.host)
            }
            AuthorityType::Dsts => format!(
                "https://{}/dstsv2/{DSTS_TENANT}/v2.0/.well-known/openid-configuration",
                a.host
            ),
            AuthorityType::Aad
                if (a.validate && !trusted_host(&a.host)) || !a.region.is_empty() =>
            {
                // The discovered metadata goes to a copy of the authority info: its aliases
                // never reach the issuer check.
                aad_instance_discovery(p, a)?.tenant_discovery_endpoint
            }
            AuthorityType::Aad => format!("{}v2.0/.well-known/openid-configuration", a.canonical),
        };
        let resp = json_get(p, &endpoint, &BTreeMap::new())?;
        let k = CallKind::Json;
        let t = "TenantDiscoveryResponse";
        let m = custom_object(&resp, k, t)?;
        let auth = str_member(&resp, k, &m, t, "authorization_endpoint")?;
        let token = str_member(&resp, k, &m, t, "token_endpoint")?;
        let issuer = str_member(&resp, k, &m, t, "issuer")?;
        for f in [
            "error",
            "suberror",
            "error_description",
            "correlation_id",
            "claims",
        ] {
            str_member(&resp, k, &m, t, f)?;
        }
        let missing = |what: &str| {
            fail(format!(
                "ResolveEndpoints(): TenantDiscoveryResponse: {what} was not found in the openid configuration"
            ))
        };
        if auth.is_empty() {
            return missing("authorize endpoint");
        }
        if token.is_empty() {
            return missing("token endpoint");
        }
        if issuer.is_empty() {
            return missing("issuer");
        }
        let auth = auth.replace("{tenant}", &a.tenant);
        let token = token.replace("{tenant}", &a.tenant);
        let issuer = issuer.replace("{tenant}", &a.tenant);
        let e = Endpoints {
            authorization: auth,
            token,
        };
        self.endpoints
            .borrow_mut()
            .insert(a.canonical.clone(), e.clone());
        // ValidateIssuerMatchesAuthority
        let iu = gohttp::url::parse(&issuer).map_err(|x| {
            Fail::Go(MsalErr::plain(format!(
                "ResolveEndpoints(): TenantDiscoveryResponse: failed to parse issuer URL: {}",
                Error::from(x)
            )))
        })?;
        let au = gohttp::url::parse(&a.canonical).map_err(|x| {
            Fail::Go(MsalErr::plain(format!(
                "ResolveEndpoints(): TenantDiscoveryResponse: failed to parse authority URL: {}",
                Error::from(x)
            )))
        })?;
        let ok = (iu.scheme == au.scheme && iu.host == au.host)
            || trusted_host(&iu.host)
            || au.host.ends_with(&format!(".{}", iu.host));
        if !ok {
            return fail(format!(
                "ResolveEndpoints(): TenantDiscoveryResponse: issuer '{issuer}' does not match authority '{}' or any trusted/alias rule",
                a.canonical
            ));
        }
        Ok(e)
    }
}

/// What a token request returned that azidentity uses.
#[derive(Debug, Clone, Default)]
pub(crate) struct TokenResult {
    pub(crate) access_token: String,
    pub(crate) refresh_token: String,
}

/// `TokenResponse` of a 200 reply: the access token after `Validate`, `ComputeScope` and
/// `NewAuthResult`'s declined scopes check.
pub(crate) fn token_from_response(resp: &Resp, scopes: &[String]) -> MResult<String> {
    token_response(resp, scopes).map(|t| t.access_token)
}

/// [`token_from_response`] with the refresh token (public clients keep it in their cache).
pub(crate) fn token_response(resp: &Resp, scopes: &[String]) -> MResult<TokenResult> {
    token_fields(resp, scopes, true)
}

/// The access token of a managed identity reply (`getTokenForRequest`: no `Validate`, no
/// scope computation).
pub(crate) fn mi_token(resp: &Resp) -> MResult<String> {
    token_fields(resp, &[], false).map(|t| t.access_token)
}

fn raw<'a>(data: &'a [u8], n: &Node) -> &'a str {
    std::str::from_utf8(data.get(n.start..n.end).unwrap_or_default()).unwrap_or_default()
}

/// `strings.Trim(s, "\"")`.
fn trim_quotes(s: &str) -> &str {
    s.trim_matches('"')
}

fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| match e {
            base64::DecodeError::InvalidByte(i, _)
            | base64::DecodeError::InvalidLastSymbol(i, _) => {
                format!("illegal base64 data at input byte {i}")
            }
            base64::DecodeError::InvalidLength(n) => {
                format!("illegal base64 data at input byte {n}")
            }
            base64::DecodeError::InvalidPadding => {
                format!("illegal base64 data at input byte {}", s.len())
            }
        })
}

/// `IDToken.UnmarshalJSON`.
fn id_token(raw: &str) -> Result<(), String> {
    if raw == "null" {
        return Ok(());
    }
    let jwt = trim_quotes(raw);
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() < 2 {
        return Err("IDToken returned from server is invalid".into());
    }
    let decoded = b64url_decode(parts.get(1).copied().unwrap_or_default())
        .map_err(|e| format!("unable to unmarshal IDToken, problem decoding JWT: {e}"))?;
    id_claims(&decoded).map_err(|e| format!("unable to unmarshal IDToken: {e}"))
}

fn id_claims(b: &[u8]) -> Result<(), String> {
    let t = "accesstokens.idToken2";
    let Some(m) = crate::jsonv::object(b, t)? else {
        return Ok(());
    };
    for f in [
        "preferred_username",
        "given_name",
        "family_name",
        "middle_name",
        "name",
        "oid",
        "tid",
        "sub",
        "upn",
        "email",
        "alternative_id",
        "iss",
        "aud",
        "RawToken",
    ] {
        crate::jsonv::string(&m, t, f)?;
    }
    for f in ["exp", "iat", "nbf"] {
        crate::jsonv::int64(&m, t, f)?;
    }
    Ok(())
}

/// `ClientInfo.UnmarshalJSON`.
fn client_info(raw: &str) -> Result<(), String> {
    let s = trim_quotes(raw);
    if s.is_empty() {
        return Ok(());
    }
    let b = b64url_decode(s)
        .map_err(|e| format!("TokenResponse client_info field had JWT decode error: {e}"))?;
    let t = "accesstokens.clientInfo2";
    let r = (|| -> Result<(), String> {
        let Some(m) = crate::jsonv::object(&b, t)? else {
            return Ok(());
        };
        crate::jsonv::string(&m, t, "uid")?;
        crate::jsonv::string(&m, t, "utid")?;
        Ok(())
    })();
    r.map_err(|e| format!("was unable to unmarshal decoded JWT in TokenRespone to ClientInfo: {e}"))
}

/// `DurationTime.UnmarshalJSON`: seconds from now, `strconv.Atoi` of the text without
/// quotes. Returns whether the time is non-zero (`time.Now().Add(...)` always is).
fn duration_time(raw: &str) -> Result<bool, String> {
    let s = trim_quotes(raw);
    atoi(s)
        .map(|_| true)
        .map_err(|e| format!("unix time({raw}) could not be converted from string to int: {e}"))
}

/// `strconv.Atoi` (64-bit `int`), with Go's error text.
pub(crate) fn atoi(s: &str) -> Result<i64, String> {
    let q = crate::gostr::quote(s);
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return Err(format!("strconv.Atoi: parsing {q}: invalid syntax"));
    }
    s.parse::<i64>()
        .map_err(|_| format!("strconv.Atoi: parsing {q}: value out of range"))
}

/// `TokenResponse.UnmarshalJSON` (`validate`: an MSAL token reply; else a managed identity
/// reply through encoding/json), then `Validate` and the scopes.
fn token_fields(resp: &Resp, scopes: &[String], validate: bool) -> MResult<TokenResult> {
    let kind = CallKind::Form;
    if validate && resp.body.is_empty() {
        // MSAL's decoder leaves the zero TokenResponse (UnmarshalJSON, with its expiry check,
        // never runs); Validate then finds no error and no access token.
        return fail("response is missing access_token");
    }
    let wrap = |e: String| -> Fail {
        if validate {
            decode_error(resp, kind, &e)
        } else {
            Fail::Go(MsalErr {
                text: format!("error parsing the json error: {e}"),
                resp: None,
                invalid_json: true,
            })
        }
    };
    // MSAL's decoder reads the first value with a json.Decoder; encoding/json's Unmarshal
    // (managed identity) needs the whole body to be one value.
    let data: &[u8] = if validate {
        match gojson::decoder_first_value(&resp.body) {
            Ok((s, e)) => resp.body.get(s..e).unwrap_or_default(),
            Err(e) => return Err(wrap(e)),
        }
    } else {
        &resp.body
    };
    let root = gojson::parse(data).map_err(wrap)?;
    let members = match &root.kind {
        JKind::Object(m) => m.clone(),
        JKind::Null => Vec::new(),
        other => {
            let name = match other {
                JKind::Bool(_) => "bool",
                JKind::Number(_) => "number",
                JKind::String(_) => "string",
                _ => "array",
            };
            return Err(wrap(format!(
                "json: cannot unmarshal {name} into Go value of type accesstokens.TokenResponse"
            )));
        }
    };
    let ty = "accesstokens.TokenResponse";
    let mut saved: Option<String> = None;
    let mut out = TokenResult::default();
    let mut error = String::new();
    let mut error_description = String::new();
    let mut granted = String::new();
    let mut has_granted = false;
    let mut expires_in = false;
    let mut expires_on: Option<Node> = None;
    let lower = |k: &str| crate::gostr::to_lower(k);
    let str_of = |n: &Node, k: &str, saved: &mut Option<String>| -> String {
        match &n.kind {
            JKind::String(s) => s.clone(),
            JKind::Null => String::new(),
            _ => {
                if saved.is_none() {
                    *saved = Some(format!(
                        "json: cannot unmarshal {} into Go struct field {ty}.{k} of type string",
                        n.value_name()
                    ));
                }
                String::new()
            }
        }
    };
    for (k, n) in &members {
        let r = raw(data, n);
        match lower(k).as_str() {
            "access_token" => out.access_token = str_of(n, "access_token", &mut saved),
            "refresh_token" => out.refresh_token = str_of(n, "refresh_token", &mut saved),
            "error" => error = str_of(n, "error", &mut saved),
            "error_description" => error_description = str_of(n, "error_description", &mut saved),
            f @ ("token_type" | "foci" | "suberror" | "correlation_id" | "claims") => {
                str_of(n, f, &mut saved);
            }
            "error_codes" => match &n.kind {
                JKind::Null => {}
                JKind::Array(a) => {
                    for (i, x) in a.iter().enumerate() {
                        let ok = matches!(&x.kind, JKind::Null)
                            || matches!(&x.kind, JKind::Number(s) if s.parse::<i64>().is_ok());
                        if !ok && saved.is_none() {
                            saved = Some(format!(
                                "json: cannot unmarshal {} into Go struct field {ty}.error_codes.{i} of type int",
                                x.value_name()
                            ));
                        }
                    }
                }
                _ => {
                    if saved.is_none() {
                        saved = Some(format!(
                            "json: cannot unmarshal {} into Go struct field {ty}.error_codes of type []int",
                            n.value_name()
                        ));
                    }
                }
            },
            "id_token" => id_token(r).map_err(wrap)?,
            "client_info" => client_info(r).map_err(wrap)?,
            "refresh_in" | "ext_expires_in" => {
                duration_time(r).map_err(wrap)?;
            }
            "expires_in" => expires_in = duration_time(r).map_err(wrap)?,
            "expires_on" => expires_on = Some(n.clone()),
            "scope" => {
                // Scopes.UnmarshalJSON: the raw text without quotes.
                granted = trim_quotes(r).to_string();
                has_granted = true;
            }
            _ => {}
        }
    }
    if let Some(e) = saved {
        return Err(wrap(e));
    }
    // ExpiresOn: a string (Unix seconds or a date), a number, else expires_in.
    let mut has_expiry = false;
    if let Some(n) = &expires_on {
        match &n.kind {
            JKind::String(s) if s.parse::<i64>().is_ok() => has_expiry = true,
            JKind::String(s) if !s.is_empty() => {
                let layouts: [&[u8]; 3] = [
                    b"01/02/2006 15:04:05",
                    b"2006-01-02 15:04:05",
                    b"2006-01-02T15:04:05.999999999Z07:00",
                ];
                if !layouts
                    .iter()
                    .any(|l| tbls_expr::gotime::parse(l, s.as_bytes()).is_ok())
                {
                    return Err(wrap(format!("invalid ExpiresOn format: {s}")));
                }
                has_expiry = true;
            }
            JKind::Number(_) => has_expiry = true,
            _ => {}
        }
    }
    if !has_expiry && !expires_in {
        return Err(wrap(
            "expires_in and expires_on are both missing or invalid".to_string(),
        ));
    }
    if !validate {
        return Ok(out);
    }
    if !error.is_empty() {
        return fail(format!("{error}: {error_description}"));
    }
    if out.access_token.is_empty() {
        return fail("response is missing access_token");
    }
    if has_granted && !granted.is_empty() {
        let g: BTreeSet<String> = granted.split(' ').map(crate::gostr::to_lower).collect();
        let declined: Vec<&str> = scopes
            .iter()
            .filter(|s| !g.contains(&crate::gostr::to_lower(s)))
            .map(String::as_str)
            .collect();
        if !declined.is_empty() {
            return fail(format!(
                "token response failed because declined scopes are present: {}",
                declined.join(",")
            ));
        }
    }
    Ok(out)
}

/// `AppendDefaultScopes` joined (`addScopeQueryParam`).
pub(crate) fn scope_param(scopes: &[String]) -> String {
    let mut out: Vec<&str> = scopes
        .iter()
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty() && !matches!(*s, "openid" | "offline_access" | "profile"))
        .collect();
    out.extend(["openid", "offline_access", "profile"]);
    out.join(" ")
}

/// A token request (`doTokenResp`): POST the form, check the reply.
pub(crate) fn token_request(
    p: &Pipeline,
    endpoint: &str,
    qv: &BTreeMap<String, String>,
    scopes: &[String],
) -> MResult<String> {
    let resp = form_post(p, endpoint, qv)?;
    token_from_response(&resp, scopes)
}

/// `url.PathEscape`: everything but `A-Za-z0-9-_.~$&+:=@` is percent-encoded (upper-case
/// hex, byte by byte).
fn path_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~$&+:=@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `UserRealm`.
#[derive(Debug, Clone, Default)]
pub(crate) struct UserRealm {
    pub(crate) account_type: String,
    /// The WS-Trust `AppliesTo` address (federated realms).
    #[allow(dead_code)]
    pub(crate) cloud_audience_urn: String,
    pub(crate) federation_metadata_url: String,
}

/// `Client.UserRealm` with `UserRealm.validate`.
pub(crate) fn user_realm(p: &Pipeline, a: &Authority, username: &str) -> MResult<UserRealm> {
    let endpoint = format!(
        "https://{}/common/UserRealm/{}",
        a.host,
        path_escape(username)
    );
    let mut qv = BTreeMap::new();
    qv.insert("api-version".to_string(), "1.0".to_string());
    let resp = json_get(p, &endpoint, &qv)?;
    let k = CallKind::Json;
    let t = "UserRealm";
    let m = custom_object(&resp, k, t)?;
    let account_type = str_member(&resp, k, &m, t, "account_type")?;
    let domain = str_member(&resp, k, &m, t, "domain_name")?;
    let cloud_instance = str_member(&resp, k, &m, t, "cloud_instance_name")?;
    let urn = str_member(&resp, k, &m, t, "cloud_audience_urn")?;
    let protocol = str_member(&resp, k, &m, t, "federation_protocol")?;
    let metadata_url = str_member(&resp, k, &m, t, "federation_metadata_url")?;
    // UserRealm.validate
    let err = if account_type.is_empty() {
        Some("the account type (Federated or Managed) is missing")
    } else if domain.is_empty() {
        Some("domain name of user realm is missing")
    } else if cloud_instance.is_empty() {
        Some("cloud instance name of user realm is missing")
    } else if urn.is_empty() {
        Some("cloud Instance URN is missing")
    } else if account_type == "Federated" && protocol.is_empty() {
        Some("federation protocol of user realm is missing")
    } else if account_type == "Federated" && metadata_url.is_empty() {
        Some("federation metadata URL of user realm is missing")
    } else {
        None
    };
    if let Some(e) = err {
        return fail(e);
    }
    Ok(UserRealm {
        account_type,
        cloud_audience_urn: urn,
        federation_metadata_url: metadata_url,
    })
}

pub(crate) fn to_error(f: Fail) -> Error {
    match f {
        Fail::Go(e) => Error::Go(e.text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(code: u16, body: &str) -> Resp {
        Resp {
            status_code: code,
            status: format!("{code} {}", gohttp::http::status_text(code)),
            header: gohttp::http::Header::new(),
            body: body.as_bytes().to_vec(),
            method: "POST".into(),
            scheme: "https".into(),
            host: "login.microsoftonline.com".into(),
            path: "/t/oauth2/v2.0/token".into(),
        }
    }

    fn go_text<T: std::fmt::Debug>(r: MResult<T>) -> String {
        match r {
            Err(Fail::Go(e)) => e.text,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn form_encoding() {
        let mut v = BTreeMap::new();
        v.insert("scope".to_string(), "https://x/.default openid".to_string());
        v.insert("client_id".to_string(), "a b~".to_string());
        assert_eq!(
            encode_values(&v),
            "client_id=a+b~&scope=https%3A%2F%2Fx%2F.default+openid"
        );
        assert_eq!(
            scope_param(&["s".into(), "openid".into(), " ".into()]),
            "s openid offline_access profile"
        );
        let u = uuid4();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
    }

    #[test]
    fn token_responses() {
        let s = ["https://db/.default".to_string()];
        assert_eq!(
            token_from_response(&resp(200, r#"{"access_token":"t","expires_in":1}"#), &s).unwrap(),
            "t"
        );
        assert_eq!(
            go_text(token_from_response(
                &resp(200, r#"{"access_token":"t"}"#),
                &s
            )),
            "json decode error: expires_in and expires_on are both missing or invalid\nraw message was: {\"access_token\":\"t\"}"
        );
        assert_eq!(
            go_text(token_from_response(
                &resp(
                    200,
                    r#"{"error":"e","error_description":"d","expires_in":"5"}"#
                ),
                &s
            )),
            "e: d"
        );
        assert_eq!(
            go_text(token_from_response(&resp(200, r#"{"expires_in":5}"#), &s)),
            "response is missing access_token"
        );
        assert_eq!(
            mi_token(&resp(200, r#"{"access_token":"m","expires_on":"17"}"#)).unwrap(),
            "m"
        );
    }

    #[test]
    fn with_tenant_rebuilds_the_authority() {
        let a = new_authority(
            "https://LOGIN.microsoftonline.com/extra/tenant-abc",
            true,
            false,
        )
        .unwrap();
        assert_eq!(a.tenant, "extra");
        let b = with_tenant(a.clone(), "tenant-abc").unwrap();
        assert_eq!(b.tenant, "tenant-abc");
        assert_eq!(b.canonical, "https://login.microsoftonline.com/tenant-abc/");
        assert_eq!(
            go_text(with_tenant(a.clone(), "common")),
            r#"tenant ID must be a specific tenant, not "common""#
        );
        let same = with_tenant(a, "extra").unwrap();
        assert_eq!(
            same.canonical,
            "https://LOGIN.microsoftonline.com/extra/tenant-abc/"
        );
    }

    #[test]
    fn path_escape_is_gos() {
        assert_eq!(
            path_escape("o'brien(x)*!,;/?é @c$&+:=~"),
            "o%27brien%28x%29%2A%21%2C%3B%2F%3F%C3%A9%20@c$&+:=~"
        );
    }

    #[test]
    fn call_errors() {
        let e = go_text(check_status(
            "https://h/p",
            resp(401, " {\"error\":\"x\"}\n"),
        ));
        assert_eq!(
            e,
            "http call(https://h/p)(POST) error: reply status code was 401:\n{\"error\":\"x\"}"
        );
        let a = new_authority("https://Login.Microsoftonline.com/Tenant", true, false).unwrap();
        assert_eq!(a.host, "login.microsoftonline.com");
        assert_eq!(a.tenant, "tenant");
        assert_eq!(a.canonical, "https://Login.Microsoftonline.com/Tenant/");
        assert_eq!(
            go_text(new_authority("http://h/t", true, false)),
            "authority url scheme must be https"
        );
        assert!(trusted_host("login.microsoftonline.com"));
        assert!(!trusted_host("127.0.0.1:47443"));
    }
}

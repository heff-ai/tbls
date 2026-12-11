//! microsoft-authentication-library-for-go v1.8.0: authority info, AAD instance discovery
//! (`aadMetadata` for the cache, the resolver's for untrusted hosts), tenant discovery
//! (OpenID configuration), user realm, token requests (`comm.Client` with MSAL's standard
//! headers) and their errors (`CallErr`).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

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

/// A failure: Go's error, or a decline.
#[derive(Debug, Clone)]
pub(crate) enum Fail {
    Go(MsalErr),
    Unsupported(String),
}

impl From<Error> for Fail {
    fn from(e: Error) -> Fail {
        match e {
            Error::Go(t) => Fail::Go(MsalErr::plain(t)),
            Error::Unsupported(t) => Fail::Unsupported(t),
        }
    }
}

pub(crate) fn fail<T>(t: impl Into<String>) -> MResult<T> {
    Err(Fail::Go(MsalErr::plain(t)))
}

pub(crate) fn decline<T>(t: impl Into<String>) -> MResult<T> {
    Err(Fail::Unsupported(t.into()))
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

/// `comm.addStdHeaders`.
fn std_headers() -> Vec<(&'static str, String)> {
    let os = if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    };
    let cpu = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    };
    vec![
        ("Client-Request-Id", uuid4()),
        ("Return-Client-Request-Id", "false".to_string()),
        ("X-Client-Sku", "MSAL.Go".to_string()),
        ("X-Client-Os", os.to_string()),
        ("X-Client-Cpu", cpu.to_string()),
        ("X-Client-Ver", "1.8.0".to_string()),
    ]
}

/// `comm.Client.do`'s status check: 200 and 201 pass, anything else is a `CallErr`.
fn check_status(url: &str, resp: Resp) -> MResult<Resp> {
    if resp.status_code == 200 || resp.status_code == 201 {
        return Ok(resp);
    }
    let Ok(body) = std::str::from_utf8(&resp.body) else {
        return decline("a response body that is not UTF-8");
    };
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
    let resp = match p.send(&req) {
        Ok(r) => r,
        Err(Error::Go(t)) => return fail(format!("server response error:\n {t}")),
        Err(Error::Unsupported(t)) => return decline(t),
    };
    check_status(&url, resp)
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
    call(
        p,
        Req {
            method: "POST",
            url: endpoint.to_string(),
            headers: std_headers(),
            body: Some((
                encode_values(qv).into_bytes(),
                "application/x-www-form-urlencoded; charset=utf-8",
            )),
        },
    )
}

/// The JSON object of a 200 response, declining what MSAL's decoder would judge with texts
/// this crate does not reproduce.
pub(crate) fn json_object(resp: &Resp) -> MResult<serde_json::Map<String, Value>> {
    json_decode(resp, false)
}

/// MSAL's `internal/json.Unmarshal` (types with `AdditionalFields`: token, OpenID
/// configuration, instance discovery and user realm responses): an empty body decodes to the
/// zero value without an error.
pub(crate) fn json_object_custom(resp: &Resp) -> MResult<serde_json::Map<String, Value>> {
    json_decode(resp, true)
}

fn json_decode(resp: &Resp, empty_ok: bool) -> MResult<serde_json::Map<String, Value>> {
    if empty_ok && resp.body.is_empty() {
        return Ok(serde_json::Map::new());
    }
    match serde_json::from_slice::<Value>(&resp.body) {
        Ok(Value::Object(m)) => Ok(m),
        _ => decline("a 200 response that is not a JSON object (MSAL's json decode error text)"),
    }
}

/// A string field (`""` when absent or null); other types decline.
pub(crate) fn str_field(m: &serde_json::Map<String, Value>, k: &str) -> MResult<String> {
    match m.get(k) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => decline(format!("JSON field {k} of an unexpected type")),
    }
}

/// `authority.Info`.
#[derive(Debug, Clone)]
pub(crate) struct Authority {
    pub(crate) host: String,
    pub(crate) canonical: String,
    pub(crate) tenant: String,
    pub(crate) validate: bool,
    pub(crate) discovery_disabled: bool,
}

/// `NewInfoFromAuthorityURI`.
pub(crate) fn new_authority(uri: &str, validate: bool, disabled: bool) -> MResult<Authority> {
    let mut canonical = uri.to_string();
    if !canonical.ends_with('/') {
        canonical.push('/');
    }
    let u = match gohttp::url::parse(&crate::gostr::to_lower(&canonical)) {
        Ok(u) => u,
        Err(gohttp::Error::Go(e)) => return fail(format!("couldn't parse authority url: {e}")),
        Err(gohttp::Error::Unsupported(e)) => return decline(e),
    };
    if u.scheme != "https" {
        return fail("authority url scheme must be https");
    }
    if !u.raw_path.is_empty() || u.path.contains(['%', ' ']) {
        return decline("an authority path with escapes (url.EscapedPath)");
    }
    let parts: Vec<&str> = u.path.split('/').collect();
    if parts.len() < 3 {
        return fail(
            r#"authority must be an URL such as "https://login.microsoftonline.com/<your tenant>""#,
        );
    }
    let tenant = parts[1].to_string();
    if tenant == "adfs" || tenant == "dstsv2" {
        return decline("ADFS / dSTS authorities");
    }
    Ok(Authority {
        host: u.host.clone(),
        canonical,
        tenant,
        validate,
        discovery_disabled: disabled,
    })
}

/// `AuthParams.WithTenant`: azidentity passes its tenant with every request
/// (`WithTenantID`), so an authority whose first path segment is not that tenant (an
/// `AZURE_AUTHORITY_HOST` with a path, a tenant ID with upper-case letters) is rebuilt as
/// `https://<host>/<tenant>` (host as lower-cased by `NewInfoFromAuthorityURI`).
pub(crate) fn with_tenant(a: Authority, id: &str) -> MResult<Authority> {
    if id.is_empty() || id == a.tenant {
        return Ok(a);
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
    if id == "."
        || id == ".."
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return decline("a tenant ID url.ResolveReference would rewrite or escape");
    }
    // (&url.URL{Scheme: "https", Host: host, Path: "/"}).ResolveReference(&url.URL{Path: ID})
    new_authority(
        &format!("https://{}/{id}", a.host),
        a.validate,
        a.discovery_disabled,
    )
}

/// `InstanceDiscoveryResponse`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Discovery {
    pub(crate) tenant_discovery_endpoint: String,
    pub(crate) aliases: Vec<String>,
}

fn parse_discovery(resp: &Resp) -> MResult<Discovery> {
    if resp.body.is_empty() {
        // MSAL decodes it to an empty response and goes on with an empty endpoint.
        return decline("an empty instance discovery body");
    }
    let m = match serde_json::from_slice::<Value>(&resp.body) {
        Ok(Value::Object(m)) => m,
        _ if String::from_utf8_lossy(&resp.body).contains("invalid_instance") => {
            return decline("an invalid instance discovery body mentioning invalid_instance");
        }
        _ => {
            return Err(Fail::Go(MsalErr {
                text: "json decode error".into(),
                resp: None,
                invalid_json: true,
            }));
        }
    };
    let mut d = Discovery {
        tenant_discovery_endpoint: str_field(&m, "tenant_discovery_endpoint")?,
        aliases: Vec::new(),
    };
    match m.get("metadata") {
        None | Some(Value::Null) => {}
        Some(Value::Array(a)) => {
            for e in a {
                let Value::Object(e) = e else {
                    return decline("instance discovery metadata of an unexpected type");
                };
                str_field(e, "preferred_network")?;
                str_field(e, "preferred_cache")?;
                match e.get("aliases") {
                    None | Some(Value::Null) => {}
                    Some(Value::Array(al)) => {
                        for x in al {
                            match x {
                                Value::String(s) => d.aliases.push(s.clone()),
                                _ => return decline("an alias of an unexpected type"),
                            }
                        }
                    }
                    Some(_) => return decline("aliases of an unexpected type"),
                }
            }
        }
        Some(_) => return decline("instance discovery metadata of an unexpected type"),
    }
    Ok(d)
}

/// `Client.AADInstanceDiscovery` (no region).
fn aad_instance_discovery(p: &Pipeline, a: &Authority) -> MResult<Discovery> {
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
        Err(u) => Err(u),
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
    pub(crate) token: String,
}

impl State {
    /// `storage.Manager.Read`'s `getMetadataEntry` (only its requests and errors matter).
    pub(crate) fn cache_read(&self, p: &Pipeline, a: &Authority) -> MResult<()> {
        if a.discovery_disabled || self.aad_cache.borrow().contains(&a.host) {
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
            Err(u) => Err(u),
        }
    }

    /// `authorityEndpoint.ResolveEndpoints`, wrapped as `resolveEndpoint` does.
    pub(crate) fn resolve(&self, p: &Pipeline, a: &Authority) -> MResult<Endpoints> {
        self.resolve_inner(p, a).map_err(|f| match f {
            Fail::Go(e) => Fail::Go(e.wrap("unable to resolve an endpoint: ")),
            u => u,
        })
    }

    fn resolve_inner(&self, p: &Pipeline, a: &Authority) -> MResult<Endpoints> {
        if let Some(e) = self.endpoints.borrow().get(&a.canonical) {
            return Ok(e.clone());
        }
        let mut aliases: BTreeSet<String> = BTreeSet::new();
        let endpoint = if a.validate && !trusted_host(&a.host) {
            let d = aad_instance_discovery(p, a)?;
            aliases.extend(d.aliases);
            d.tenant_discovery_endpoint
        } else {
            format!("{}v2.0/.well-known/openid-configuration", a.canonical)
        };
        let resp = json_get(p, &endpoint, &BTreeMap::new())?;
        let m = json_object_custom(&resp)?;
        let auth = str_field(&m, "authorization_endpoint")?;
        let token = str_field(&m, "token_endpoint")?;
        let issuer = str_field(&m, "issuer")?;
        for k in [
            "error",
            "suberror",
            "error_description",
            "correlation_id",
            "claims",
        ] {
            str_field(&m, k)?;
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
        let token = token.replace("{tenant}", &a.tenant);
        let issuer = issuer.replace("{tenant}", &a.tenant);
        let e = Endpoints { token };
        self.endpoints
            .borrow_mut()
            .insert(a.canonical.clone(), e.clone());
        // ValidateIssuerMatchesAuthority
        let iu = gohttp::url::parse(&issuer)
            .map_err(|_| Fail::Unsupported("an issuer URL Go's url.Parse may reject".into()))?;
        let au = gohttp::url::parse(&a.canonical)
            .map_err(|_| Fail::Unsupported("an authority URL".into()))?;
        let ok = (iu.scheme == au.scheme && iu.host == au.host)
            || aliases.contains(&iu.host)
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

/// `TokenResponse` of a 200 reply: the access token after `Validate`, `ComputeScope` and
/// `NewAuthResult`'s declined scopes check.
pub(crate) fn token_from_response(resp: &Resp, scopes: &[String]) -> MResult<String> {
    token_fields(resp, scopes, true)
}

/// The access token of a managed identity reply (`getTokenForRequest`: no `Validate`, no
/// scope computation).
pub(crate) fn mi_token(resp: &Resp) -> MResult<String> {
    token_fields(resp, &[], false)
}

fn token_fields(resp: &Resp, scopes: &[String], validate: bool) -> MResult<String> {
    if validate && resp.body.is_empty() {
        // MSAL's decoder leaves the zero TokenResponse (UnmarshalJSON, with its expiry check,
        // never runs); Validate then finds no error and no access token.
        return fail("response is missing access_token");
    }
    // Managed identity replies go through encoding/json.
    let m = json_object(resp)?;
    let access_token = str_field(&m, "access_token")?;
    for k in [
        "refresh_token",
        "token_type",
        "foci",
        "error",
        "suberror",
        "error_description",
        "correlation_id",
        "claims",
    ] {
        str_field(&m, k)?;
    }
    for k in ["id_token", "client_info"] {
        if !str_field(&m, k)?.is_empty() {
            return decline(format!("a token response with {k}"));
        }
    }
    for k in ["expires_in", "ext_expires_in", "refresh_in"] {
        match m.get(k) {
            None | Some(Value::Null) => {}
            Some(Value::Number(n)) if n.is_i64() => {}
            Some(Value::String(s)) if s.parse::<i64>().is_ok() => {}
            Some(_) => return decline(format!("{k} that MSAL may not parse")),
        }
    }
    // TokenResponse.UnmarshalJSON: an expiry is required.
    let has_expiry = match m.get("expires_on") {
        Some(Value::String(s)) if s.parse::<i64>().is_ok() => true,
        Some(Value::String(s)) if !s.is_empty() => {
            return decline("expires_on in a date format");
        }
        Some(Value::Number(_)) => true,
        None | Some(Value::Null) | Some(Value::String(_)) => false,
        Some(_) => return decline("expires_on of an unexpected type"),
    } || !matches!(m.get("expires_in"), None | Some(Value::Null));
    if !has_expiry {
        let body = String::from_utf8(resp.body.clone())
            .map_err(|_| Fail::Unsupported("a non-UTF-8 token response".into()))?;
        let text = if validate {
            format!(
                "json decode error: expires_in and expires_on are both missing or invalid\nraw message was: {body}"
            )
        } else {
            "error parsing the json error: expires_in and expires_on are both missing or invalid"
                .to_string()
        };
        return Err(Fail::Go(MsalErr {
            text,
            resp: None,
            invalid_json: true,
        }));
    }
    if !validate {
        return Ok(access_token);
    }
    let error = str_field(&m, "error")?;
    if !error.is_empty() {
        return fail(format!("{error}: {}", str_field(&m, "error_description")?));
    }
    if access_token.is_empty() {
        return fail("response is missing access_token");
    }
    let granted = str_field(&m, "scope")?;
    if !granted.is_empty() {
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
    Ok(access_token)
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

/// `Client.UserRealm`.
pub(crate) fn user_realm(p: &Pipeline, a: &Authority, username: &str) -> MResult<String> {
    let endpoint = format!(
        "https://{}/common/UserRealm/{}",
        a.host,
        path_escape(username)
    );
    let mut qv = BTreeMap::new();
    qv.insert("api-version".to_string(), "1.0".to_string());
    let resp = json_get(p, &endpoint, &qv).map_err(|f| match f {
        Fail::Go(e) => Fail::Go(e.wrap("problem getting user realm from authority: ")),
        u => u,
    })?;
    let m = json_object_custom(&resp)?;
    let account_type = str_field(&m, "account_type")?;
    for k in [
        "domain_name",
        "cloud_instance_name",
        "cloud_audience_urn",
        "federation_protocol",
        "federation_metadata_url",
    ] {
        str_field(&m, k)?;
    }
    // UserRealm.validate
    let required = |k: &str| -> MResult<()> {
        if str_field(&m, k)?.is_empty() {
            return decline(format!("a user realm without {k}"));
        }
        Ok(())
    };
    required("domain_name")?;
    required("cloud_instance_name")?;
    required("cloud_audience_urn")?;
    if account_type.is_empty() {
        return decline("a user realm without account_type");
    }
    Ok(account_type)
}

pub(crate) fn to_error(f: Fail) -> Error {
    match f {
        Fail::Go(e) => Error::Go(e.text),
        Fail::Unsupported(t) => Error::Unsupported(t),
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

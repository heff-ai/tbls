//! MSAL v1.8.0 `managedidentity` (IMDS, App Service, Service Fabric, Azure Arc, Azure ML and
//! Cloud Shell sources) as azidentity's `managedIdentityClient` drives it (azcore pipeline
//! with the IMDS retry options, MSAL's own retries disabled), with azidentity's error
//! mapping and the `DefaultAzureCredential` IMDS probe (1 s context: a transport error then
//! says `managed identity timed out` when the deadline passed, else the error's text).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::msal::{Fail, MResult, MsalErr, fail, mi_token, uuid4};
use crate::pipeline::{DEFAULT_RETRY, IMDS_RETRY, NO_RETRY, Pipeline, Req};
use crate::{Getenv, getenv};

/// A user-assigned identity (`ManagedIDKind`), or `None` for the system-assigned one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedId {
    ClientId(String),
    ObjectId(String),
    ResourceId(String),
}

/// `managedidentity.Source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Imds,
    AppService,
    ServiceFabric,
    AzureArc,
    AzureMl,
    CloudShell,
}

impl Source {
    fn name(self) -> &'static str {
        match self {
            Source::Imds => "IMDS",
            Source::AppService => "AppService",
            Source::ServiceFabric => "ServiceFabric",
            Source::AzureArc => "AzureArc",
            Source::AzureMl => "AzureML",
            Source::CloudShell => "CloudShell",
        }
    }
}

pub(crate) struct MiClient {
    source: Source,
    id: Option<ManagedId>,
    pipeline: Pipeline,
    /// `probeIMDS` (DefaultAzureCredential).
    probe: bool,
    pub(crate) chained: bool,
    /// The environment as `GetSource` read it.
    identity_endpoint: String,
    identity_header: String,
    msi_endpoint: String,
    msi_secret: String,
    default_identity_client_id: String,
    program_data: String,
}

/// `getAzureArcHimdsFilePath` / `getAzureArcPlatformPath` for the running OS.
fn arc_paths(program_data: &str) -> (String, String) {
    if cfg!(windows) {
        let j = |x: &str| gosys::filepath::join(&[program_data, "AzureConnectedMachineAgent", x]);
        (j("himds.exe"), j("Tokens"))
    } else if cfg!(target_os = "linux") {
        (
            "/opt/azcmagent/bin/himds".to_string(),
            "/var/opt/azcmagent/tokens".to_string(),
        )
    } else {
        (String::new(), String::new())
    }
}

/// `GetSource` + `newManagedIdentityClient` + `managedidentity.New`.
pub(crate) fn new_client(id: Option<ManagedId>, dac: bool, env: Getenv<'_>) -> MResult<MiClient> {
    let identity_endpoint = getenv(env, "IDENTITY_ENDPOINT");
    let identity_header = getenv(env, "IDENTITY_HEADER");
    let msi_endpoint = getenv(env, "MSI_ENDPOINT");
    let msi_secret = getenv(env, "MSI_SECRET");
    let program_data = getenv(env, "ProgramData");
    let source = if !identity_endpoint.is_empty() && !identity_header.is_empty() {
        if !getenv(env, "IDENTITY_SERVER_THUMBPRINT").is_empty() {
            Source::ServiceFabric
        } else {
            Source::AppService
        }
    } else if !msi_endpoint.is_empty() {
        if msi_secret.is_empty() {
            Source::CloudShell
        } else {
            Source::AzureMl
        }
    } else if (!identity_endpoint.is_empty() && !getenv(env, "IMDS_ENDPOINT").is_empty()) || {
        let (himds, _) = arc_paths(&program_data);
        !himds.is_empty() && std::fs::metadata(&himds).is_ok()
    } {
        Source::AzureArc
    } else {
        Source::Imds
    };
    let user_assigned = id.is_some();
    match source {
        Source::AzureArc if user_assigned => {
            return fail("Azure Arc doesn't support user-assigned managed identities");
        }
        Source::AzureMl
            if matches!(
                id,
                Some(ManagedId::ObjectId(_)) | Some(ManagedId::ResourceId(_))
            ) =>
        {
            return fail(
                "Azure ML supports specifying a user-assigned managed identity by client ID only",
            );
        }
        Source::CloudShell if user_assigned => {
            return fail("Cloud Shell doesn't support user-assigned managed identities");
        }
        Source::ServiceFabric if user_assigned => {
            return fail(
                "Service Fabric API doesn't support specifying a user-assigned identity. The identity is determined by cluster resource configuration. See https://aka.ms/servicefabricmi",
            );
        }
        _ => {}
    }
    if let Some(i) = &id {
        let (empty, name) = match i {
            ManagedId::ClientId(s) => (s.is_empty(), "managedidentity.UserAssignedClientID"),
            ManagedId::ObjectId(s) => (s.is_empty(), "managedidentity.UserAssignedObjectID"),
            ManagedId::ResourceId(s) => (s.is_empty(), "managedidentity.UserAssignedResourceID"),
        };
        if empty {
            return fail(format!("empty {name}"));
        }
    }
    let retry = if source == Source::Imds {
        IMDS_RETRY
    } else {
        DEFAULT_RETRY
    };
    if crate::azlog::enabled() {
        let mut msg = format!(
            "ManagedIdentityCredential will use {} managed identity",
            source.name()
        );
        if let Some(i) = &id {
            let (kind, v) = match i {
                ManagedId::ClientId(s) => ("client", s),
                ManagedId::ObjectId(s) => ("object", s),
                ManagedId::ResourceId(s) => ("resource", s),
            };
            msg.push_str(&format!(" with {kind} ID {}", crate::gostr::quote(v)));
        }
        crate::azlog::write(crate::azlog::AUTHENTICATION, &msg);
    }
    Ok(MiClient {
        source,
        id,
        pipeline: Pipeline::new(retry),
        probe: dac && source == Source::Imds,
        chained: false,
        identity_endpoint,
        identity_header,
        msi_endpoint,
        msi_secret,
        default_identity_client_id: getenv(env, "DEFAULT_IDENTITY_CLIENT_ID"),
        program_data,
    })
}

const IMDS: &str = "http://169.254.169.254/metadata/identity/oauth2/token";
const ARC_ENDPOINT: &str = "http://127.0.0.1:40342/metadata/identity/oauth2/token";

/// `ManagedIdentityCredential.GetToken` / `managedIdentityClient.GetToken`; the error says
/// whether it is `credentialUnavailable`.
pub(crate) enum MiErr {
    Unavailable(String),
    /// An `AuthenticationFailedError` (credential name, message, response).
    AuthFailed(String, Option<Box<crate::pipeline::Resp>>),
    Fail(Fail),
}

/// `http.NewRequestWithContext(ctx, method, endpoint, nil)` then `req.URL.Query()`, the
/// parameters set, `RawQuery = q.Encode()`: the request URL, or Go's parse error.
fn with_query(endpoint: &str, set: &[(&str, &str)]) -> std::result::Result<String, String> {
    let mut u = gohttp::url::parse(endpoint).map_err(|e| crate::Error::from(e).to_string())?;
    let (mut q, _) = gohttp::url::parse_query(&u.raw_query).unwrap_or_default();
    for (k, v) in set {
        gohttp::url::values_set(&mut q, k, v);
    }
    u.raw_query = gohttp::url::values_encode(&q);
    Ok(u.string())
}

const NAME: &str = "ManagedIdentityCredential";

/// The IMDS probe: `Pipeline().Do` of a GET without retries under a 1 s context.
fn probe(started: Instant) -> std::result::Result<(), MiErr> {
    let deadline = started + Duration::from_secs(1);
    let p = Pipeline::new(NO_RETRY);
    match p.send_until(
        &Req {
            method: "GET",
            url: IMDS.to_string(),
            headers: Vec::new(),
            body: None,
        },
        Some(deadline),
    ) {
        Ok(_) => Ok(()),
        Err(e) => {
            let msg = e.to_string();
            let msg = if Instant::now() >= deadline || msg.ends_with("context deadline exceeded") {
                "managed identity timed out. See https://aka.ms/azsdk/go/identity/troubleshoot#dac for more information".to_string()
            } else {
                msg
            };
            Err(MiErr::Unavailable(format!("{NAME}: {msg}")))
        }
    }
}

pub(crate) fn get_token(c: &mut MiClient, scope: &str) -> std::result::Result<String, MiErr> {
    let resource = scope.strip_suffix("/.default").unwrap_or(scope).to_string();
    if c.probe {
        probe(Instant::now())?;
        c.probe = false;
    }
    let token = acquire(c, &resource);
    let err = match token {
        Ok(t) => {
            crate::azlog::write(
                crate::azlog::AUTHENTICATION,
                &format!(
                    "{NAME}.GetToken() acquired a token for scope {}",
                    crate::gostr::quote(&resource)
                ),
            );
            return Ok(t);
        }
        Err(e) => e,
    };
    let Fail::Go(e) = err;
    if c.source == Source::Imds {
        if c.chained && e.invalid_json {
            return Err(MiErr::Unavailable(format!("{NAME}: {}", e.text)));
        }
        if let Some(resp) = &e.resp {
            match resp.status_code {
                400 => {
                    if c.id.is_some() {
                        return Err(MiErr::AuthFailed(
                            "the requested identity isn't assigned to this resource".into(),
                            e.resp.clone(),
                        ));
                    }
                    let mut msg = "failed to authenticate a system assigned identity".to_string();
                    if !resp.body.is_empty() {
                        msg.push_str(&format!(
                            ". The endpoint responded with {}",
                            String::from_utf8_lossy(&resp.body)
                        ));
                    }
                    return Err(MiErr::Unavailable(format!("{NAME}: {msg}")));
                }
                403 if String::from_utf8_lossy(&resp.body).contains("unreachable") => {
                    // fmt.Sprintf("unexpected response %q", string(body))
                    let q = gojson::quote::quote_bytes_str(&resp.body);
                    return Err(MiErr::Unavailable(format!(
                        "{NAME}: unexpected response {q}"
                    )));
                }
                _ => {}
            }
        }
    }
    Err(MiErr::Fail(Fail::Go(e)))
}

/// `Client.AcquireToken` (an empty in-memory cache: always the request).
fn acquire(c: &MiClient, resource: &str) -> MResult<String> {
    let go = |t: String| Fail::Go(MsalErr::plain(t));
    let req = match c.source {
        Source::Imds => {
            let mut q = BTreeMap::new();
            q.insert("api-version".to_string(), "2018-02-01".to_string());
            q.insert("resource".to_string(), resource.to_string());
            match &c.id {
                Some(ManagedId::ClientId(s)) => q.insert("client_id".into(), s.clone()),
                Some(ManagedId::ResourceId(s)) => q.insert("msi_res_id".into(), s.clone()),
                Some(ManagedId::ObjectId(s)) => q.insert("object_id".into(), s.clone()),
                None => None,
            };
            Req {
                method: "GET",
                url: format!("{IMDS}?{}", crate::msal::encode_values(&q)),
                headers: vec![
                    ("Metadata", "true".to_string()),
                    ("X-Client-Sku", "MSAL.Go".to_string()),
                    ("X-Client-Ver", "1.8.0".to_string()),
                    ("X-Ms-Client-Request-Id", uuid4()),
                ],
                body: None,
            }
        }
        Source::AppService => {
            let mut set = vec![("api-version", "2019-08-01"), ("resource", resource)];
            match &c.id {
                Some(ManagedId::ClientId(s)) => set.push(("client_id", s)),
                Some(ManagedId::ResourceId(s)) => set.push(("mi_res_id", s)),
                Some(ManagedId::ObjectId(s)) => set.push(("object_id", s)),
                None => {}
            }
            Req {
                method: "GET",
                url: with_query(&c.identity_endpoint, &set).map_err(go)?,
                headers: vec![("X-Identity-Header", c.identity_header.clone())],
                body: None,
            }
        }
        Source::ServiceFabric => Req {
            method: "GET",
            url: with_query(
                &c.identity_endpoint,
                &[
                    ("api-version", "2019-07-01-preview"),
                    ("resource", resource),
                ],
            )
            .map_err(go)?,
            headers: vec![
                ("Accept", "application/json".to_string()),
                ("Secret", c.identity_header.clone()),
            ],
            body: None,
        },
        Source::AzureMl => {
            let client_id = match &c.id {
                Some(ManagedId::ClientId(s)) => s.clone(),
                _ => c.default_identity_client_id.clone(),
            };
            Req {
                method: "GET",
                url: with_query(
                    &c.msi_endpoint,
                    &[
                        ("api-version", "2017-09-01"),
                        ("resource", resource),
                        ("clientid", &client_id),
                    ],
                )
                .map_err(go)?,
                headers: vec![("Secret", c.msi_secret.clone())],
                body: None,
            }
        }
        Source::CloudShell => {
            let u = gohttp::url::parse(&c.msi_endpoint).map_err(|e| {
                go(format!(
                    "couldn't parse {}: {}",
                    crate::gostr::quote(&c.msi_endpoint),
                    crate::Error::from(e)
                ))
            })?;
            let mut form = BTreeMap::new();
            form.insert("resource".to_string(), resource.to_string());
            Req {
                method: "POST",
                url: u.string(),
                headers: vec![("Metadata", "true".to_string())],
                body: Some((
                    crate::msal::encode_values(&form).into_bytes(),
                    "application/x-www-form-urlencoded",
                )),
            }
        }
        Source::AzureArc => return arc(c, resource),
    };
    token_for_request(c, &req)
}

/// `getTokenForRequest` (retries disabled): the response, its status check (a `CallErr`) and
/// the JSON decoding (`InvalidJsonErr`).
fn token_for_request(c: &MiClient, req: &Req<'_>) -> MResult<String> {
    let url = req.url.clone();
    let resp = match c.pipeline.send(req) {
        Ok(r) => r,
        Err(e) => return Err(Fail::Go(MsalErr::plain(e.to_string()))),
    };
    if resp.status_code != 200 && resp.status_code != 202 {
        let body = String::from_utf8_lossy(&resp.body).into_owned();
        let sd = body.trim_matches(|c: char| c.is_whitespace());
        let text = if sd.is_empty() {
            format!(
                "http call({url})({}) error: reply status code was {}",
                req.method, resp.status_code
            )
        } else {
            format!(
                "http call({url})({}) error: reply status code was {}:\n{sd}",
                req.method, resp.status_code
            )
        };
        return Err(Fail::Go(MsalErr {
            text,
            resp: Some(Box::new(resp)),
            invalid_json: false,
        }));
    }
    mi_token(&resp)
}

/// `acquireTokenForAzureArc`: a request that must be answered 401 with the challenge file,
/// whose content is sent as `Basic` authorization in the second request.
fn arc(c: &MiClient, resource: &str) -> MResult<String> {
    let go = |t: String| Fail::Go(MsalErr::plain(t));
    let endpoint = if c.identity_endpoint.is_empty() {
        ARC_ENDPOINT
    } else {
        c.identity_endpoint.as_str()
    };
    let url = with_query(
        endpoint,
        &[("api-version", "2020-06-01"), ("resource", resource)],
    )
    .map_err(|e| {
        go(format!(
            "couldn't parse {}: {e}",
            crate::gostr::quote(endpoint)
        ))
    })?;
    let first = c
        .pipeline
        .send(&Req {
            method: "GET",
            url: url.clone(),
            headers: vec![("Metadata", "true".to_string())],
            body: None,
        })
        .map_err(|e| go(e.to_string()))?;
    if first.status_code != 401 {
        return Err(go(format!(
            "expected a 401 response, received {}",
            first.status_code
        )));
    }
    let www = first.header.get("Www-Authenticate").to_string();
    if www.is_empty() {
        return Err(go("response has no www-authenticate header".into()));
    }
    let (_, expected) = arc_paths(&c.program_data);
    if expected.is_empty() {
        return Err(go(
            "platform not supported, expected linux or windows".into()
        ));
    }
    let parts: Vec<&str> = www.split("Basic realm=").collect();
    let Some(path) = parts.get(1).copied() else {
        return Err(go(format!(
            "basic realm= not found in the string, instead found: {www}"
        )));
    };
    let base = gosys::filepath::base(path);
    if !base.ends_with(".key") {
        return Err(go(format!(
            "invalid file extension, expected .key, got {}",
            gosys::filepath::ext(&base)
        )));
    }
    let dir = gosys::filepath::dir(path);
    if dir != expected {
        return Err(go(format!(
            "invalid file path, expected {expected}, got {dir}"
        )));
    }
    let md = std::fs::metadata(path).map_err(|e| {
        go(format!(
            "failed to get metadata for {path} due to error: {}",
            gosys::oserror::path_error_any("stat", path, &e).unwrap_or_else(|t| t)
        ))
    })?;
    if md.len() > 4096 {
        return Err(go(format!(
            "invalid secret file size, expected 4096, file size was {}",
            md.len()
        )));
    }
    let secret = std::fs::read(path).map_err(|e| {
        go(format!(
            "failed to read {} due to error: {}",
            crate::gostr::quote(path),
            gosys::oserror::path_error_any("open", path, &e).unwrap_or_else(|t| t)
        ))
    })?;
    let req = Req {
        method: "GET",
        url,
        headers: vec![
            ("Metadata", "true".to_string()),
            (
                "Authorization",
                format!("Basic {}", String::from_utf8_lossy(&secret)),
            ),
        ],
        body: None,
    };
    token_for_request(c, &req)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_merges_like_go() {
        assert_eq!(
            with_query("http://h/x?b=1&a=2", &[("resource", "r"), ("a", "z")]).as_deref(),
            Ok("http://h/x?a=z&b=1&resource=r")
        );
    }

    #[test]
    fn sources_and_their_checks() {
        let env = |k: &str| match k {
            "MSI_ENDPOINT" => Some("http://localhost:50342/oauth2/token".to_string()),
            _ => None,
        };
        let c = new_client(None, false, &env).unwrap_or_else(|_| panic!("client"));
        assert_eq!(c.source, Source::CloudShell);
        match new_client(Some(ManagedId::ClientId("x".into())), false, &env) {
            Err(Fail::Go(e)) => {
                assert_eq!(
                    e.text,
                    "Cloud Shell doesn't support user-assigned managed identities"
                )
            }
            Ok(_) => panic!("accepted"),
        }
        let env = |k: &str| match k {
            "MSI_ENDPOINT" => Some("http://ml".to_string()),
            "MSI_SECRET" => Some("s".to_string()),
            _ => None,
        };
        assert_eq!(
            new_client(None, false, &env).map(|c| c.source).ok(),
            Some(Source::AzureMl)
        );
        let env = |k: &str| match k {
            "IDENTITY_ENDPOINT" => Some("https://sf".to_string()),
            "IDENTITY_HEADER" => Some("h".to_string()),
            "IDENTITY_SERVER_THUMBPRINT" => Some("t".to_string()),
            _ => None,
        };
        assert_eq!(
            new_client(None, false, &env).map(|c| c.source).ok(),
            Some(Source::ServiceFabric)
        );
        let env = |k: &str| match k {
            "IDENTITY_ENDPOINT" => Some("http://arc".to_string()),
            "IMDS_ENDPOINT" => Some("http://imds".to_string()),
            _ => None,
        };
        assert_eq!(
            new_client(None, false, &env).map(|c| c.source).ok(),
            Some(Source::AzureArc)
        );
    }

    #[test]
    fn probe_refused_is_the_transport_text() {
        // Nothing listens on 169.254.169.254 here: refused, unreachable or timed out, the
        // result is credentialUnavailable with ManagedIdentityCredential's prefix.
        match probe(Instant::now()) {
            Err(MiErr::Unavailable(m)) => assert!(m.starts_with("ManagedIdentityCredential: ")),
            Err(_) => panic!("not unavailable"),
            Ok(()) => {}
        }
    }
}

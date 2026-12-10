//! MSAL v1.8.0 `managedidentity` (IMDS and App Service sources) as azidentity's
//! `managedIdentityClient` drives it (azcore pipeline with the IMDS retry options, MSAL's
//! own retries disabled), with azidentity's error mapping.

use std::collections::BTreeMap;

use crate::msal::{Fail, MResult, MsalErr, decline, encode_values, fail, mi_token, uuid4};
use crate::pipeline::{DEFAULT_RETRY, IMDS_RETRY, NO_RETRY, Pipeline, Req};
use crate::{Getenv, getenv};

/// A user-assigned identity (`ManagedIDKind`), or `None` for the system-assigned one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedId {
    ClientId(String),
    ObjectId(String),
    ResourceId(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Imds,
    AppService,
}

pub(crate) struct MiClient {
    source: Source,
    id: Option<ManagedId>,
    pipeline: Pipeline,
    /// `probeIMDS` (DefaultAzureCredential).
    probe: bool,
    pub(crate) chained: bool,
    endpoint: String,
    header: String,
}

/// `GetSource` + `newManagedIdentityClient` + `managedidentity.New`.
pub(crate) fn new_client(id: Option<ManagedId>, dac: bool, env: Getenv<'_>) -> MResult<MiClient> {
    let identity_endpoint = getenv(env, "IDENTITY_ENDPOINT");
    let identity_header = getenv(env, "IDENTITY_HEADER");
    let source = if !identity_endpoint.is_empty() && !identity_header.is_empty() {
        if !getenv(env, "IDENTITY_SERVER_THUMBPRINT").is_empty() {
            return decline("Service Fabric managed identity");
        }
        Source::AppService
    } else if !getenv(env, "MSI_ENDPOINT").is_empty() {
        return decline("Azure ML / Cloud Shell managed identity");
    } else if (!identity_endpoint.is_empty() && !getenv(env, "IMDS_ENDPOINT").is_empty())
        || std::path::Path::new("/opt/azcmagent/bin/himds").exists()
    {
        return decline("Azure Arc managed identity");
    } else {
        Source::Imds
    };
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
    Ok(MiClient {
        source,
        id,
        pipeline: Pipeline::new(retry),
        probe: dac && source == Source::Imds,
        chained: false,
        endpoint: identity_endpoint,
        header: identity_header,
    })
}

const IMDS: &str = "http://169.254.169.254/metadata/identity/oauth2/token";

/// `ManagedIdentityCredential.GetToken` / `managedIdentityClient.GetToken`; the error says
/// whether it is `credentialUnavailable`.
pub(crate) enum MiErr {
    Unavailable(String),
    /// An `AuthenticationFailedError` (credential name, message, response).
    AuthFailed(String, Option<Box<crate::pipeline::Resp>>),
    Fail(Fail),
}

pub(crate) fn get_token(c: &mut MiClient, scope: &str) -> std::result::Result<String, MiErr> {
    const NAME: &str = "ManagedIdentityCredential";
    let resource = scope.strip_suffix("/.default").unwrap_or(scope).to_string();
    if c.probe {
        // A 1 s probe without retries: any response will do.
        let probe = Pipeline::new(NO_RETRY);
        let started = std::time::Instant::now();
        match probe.send(&Req {
            method: "GET",
            url: IMDS.to_string(),
            headers: Vec::new(),
            body: None,
        }) {
            Ok(_) if started.elapsed() < std::time::Duration::from_millis(800) => {}
            Ok(_) => {
                return Err(MiErr::Fail(Fail::Unsupported(
                    "an IMDS probe close to its 1 s timeout".into(),
                )));
            }
            Err(crate::Error::Go(_)) => {
                return Err(MiErr::Fail(Fail::Unsupported(
                    "a failed IMDS probe (Go's text depends on its 1 s deadline)".into(),
                )));
            }
            Err(crate::Error::Unsupported(t)) => return Err(MiErr::Fail(Fail::Unsupported(t))),
        }
        c.probe = false;
    }
    let mut q = BTreeMap::new();
    let req = match c.source {
        Source::Imds => {
            q.insert("api-version".to_string(), "2018-02-01".to_string());
            q.insert("resource".to_string(), resource.clone());
            match &c.id {
                Some(ManagedId::ClientId(s)) => q.insert("client_id".into(), s.clone()),
                Some(ManagedId::ResourceId(s)) => q.insert("msi_res_id".into(), s.clone()),
                Some(ManagedId::ObjectId(s)) => q.insert("object_id".into(), s.clone()),
                None => None,
            };
            Req {
                method: "GET",
                url: format!("{IMDS}?{}", encode_values(&q)),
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
            let u = gohttp::url::parse(&c.endpoint).map_err(|_| {
                MiErr::Fail(Fail::Unsupported(
                    "an IDENTITY_ENDPOINT Go may reject".into(),
                ))
            })?;
            if !u.raw_query.is_empty() || u.force_query || !u.fragment.is_empty() {
                return Err(MiErr::Fail(Fail::Unsupported(
                    "an IDENTITY_ENDPOINT with a query or fragment".into(),
                )));
            }
            q.insert("api-version".to_string(), "2019-08-01".to_string());
            q.insert("resource".to_string(), resource.clone());
            match &c.id {
                Some(ManagedId::ClientId(s)) => q.insert("client_id".into(), s.clone()),
                Some(ManagedId::ResourceId(s)) => q.insert("mi_res_id".into(), s.clone()),
                Some(ManagedId::ObjectId(s)) => q.insert("object_id".into(), s.clone()),
                None => None,
            };
            Req {
                method: "GET",
                url: format!("{}?{}", c.endpoint, encode_values(&q)),
                headers: vec![("X-Identity-Header", c.header.clone())],
                body: None,
            }
        }
    };
    let url = req.url.clone();
    let resp = match c.pipeline.send(&req) {
        Ok(r) => r,
        Err(crate::Error::Go(t)) => {
            return Err(MiErr::AuthFailed(t, None));
        }
        Err(crate::Error::Unsupported(t)) => return Err(MiErr::Fail(Fail::Unsupported(t))),
    };
    if resp.status_code != 200 && resp.status_code != 202 {
        if c.source == Source::Imds {
            match resp.status_code {
                400 => {
                    if c.id.is_some() {
                        return Err(MiErr::AuthFailed(
                            "the requested identity isn't assigned to this resource".into(),
                            Some(Box::new(resp)),
                        ));
                    }
                    let mut msg = "failed to authenticate a system assigned identity".to_string();
                    if !resp.body.is_empty() {
                        let Ok(b) = std::str::from_utf8(&resp.body) else {
                            return Err(MiErr::Fail(Fail::Unsupported("a non-UTF-8 body".into())));
                        };
                        msg.push_str(&format!(". The endpoint responded with {b}"));
                    }
                    return Err(MiErr::Unavailable(format!("{NAME}: {msg}")));
                }
                403 if String::from_utf8_lossy(&resp.body).contains("unreachable") => {
                    let Ok(b) = std::str::from_utf8(&resp.body) else {
                        return Err(MiErr::Fail(Fail::Unsupported("a non-UTF-8 body".into())));
                    };
                    let q = crate::cert::json_str(b);
                    if q.contains("\\u") {
                        return Err(MiErr::Fail(Fail::Unsupported(
                            "%q of a body with control characters".into(),
                        )));
                    }
                    return Err(MiErr::Unavailable(format!(
                        "{NAME}: unexpected response {q}"
                    )));
                }
                _ => {}
            }
        }
        let _ = url;
        return Err(MiErr::AuthFailed(String::new(), Some(Box::new(resp))));
    }
    match mi_token(&resp) {
        Ok(t) => Ok(t),
        Err(Fail::Go(MsalErr {
            text,
            invalid_json: true,
            ..
        })) => {
            if c.source == Source::Imds && c.chained {
                return Err(MiErr::Unavailable(format!("{NAME}: {text}")));
            }
            Err(MiErr::AuthFailed(text, None))
        }
        Err(Fail::Go(MsalErr { text, .. })) => Err(MiErr::Fail(Fail::Unsupported(format!(
            "a managed identity token response MSAL rejects: {text}"
        )))),
        Err(u) => Err(MiErr::Fail(u)),
    }
}

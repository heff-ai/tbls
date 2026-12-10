//! Credential providers (`aws.CredentialsCache` and the providers `resolveCredentialChain`
//! builds), instantiated from a [`CredSpec`].

use std::cell::RefCell;
use std::rc::Rc;

use crate::awscfg::{ClientCfg, CredSpec, Credentials};
use crate::client::{Client, OpError, OpResult, Svc};
use crate::goerr::GoError;
use crate::rt::Runtime;

/// A provider.
pub struct Provider {
    kind: Kind,
}

enum Kind {
    Static {
        creds: Credentials,
        sources: Vec<&'static str>,
    },
    Cached {
        inner: Box<Provider>,
        window_secs: i64,
        cached: RefCell<Option<Credentials>>,
    },
    AssumeRole {
        sts: Box<Client>,
        role_arn: String,
        role_session_name: String,
        duration_seconds: i64,
        external_id: Option<String>,
        sources: Vec<&'static str>,
    },
    WebIdentity {
        sts: Box<Client>,
        token_file: String,
        role_arn: String,
        role_session_name: String,
        sources: Vec<&'static str>,
    },
    Sso(Box<crate::sso::SsoProvider>),
    Http(Box<crate::endpointcreds::HttpProvider>),
    Imds(Box<crate::imds::ImdsProvider>),
}

impl Provider {
    /// Instantiate a provider (and the clients it uses) from its specification.
    pub fn from_spec(spec: &CredSpec, now: i64) -> OpResult<Provider> {
        let kind = match spec {
            CredSpec::Static { creds, sources } => Kind::Static {
                creds: creds.clone(),
                sources: sources.clone(),
            },
            CredSpec::Cached {
                inner,
                expiry_window_secs,
            } => Kind::Cached {
                inner: Box::new(Provider::from_spec(inner, now)?),
                window_secs: *expiry_window_secs,
                cached: RefCell::new(None),
            },
            CredSpec::AssumeRole {
                sts,
                role_arn,
                role_session_name,
                duration_seconds,
                external_id,
                sources,
            } => Kind::AssumeRole {
                sts: Box::new(client_for(Svc::Sts, sts, now)?),
                role_arn: role_arn.clone(),
                role_session_name: role_session_name.clone(),
                duration_seconds: duration_seconds.unwrap_or(900),
                external_id: external_id.clone(),
                sources: sources.clone(),
            },
            CredSpec::WebIdentity {
                sts,
                token_file,
                role_arn,
                role_session_name,
                sources,
            } => Kind::WebIdentity {
                sts: Box::new(client_for(Svc::Sts, sts, now)?),
                token_file: token_file.clone(),
                role_arn: role_arn.clone(),
                role_session_name: role_session_name.clone(),
                sources: sources.clone(),
            },
            CredSpec::Sso { .. } => Kind::Sso(Box::new(crate::sso::SsoProvider::new(spec, now)?)),
            CredSpec::Http { .. } => Kind::Http(Box::new(
                crate::endpointcreds::HttpProvider::new(spec)?,
            )),
            CredSpec::Imds { .. } => Kind::Imds(Box::new(crate::imds::ImdsProvider::new(spec)?)),
        };
        Ok(Provider { kind })
    }

    /// `ProviderSources()` (the credential sources in the user agent).
    pub fn sources(&self) -> Vec<&'static str> {
        match &self.kind {
            Kind::Static { sources, .. } => sources.clone(),
            Kind::Cached { inner, .. } => inner.sources(),
            Kind::AssumeRole { sources, .. } => {
                let mut s = sources.clone();
                s.push(crate::awscfg::src::STS_ASSUME_ROLE);
                s
            }
            Kind::WebIdentity { sources, .. } => sources.clone(),
            Kind::Sso(p) => p.sources(),
            Kind::Http(p) => p.sources(),
            Kind::Imds(p) => p.sources(),
        }
    }

    /// `Retrieve(ctx)`.
    pub fn retrieve(&self, rt: &Runtime) -> OpResult<Credentials> {
        match &self.kind {
            Kind::Static { creds, .. } => crate::credchain::static_retrieve(creds)
                .map_err(|t| OpError::Go(GoError::text(t))),
            Kind::Cached {
                inner,
                window_secs,
                cached,
            } => {
                let now = rt.now();
                if let Some(c) = cached.borrow().as_ref()
                    && c.has_keys()
                    && !expired(c, now)
                {
                    return Ok(c.clone());
                }
                let prev = cached.borrow().clone().filter(Credentials::has_keys);
                let res = match inner.retrieve(rt) {
                    Err(e @ OpError::Go(_)) => match &inner.kind {
                        Kind::Imds(p) => p.handle_fail_to_refresh(rt, prev.as_ref(), e),
                        _ => Err(e),
                    },
                    r => r,
                };
                let mut c = match res {
                    Ok(c) => c,
                    Err(OpError::Go(e)) => {
                        return Err(OpError::Go(
                            e.prefix("failed to refresh cached credentials, "),
                        ));
                    }
                    Err(u) => return Err(u),
                };
                if let Some(exp) = c.expires
                    && *window_secs > 0
                {
                    // CryptoRandFloat64 is read even without jitter.
                    let _ = rt.float64();
                    c.expires = Some(exp - window_secs * crate::rt::SECOND);
                }
                *cached.borrow_mut() = Some(c.clone());
                Ok(c)
            }
            Kind::AssumeRole {
                sts,
                role_arn,
                role_session_name,
                duration_seconds,
                external_id,
                ..
            } => crate::sts::assume_role(
                rt,
                sts,
                role_arn,
                role_session_name,
                *duration_seconds,
                external_id.as_deref(),
            ),
            Kind::WebIdentity {
                sts,
                token_file,
                role_arn,
                role_session_name,
                ..
            } => crate::sts::assume_role_with_web_identity(
                rt,
                sts,
                token_file,
                role_arn,
                role_session_name,
            ),
            Kind::Sso(p) => p.retrieve(rt),
            Kind::Http(p) => p.retrieve(rt),
            Kind::Imds(p) => p.retrieve(rt),
        }
    }
}

/// `Credentials.Expired()`.
pub fn expired(c: &Credentials, now: i64) -> bool {
    match c.expires {
        Some(e) => e <= now,
        None => false,
    }
}

/// A client for a configuration snapshot (with its own credentials provider, if any).
pub fn client_for(svc: Svc, cfg: &ClientCfg, now: i64) -> OpResult<Client> {
    let creds = match &cfg.credentials {
        Some(spec) => Some(Rc::new(Provider::from_spec(spec, now)?)),
        None => None,
    };
    Client::new(svc, cfg, creds, now)
}

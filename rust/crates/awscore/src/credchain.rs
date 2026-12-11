//! `resolveCredentialChain` / `resolveCredsFromProfile` / `resolveCredsFromSource` of
//! aws-sdk-go-v2 config v1.33.18 (`resolve_credentials.go`): which provider supplies the
//! credentials, the clients they use (snapshots of `cfg` at that moment) and the credential
//! sources recorded for the user agent.

use schema_rs::{Error, Result};

use crate::awscfg::{ClientCfg, CredSpec, Credentials, SharedConfig, src};

fn go(m: impl Into<String>) -> Error {
    Error::Go(m.into())
}

fn unsupported(m: impl Into<String>) -> Error {
    Error::Go(m.into())
}

/// The `cfg` that `XXX.NewFromConfig(*cfg)` copies during `resolveCredentials`: the base
/// endpoint, app id, clock-skew and account-id settings are resolved later in Go.
fn snapshot(cfg: &ClientCfg, creds: Option<CredSpec>) -> Box<ClientCfg> {
    Box::new(ClientCfg {
        region: cfg.region.clone(),
        base_endpoint: None,
        retry_max_attempts: cfg.retry_max_attempts,
        retry_mode: cfg.retry_mode.clone(),
        defaults_mode: cfg.defaults_mode.clone(),
        app_id: String::new(),
        disable_clock_skew_correction: false,
        account_id_endpoint_mode: String::new(),
        auth_scheme_preference: Vec::new(),
        ca_bundle: cfg.ca_bundle.clone(),
        credentials: creds.map(Box::new),
        runtime_env: cfg.runtime_env.clone(),
        env: cfg.env.clone(),
        shared: cfg.shared.clone(),
        sources_env: cfg.sources_env.clone(),
    })
}

fn cached(inner: CredSpec, window: i64) -> CredSpec {
    match inner {
        c @ CredSpec::Cached { .. } => c,
        inner => CredSpec::Cached {
            inner: Box::new(inner),
            expiry_window_secs: window,
        },
    }
}

/// `resolveCredentialChain`: the provider, already wrapped in the credentials cache.
pub fn resolve_credential_chain(cfg: &ClientCfg) -> Result<CredSpec> {
    let env = &cfg.env;
    let shared = &cfg.shared;
    let mut sources = Vec::new();
    let spec = if env.credentials.has_keys() {
        sources.push(src::ENV_VARS);
        CredSpec::Static {
            creds: env.credentials.clone(),
            sources,
        }
    } else if !env.web_identity_token_file_path.is_empty() {
        sources.push(src::ENV_VARS_STS_WEB_ID);
        assume_web_identity(
            cfg,
            &env.web_identity_token_file_path,
            &env.role_arn,
            &env.role_session_name,
            sources,
        )?
    } else {
        resolve_from_profile(cfg, shared, &mut sources)?
    };
    Ok(cached(spec, 0))
}

fn resolve_from_profile(
    cfg: &ClientCfg,
    shared: &SharedConfig,
    sources: &mut Vec<&'static str>,
) -> Result<CredSpec> {
    let env = &cfg.env;
    let spec = if let Some(source) = &shared.source {
        sources.push(src::PROFILE_SOURCE_PROFILE);
        resolve_from_profile(cfg, source, sources)?
    } else if shared.credentials.has_keys() {
        sources.push(src::PROFILE);
        CredSpec::Static {
            creds: shared.credentials.clone(),
            sources: sources.clone(),
        }
    } else if !shared.credential_source.is_empty() {
        sources.push(src::PROFILE_NAMED_PROVIDER);
        resolve_from_source(cfg, shared, sources)?
    } else if !shared.web_identity_token_file.is_empty() {
        sources.push(src::PROFILE_STS_WEB_ID);
        // Go returns here: a role_arn of this profile is the web identity's role.
        return assume_web_identity(
            cfg,
            &shared.web_identity_token_file,
            &shared.role_arn,
            &shared.role_session_name,
            sources.clone(),
        );
    } else if shared.has_sso_configuration() {
        if shared.is_legacy_sso() {
            sources.push(src::PROFILE_SSO_LEGACY);
            sources.push(src::SSO_LEGACY);
        } else {
            sources.push(src::SSO);
        }
        if shared.sso_session.is_some() {
            sources.push(src::PROFILE_SSO);
        }
        resolve_sso(cfg, shared, sources.clone())?
    } else if !shared.login_session.is_empty() {
        sources.push(src::PROFILE_LOGIN);
        sources.push(src::LOGIN);
        login_provider(cfg, &shared.login_session, sources.clone())?
    } else if !shared.credential_process.is_empty() {
        // processCredentials (ADR-020: the program the user configured, run as the SDK does).
        sources.push(src::PROFILE_PROCESS);
        sources.push(src::PROCESS);
        CredSpec::Process {
            command: shared.credential_process.clone(),
            env: cfg.sources_env.clone(),
            sources: sources.clone(),
        }
    } else if !env.container_credentials_relative_path.is_empty() {
        sources.push(src::HTTP);
        http_provider(
            cfg,
            format!(
                "http://169.254.170.2{}",
                env.container_credentials_relative_path
            ),
            sources.clone(),
        )
    } else if !env.container_credentials_endpoint.is_empty() {
        sources.push(src::HTTP);
        local_http_provider(cfg, &env.container_credentials_endpoint, sources.clone())?
    } else {
        sources.push(src::IMDS);
        imds_provider(cfg, sources.clone())
    };
    if !shared.role_arn.is_empty() {
        return assume_role(cfg, shared, spec, sources.clone());
    }
    Ok(spec)
}

fn resolve_from_source(
    cfg: &ClientCfg,
    shared: &SharedConfig,
    sources: &mut Vec<&'static str>,
) -> Result<CredSpec> {
    let env = &cfg.env;
    match shared.credential_source.as_str() {
        "Ec2InstanceMetadata" => {
            sources.push(src::IMDS);
            Ok(imds_provider(cfg, sources.clone()))
        }
        "Environment" => {
            sources.push(src::HTTP);
            Ok(CredSpec::Static {
                creds: env.credentials.clone(),
                sources: sources.clone(),
            })
        }
        "EcsContainer" => {
            sources.push(src::HTTP);
            if !env.container_credentials_relative_path.is_empty() {
                return Ok(http_provider(
                    cfg,
                    format!(
                        "http://169.254.170.2{}",
                        env.container_credentials_relative_path
                    ),
                    sources.clone(),
                ));
            }
            if !env.container_credentials_endpoint.is_empty() {
                return local_http_provider(
                    cfg,
                    &env.container_credentials_endpoint,
                    sources.clone(),
                );
            }
            Err(go(
                "EcsContainer was specified as the credential_source, but neither 'AWS_CONTAINER_CREDENTIALS_RELATIVE_URI' or AWS_CONTAINER_CREDENTIALS_FULL_URI' was set",
            ))
        }
        _ => Err(go(
            "credential_source values must be EcsContainer, Ec2InstanceMetadata, or Environment",
        )),
    }
}

fn assume_web_identity(
    cfg: &ClientCfg,
    file: &str,
    role_arn: &str,
    session_name: &str,
    sources: Vec<&'static str>,
) -> Result<CredSpec> {
    if file.is_empty() {
        return Err(go("token file path is not set"));
    }
    if role_arn.is_empty() {
        return Err(go("role ARN is not set"));
    }
    Ok(CredSpec::WebIdentity {
        // cfg.Credentials is not set yet when the STS client is created.
        sts: snapshot(cfg, None),
        token_file: file.to_string(),
        role_arn: role_arn.to_string(),
        role_session_name: session_name.to_string(),
        sources,
    })
}

fn assume_role(
    cfg: &ClientCfg,
    shared: &SharedConfig,
    base: CredSpec,
    sources: Vec<&'static str>,
) -> Result<CredSpec> {
    if !shared.mfa_serial.is_empty() {
        return Err(go(
            "assume role with MFA enabled, but AssumeRoleTokenProvider session option not set.",
        ));
    }
    // `AssumeRoleProvider.Retrieve` sends `DurationSeconds` always (15 minutes unless the
    // profile sets more); `None` in the spec means "omit it" (snowflake WIF's direct
    // `sts.AssumeRole` call).
    let duration_seconds = Some(
        shared
            .role_duration_seconds
            .filter(|d| d / 60 > 15)
            .unwrap_or(900),
    );
    Ok(CredSpec::AssumeRole {
        sts: snapshot(cfg, Some(base)),
        role_arn: shared.role_arn.clone(),
        role_session_name: shared.role_session_name.clone(),
        duration_seconds,
        external_id: (!shared.external_id.is_empty()).then(|| shared.external_id.clone()),
        sources,
    })
}

/// `ssocreds.StandardCachedTokenFilepath(key)`.
pub fn sso_cache_path(cfg: &ClientCfg, key: &str) -> Result<String> {
    use sha1::Digest as _;
    let home = crate::awscfg::user_home_dir(&cfg.sources_env)
        .map_err(|_| go("unable to get USER's home directory for cached token"))?;
    let h: String = sha1::Sha1::digest(key.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(gosys::filepath::join(&[
        &home,
        ".aws",
        "sso",
        "cache",
        &format!("{h}.json"),
    ]))
}

fn resolve_sso(
    cfg: &ClientCfg,
    shared: &SharedConfig,
    sources: Vec<&'static str>,
) -> Result<CredSpec> {
    shared.validate_sso_configuration()?;
    let mut copy = snapshot(cfg, cfg.credentials.as_deref().cloned());
    let (oidc, cached_token_filepath) = if let Some(s) = &shared.sso_session {
        copy.region = s.sso_region.clone();
        let path = sso_cache_path(cfg, &s.name)?;
        (Some(copy.clone()), path)
    } else {
        copy.region = shared.sso_region.clone();
        // Legacy profiles compute the path from the start URL in Retrieve.
        (None, String::new())
    };
    Ok(CredSpec::Sso {
        sso: copy,
        oidc,
        account_id: shared.sso_account_id.clone(),
        role_name: shared.sso_role_name.clone(),
        start_url: shared.sso_start_url.clone(),
        cached_token_filepath,
        sources,
    })
}

fn http_provider(cfg: &ClientCfg, url: String, sources: Vec<&'static str>) -> CredSpec {
    cached(
        CredSpec::Http {
            cfg: snapshot(cfg, None),
            url,
            auth_token: cfg.env.container_authorization_token.clone(),
            auth_token_file: cfg
                .sources_env
                .get("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"),
            sources,
        },
        300,
    )
}

/// `isIPAllowed`: loopback, the ECS address, or the EKS addresses.
fn ip_allowed(ip: &std::net::IpAddr) -> bool {
    let v6 = match ip {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        std::net::IpAddr::V6(v6) => *v6,
    };
    let ecs: std::net::Ipv6Addr = std::net::Ipv4Addr::new(169, 254, 170, 2).to_ipv6_mapped();
    let eks4: std::net::Ipv6Addr = std::net::Ipv4Addr::new(169, 254, 170, 23).to_ipv6_mapped();
    let eks6: std::net::Ipv6Addr = "fd00:ec2::23"
        .parse()
        .unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
    let loopback = match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    };
    loopback || v6 == ecs || v6 == eks4 || v6 == eks6
}

/// `net.ParseIP` (dotted IPv4, IPv6 without zone).
fn parse_ip(host: &str) -> Option<std::net::IpAddr> {
    if host.contains('%') {
        return None;
    }
    host.parse().ok()
}

fn local_http_provider(
    cfg: &ClientCfg,
    endpoint: &str,
    sources: Vec<&'static str>,
) -> Result<CredSpec> {
    let u = gohttp::url::parse(endpoint).map_err(|e| match e {
        gohttp::Error::Go(t) => go(format!("invalid URL, {t}")),
        gohttp::Error::Unsupported(t) => unsupported(t),
    })?;
    let host = u.hostname().to_string();
    if host.is_empty() {
        return Err(go("unable to parse host from local HTTP cred provider URL"));
    }
    if u.scheme == "http" {
        let allowed = match parse_ip(&host) {
            Some(ip) => ip_allowed(&ip),
            None => {
                let d = gonet::Dialer::default();
                let ips = d.lookup_ip(&host).map_err(|e| match e {
                    gonet::Error::Go(t) => go(format!(
                        "failed to resolve host {}, {t}",
                        crate::awscfg::go_quote(&host).unwrap_or_default()
                    )),
                    gonet::Error::Unsupported(t) => unsupported(t),
                })?;
                ips.iter().all(|ip| ip_allowed(&ip.std()))
            }
        };
        if !allowed {
            return Err(go(format!(
                "invalid endpoint host, {}, only loopback/ecs/eks hosts are allowed",
                crate::awscfg::go_quote(&host)?
            )));
        }
    }
    Ok(http_provider(cfg, endpoint.to_string(), sources))
}

/// `resolveLoginCredentials`: `logincreds.StandardCachedTokenFilepath(session, dir)`.
fn login_provider(cfg: &ClientCfg, session: &str, sources: Vec<&'static str>) -> Result<CredSpec> {
    use sha2::Digest as _;
    let session = crate::ini::go_trim_space(session);
    let mut dir = cfg.sources_env.get("AWS_LOGIN_CACHE_DIRECTORY");
    if dir.is_empty() {
        let home = crate::awscfg::user_home_dir(&cfg.sources_env)
            .map_err(|_| go("user home dir is blank"))?;
        dir = gosys::filepath::join(&[&home, ".aws", "login", "cache"]);
    }
    let h: String = sha2::Sha256::digest(session.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let path = gosys::filepath::join(&[&dir, &format!("{h}.json")]);
    Ok(cached(
        CredSpec::Login {
            path,
            signin: snapshot(cfg, None),
            sources,
        },
        0,
    ))
}

fn imds_provider(cfg: &ClientCfg, sources: Vec<&'static str>) -> CredSpec {
    cached(
        CredSpec::Imds {
            cfg: snapshot(cfg, None),
            sources,
        },
        0,
    )
}

/// Credentials of a `CredSpec::Static` (`StaticCredentialsProvider.Retrieve`).
pub fn static_retrieve(c: &Credentials) -> std::result::Result<Credentials, String> {
    if c.access_key_id.is_empty() || c.secret_access_key.is_empty() {
        return Err("static credentials are empty".into());
    }
    Ok(c.clone())
}

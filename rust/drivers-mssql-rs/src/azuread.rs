//! go-mssqldb v1.11.2 `azuread` (the `azuresql` driver): the `fedauth` workflows'
//! parameters (`validateParameters`) and the token provider (`provideActiveDirectoryToken`)
//! on `crates/azidentity`.

use std::collections::BTreeMap;

use schema_rs::{Error, Result};

use crate::tds::FedAuth;

const WORKFLOWS: &[&str] = &[
    "ActiveDirectoryApplication",
    "ActiveDirectoryServicePrincipal",
    "ActiveDirectoryDefault",
    "ActiveDirectoryIntegrated",
    "ActiveDirectoryInteractive",
    "ActiveDirectoryManagedIdentity",
    "ActiveDirectoryMSI",
    "ActiveDirectoryPassword",
    "ActiveDirectoryAzCli",
    "ActiveDirectoryDeviceCode",
    "ActiveDirectoryAzureDeveloperCli",
    "ActiveDirectoryAzurePipelines",
    "ActiveDirectoryEnvironment",
    "ActiveDirectoryWorkloadIdentity",
    "ActiveDirectoryClientAssertion",
    "ActiveDirectoryOnBehalfOf",
];

/// `azureFedAuthConfig`.
#[derive(Debug, Clone, Default)]
pub struct Config {
    workflow: String,
    adal_workflow: u8,
    security_token: bool,
    client_id: String,
    tenant_id: String,
    client_secret: String,
    certificate_path: String,
    resource_id: String,
    user: String,
    password: String,
    application_client_id: String,
    client_assertion: String,
    token_file_path: String,
    service_connection_id: String,
    system_access_token: String,
    user_assertion: String,
    opts: azidentity::Options,
}

fn go(m: impl Into<String>) -> Error {
    Error::Go(m.into())
}

/// `splitTenantAndClientID`.
fn split_tenant_and_client(user: &str) -> (String, String) {
    match user.find('@') {
        Some(at) if at >= 1 && at < user.len() - 1 => {
            (user[..at].to_string(), user[at + 1..].to_string())
        }
        _ => (user.to_string(), String::new()),
    }
}

/// `validateParameters`: `None` when `fedauth` is empty (a plain SQL Server connection).
pub fn validate(
    params: &BTreeMap<String, String>,
    env: azidentity::Getenv<'_>,
) -> Result<Option<Config>> {
    let get = |k: &str| params.get(k).cloned().unwrap_or_default();
    let workflow = get("fedauth");
    if workflow.is_empty() {
        return Ok(None);
    }
    let mut c = Config {
        application_client_id: get("applicationclientid"),
        adal_workflow: 1,
        ..Config::default()
    };
    // strings.EqualFold (KELVIN SIGN and LONG S fold to `k` / `s`).
    let is = |w: &str| azidentity::gostr::equal_fold_ascii(&workflow, w);
    if is("ActiveDirectoryPassword") {
        if c.application_client_id.is_empty() {
            return Err(go(
                "applicationclientid parameter is required for ActiveDirectoryPassword",
            ));
        }
        c.user = get("user id");
        c.password = get("password");
    } else if is("ActiveDirectoryIntegrated") {
        c.adal_workflow = 2;
    } else if is("ActiveDirectoryManagedIdentity") || is("ActiveDirectoryMSI") {
        c.adal_workflow = 3;
        c.resource_id = get("resource id");
        c.client_id = split_tenant_and_client(&get("user id")).0;
    } else if is("ActiveDirectoryApplication") || is("ActiveDirectoryServicePrincipal") {
        (c.client_id, c.tenant_id) = split_tenant_and_client(&get("user id"));
        if c.client_id.is_empty() {
            return Err(go(
                "Must provide 'client id[@tenant id]' as username parameter when using ActiveDirectoryApplication authentication",
            ));
        }
        c.client_secret = get("password");
        c.certificate_path = get("clientcertpath");
        if c.certificate_path.is_empty() && c.client_secret.is_empty() {
            return Err(go(
                "Must provide 'password' parameter when using ActiveDirectoryApplication authentication without cert/key credentials",
            ));
        }
    } else if [
        "ActiveDirectoryDefault",
        "ActiveDirectoryAzCli",
        "ActiveDirectoryDeviceCode",
        "ActiveDirectoryAzureDeveloperCli",
        "ActiveDirectoryEnvironment",
    ]
    .iter()
    .any(|w| is(w))
    {
    } else if is("ActiveDirectoryInteractive") {
        if c.application_client_id.is_empty() {
            return Err(go(
                "applicationclientid parameter is required for ActiveDirectoryInteractive",
            ));
        }
        c.user = get("user id");
    } else if is("ActiveDirectoryServicePrincipalAccessToken") {
        c.security_token = true;
        c.adal_workflow = 4;
        c.password = get("password");
        if c.password.is_empty() {
            return Err(go(
                "Must provide 'password' parameter when using ActiveDirectoryServicePrincipalAccessToken authentication",
            ));
        }
    } else if is("ActiveDirectoryAzurePipelines") {
        (c.client_id, c.tenant_id) = split_tenant_and_client(&get("user id"));
        let envs = |k: &str| env(k).unwrap_or_default();
        if c.client_id.is_empty() {
            c.client_id = envs("AZURESUBSCRIPTION_CLIENT_ID");
        }
        if c.tenant_id.is_empty() {
            c.tenant_id = envs("AZURESUBSCRIPTION_TENANT_ID");
        }
        if c.client_id.is_empty() {
            return Err(go(
                "Must provide 'client id[@tenant id]' as username parameter or set AZURESUBSCRIPTION_CLIENT_ID environment variable when using ActiveDirectoryAzurePipelines authentication",
            ));
        }
        let mut sc = get("serviceconnectionid");
        if sc.is_empty() {
            sc = envs("AZURESUBSCRIPTION_SERVICE_CONNECTION_ID");
        }
        if sc.is_empty() {
            return Err(go(
                "Must provide 'serviceconnectionid' parameter or set AZURESUBSCRIPTION_SERVICE_CONNECTION_ID environment variable when using ActiveDirectoryAzurePipelines authentication",
            ));
        }
        c.service_connection_id = sc;
        let mut st = get("systemtoken");
        if st.is_empty() {
            st = envs("SYSTEM_ACCESSTOKEN");
        }
        if st.is_empty() {
            return Err(go(
                "Must provide 'systemtoken' parameter or set SYSTEM_ACCESSTOKEN environment variable when using ActiveDirectoryAzurePipelines authentication",
            ));
        }
        c.system_access_token = st;
    } else if is("ActiveDirectoryClientAssertion") {
        (c.client_id, c.tenant_id) = split_tenant_and_client(&get("user id"));
        if c.client_id.is_empty() {
            return Err(go(
                "Must provide 'client id[@tenant id]' as username parameter when using ActiveDirectoryClientAssertion authentication",
            ));
        }
        c.client_assertion = get("clientassertion");
        if c.client_assertion.is_empty() {
            return Err(go(
                "Must provide 'clientassertion' parameter when using ActiveDirectoryClientAssertion authentication",
            ));
        }
    } else if is("ActiveDirectoryWorkloadIdentity") {
        let u = get("user id");
        if !u.is_empty() {
            (c.client_id, c.tenant_id) = split_tenant_and_client(&u);
        }
    } else if is("ActiveDirectoryOnBehalfOf") {
        (c.client_id, c.tenant_id) = split_tenant_and_client(&get("user id"));
        if c.client_id.is_empty() {
            return Err(go(
                "Must provide 'client id[@tenant id]' as username parameter when using ActiveDirectoryOnBehalfOf authentication",
            ));
        }
        c.user_assertion = get("userassertion");
        if c.user_assertion.is_empty() {
            return Err(go(
                "Must provide 'userassertion' parameter when using ActiveDirectoryOnBehalfOf authentication",
            ));
        }
        c.client_secret = get("password");
        c.certificate_path = get("clientcertpath");
        c.client_assertion = get("clientassertion");
        if c.client_secret.is_empty()
            && c.certificate_path.is_empty()
            && c.client_assertion.is_empty()
        {
            return Err(go(
                "Must provide one of 'password', 'clientcertpath', or 'clientassertion' parameter when using ActiveDirectoryOnBehalfOf authentication",
            ));
        }
    } else {
        return Err(go(format!(
            "Invalid federated authentication type '{workflow}': expected one of [{}]",
            WORKFLOWS.join(" ")
        )));
    }
    // parseCommonCredentialOptions
    let tenants = get("additionallyallowedtenants");
    if !tenants.is_empty() {
        let sep = [",", ";"].into_iter().find(|s| tenants.contains(s));
        c.opts.additionally_allowed_tenants = match sep {
            Some(s) => tenants.split(s).map(|t| t.trim().to_string()).collect(),
            None => vec![tenants.trim().to_string()],
        };
        if !c.opts.additionally_allowed_tenants.is_empty() {
            // Only another tenant than the default would use them; tbls never asks for one.
        }
    }
    let d = get("disableinstancediscovery");
    if !d.is_empty() {
        c.opts.disable_instance_discovery =
            azidentity::gostr::equal_fold_ascii(&d, "true") || d == "1";
    }
    c.token_file_path = get("tokenfilepath");
    let s = get("sendcertificatechain");
    if !s.is_empty() {
        c.opts.send_certificate_chain = azidentity::gostr::equal_fold_ascii(&s, "true") || s == "1";
    }
    c.workflow = workflow;
    Ok(Some(c))
}

fn az_err(e: azidentity::Error) -> Error {
    match e {
        azidentity::Error::Go(t) => Error::Go(t),
        azidentity::Error::Unsupported(t) => Error::Unsupported(t),
    }
}

/// Go `os.ReadFile` error text (gosys: the per-OS `*PathError`).
fn read_file(path: &str) -> Result<Vec<u8>> {
    gosys::osfile::read_file(path).map_err(|e| match e {
        gosys::osfile::FileError::Go(t) => Error::Go(t),
        gosys::osfile::FileError::Unsupported(t) => Error::Go(t),
    })
}

impl Config {
    /// The connector's federated authentication (`newConnectorConfig`).
    pub fn fedauth(&self, env: crate::GoEnv) -> FedAuth {
        if self.security_token {
            return FedAuth::SecurityToken(self.password.clone());
        }
        let cfg = self.clone();
        FedAuth::Adal {
            workflow: self.adal_workflow,
            provider: Box::new(move |spn: &str, sts: &str| cfg.provide_token(spn, sts, &*env)),
        }
    }

    /// `provideActiveDirectoryToken`.
    fn provide_token(
        &self,
        spn: &str,
        sts_url: &str,
        env: azidentity::Getenv<'_>,
    ) -> Result<String> {
        // splitAuthorityAndTenant: without a '/', authorityURL[:-1] panics (D7).
        let Some(sep) = sts_url.rfind('/') else {
            return Err(Error::Unsupported(godiag::crash::slice_bounds("[:-1]")));
        };
        let authority = &sts_url[..sep];
        let mut tenant = sts_url[sep + 1..].to_string();
        if !self.tenant_id.is_empty() {
            tenant.clone_from(&self.tenant_id);
        }
        let scope = if spn.ends_with("/.default") {
            spn.to_string()
        } else {
            format!("{spn}/.default")
        };
        let o = &self.opts;
        let mut cred = match self.workflow.as_str() {
            "ActiveDirectoryServicePrincipal" | "ActiveDirectoryApplication" => {
                if !self.certificate_path.is_empty() {
                    let data = read_file(&self.certificate_path)?;
                    let (certs, key) =
                        azidentity::parse_certificates(&data, self.client_secret.as_bytes())
                            .map_err(az_err)?;
                    azidentity::new_client_certificate_credential(
                        &tenant,
                        &self.client_id,
                        certs,
                        key,
                        o,
                        env,
                    )
                } else {
                    azidentity::new_client_secret_credential(
                        &tenant,
                        &self.client_id,
                        &self.client_secret,
                        o,
                        env,
                    )
                }
            }
            "ActiveDirectoryPassword" => azidentity::new_username_password_credential(
                &tenant,
                &self.application_client_id,
                &self.user,
                &self.password,
                o,
                env,
            ),
            "ActiveDirectoryMSI" | "ActiveDirectoryManagedIdentity" => {
                let id = if !self.resource_id.is_empty() {
                    Some(azidentity::ManagedId::ResourceId(self.resource_id.clone()))
                } else if !self.client_id.is_empty() {
                    Some(azidentity::ManagedId::ClientId(self.client_id.clone()))
                } else {
                    None
                };
                azidentity::new_managed_identity_credential(id, env)
            }
            "ActiveDirectoryEnvironment" => azidentity::new_environment_credential(o, env),
            "ActiveDirectoryWorkloadIdentity" => azidentity::new_workload_identity_credential(
                &self.client_id,
                &self.tenant_id,
                &self.token_file_path,
                o,
                env,
            ),
            "ActiveDirectoryClientAssertion" => azidentity::new_client_assertion_credential(
                &tenant,
                &self.client_id,
                &self.client_assertion,
                o,
                env,
            ),
            // ADR-020: the browser sign-in, the device code prompt and the az / azd CLIs as
            // azidentity runs them (crates/azidentity).
            "ActiveDirectoryInteractive" => azidentity::new_interactive_browser_credential(
                authority,
                &self.application_client_id,
                o,
                env,
            ),
            "ActiveDirectoryDeviceCode" => {
                azidentity::new_device_code_credential(&self.application_client_id, o, env)
            }
            "ActiveDirectoryAzCli" => azidentity::new_azure_cli_credential(&self.tenant_id),
            "ActiveDirectoryAzureDeveloperCli" => {
                azidentity::new_azure_developer_cli_credential(&self.tenant_id)
            }
            "ActiveDirectoryAzurePipelines" => azidentity::new_azure_pipelines_credential(
                &tenant,
                &self.client_id,
                &self.service_connection_id,
                &self.system_access_token,
                env,
            ),
            "ActiveDirectoryOnBehalfOf" => {
                if !self.certificate_path.is_empty() {
                    let data = read_file(&self.certificate_path)?;
                    let (certs, key) =
                        azidentity::parse_certificates(&data, self.client_secret.as_bytes())
                            .map_err(az_err)?;
                    azidentity::new_on_behalf_of_credential_with_certificate(
                        &tenant,
                        &self.client_id,
                        &self.user_assertion,
                        certs,
                        key,
                        o,
                        env,
                    )
                } else if !self.client_assertion.is_empty() {
                    azidentity::new_on_behalf_of_credential_with_assertion(
                        &tenant,
                        &self.client_id,
                        &self.user_assertion,
                        &self.client_assertion,
                        o,
                        env,
                    )
                } else {
                    azidentity::new_on_behalf_of_credential_with_secret(
                        &tenant,
                        &self.client_id,
                        &self.user_assertion,
                        &self.client_secret,
                        o,
                        env,
                    )
                }
            }
            // Integrated, Default and any other spelling: DefaultAzureCredential.
            _ => azidentity::new_default_azure_credential(o, env),
        }
        .map_err(az_err)?;
        cred.get_token(&scope).map_err(az_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(q: &[(&str, &str)]) -> BTreeMap<String, String> {
        q.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn validation_errors() {
        let none = |_: &str| None;
        let err = |q: &[(&str, &str)]| match validate(&params(q), &none) {
            Err(Error::Go(t)) => t,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            err(&[("fedauth", "ActiveDirectoryPassword")]),
            "applicationclientid parameter is required for ActiveDirectoryPassword"
        );
        assert!(err(&[("fedauth", "bogus")]).starts_with(
            "Invalid federated authentication type 'bogus': expected one of [ActiveDirectoryApplication ActiveDirectoryServicePrincipal"
        ));
        assert_eq!(split_tenant_and_client("a@b"), ("a".into(), "b".into()));
        assert_eq!(split_tenant_and_client("@b"), ("@b".into(), "".into()));
        assert_eq!(split_tenant_and_client("a@"), ("a@".into(), "".into()));
        assert!(validate(&params(&[]), &none).unwrap().is_none());
    }
}

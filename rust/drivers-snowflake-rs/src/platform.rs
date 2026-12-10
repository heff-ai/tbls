//! gosnowflake `platform_detection.go`: the `PLATFORM` list of the login request.
//!
//! The environment detectors and the Azure/GCE metadata probes are reproduced (plain HTTP,
//! 200 ms, no proxy). The AWS detectors go through aws-sdk-go-v2 (credential chain, IMDS
//! client, a signed STS call): they are reproduced only where Go cannot detect anything
//! (no AWS configuration and no IMDS answer); otherwise this answers `Unsupported`.

use std::sync::Arc;
use std::time::Duration;

use crate::errors::{Result, unsupported};
use crate::transport::{HttpRequest, PlainHttp, Transport, TransportError};

const TIMEOUT: Duration = Duration::from_millis(200);

type Detector = Box<dyn FnOnce(&PlainHttp) -> Result<bool> + Send>;

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

fn get(
    t: &PlainHttp,
    url: &str,
    headers: &[(&str, &str)],
    method: &str,
) -> Option<crate::transport::HttpResponse> {
    let req = HttpRequest {
        method: method.to_string(),
        url: url.to_string(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: Vec::new(),
        timeout: TIMEOUT,
    };
    match t.round_trip(&req) {
        Ok(r) => Some(r),
        Err(TransportError::Go { .. }) | Err(TransportError::Unsupported(_)) => None,
    }
}

/// `detectPlatforms(ctx, 200ms)`.
pub fn detect_platforms() -> Result<Vec<String>> {
    if env("SNOWFLAKE_DISABLE_PLATFORM_DETECTION").eq_ignore_ascii_case("true") {
        return Ok(vec!["disabled".to_string()]);
    }
    let set = |k: &str| !env(k).is_empty();
    let azure_function = set("FUNCTIONS_WORKER_RUNTIME")
        && set("FUNCTIONS_EXTENSION_VERSION")
        && set("AzureWebJobsStorage");

    let t = Arc::new(PlainHttp {
        dial_timeout: Some(TIMEOUT),
        no_proxy: true,
    });
    let spawn = |f: Detector| {
        let t = Arc::clone(&t);
        std::thread::spawn(move || f(&t))
    };
    let ec2 = {
        let t = Arc::clone(&t);
        std::thread::spawn(move || aws_detect(&t))
    };
    let azure_vm = spawn(Box::new(|t| {
        Ok(get(
            t,
            "http://169.254.169.254/metadata/instance?api-version=2019-03-11",
            &[("Metadata", "true")],
            "GET",
        )
        .is_some_and(|r| r.status == 200))
    }));
    let azure_mi = spawn(Box::new(move |t| {
        if azure_function && !env("IDENTITY_HEADER").is_empty() {
            return Ok(true);
        }
        Ok(get(
            t,
            "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com",
            &[("Metadata", "true")],
            "GET",
        )
        .is_some_and(|r| r.status == 200))
    }));
    let gce_vm = spawn(Box::new(|t| {
        Ok(get(t, "http://metadata.google.internal", &[], "GET")
            .is_some_and(|r| r.header("Metadata-Flavor") == Some("Google")))
    }));
    let gcp_id = spawn(Box::new(|t| {
        Ok(get(
            t,
            "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email",
            &[("Metadata-Flavor", "Google")],
            "GET",
        )
        .is_some_and(|r| r.status == 200))
    }));
    let join = |h: std::thread::JoinHandle<Result<bool>>| -> Result<bool> {
        h.join()
            .unwrap_or_else(|_| Err(unsupported("platform detection thread panicked")))
    };
    let (aws_ec2, aws_identity) = ec2
        .join()
        .unwrap_or_else(|_| Err(unsupported("platform detection thread panicked")))?;
    let results: Vec<(&str, bool)> = vec![
        ("is_aws_lambda", set("LAMBDA_TASK_ROOT")),
        ("is_azure_function", azure_function),
        (
            "is_gce_cloud_run_service",
            set("K_SERVICE") && set("K_REVISION") && set("K_CONFIGURATION"),
        ),
        (
            "is_gce_cloud_run_job",
            set("CLOUD_RUN_JOB") && set("CLOUD_RUN_EXECUTION"),
        ),
        ("is_github_action", set("GITHUB_ACTIONS")),
        ("is_ec2_instance", aws_ec2),
        ("has_aws_identity", aws_identity),
        ("is_azure_vm", join(azure_vm)?),
        ("has_azure_managed_identity", join(azure_mi)?),
        ("is_gce_vm", join(gce_vm)?),
        ("has_gcp_identity", join(gcp_id)?),
    ];
    Ok(results
        .into_iter()
        .filter(|(_, d)| *d)
        .map(|(n, _)| n.to_string())
        .collect())
}

/// The `[default]` / `[profile <name>]` section of an AWS shared file, as (key, value)
/// pairs (keys lower-cased; nested `s3 =` blocks are kept as their own keys).
fn ini_section(text: &str, header: &str) -> Option<Vec<(String, String)>> {
    let mut found = None;
    let mut cur: Option<Vec<(String, String)>> = None;
    for raw in text.lines() {
        let line = raw.split(['#', ';']).next().unwrap_or("");
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            if let Some(c) = cur.take() {
                found = Some(c);
            }
            let name = t[1..t.len() - 1].trim();
            let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
            if name == header {
                cur = Some(Vec::new());
            }
            continue;
        }
        if let Some(c) = cur.as_mut()
            && let Some((k, v)) = t.split_once('=')
        {
            c.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    cur.or(found)
}

/// What the AWS shared files (aws-sdk-go-v2 `LoadDefaultConfig`) say for the active profile:
/// (region, has credentials of any kind, has IMDS endpoint settings).
fn aws_shared_config() -> Result<(Option<String>, bool, bool)> {
    let home = std::env::var("HOME").unwrap_or_default();
    let config_path = match env("AWS_CONFIG_FILE") {
        p if !p.is_empty() => p,
        _ => format!("{home}/.aws/config"),
    };
    let creds_path = match env("AWS_SHARED_CREDENTIALS_FILE") {
        p if !p.is_empty() => p,
        _ => format!("{home}/.aws/credentials"),
    };
    let profile = match env("AWS_PROFILE") {
        p if !p.is_empty() => p,
        _ => match env("AWS_DEFAULT_PROFILE") {
            p if !p.is_empty() => p,
            _ => "default".to_string(),
        },
    };
    let read = |p: &str| -> Result<Option<String>> {
        match std::fs::read(p) {
            Ok(b) => String::from_utf8(b)
                .map(Some)
                .map_err(|_| unsupported(format!("non-UTF-8 AWS shared file {p}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(unsupported(format!("AWS shared file {p}: {e}"))),
        }
    };
    let cfg_header = if profile == "default" {
        "default".to_string()
    } else {
        format!("profile {profile}")
    };
    let cfg = read(&config_path)?.and_then(|t| ini_section(&t, &cfg_header));
    let creds = read(&creds_path)?.and_then(|t| ini_section(&t, &profile));
    if profile != "default" && cfg.is_none() && creds.is_none() {
        // LoadDefaultConfig fails: "failed to get shared config profile": nothing detected.
        return Ok((None, false, false));
    }
    let get = |s: &Option<Vec<(String, String)>>, k: &str| {
        s.as_ref()
            .and_then(|v| v.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.clone()))
    };
    let region = get(&cfg, "region").filter(|r| !r.is_empty());
    let cred_keys = [
        "aws_access_key_id",
        "role_arn",
        "credential_process",
        "credential_source",
        "web_identity_token_file",
        "sso_session",
        "sso_start_url",
        "sso_account_id",
    ];
    let has_creds = cred_keys
        .iter()
        .any(|k| get(&cfg, k).is_some() || get(&creds, k).is_some());
    let imds_keys = [
        "ec2_metadata_service_endpoint",
        "ec2_metadata_service_endpoint_mode",
        "ec2_metadata_v1_disabled",
    ];
    let has_imds = imds_keys.iter().any(|k| get(&cfg, k).is_some());
    Ok((region, has_creds, has_imds))
}

/// `detectEc2Instance` and `detectAwsIdentity` (one flag each), reproduced where Go's
/// outcome follows from the configuration and the instance metadata service's answers;
/// `Unsupported` where it would take the SDK's IMDS client or a signed STS call.
fn aws_detect(t: &PlainHttp) -> Result<(bool, bool)> {
    for k in [
        "AWS_EC2_METADATA_SERVICE_ENDPOINT",
        "AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE",
        "AWS_EC2_METADATA_V1_DISABLED",
        "AWS_ENDPOINT_URL",
        "AWS_ENDPOINT_URL_STS",
        "AWS_ENDPOINT_URL_EC2",
    ] {
        if !env(k).is_empty() {
            return Err(unsupported(format!(
                "platform detection with {k} set; set SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true or see the README"
            )));
        }
    }
    let (file_region, file_creds, file_imds) = aws_shared_config()?;
    if file_imds {
        return Err(unsupported(
            "platform detection with IMDS settings in the AWS config file; set SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true or see the README",
        ));
    }
    // The instance metadata service, as the SDK's IMDS client: IMDSv2 token first; on
    // 403/404/405 it falls back to IMDSv1.
    let imds_answer = if env("AWS_EC2_METADATA_DISABLED").eq_ignore_ascii_case("true") {
        None
    } else {
        match get(
            t,
            "http://169.254.169.254/latest/api/token",
            &[("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "21600")],
            "PUT",
        ) {
            None => None,
            Some(r) if matches!(r.status, 403..=405) => Some(get(
                t,
                "http://169.254.169.254/latest/dynamic/instance-identity/document",
                &[],
                "GET",
            )),
            Some(r) if (200..300).contains(&r.status) || r.status >= 500 => {
                return Err(unsupported(
                    "platform detection on AWS (the EC2 instance metadata service answered); set SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true or see the README",
                ));
            }
            Some(_) => None,
        }
    };
    let ec2 = match imds_answer {
        Some(Some(doc)) if doc.status == 200 => {
            let v: serde_json::Value = serde_json::from_slice(&doc.body)
                .map_err(|_| unsupported("an EC2 identity document that is not JSON"))?;
            v.get("instanceId")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| !s.is_empty())
        }
        Some(Some(doc)) if doc.status >= 500 => {
            return Err(unsupported(
                "EC2 identity document answered 5xx (SDK retries)",
            ));
        }
        _ => false,
    };
    // STS GetCallerIdentity needs a region (env or the profile): without one the SDK fails
    // before any request.
    let region = [env("AWS_REGION"), env("AWS_DEFAULT_REGION")]
        .into_iter()
        .find(|r| !r.is_empty())
        .or(file_region);
    let identity = if region.is_none() {
        false
    } else {
        let env_creds = [
            "AWS_ACCESS_KEY_ID",
            "AWS_ACCESS_KEY",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        ]
        .iter()
        .any(|k| !env(k).is_empty());
        if env_creds || file_creds || ec2 {
            return Err(unsupported(
                "platform detection with AWS credentials and a region (a signed STS call); set SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true or see the README",
            ));
        }
        // Only IMDS role credentials remain, and IMDS did not serve an instance.
        false
    };
    Ok((ec2, identity))
}

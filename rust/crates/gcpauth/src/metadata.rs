//! `cloud.google.com/go/compute/metadata` v0.10.0: `OnGCE` and `Client.Get` (with its
//! retry policy and error texts).

use std::sync::Arc;
use std::time::Duration;

use crate::Ctx;
use crate::http::{ClientProfile, HttpError, Request};

const METADATA_IP: &str = "169.254.169.254";
const USER_AGENT: &str = "gcloud-golang/0.1";

/// A failed metadata lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdError {
    /// `metadata.NotDefinedError` (HTTP 404); holds the error text.
    NotDefined(String),
    /// Any other error, with Go's text.
    Go(String),
    /// A `client.Do` error (returned as is by `Get`).
    Do {
        text: String,
        timeout: bool,
        temporary: bool,
    },
}

impl MdError {
    pub fn text(&self) -> crate::Result<String> {
        match self {
            MdError::NotDefined(t) | MdError::Go(t) | MdError::Do { text: t, .. } => Ok(t.clone()),
        }
    }
}

/// `metadata.OnGCE()` (evaluated once per [`crate::ProcessState`], as Go's `sync.Once`).
pub fn on_gce(ctx: &Ctx) -> bool {
    *ctx.process.on_gce.get_or_init(|| on_gce_uncached(ctx))
}

fn on_gce_uncached(ctx: &Ctx) -> bool {
    if !ctx.env.get("GCE_METADATA_HOST").is_empty() {
        return true;
    }
    let (tx, rx) = std::sync::mpsc::channel::<bool>();
    {
        let tx = tx.clone();
        let http = ctx.http.clone();
        std::thread::spawn(move || {
            let req = Request {
                method: "GET".into(),
                url: format!("http://{METADATA_IP}"),
                headers: vec![("User-Agent".into(), USER_AGENT.into())],
                body: None,
                profile: ClientProfile::Metadata,
                body_limit: Some(0),
            };
            let ok = match http.round_trip(&req) {
                Ok(resp) => resp.header("Metadata-Flavor") == "Google",
                Err(_) => false,
            };
            let _ = tx.send(ok);
        });
    }
    {
        let http = ctx.http.clone();
        std::thread::spawn(move || {
            let ok = match http.lookup_host("metadata.google.internal.") {
                Ok(addrs) => addrs.iter().any(|a| a == METADATA_IP),
                Err(_) => false,
            };
            let _ = tx.send(ok);
        });
    }
    let try_harder = system_info_suggests_gce(ctx);
    if try_harder {
        let first = rx.recv().unwrap_or(false);
        if first {
            return true;
        }
        return rx.recv_timeout(Duration::from_secs(5)).unwrap_or(false);
    }
    rx.recv().unwrap_or(false)
}

/// `systemInfoSuggestsGCE`: on Linux the DMI product name is "Google" or "Google Compute
/// Engine"; on Windows the registry's `SYSTEM\HardwareConfig\Current` `SystemProductName`,
/// trimmed, starts with "Google" (`golang.org/x/sys/windows/registry`, read in-process
/// through gosys); false elsewhere.
fn system_info_suggests_gce(ctx: &Ctx) -> bool {
    if cfg!(windows) {
        return windows_product_suggests_gce(
            gosys::registry::local_machine_string(
                r"SYSTEM\HardwareConfig\Current",
                "SystemProductName",
            )
            .ok(),
        );
    }
    let b = std::fs::read(&ctx.process.product_name_path).unwrap_or_default();
    let name = String::from_utf8_lossy(&b);
    let name = name.trim();
    name == "Google" || name == "Google Compute Engine"
}

/// The Windows `systemInfoSuggestsGCE` test of `SystemProductName` (`None`: the key or value
/// could not be read).
fn windows_product_suggests_gce(product: Option<String>) -> bool {
    product.is_some_and(|s| s.trim().starts_with("Google"))
}

fn random_below(n: u64) -> u64 {
    let mut b = [0u8; 8];
    let _ = rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut b);
    if n == 0 { 0 } else { u64::from_le_bytes(b) % n }
}

/// `Client.GetWithContext(ctx, suffix)` on the default client.
pub fn get(ctx: &Ctx, suffix: &str, profile: ClientProfile) -> Result<String, MdError> {
    get_with(ctx, suffix, profile, false)
}

/// [`get`] on the client `cloud.google.com/go/auth` creates with its logger
/// (`metadata.NewWithOptions(&Options{Logger: ...})`): `metadata request` / `metadata
/// response` debug lines for every attempt (`GOOGLE_SDK_GO_LOGGING_LEVEL`).
pub fn get_logged(ctx: &Ctx, suffix: &str, profile: ClientProfile) -> Result<String, MdError> {
    get_with(ctx, suffix, profile, true)
}

fn get_with(
    ctx: &Ctx,
    suffix: &str,
    profile: ClientProfile,
    logged: bool,
) -> Result<String, MdError> {
    let log = if logged {
        crate::internallog::logger(ctx)
    } else {
        goslog::internallog::Logger::off()
    };
    let mut host = ctx.env.get("GCE_METADATA_HOST");
    if host.is_empty() {
        host = METADATA_IP.to_string();
    }
    let suffix = suffix.trim_start_matches('/');
    let url = format!("http://{host}/computeMetadata/v1/{suffix}");
    let req = Request {
        method: "GET".into(),
        url,
        headers: vec![
            ("Metadata-Flavor".into(), "Google".into()),
            ("User-Agent".into(), USER_AGENT.into()),
        ],
        body: None,
        profile,
        body_limit: None,
    };
    let deadline = match profile {
        ClientProfile::MetadataCtx1s => Some(std::time::Instant::now() + Duration::from_secs(1)),
        _ => None,
    };
    let mut attempts = 0;
    let mut cur: u64 = 100_000_000; // 100ms in ns
    loop {
        let t = log.now();
        let r = ctx.http.round_trip(&req);
        if log.enabled(goslog::Level::Debug) && !matches!(r, Err(HttpError::NewRequest(_))) {
            log.log_at(
                &t,
                goslog::Level::Debug,
                "metadata request",
                &[goslog::Attr {
                    key: "request".into(),
                    value: crate::internallog::request_value(&req),
                }],
            );
            if let Ok(resp) = &r {
                log.debug(
                    "metadata response",
                    &[goslog::Attr {
                        key: "response".into(),
                        value: crate::internallog::response_value(resp),
                    }],
                );
            }
        }
        let (code, retryable) = match &r {
            Ok(resp) => (resp.status_code, false),
            Err(HttpError::Do { retryable, .. }) => (0, *retryable),
            Err(HttpError::ReadBody(t)) | Err(HttpError::NewRequest(t)) => {
                return Err(MdError::Go(t.clone()));
            }
            Err(HttpError::Unsupported(u)) => return Err(MdError::Go(u.clone())),
        };
        let should =
            code != 200 && ((500..=599).contains(&code) || code == 429 || (code == 0 && retryable));
        if should && attempts < 5 {
            attempts += 1;
            let pause = 1 + random_below(cur);
            cur = (cur * 2).min(30_000_000_000);
            let d = Duration::from_nanos(pause);
            if let Some(dl) = deadline
                && std::time::Instant::now() + d > dl
            {
                std::thread::sleep(dl.saturating_duration_since(std::time::Instant::now()));
                return Err(MdError::Go("context deadline exceeded".into()));
            }
            std::thread::sleep(d);
            continue;
        }
        return match r {
            Err(HttpError::Do {
                text,
                timeout,
                temporary,
                ..
            }) => Err(MdError::Do {
                text,
                timeout,
                temporary,
            }),
            Err(HttpError::ReadBody(t))
            | Err(HttpError::NewRequest(t))
            | Err(HttpError::Unsupported(t)) => Err(MdError::Go(t)),
            Ok(resp) => {
                if resp.status_code == 404 {
                    let q = crate::goquote::quote_str(suffix);
                    return Err(MdError::NotDefined(format!(
                        "metadata: GCE metadata {q} not defined"
                    )));
                }
                let body = String::from_utf8_lossy(&resp.body).into_owned();
                if resp.status_code != 200 {
                    return Err(MdError::Go(format!(
                        "compute: Received {} `{}`",
                        resp.status_code, body
                    )));
                }
                Ok(body)
            }
        };
    }
}

/// `metadata.ProjectID()` on the default client: cached process-wide once successful
/// (`cachedValue`), trimmed.
pub fn project_id(ctx: &Ctx) -> Result<String, MdError> {
    {
        let g = match ctx.process.project_id.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(v) = g.as_ref() {
            return Ok(v.clone());
        }
    }
    let v = get(ctx, "project/project-id", ClientProfile::Metadata)?;
    let v = v.trim().to_string();
    if !v.is_empty() {
        let mut g = match ctx.process.project_id.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *g = Some(v.clone());
    }
    Ok(v)
}

/// `internal.ComputeUniverseDomainProvider` (once per provider).
#[derive(Debug)]
pub struct ComputeUniverseDomain {
    once: std::sync::OnceLock<Result<String, MdError>>,
}

impl ComputeUniverseDomain {
    pub fn new() -> Arc<Self> {
        Arc::new(ComputeUniverseDomain {
            once: std::sync::OnceLock::new(),
        })
    }

    pub fn get(&self, ctx: &Ctx) -> Result<String, MdError> {
        self.once
            .get_or_init(|| {
                match get_logged(
                    ctx,
                    "universe/universe-domain",
                    ClientProfile::MetadataCtx1s,
                ) {
                    Ok(v) => Ok(v),
                    Err(MdError::NotDefined(_)) => Ok("googleapis.com".into()),
                    Err(e) => Err(e),
                }
            })
            .clone()
    }
}

#[cfg(test)]
mod tests {
    /// metadata v0.10.0 `syscheck_windows.go`: `strings.HasPrefix(strings.TrimSpace(s),
    /// "Google")`; an unreadable key or value is false.
    #[test]
    fn windows_product_name_as_go() {
        let f = |s: &str| super::windows_product_suggests_gce(Some(s.to_string()));
        assert!(f("Google Compute Engine"));
        assert!(f("  Google\r\n"));
        assert!(f("GoogleX"));
        assert!(!f("VMware Virtual Platform"));
        assert!(!f(""));
        assert!(!super::windows_product_suggests_gce(None));
    }
}

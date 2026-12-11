//! `cloud.google.com/go/auth/internal/regionalaccessboundary` (Regional Access Boundary,
//! `GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED`): the allowed-locations lookup and the
//! `x-allowed-locations` header.
//!
//! As in Go the lookup never makes a request fail: the header is empty until a lookup has
//! succeeded; the first request that needs it starts the lookup in the background (Go's
//! goroutine) and goes out without the header; later requests carry the cached value
//! (6 hours, refreshed in the background in the last hour); a failed lookup starts a
//! cooldown (15 minutes doubling up to 6 hours, with jitter). Lookups retry 5xx and
//! temporary transport errors (1 s doubling to 60 s, 6 retries; 5xx retries stop after
//! a minute).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::Ctx;
use crate::http::{ClientProfile, HttpError, Request};
use crate::token::Token;

const SA_ENDPOINT: &str =
    "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{}/allowedLocations";
const CACHE_TTL: Duration = Duration::from_secs(6 * 3600);
const SOFT_EXPIRY: Duration = Duration::from_secs(3600);
const BASE_COOLDOWN: Duration = Duration::from_secs(15 * 60);

/// `isRegionalAccessBoundaryEnabled`: `GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED` is `true` or `1`
/// (any case).
pub fn enabled(ctx: &Ctx) -> bool {
    let v = ctx
        .env
        .get("GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED")
        .to_lowercase();
    v == "true" || v == "1"
}

/// A `ConfigProvider`: where the allowed locations of the credential are looked up.
#[derive(Debug, Clone)]
pub enum Config {
    /// `serviceAccountConfig` (service accounts, impersonation targets).
    ServiceAccount { email: String, universe: String },
    /// `GCEConfigProvider` (the metadata server's default service account; the universe
    /// domain from the credentials' own provider).
    Gce(Arc<crate::metadata::ComputeUniverseDomain>),
    /// `workloadIdentityPoolConfigProvider`.
    Workload {
        project: String,
        pool: String,
        universe: String,
    },
    /// `workforcePoolConfigProvider`.
    Workforce { pool: String, universe: String },
}

/// `NewExternalAccountConfigProvider(audience, universeDomain)`.
pub fn external_account_config(audience: &str, universe: &str) -> Result<Config, String> {
    // ^//iam\.([^/]+)/projects/([^/]+)/locations/([^/]+)/workloadIdentityPools/([^/]+)/providers/[^/]+$
    // ^//iam\.([^/]+)/locations/([^/]+)/workforcePools/([^/]+)/providers/[^/]+$
    let parts: Vec<&str> = audience
        .strip_prefix("//iam.")
        .map(|r| r.split('/').collect())
        .unwrap_or_default();
    let ok = |p: &[&str]| p.iter().all(|s| !s.is_empty());
    // (domain, project for a workload pool, pool)
    let (domain, project, pool) = match parts.as_slice() {
        [
            d,
            "projects",
            p,
            "locations",
            l,
            "workloadIdentityPools",
            pool,
            "providers",
            pr,
        ] if ok(&[d, p, l, pool, pr]) => (*d, Some(*p), *pool),
        [d, "locations", l, "workforcePools", pool, "providers", pr] if ok(&[d, l, pool, pr]) => {
            (*d, None, *pool)
        }
        _ => {
            return Err(format!(
                "regionalaccessboundary: unknown audience format: {}",
                crate::authlib::q(audience).unwrap_or_default()
            ));
        }
    };
    let effective = if universe.is_empty() {
        domain.to_string()
    } else if !domain.is_empty() && universe != domain {
        return Err(format!(
            "regionalaccessboundary: provided universe domain ({}) does not match domain in audience ({})",
            crate::authlib::q(universe).unwrap_or_default(),
            crate::authlib::q(domain).unwrap_or_default()
        ));
    } else {
        universe.to_string()
    };
    Ok(match project {
        Some(p) => Config::Workload {
            project: p.to_string(),
            pool: pool.to_string(),
            universe: effective,
        },
        None => Config::Workforce {
            pool: pool.to_string(),
            universe: effective,
        },
    })
}

/// `impersonate.ExtractServiceAccountEmail`: `serviceAccounts/(.+?):generateAccessToken`.
pub fn extract_service_account_email(url: &str) -> Result<String, String> {
    let fail = || format!("credentials: invalid impersonation URL format: {url}");
    let i = url.find("serviceAccounts/").ok_or_else(fail)?;
    let rest = &url[i + "serviceAccounts/".len()..];
    // The shortest non-empty match before ":generateAccessToken".
    let j = rest
        .get(1..)
        .and_then(|r| r.find(":generateAccessToken"))
        .ok_or_else(fail)?;
    Ok(rest[..j + 1].to_string())
}

#[derive(Debug, Default)]
struct State {
    data: Option<String>,
    expiry: Option<Instant>,
    fetching: bool,
    cooldown_until: Option<Instant>,
    cooldown: Duration,
    gce_email: Option<String>,
}

/// `regionalaccessboundary.DataProvider`.
pub struct DataProvider {
    ctx: Ctx,
    cfg: Config,
    state: Mutex<State>,
}

impl std::fmt::Debug for DataProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataProvider")
            .field("cfg", &self.cfg)
            .finish()
    }
}

fn jitter(d: Duration) -> Duration {
    use rand_core::RngCore as _;
    let half = d / 2;
    let n = u64::try_from(half.as_nanos()).unwrap_or(u64::MAX).max(1);
    half + Duration::from_nanos(rand_core::OsRng.next_u64() % n)
}

impl DataProvider {
    pub fn new(ctx: &Ctx, cfg: Config) -> Arc<DataProvider> {
        Arc::new(DataProvider {
            ctx: ctx.clone(),
            cfg,
            state: Mutex::new(State {
                cooldown: BASE_COOLDOWN,
                ..State::default()
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `GetUniverseDomain`.
    fn universe(&self) -> Result<String, String> {
        match &self.cfg {
            Config::ServiceAccount { universe, .. } => Ok(if universe.is_empty() {
                "googleapis.com".into()
            } else {
                universe.clone()
            }),
            Config::Workload { universe, .. } | Config::Workforce { universe, .. } => {
                Ok(universe.clone())
            }
            Config::Gce(ud) => match ud.get(&self.ctx) {
                Ok(v) if v.is_empty() => Ok("googleapis.com".into()),
                Ok(v) => Ok(v),
                Err(e) => Err(format!(
                    "regionalaccessboundary: GCE config: failed to get universe domain: {}",
                    e.text().unwrap_or_default()
                )),
            },
        }
    }

    /// `GetRegionalAccessBoundaryEndpoint`.
    fn endpoint(&self) -> Result<String, String> {
        Ok(match &self.cfg {
            Config::ServiceAccount { email, .. } => {
                if email.is_empty() {
                    return Err(
                        "regionalaccessboundary: service account email cannot be empty for config"
                            .into(),
                    );
                }
                SA_ENDPOINT.replace("{}", email)
            }
            Config::Workload { project, pool, .. } => format!(
                "https://iamcredentials.googleapis.com/v1/projects/{project}/locations/global/workloadIdentityPools/{pool}/allowedLocations"
            ),
            Config::Workforce { pool, .. } => format!(
                "https://iamcredentials.googleapis.com/v1/locations/global/workforcePools/{pool}/allowedLocations"
            ),
            Config::Gce(_) => {
                if let Some(e) = self.lock().gce_email.clone() {
                    return Ok(SA_ENDPOINT.replace("{}", &e));
                }
                let e = crate::metadata::get(
                    &self.ctx,
                    "instance/service-accounts/default/email",
                    ClientProfile::Metadata,
                )
                .map_err(|e| {
                    format!(
                        "regionalaccessboundary: GCE config: failed to get service account email: {}",
                        e.text().unwrap_or_default()
                    )
                })?;
                let e = e.trim().to_string();
                self.lock().gce_email = Some(e.clone());
                SA_ENDPOINT.replace("{}", &e)
            }
        })
    }

    /// `GetHeaderValue(ctx, reqURL, token)`: the cached value, or "" (starting a lookup in
    /// the background when none runs and no cooldown applies).
    pub fn header_value(self: &Arc<Self>, req_url: &str, token: &Token) -> String {
        let url = if req_url.contains("://") {
            req_url.to_string()
        } else {
            format!("https://{req_url}")
        };
        if let Some(host) = host_of(&url) {
            let regional = host == "rep.googleapis.com"
                || host.ends_with(".rep.googleapis.com")
                || host == "rep.sandbox.googleapis.com"
                || host.ends_with(".rep.sandbox.googleapis.com");
            let iam = matches!(
                host.as_str(),
                "iam.googleapis.com" | "iamcredentials.googleapis.com" | "sts.googleapis.com"
            );
            if regional || iam {
                return String::new();
            }
        }
        match self.universe() {
            Ok(u) if u.is_empty() || u == "googleapis.com" => {}
            _ => return String::new(),
        }
        let now = Instant::now();
        let mut st = self.lock();
        if let (Some(data), Some(exp)) = (&st.data, st.expiry)
            && now < exp
        {
            let v = data.clone();
            if now + SOFT_EXPIRY > exp && !st.fetching && st.cooldown_until.is_none_or(|c| now > c)
            {
                st.fetching = true;
                self.spawn_fetch(token.clone());
            }
            return v;
        }
        if st.fetching || st.cooldown_until.is_some_and(|c| now < c) {
            return String::new();
        }
        st.fetching = true;
        drop(st);
        self.spawn_fetch(token.clone());
        String::new()
    }

    fn spawn_fetch(self: &Arc<Self>, token: Token) {
        let p = Arc::clone(self);
        std::thread::spawn(move || p.fetch(&token));
    }

    /// `fetchAsync`.
    pub(crate) fn fetch(&self, token: &Token) {
        let r = self
            .endpoint()
            .and_then(|u| fetch_data(&self.ctx, &u, token));
        let mut st = self.lock();
        st.fetching = false;
        match r {
            Ok(v) => {
                st.data = Some(v);
                st.expiry = Some(Instant::now() + CACHE_TTL);
                st.cooldown_until = None;
                st.cooldown = BASE_COOLDOWN;
            }
            Err(_) => {
                let cd = st.cooldown;
                st.cooldown_until = Some(Instant::now() + jitter(cd));
                st.cooldown = (cd * 2).min(CACHE_TTL);
            }
        }
    }
}

/// `url.Parse(reqURL)`'s host without port (the path after `/` when there is no host).
fn host_of(url: &str) -> Option<String> {
    let after = url.split_once("://")?.1;
    let authority = after.split(['/', '?', '#']).next().unwrap_or_default();
    let mut host = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority)
        .to_string();
    if host.is_empty() {
        host = after
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .trim_start_matches('/')
            .to_string();
    }
    if let Some(stripped) = host.strip_prefix('[') {
        if let Some((h, _)) = stripped.split_once(']') {
            return Some(h.to_string());
        }
    } else if let Some((h, p)) = host.rsplit_once(':')
        && !h.contains(':')
        && p.bytes().all(|b| b.is_ascii_digit())
    {
        return Some(h.to_string());
    }
    Some(host)
}

/// `fetchRegionalAccessBoundaryData`: the `encodedLocations` value.
fn fetch_data(ctx: &Ctx, url: &str, token: &Token) -> Result<String, String> {
    if token.value.is_empty() {
        return Err(
            "regionalaccessboundary: access token required for lookup API authentication".into(),
        );
    }
    let req = Request {
        method: "GET".into(),
        url: url.to_string(),
        headers: vec![("Authorization".into(), token.auth_header())],
        body: None,
        profile: ClientProfile::AuthDefault,
        body_limit: None,
    };
    let start = Instant::now();
    let mut pause = Duration::from_secs(1);
    let mut attempts = 0;
    let resp = loop {
        let r = ctx.http.round_trip(&req);
        let (status, retryable) = match &r {
            Ok(resp) => (resp.status_code, (500..=599).contains(&resp.status_code)),
            Err(HttpError::Do {
                retryable,
                temporary,
                ..
            }) => (0, *retryable || *temporary),
            Err(_) => (0, false),
        };
        let mut retry = status != 200 && retryable && attempts < 6;
        let wait = jitter_pause(&mut pause);
        if retry
            && matches!(status, 500 | 502 | 503 | 504)
            && start.elapsed() + wait > Duration::from_secs(60)
        {
            retry = false;
        }
        if !retry {
            break r;
        }
        attempts += 1;
        std::thread::sleep(wait);
    };
    let resp = resp.map_err(|e| {
        format!("regionalaccessboundary: failed to fetch Regional Access Boundary: {e:?}")
    })?;
    if resp.status_code != 200 {
        return Err(format!(
            "regionalaccessboundary: Regional Access Boundary request failed with status: {}, body: {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        ));
    }
    let node = crate::gojson::parse(&resp.body).map_err(|e| {
        format!(
            "regionalaccessboundary: failed to unmarshal Regional Access Boundary response: {e}"
        )
    })?;
    // json.Unmarshal: an exact key, else a case-insensitive one (the last of each wins).
    let enc = match &node.kind {
        crate::gojson::Kind::Object(m) => m
            .iter()
            .rev()
            .find(|(k, _)| k == "encodedLocations")
            .or_else(|| {
                m.iter()
                    .rev()
                    .find(|(k, _)| k.eq_ignore_ascii_case("encodedLocations"))
            })
            .and_then(|(_, v)| match &v.kind {
                crate::gojson::Kind::String(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_default(),
        _ => String::new(),
    };
    if enc.is_empty() {
        return Err(
            "regionalaccessboundary: invalid API response: encodedLocations is empty".into(),
        );
    }
    Ok(enc.to_string())
}

/// `defaultBackoff.Pause`: a random pause up to the current backoff (1 s doubling to 60 s).
fn jitter_pause(cur: &mut Duration) -> Duration {
    use rand_core::RngCore as _;
    let n = u64::try_from(cur.as_nanos()).unwrap_or(u64::MAX).max(1);
    let d = Duration::from_nanos(1 + rand_core::OsRng.next_u64() % n);
    *cur = (*cur * 2).min(Duration::from_secs(60));
    d
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::http::{LookupFailed, Response, Transport};

    struct Fake(Mutex<Vec<String>>, u16);

    impl Transport for Fake {
        fn round_trip(&self, req: &Request) -> Result<Response, HttpError> {
            self.0
                .lock()
                .unwrap()
                .push(format!("{} {} {:?}", req.method, req.url, req.headers));
            Ok(Response {
                status_code: self.1,
                status: format!("{} X", self.1),
                headers: Vec::new(),
                body: br#"{"locations":["us-central1"],"encodedLocations":"0x1"}"#.to_vec(),
            })
        }
        fn lookup_host(&self, _: &str) -> Result<Vec<String>, LookupFailed> {
            Err(LookupFailed)
        }
    }

    fn fake_ctx(status: u16) -> (Ctx, Arc<Fake>) {
        let fake = Arc::new(Fake(Mutex::new(Vec::new()), status));
        (
            Ctx {
                http: fake.clone(),
                env: Arc::new(crate::MapEnv(vec![(
                    "GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED".into(),
                    "TRUE".into(),
                )])),
                clock: Arc::new(crate::SystemClock),
                process: Arc::new(crate::ProcessState::new()),
            },
            fake,
        )
    }

    fn token() -> Token {
        Token {
            value: "t".into(),
            token_type: String::new(),
            expiry: None,
            token_source: String::new(),
        }
    }

    fn settle(p: &DataProvider) {
        for _ in 0..200 {
            if !p.lock().fetching {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("lookup did not finish");
    }

    #[test]
    fn configs_as_go() {
        assert_eq!(
            format!(
                "{:?}",
                external_account_config(
                    "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/providers/x",
                    ""
                )
                .unwrap()
            ),
            r#"Workload { project: "123", pool: "p", universe: "googleapis.com" }"#
        );
        assert_eq!(
            format!(
                "{:?}",
                external_account_config(
                    "//iam.googleapis.com/locations/global/workforcePools/wf/providers/x",
                    "googleapis.com"
                )
                .unwrap()
            ),
            r#"Workforce { pool: "wf", universe: "googleapis.com" }"#
        );
        assert_eq!(
            external_account_config("//sts/x", "").unwrap_err(),
            r#"regionalaccessboundary: unknown audience format: "//sts/x""#
        );
        assert_eq!(
            external_account_config(
                "//iam.googleapis.com/locations/global/workforcePools/wf/providers/x",
                "example.com"
            )
            .unwrap_err(),
            r#"regionalaccessboundary: provided universe domain ("example.com") does not match domain in audience ("googleapis.com")"#
        );
        assert_eq!(
            extract_service_account_email(
                "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken"
            )
            .unwrap(),
            "sa@p.iam.gserviceaccount.com"
        );
        assert_eq!(
            extract_service_account_email("https://x/").unwrap_err(),
            "credentials: invalid impersonation URL format: https://x/"
        );
    }

    /// The first request goes out without the header and starts the lookup; once it has
    /// succeeded the value is sent; IAM/STS and regional endpoints never get it.
    #[test]
    fn header_as_go() {
        let (ctx, fake) = fake_ctx(200);
        let p = DataProvider::new(
            &ctx,
            Config::ServiceAccount {
                email: "sa@p.iam.gserviceaccount.com".into(),
                universe: String::new(),
            },
        );
        assert_eq!(p.header_value("bigquery.googleapis.com", &token()), "");
        settle(&p);
        assert_eq!(
            p.header_value("https://bigquery.googleapis.com/x", &token()),
            "0x1"
        );
        assert_eq!(p.header_value("sts.googleapis.com", &token()), "");
        assert_eq!(
            p.header_value("https://us-east1.rep.googleapis.com/x", &token()),
            ""
        );
        let seen = fake.0.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![
                r#"GET https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com/allowedLocations [("Authorization", "Bearer t")]"#
            ]
        );
        // A failed lookup: no header, a cooldown (no second lookup).
        let (ctx, fake) = fake_ctx(403);
        let p = DataProvider::new(
            &ctx,
            Config::Workforce {
                pool: "wf".into(),
                universe: "googleapis.com".into(),
            },
        );
        assert_eq!(p.header_value("spanner.googleapis.com:443", &token()), "");
        settle(&p);
        assert_eq!(p.header_value("spanner.googleapis.com:443", &token()), "");
        assert_eq!(fake.0.lock().unwrap().len(), 1);
        // Another universe: no lookup at all.
        let (ctx, fake) = fake_ctx(200);
        let p = DataProvider::new(
            &ctx,
            Config::ServiceAccount {
                email: "sa@p".into(),
                universe: "example.com".into(),
            },
        );
        assert_eq!(p.header_value("spanner.example.com:443", &token()), "");
        assert!(fake.0.lock().unwrap().is_empty());
    }
}

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
//! Differential proof against Go: every scenario in tests/fixtures/scenarios was run through
//! tbls' Go credential code (datasource/gcp.go on golang.org/x/oauth2 v0.38.0,
//! cloud.google.com/go/auth, google.golang.org/api v0.304.0) by the probe described in
//! the README, against fake token/metadata/STS/IAM servers; tests/fixtures/expected holds
//! what Go sent and returned. This test replays each scenario through gcpauth with an
//! in-memory transport that answers like those fake servers, and compares requests,
//! tokens and errors. No Go and no network needed.
//!
//! ADR-019: Go's external-account token exchange carries `X-Goog-Api-Client: gl-go/...
//! google-byoid-sdk source/... sa-impersonation/... config-lifetime/...` (usage metrics);
//! the port does not send it. That one header is removed from Go's recorded requests
//! ([`adr019_go_request`]); everything else is compared unchanged, and no port request may
//! carry an `X-Goog-Api-Client` header.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine;
use gcpauth::http::{HttpError, Request, Response, Transport, Values, parse_query};
use gcpauth::{Ctx, Error, MapEnv, ProcessState, Service, SystemClock};
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

const FAKE_HTTP: &str = "127.0.0.1:18080";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

struct Subst {
    pairs: Vec<(String, String)>,
}

impl Subst {
    fn apply(&self, s: &str) -> String {
        let mut out = s.to_string();
        for (k, v) in &self.pairs {
            out = out.replace(k, v);
        }
        out
    }
    fn unapply(&self, s: &str) -> String {
        let mut out = s.to_string();
        for (k, v) in &self.pairs {
            if k == "{{HTTP}}" || k == "{{DIR}}" {
                out = out.replace(v, k);
            }
        }
        out
    }
}

#[derive(Clone)]
struct Route {
    method: String,
    host: String,
    path: String,
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

struct Fake {
    routes: Vec<Route>,
    used: Mutex<Vec<bool>>,
    recorded: Mutex<Vec<Value>>,
    subst: Arc<Subst>,
    pubkey: RsaPublicKey,
}

fn status_text(code: u16) -> String {
    let t = match code {
        200 => "OK",
        300 => "Multiple Choices",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => return format!("{code} status code {code}"),
    };
    format!("{code} {t}")
}

fn norm_jwt(tok: &str, pubkey: &RsaPublicKey) -> String {
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() != 3 {
        return tok.to_string();
    }
    let d = |s: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .unwrap_or_default()
    };
    let h = String::from_utf8(d(parts[0])).unwrap_or_default();
    let c = String::from_utf8(d(parts[1])).unwrap_or_default();
    let sig = d(parts[2]);
    let hashed = Sha256::digest(format!("{}.{}", parts[0], parts[1]).as_bytes());
    let sig_state = if pubkey
        .verify(Pkcs1v15Sign::new::<Sha256>(), &hashed, &sig)
        .is_ok()
    {
        "sig-ok"
    } else {
        "sig-bad"
    };
    let claims: Value = serde_json::from_str(&c).unwrap_or(Value::Null);
    let mut cs = c.clone();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if let Some(iat) = claims.get("iat").and_then(Value::as_i64) {
        let rel = iat - now;
        let label = if (-12..=-8).contains(&rel) {
            "now-10".to_string()
        } else if !(-2..=2).contains(&rel) {
            format!("now{rel:+}")
        } else {
            "now".to_string()
        };
        cs = cs.replacen(
            &format!("\"iat\":{iat}"),
            &format!("\"iat\":\"<{label}>\""),
            1,
        );
        if let Some(exp) = claims.get("exp").and_then(Value::as_i64) {
            cs = cs.replacen(
                &format!("\"exp\":{exp}"),
                &format!("\"exp\":\"<iat{:+}>\"", exp - iat),
                1,
            );
        }
    }
    format!("JWT{{{h}}}{{{cs}}}{{{sig_state}}}")
}

fn norm_auth(s: &str, pubkey: &RsaPublicKey) -> String {
    if let Some(t) = s.strip_prefix("Bearer ")
        && t.matches('.').count() == 2
    {
        return format!("Bearer {}", norm_jwt(t, pubkey));
    }
    s.to_string()
}

fn split_url(url: &str) -> (String, String, String) {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    (scheme.to_string(), host.to_string(), path.to_string())
}

impl Transport for Fake {
    fn round_trip(&self, req: &Request) -> Result<Response, HttpError> {
        let (scheme, host, uri) = split_url(&req.url);
        if host == "169.254.169.254" {
            return Err(HttpError::Do {
                text: format!(
                    "Get \"{}\": dial tcp 169.254.169.254:80: i/o timeout",
                    req.url
                ),
                retryable: true,
                timeout: true,
                temporary: true,
            });
        }
        // The Go probe records the TLS server name (no port) for https:// Google hosts.
        let rec_host = if scheme == "https" {
            host.split(':').next().unwrap_or("").to_string()
        } else {
            host.clone()
        };
        let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (k, v) in &req.headers {
            if k == "Content-Length" {
                continue;
            }
            let v = if k == "Authorization" {
                norm_auth(v, &self.pubkey)
            } else {
                v.clone()
            };
            headers
                .entry(k.clone())
                .or_default()
                .push(self.subst.unapply(&v));
        }
        headers
            .entry("Accept-Encoding".into())
            .or_insert_with(|| vec!["gzip".into()]);
        headers
            .entry("User-Agent".into())
            .or_insert_with(|| vec!["Go-http-client/1.1".into()]);
        let body = req.body.clone().unwrap_or_default();
        if !body.is_empty() || req.method == "POST" {
            headers.insert("Content-Length".into(), vec![body.len().to_string()]);
        }
        let body_s = String::from_utf8_lossy(&body).into_owned();
        let ct = req
            .headers
            .iter()
            .find(|(k, _)| k == "Content-Type")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let body_norm = if ct.starts_with("application/x-www-form-urlencoded") {
            match parse_query(&body_s) {
                Ok((vals, false)) => {
                    let mut out = Values::default();
                    for (k, vs) in &vals.0 {
                        for v in vs {
                            let v = if k == "assertion" {
                                norm_jwt(v, &self.pubkey)
                            } else {
                                v.clone()
                            };
                            out.0.push((k.clone(), vec![self.subst.unapply(&v)]));
                        }
                    }
                    format!("FORM:{}", out.encode())
                }
                _ => self.subst.unapply(&body_s),
            }
        } else {
            self.subst.unapply(&body_s)
        };
        self.recorded.lock().unwrap().push(serde_json::json!({
            "method": req.method,
            "host": self.subst.unapply(&rec_host),
            "uri": self.subst.unapply(&uri),
            "headers": headers,
            "body": body_norm,
        }));
        let mut used = self.used.lock().unwrap();
        let mut idx = None;
        for (i, r) in self.routes.iter().enumerate() {
            if r.method == req.method && r.host == rec_host && r.path == uri {
                if !used[i] {
                    idx = Some(i);
                    break;
                }
                idx = Some(i);
            }
        }
        let Some(i) = idx else {
            return Ok(Response {
                status_code: 599,
                status: status_text(599),
                headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
                body: b"no route\n".to_vec(),
            });
        };
        used[i] = true;
        let r = &self.routes[i];
        let mut b = r.body.clone().into_bytes();
        if let Some(l) = req.body_limit {
            b.truncate(l);
        }
        Ok(Response {
            status_code: r.status,
            status: status_text(r.status),
            headers: r.headers.clone(),
            body: b,
        })
    }

    fn lookup_host(&self, _host: &str) -> Result<Vec<String>, gcpauth::http::LookupFailed> {
        Err(gcpauth::http::LookupFailed)
    }
}

fn json_escape_inner(s: &str) -> String {
    let j = serde_json::to_string(s).unwrap();
    j[1..j.len() - 1].to_string()
}

/// Scenarios whose Go behavior this crate declines (Unsupported) by design.
const DECLARED_UNSUPPORTED: &[(&str, &str)] = &[
    ("bq_gac_gdch", "gdch_service_account"),
    ("sp_gac_gdch", "gdch_service_account"),
];

struct Outcome {
    matched: bool,
    unsupported: Option<String>,
    diff: String,
}

fn run_scenario(path: &Path) -> Outcome {
    let sc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let name = sc["name"].as_str().unwrap().to_string();
    let expected: Value = serde_json::from_str(
        &std::fs::read_to_string(fixtures().join("expected").join(format!("{name}.json"))).unwrap(),
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!("gcpauth-oracle-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key = std::fs::read_to_string(fixtures().join("testkey.pem")).unwrap();
    let key1 = std::fs::read_to_string(fixtures().join("testkey-pkcs1.pem")).unwrap();
    let pubkey = RsaPrivateKey::from_pkcs8_pem(&key).unwrap().to_public_key();
    let subst = Arc::new(Subst {
        pairs: vec![
            ("{{HTTP}}".into(), FAKE_HTTP.into()),
            ("{{DIR}}".into(), dir.to_string_lossy().into_owned()),
            ("{{KEY1}}".into(), json_escape_inner(&key1)),
            ("{{KEY}}".into(), json_escape_inner(&key)),
        ],
    });
    for (f, content) in sc["files"].as_object().unwrap() {
        let p = dir.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, subst.apply(content.as_str().unwrap())).unwrap();
    }
    let mut env = vec![
        ("HOME".to_string(), dir.to_string_lossy().into_owned()),
        ("PATH".to_string(), "/usr/bin:/bin".to_string()),
    ];
    for (k, v) in sc["env"].as_object().unwrap() {
        env.push((k.clone(), subst.apply(v.as_str().unwrap())));
    }
    let routes: Vec<Route> = sc["routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| Route {
            method: r["method"].as_str().unwrap().into(),
            host: subst.apply(r["host"].as_str().unwrap()),
            path: r["path"].as_str().unwrap().into(),
            status: r["status"].as_u64().unwrap() as u16,
            headers: r["headers"]
                .as_object()
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
                        .collect()
                })
                .unwrap_or_default(),
            body: subst.apply(r["body"].as_str().unwrap()),
        })
        .collect();
    let fake = Arc::new(Fake {
        used: Mutex::new(vec![false; routes.len()]),
        routes,
        recorded: Mutex::new(Vec::new()),
        subst: subst.clone(),
        pubkey: pubkey.clone(),
    });
    let mut process = ProcessState::new();
    process.product_name_path = "/nonexistent/product_name".into();
    let ctx = Ctx {
        http: fake.clone(),
        env: Arc::new(MapEnv(env)),
        clock: Arc::new(SystemClock),
        process: Arc::new(process),
    };
    let service = if sc["service"] == "spanner" {
        Service::Spanner
    } else {
        Service::Bigquery
    };
    let calls = sc["calls"].as_u64().unwrap();
    let mut construct_error = Value::Null;
    let mut api_calls = Vec::new();
    let mut unsupported = None;
    match gcpauth::client_auth(service, &ctx) {
        Err(Error::Go(t)) => construct_error = Value::String(subst.unapply(&t)),
        Err(Error::Unsupported(u)) => unsupported = Some(u),
        Ok(auth) => {
            for _ in 0..calls {
                let retryable =
                    matches!(auth.authorization_ex(), Err(ref e) if e.retryable_for_bigquery());
                match auth.request_headers() {
                    Ok(h) => {
                        let mut m = serde_json::Map::new();
                        for (k, v) in h {
                            let v = norm_auth(&v, &pubkey);
                            m.insert(k, Value::Array(vec![Value::String(subst.unapply(&v))]));
                        }
                        api_calls.push(serde_json::json!({"metadata": m}));
                    }
                    Err(Error::Go(t)) => {
                        let t = subst.unapply(&t);
                        let wrapped = match service {
                            // bigquery's runWithRetry retries retryable errors until the
                            // probe's 60s context ends.
                            Service::Bigquery if retryable => format!(
                                "retry failed with context deadline exceeded; last error: Get \"https://{{{{API}}}}/bigquery/v2/projects/proj/datasets/ds?alt=json&prettyPrint=false\": {t}"
                            ),
                            Service::Bigquery => format!(
                                "Get \"https://{{{{API}}}}/bigquery/v2/projects/proj/datasets/ds?alt=json&prettyPrint=false\": {t}"
                            ),
                            Service::Spanner => format!(
                                "rpc error: code = Unauthenticated desc = transport: per-RPC creds failed due to error: {t}"
                            ),
                        };
                        api_calls.push(serde_json::json!({"error": wrapped}));
                    }
                    Err(Error::Unsupported(u)) => {
                        unsupported = Some(u);
                        break;
                    }
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    if let Some(u) = unsupported {
        return Outcome {
            matched: false,
            unsupported: Some(u),
            diff: String::new(),
        };
    }
    // Normalise Go's API calls: only the credential headers.
    let keep = [
        "Authorization",
        "X-Goog-User-Project",
        "authorization",
        "x-goog-user-project",
    ];
    let go_calls: Vec<Value> = expected["api_calls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            if let Some(e) = c.get("error").and_then(Value::as_str) {
                return serde_json::json!({"error": e});
            }
            let mut m = serde_json::Map::new();
            if let Some(md) = c.get("metadata").and_then(Value::as_object) {
                for k in keep {
                    if let Some(v) = md.get(k) {
                        m.insert(k.to_string(), v.clone());
                    }
                }
            }
            serde_json::json!({"metadata": m})
        })
        .collect();
    // Retried calls repeat the same token request; compare them once.
    let dedup = |v: &[Value]| {
        let mut out: Vec<Value> = Vec::new();
        for r in v {
            if out.last() != Some(r) {
                out.push(r.clone());
            }
        }
        out
    };
    let recorded = fake.recorded.lock().unwrap().clone();
    for r in &recorded {
        assert!(
            r["headers"].get("X-Goog-Api-Client").is_none(),
            "ADR-019: the port sent X-Goog-Api-Client: {r}"
        );
    }
    let go_requests: Vec<Value> = expected["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(adr019_go_request)
        .collect();
    let got = serde_json::json!({
        "construct_error": construct_error,
        "requests": dedup(&recorded),
        "api_calls": api_calls,
    });
    let want = serde_json::json!({
        "construct_error": expected["construct_error"],
        "requests": dedup(&go_requests),
        "api_calls": go_calls,
    });
    let matched = got == want;
    let diff = if matched {
        String::new()
    } else {
        format!(
            "GO:\n{}\nRUST:\n{}",
            serde_json::to_string_pretty(&want).unwrap(),
            serde_json::to_string_pretty(&got).unwrap()
        )
    };
    Outcome {
        matched,
        unsupported: None,
        diff,
    }
}

/// Go's recorded request without the `X-Goog-Api-Client` usage-metrics header of the STS
/// token exchange (ADR-019); nothing else is touched.
fn adr019_go_request(r: &Value) -> Value {
    let mut r = r.clone();
    if let Some(h) = r.get_mut("headers").and_then(Value::as_object_mut)
        && let Some(v) = h.get("X-Goog-Api-Client")
    {
        assert!(
            v.to_string().contains("google-byoid-sdk"),
            "unexpected X-Goog-Api-Client in a Go auth request: {v}"
        );
        h.remove("X-Goog-Api-Client");
    }
    r
}

#[test]
fn scenarios_match_go() {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(fixtures().join("scenarios"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    paths.sort();
    let only = std::env::var("GCPAUTH_SCENARIO").ok();
    let (mut ok, mut unsupported, mut bad) = (0, Vec::new(), Vec::new());
    let results: Vec<(String, Outcome)> = std::thread::scope(|s| {
        let handles: Vec<_> = paths
            .iter()
            .filter(|p| {
                only.as_ref()
                    .is_none_or(|o| p.file_stem().unwrap().to_string_lossy() == *o)
            })
            .map(|p| {
                let p = p.clone();
                s.spawn(move || {
                    let name = p.file_stem().unwrap().to_string_lossy().into_owned();
                    (name, run_scenario(&p))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for (name, o) in results {
        if o.matched {
            ok += 1;
        } else if let Some(u) = o.unsupported {
            if DECLARED_UNSUPPORTED.iter().any(|(n, _)| *n == name) {
                unsupported.push(format!("{name}: {u}"));
            } else {
                bad.push(format!("{name}: undeclared Unsupported: {u}"));
            }
        } else {
            bad.push(format!("{name}:\n{}", o.diff));
        }
    }
    eprintln!(
        "go oracle scenarios: {ok} match, {} declared unsupported, {} mismatches",
        unsupported.len(),
        bad.len()
    );
    for u in &unsupported {
        eprintln!("  unsupported (declared): {u}");
    }
    assert!(bad.is_empty(), "mismatches:\n{}", bad.join("\n\n"));
}

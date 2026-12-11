//! Differential replay: every fixture under `tests/fixtures/<case>/` holds a mock scenario,
//! the `databricks://` DSN and environment it was run with, and what the Go original (tbls
//! `datasource.Analyze` with databricks-sql-go v1.19.0 / databricks-sdk-go v0.199.0)
//! printed (`go.json`) and sent (`go_requests.json`, recorded by the same mock behind a TLS
//! terminator). The Rust port runs against the same mock and must produce the same output
//! and the same requests, or `Unsupported` for the cases marked `expect_unsupported`.
//!
//! ADR-019: the port's `User-Agent`s leave out the usage analytics Go appends
//! (databricks-sdk-go: `go/`, `os/`, `upstream/`, `upstream-version/`, `auth/`, `cicd/`,
//! `runtime/`, `agent/`, `meta-harness/`; databricks-sql-go: `agent/`). Exactly those tokens
//! are removed from the `User-Agent` of Go's recorded requests ([`adr019_go_request`]); every
//! other header and the body are compared unchanged, and no port request may carry one.

mod mock;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use drivers_databricks_rs::{Error, Options, Target, TelemetryPolicy};
use serde_json::Value as J;

#[path = "mock/testenv.rs"]
mod testenv;

/// Go orders relations of the same child table at random (map range + sort.Slice by table
/// name): compare the relation list as a set within equal table names.
fn normalize_output(json_text: &str) -> J {
    let mut j: J = serde_json::from_str(json_text).expect("output json");
    if let Some(J::Array(rels)) = j.get_mut("relations") {
        rels.sort_by_key(|r| (r["table"].as_str().unwrap_or("").to_string(), r.to_string()));
    }
    j
}

/// The `User-Agent` tokens ADR-019 drops.
const ADR019_DROPPED: [&str; 9] = [
    "go/",
    "os/",
    "upstream/",
    "upstream-version/",
    "auth/",
    "cicd/",
    "runtime/",
    "agent/",
    "meta-harness/",
];

fn adr019_ua(ua: &str) -> String {
    ua.split(' ')
        .filter(|t| !ADR019_DROPPED.iter().any(|d| t.starts_with(d)))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Go's recorded request with the ADR-019 tokens removed from its `User-Agent`.
fn adr019_go_request(r: &J) -> J {
    let mut r = r.clone();
    if let Some(J::String(ua)) = r.get_mut("headers").and_then(|h| h.get_mut("User-Agent"))
        && (ua.starts_with("unknown/0.0.0 databricks-sdk-go/")
            || ua.starts_with("godatabrickssqlconnector/"))
    {
        *ua = adr019_ua(ua);
    }
    r
}

#[test]
fn adr019_normalization() {
    assert_eq!(
        adr019_ua(
            "unknown/0.0.0 databricks-sdk-go/0.199.0 go/1.27.3 os/linux upstream/x upstream-version/1 auth/pat cicd/github runtime/15.4 agent/claude-code meta-harness/omnigent"
        ),
        "unknown/0.0.0 databricks-sdk-go/0.199.0"
    );
    assert_eq!(
        adr019_ua("godatabrickssqlconnector/1.19.0 agent/claude-code"),
        "godatabrickssqlconnector/1.19.0"
    );
}

/// The entries of the first `4:map(...)` of a logged Thrift body, sorted.
fn sort_thrift_map(body: &str) -> String {
    let Some(i) = body.find("4:map(") else {
        return body.to_string();
    };
    let start = i + "4:map(".len();
    let Some(len) = body[start..].find(") ") else {
        return body.to_string();
    };
    let mut entries: Vec<&str> = body[start..start + len].split(",\"").collect();
    let first = entries.remove(0).to_string();
    let mut all: Vec<String> = vec![first];
    all.extend(entries.iter().map(|e| format!("\"{e}")));
    all.sort();
    format!(
        "{}{}{}",
        &body[..start],
        all.join(","),
        &body[start + len..]
    )
}

fn run_case(dir: &Path) -> Result<(), String> {
    let name = dir.file_name().unwrap().to_string_lossy().to_string();
    let read = |f: &str| -> J {
        serde_json::from_slice(&std::fs::read(dir.join(f)).expect(f)).expect("json")
    };
    let scenario = read("scenario.json");
    let case = read("case.json");
    let go = read("go.json");
    let go_requests = read("go_requests.json");
    let dsn = case["dsn"].as_str().unwrap();
    let vars: BTreeMap<String, String> = serde_json::from_value(case["env"].clone()).unwrap();
    let files = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/sdkfiles");

    let m = mock::Mock::start(scenario.clone(), 0);
    // @MOCK@: the mock's address (a localhost metadata service); @FILES@: tests/sdkfiles.
    let vars: BTreeMap<String, String> = vars
        .into_iter()
        .map(|(k, v)| (k, v.replace("@MOCK@", &m.addr).replace("@FILES@", files)))
        .collect();
    let go: J = serde_json::from_str(&go.to_string().replace("@FILES@", files)).unwrap();
    m.state.lock().unwrap().self_url = scenario
        .get("self_url")
        .and_then(J::as_str)
        .unwrap_or("https://dbc-mock.cloud.databricks.com")
        .to_string();
    let env = Arc::new(testenv::TestEnv::new(&m.addr, vars));
    let logs_env = env.clone();
    let res = match datasource_rs::analyze_with_path(&datasource_rs::Dsn::new(dsn), "") {
        // Errors of the DSN layer (datasource-rs) before any request.
        Err(datasource_rs::Error::Go(e)) => Err(Error::Go(e)),
        Err(datasource_rs::Error::Unsupported(e)) => Err(Error::Unsupported(e)),
        Ok(a) => {
            let t = Target::from_analysis(&a).ok_or("not databricks")?;
            drivers_databricks_rs::analyze_databricks_with(
                &t,
                env,
                Options {
                    telemetry: TelemetryPolicy::Skip,
                },
            )
        }
    };
    if case["expect_unsupported"].as_bool().unwrap_or(false) {
        return match res {
            Err(Error::Unsupported(_)) => Ok(()),
            other => Err(format!("{name}: expected Unsupported, got {other:?}")),
        };
    }
    match (&res, go.get("error")) {
        (Ok(s), Some(J::Null)) => {
            let got = normalize_output(&String::from_utf8_lossy(&s.to_json_output(false)));
            let want = normalize_output(go["json"].as_str().unwrap());
            if got != want {
                return Err(format!("{name}: output differs\n got {got}\nwant {want}"));
            }
        }
        (Err(Error::Go(e)), Some(J::String(want))) => {
            if e != want {
                return Err(format!("{name}: error differs\n got {e}\nwant {want}"));
            }
        }
        (r, w) => return Err(format!("{name}: result {r:?} vs Go {w:?}")),
    }
    // stderr (Go's standard logger lines, time stamps removed).
    if let Ok(want) = std::fs::read_to_string(dir.join("go_stderr.txt")) {
        let want = want.replace("@FILES@", files);
        let got: String = logs_env
            .logs
            .lock()
            .unwrap()
            .iter()
            .map(|l| format!("<T> {l}\n"))
            .collect();
        if got != want {
            return Err(format!(
                "{name}: stderr differs\n got {got:?}\nwant {want:?}"
            ));
        }
    }
    // Requests.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let mut got: Vec<J> = m.log().iter().map(mock::Logged::to_json).collect();
    // ADR-019: the port never uploads usage telemetry (Go's /telemetry-ext POSTs).
    let mut want: Vec<J> = go_requests
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|r| !r.to_string().contains("/telemetry-ext"))
                .map(adr019_go_request)
                .collect()
        })
        .unwrap_or_default();
    for r in &got {
        if let Some(ua) = r["headers"]["User-Agent"].as_str() {
            for t in ua.split(' ') {
                if ADR019_DROPPED.iter().any(|d| t.starts_with(d)) {
                    return Err(format!("{name}: ADR-019: the port sent User-Agent {ua:?}"));
                }
            }
        }
    }
    let mock_addr = J::String("@MOCK@".into());
    for r in got.iter_mut() {
        if r["headers"]["Host"] == J::String(m.addr.clone()) {
            r["headers"]["Host"] = mock_addr.clone();
        }
    }
    if case["retry_jitter"].as_bool().unwrap_or(false) {
        // Go's retry jitter is random: the number of attempts in the window varies by one.
        if got.len().abs_diff(want.len()) > 1 {
            return Err(format!(
                "{name}: {} requests, Go sent {}",
                got.len(),
                want.len()
            ));
        }
        // Drop one repeated (retried) request from the longer list.
        let shorter = got.len().min(want.len());
        let longer = if got.len() > want.len() {
            &mut got
        } else {
            &mut want
        };
        if longer.len() != shorter
            && let Some(i) = (1..longer.len())
                .rev()
                .find(|&i| longer[i] == longer[i - 1])
        {
            longer.remove(i);
        }
    }
    if case["unordered"].as_bool().unwrap_or(false) {
        got.sort_by_key(J::to_string);
        want.sort_by_key(J::to_string);
    }
    if case["session_param_order"].as_bool().unwrap_or(false) {
        // D8: Go writes the session-parameter map in random order; the port in key order.
        for r in got.iter_mut().chain(want.iter_mut()) {
            if let Some(J::String(b)) = r.get_mut("body") {
                *b = sort_thrift_map(b);
            }
        }
    }
    if got.len() != want.len() {
        return Err(format!(
            "{name}: {} requests, Go sent {}",
            got.len(),
            want.len()
        ));
    }
    for (i, (g, w)) in got.iter().zip(&want).enumerate() {
        if g != w {
            return Err(format!("{name}: request {i} differs\n got {g}\nwant {w}"));
        }
    }
    Ok(())
}

#[test]
fn replay_all_fixtures() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut dirs: Vec<_> = std::fs::read_dir(&root)
        .expect("fixtures")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    assert!(dirs.len() >= 50, "fixtures missing");
    let mut failures = Vec::new();
    for d in &dirs {
        if let Err(e) = run_case(d) {
            failures.push(e);
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} fixtures differ:\n{}",
        failures.len(),
        dirs.len(),
        failures.join("\n\n")
    );
}

/// With telemetry explicitly skipped, a telemetry-enabled server gives Go's output and
/// Go's requests minus the `/telemetry-ext` uploads.
#[test]
fn telemetry_skip_option() {
    let dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/unsupported_telemetry_enabled");
    let scenario: J =
        serde_json::from_slice(&std::fs::read(dir.join("scenario.json")).unwrap()).unwrap();
    let go: J = serde_json::from_slice(&std::fs::read(dir.join("go.json")).unwrap()).unwrap();
    let go_requests: J =
        serde_json::from_slice(&std::fs::read(dir.join("go_requests.json")).unwrap()).unwrap();
    let case: J = serde_json::from_slice(&std::fs::read(dir.join("case.json")).unwrap()).unwrap();
    let m = mock::Mock::start(scenario, 0);
    let env = Arc::new(testenv::TestEnv::new(&m.addr, BTreeMap::new()));
    let a = datasource_rs::analyze_with_path(
        &datasource_rs::Dsn::new(case["dsn"].as_str().unwrap()),
        "",
    )
    .unwrap();
    let t = Target::from_analysis(&a).unwrap();
    let s = drivers_databricks_rs::analyze_databricks_with(
        &t,
        env,
        Options {
            telemetry: TelemetryPolicy::Skip,
        },
    )
    .expect("analyze");
    assert_eq!(
        normalize_output(&String::from_utf8_lossy(&s.to_json_output(false))),
        normalize_output(go["json"].as_str().unwrap())
    );
    let got: Vec<J> = m.log().iter().map(mock::Logged::to_json).collect();
    let want: Vec<J> = go_requests
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["target"] != "/telemetry-ext")
        .map(adr019_go_request)
        .collect();
    assert_eq!(got, want);
}

/// `TelemetryPolicy::Off` (the front door, ADR-019): a telemetry-enabled server gives Go's
/// output and Go's requests minus the `/telemetry-ext` uploads and minus the feature-flag GET
/// that only decides them.
#[test]
fn telemetry_off_option() {
    let dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/unsupported_telemetry_enabled");
    let scenario: J =
        serde_json::from_slice(&std::fs::read(dir.join("scenario.json")).unwrap()).unwrap();
    let go: J = serde_json::from_slice(&std::fs::read(dir.join("go.json")).unwrap()).unwrap();
    let go_requests: J =
        serde_json::from_slice(&std::fs::read(dir.join("go_requests.json")).unwrap()).unwrap();
    let case: J = serde_json::from_slice(&std::fs::read(dir.join("case.json")).unwrap()).unwrap();
    let m = mock::Mock::start(scenario, 0);
    let env = Arc::new(testenv::TestEnv::new(&m.addr, BTreeMap::new()));
    let a = datasource_rs::analyze_with_path(
        &datasource_rs::Dsn::new(case["dsn"].as_str().unwrap()),
        "",
    )
    .unwrap();
    let t = Target::from_analysis(&a).unwrap();
    let s = drivers_databricks_rs::analyze_databricks_with(
        &t,
        env,
        Options {
            telemetry: TelemetryPolicy::Off,
        },
    )
    .expect("analyze");
    assert_eq!(
        normalize_output(&String::from_utf8_lossy(&s.to_json_output(false))),
        normalize_output(go["json"].as_str().unwrap())
    );
    let got: Vec<J> = m.log().iter().map(mock::Logged::to_json).collect();
    let flags = |r: &J| {
        r["target"]
            .as_str()
            .is_some_and(|t| t.starts_with("/api/2.0/connector-service/feature-flags/"))
    };
    let want: Vec<J> = go_requests
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["target"] != "/telemetry-ext" && !flags(r))
        .map(adr019_go_request)
        .collect();
    assert!(go_requests.as_array().unwrap().iter().any(flags));
    assert_eq!(got, want);
}

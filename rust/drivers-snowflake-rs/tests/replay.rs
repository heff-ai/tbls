//! Differential replay: every case of `tests/fixtures/cases.json` runs against the scripted
//! endpoint (`tests/common/mock.rs`) and must give what the Go probe (tbls'
//! `datasource.Analyze` with gosnowflake v2.4.0) gave against the same endpoint
//! (`tests/fixtures/expected/<case>.json`): the analysis (both JSON outputs) or the exact
//! error text, gosnowflake's stderr log lines, and every HTTP request (method, target,
//! header names and values in wire order, body), after normalizing per-run values
//! (UUIDs, clock times, the executable path, the JWT's times).
//!
//! ADR-019: the port sends no client telemetry. Go's `/telemetry/send` requests and its
//! `telemetry.go` stderr lines are left out of the expectation (and counted), and the port
//! must send no `/telemetry/send` request at all. The Go runs had platform detection off
//! (`SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true`), which is what the port always sends.
//!
//! ADR-019 (client identification): the login's `CLIENT_ENVIRONMENT` leaves out Go's
//! `omitempty` descriptive fields (`OS_DETAILS`, `ISA`, `CORE_*`, `CGO_ENABLED`,
//! `LINKING_MODE`, `LIBC_*`) and sends `APPLICATION_PATH` and `OS_VERSION` (Go: the
//! executable's path, the kernel release) as `unknown`. [`adr019_go_body`]
//! applies exactly that to Go's recorded bodies (only Go's); the port's bodies are compared
//! as sent, and must not contain any of those fields.

mod common;

use std::collections::BTreeMap;

use common::mock::Mock;
use std::sync::Arc;

use drivers_snowflake_rs::{Options, PlainHttp, Snowflake, Transport, log::Logger};
use regex::Regex;
use serde_json::Value;

const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// Cases this port answers `Unsupported` for (with the reason it must give).
fn unsupported_cases() -> BTreeMap<&'static str, &'static str> {
    BTreeMap::new()
}

fn norm_text(s: &str) -> String {
    let uuid = Regex::new(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}").unwrap();
    let s = uuid.replace_all(s, "<uuid>");
    let cst = Regex::new(r"clientStartTime=\d+").unwrap();
    let s = cst.replace_all(&s, "clientStartTime=<ms>");
    let ts = Regex::new(r#""timestamp":\d+"#).unwrap();
    let s = ts.replace_all(&s, "\"timestamp\":0");
    let stack = Regex::new(r#""Stacktrace":"(\\.|[^"\\])*""#).unwrap();
    let mut s = stack
        .replace_all(&s, "\"Stacktrace\":\"<stack>\"")
        .into_owned();
    // The client environment is the machine's (recorded here with Go and Rust on the same
    // host, where it matched exactly: set TBLS_SNOWFLAKE_STRICT_ENV=1 to compare it).
    if std::env::var_os("TBLS_SNOWFLAKE_STRICT_ENV").is_none() {
        for (re, rep) in [
            // `OS_VERSION` is `unknown` on both sides (ADR-019, `adr019_go_body`).
            (r#""OS":"[^"]*""#, "\"OS\":\"<env>\""),
            (
                r"Go/2\.4\.0 \([a-z0-9]+-[a-z0-9]+\)",
                "Go/2.4.0 (<os>-<arch>)",
            ),
        ] {
            s = Regex::new(re).unwrap().replace_all(&s, rep).into_owned();
        }
    }
    s
}

/// Replace a JWT by its header and claims with `iat` 0 and `exp` - `iat` kept.
fn norm_jwt(s: &str) -> String {
    use base64::Engine;
    let re =
        Regex::new(r#""TOKEN":"([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)""#).unwrap();
    re.replace_all(s, |c: &regex::Captures| {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let h = String::from_utf8(b64.decode(&c[1]).unwrap()).unwrap();
        let p = String::from_utf8(b64.decode(&c[2]).unwrap()).unwrap();
        let v: Value = serde_json::from_str(&p).unwrap();
        let iat = v["iat"].as_i64().unwrap();
        let exp = v["exp"].as_i64().unwrap();
        let p = p
            .replace(&format!("\"iat\":{iat}"), "\"iat\":0")
            .replace(&format!("\"exp\":{exp}"), &format!("\"exp\":{}", exp - iat));
        format!("\"TOKEN\":\"JWT {h} {p} sig:{}\"", c[3].len())
    })
    .into_owned()
}

/// The `CLIENT_ENVIRONMENT` members ADR-019 drops (Go writes each with a leading comma).
const ADR019_DROPPED: [&str; 9] = [
    r#","OS_DETAILS":\{[^}]*\}"#,
    r#","ISA":"[^"]*""#,
    r#","CORE_VERSION":"(\\.|[^"\\])*""#,
    r#","CORE_LOAD_ERROR":"(\\.|[^"\\])*""#,
    r#","CORE_FILE_NAME":"(\\.|[^"\\])*""#,
    r#","CGO_ENABLED":(true|false)"#,
    r#","LINKING_MODE":"[^"]*""#,
    r#","LIBC_FAMILY":"[^"]*""#,
    r#","LIBC_VERSION":"[^"]*""#,
];

/// Go's recorded body as the port sends it under ADR-019: the dropped `CLIENT_ENVIRONMENT`
/// members removed and a non-empty `APPLICATION_PATH` and `OS_VERSION` replaced by `unknown`.
fn adr019_go_body(body: &str) -> String {
    let mut s = body.to_string();
    for re in ADR019_DROPPED {
        s = Regex::new(re).unwrap().replace_all(&s, "").into_owned();
    }
    let s = Regex::new(r#""APPLICATION_PATH":"(\\.|[^"\\])+""#)
        .unwrap()
        .replace_all(&s, "\"APPLICATION_PATH\":\"unknown\"")
        .into_owned();
    Regex::new(r#""OS_VERSION":"(\\.|[^"\\])*""#)
        .unwrap()
        .replace_all(&s, "\"OS_VERSION\":\"unknown\"")
        .into_owned()
}

#[test]
fn adr019_normalization() {
    let go = r#"{"CLIENT_ENVIRONMENT":{"APPLICATION":"tbls","APPLICATION_PATH":"/home/u/bin/tbls","OS":"linux","OS_VERSION":"Linux-6.1","OS_DETAILS":{"ID":"debian","NAME":"Debian"},"ISA":"amd64","OCSP_MODE":"FAIL_OPEN","GO_VERSION":"go1.27.3","PLATFORM":["disabled"],"CORE_LOAD_ERROR":"Minicore is disabled at compile time (built with -tags minicore_disabled)","CGO_ENABLED":true,"LINKING_MODE":"dynamic","LIBC_FAMILY":"glibc","LIBC_VERSION":"2.36"}}"#;
    assert_eq!(
        adr019_go_body(go),
        r#"{"CLIENT_ENVIRONMENT":{"APPLICATION":"tbls","APPLICATION_PATH":"unknown","OS":"linux","OS_VERSION":"unknown","OCSP_MODE":"FAIL_OPEN","GO_VERSION":"go1.27.3","PLATFORM":["disabled"]}}"#
    );
    // The authenticator request's empty path stays empty.
    let e = r#"{"APPLICATION_PATH":""}"#;
    assert_eq!(adr019_go_body(e), e);
}

fn norm_request(r: &Value, port: &str, go: bool) -> (String, String) {
    let method = r["method"].as_str().unwrap_or("");
    let target = norm_text(r["target"].as_str().unwrap_or(""));
    let mut headers = Vec::new();
    for h in r["headers"].as_array().unwrap() {
        let k = h[0].as_str().unwrap();
        let mut v = h[1].as_str().unwrap().replace(port, "$PORT$");
        if k.eq_ignore_ascii_case("Content-Length") {
            v = "<n>".into();
        }
        headers.push(format!("{k}: {v}"));
    }
    let raw = r["body"].as_str().unwrap_or("");
    let raw = if go {
        adr019_go_body(raw)
    } else {
        for re in ADR019_DROPPED {
            assert!(
                !Regex::new(re).unwrap().is_match(raw),
                "ADR-019: the port sent {re}"
            );
        }
        if raw.contains("\"OS_VERSION\":") {
            assert!(
                raw.contains("\"OS_VERSION\":\"unknown\""),
                "ADR-019: the port sent a host OS_VERSION: {raw}"
            );
        }
        raw.to_string()
    };
    let body = norm_jwt(&norm_text(&raw));
    let path = target.split('?').next().unwrap_or("").to_string();
    (
        path,
        format!("{method} {target}\n{}\n\n{body}", headers.join("\n")),
    )
}

fn norm_requests(rs: &[Value], port: &str, go: bool) -> (Vec<String>, Vec<String>) {
    let mut main = Vec::new();
    let mut chunks = Vec::new();
    for r in rs {
        let (path, text) = norm_request(r, port, go);
        if path.starts_with("/chunks/") {
            chunks.push(text);
        } else {
            main.push(text);
        }
    }
    chunks.sort();
    (main, chunks)
}

fn norm_stderr(s: &str) -> Vec<String> {
    let t = Regex::new(r"^time=\S+ ").unwrap();
    let d = Regex::new(r"Connection failed after \S+ milliseconds").unwrap();
    s.lines()
        .map(|l| {
            let l = t.replace(l, "time=T ");
            let l = d.replace(&l, "Connection failed after D milliseconds");
            norm_text(&l)
        })
        .collect()
}

struct Outcome {
    error: Option<String>,
    unsupported: Option<String>,
    json: Option<String>,
    json_inline: Option<String>,
    stderr: String,
}

fn first_diff(a: &str, b: &str) -> String {
    let (al, bl): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    for i in 0..al.len().max(bl.len()) {
        if al.get(i) != bl.get(i) {
            let cut = |s: Option<&&str>| -> String {
                let s = s.copied().unwrap_or("<none>");
                let p = s
                    .char_indices()
                    .zip(
                        al.get(i)
                            .copied()
                            .unwrap_or("")
                            .chars()
                            .chain(std::iter::repeat('\0')),
                    )
                    .find(|((_, x), y)| x != y)
                    .map(|((p, _), _)| p)
                    .unwrap_or(0);
                let start = p.saturating_sub(80);
                s.get(start..).unwrap_or(s).chars().take(240).collect()
            };
            return format!(
                "line {i}:\n  go:   {}\n  rust: {}",
                cut(al.get(i)),
                cut(bl.get(i))
            );
        }
    }
    String::new()
}

fn run_rust(dsn: &str, transport: Option<Arc<dyn Transport>>) -> Outcome {
    let (logger, lines) = Logger::capture();
    let opts = Options { logger, transport };
    let r = (|| -> drivers_snowflake_rs::Result<schema_rs::Schema> {
        let t = match datasource_rs::analyze(&datasource_rs::Dsn::new(dsn)) {
            Ok(datasource_rs::Analysis::Sql(t)) => t,
            Ok(_) => panic!("not a SQL target"),
            Err(datasource_rs::Error::Go(m)) => return Err(drivers_snowflake_rs::Error::Go(m)),
            Err(datasource_rs::Error::Unsupported(m)) => {
                return Err(drivers_snowflake_rs::Error::Unsupported(m));
            }
        };
        let mut s = schema_rs::Schema::new();
        s.name.clone_from(&t.schema_name);
        Snowflake::open(&t.driver_dsn, opts)?.analyze(&mut s)?;
        Ok(s)
    })();
    let stderr = lines.lock().unwrap().concat();
    match r {
        Ok(s) => Outcome {
            error: None,
            unsupported: None,
            json: Some(String::from_utf8(s.to_json_output(false)).unwrap()),
            json_inline: Some(String::from_utf8(s.to_json_output(true)).unwrap()),
            stderr,
        },
        Err(drivers_snowflake_rs::Error::Go(m)) => Outcome {
            error: Some(m),
            unsupported: None,
            json: None,
            json_inline: None,
            stderr,
        },
        Err(drivers_snowflake_rs::Error::Unsupported(m)) => Outcome {
            error: None,
            unsupported: Some(m),
            json: None,
            json_inline: None,
            stderr,
        },
    }
}

/// With gosnowflake's transport ported by `crates/gohttp` (the default), then with this
/// crate's plain-HTTP transport (one test: the cases reset process-wide state).
#[test]
fn replay_cases_both_transports() {
    replay_cases(None);
    replay_cases(Some(Arc::new(PlainHttp::new())));
}

fn replay_cases(transport: Option<Arc<dyn Transport>>) {
    let cases: Vec<Value> =
        serde_json::from_slice(&std::fs::read(format!("{FIX}/cases.json")).unwrap()).unwrap();
    let key = std::fs::read_to_string(format!("{FIX}/jwt_key.pkcs8.b64url")).unwrap();
    let only = std::env::var("TBLS_CASES").unwrap_or_default();
    let unsupported = unsupported_cases();
    let mut failures = Vec::new();
    let (mut same, mut declined) = (0, 0);
    // ADR-019: Go's telemetry uploads and telemetry.go stderr lines left out.
    let mut tele = (0usize, 0usize);
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        if !only.is_empty() && !only.split(',').any(|o| o == name) {
            continue;
        }
        let exp: Value =
            serde_json::from_slice(&std::fs::read(format!("{FIX}/expected/{name}.json")).unwrap())
                .unwrap();
        let scenario = c["scenario"].as_str().unwrap();
        let mock = (!scenario.is_empty()).then(|| {
            let sc: Value = serde_json::from_slice(
                &std::fs::read(format!("{FIX}/scenarios/{scenario}")).unwrap(),
            )
            .unwrap();
            Mock::start(sc)
        });
        let port = mock
            .as_ref()
            .map(|m| m.port.to_string())
            .unwrap_or_else(|| "1".into());
        let dsn = c["dsn"]
            .as_str()
            .unwrap()
            .replace("$PORT$", &port)
            .replace("$PRIVKEY$", key.trim());
        let out = run_rust(&dsn, transport.clone());
        std::thread::sleep(std::time::Duration::from_millis(50));
        let got_reqs = mock.as_ref().map(|m| m.log()).unwrap_or_default();
        if let Some(why) = &out.unsupported {
            if unsupported.contains_key(name) {
                declined += 1;
                continue;
            }
            failures.push(format!("{name}: Unsupported: {why}"));
            continue;
        }
        if unsupported.contains_key(name) {
            failures.push(format!("{name}: expected Unsupported, got an answer"));
            continue;
        }
        let mut diffs = Vec::new();
        let want_err = exp["error"]
            .as_str()
            .map(|e| norm_text(e).replace("$PORT$", &port));
        let got_err = out.error.as_deref().map(norm_text);
        if want_err != got_err {
            diffs.push(format!("error:\n  go:   {want_err:?}\n  rust: {got_err:?}"));
        }
        if exp["json"].as_str() != out.json.as_deref() {
            diffs.push(format!(
                "json:\n  go:   {:?}\n  rust: {:?}",
                exp["json"].as_str(),
                out.json
            ));
        }
        if exp["json_inline"].as_str() != out.json_inline.as_deref() {
            diffs.push("json_inline differs".to_string());
        }
        let want_stderr = exp["stderr"].as_str().unwrap().replace("$PORT$", &port);
        let go_tele_lines = want_stderr
            .lines()
            .filter(|l| l.contains("source=telemetry.go:"))
            .count();
        let want_stderr: String = want_stderr
            .split_inclusive('\n')
            .filter(|l| !l.contains("source=telemetry.go:"))
            .collect();
        let want_err_lines = norm_stderr(&want_stderr);
        let got_err_lines = norm_stderr(&out.stderr);
        if want_err_lines != got_err_lines {
            diffs.push(format!(
                "stderr:\n  go:   {want_err_lines:#?}\n  rust: {got_err_lines:#?}"
            ));
        }
        let want_reqs: Vec<Value> = exp["requests"].as_array().cloned().unwrap_or_default();
        let want_reqs: Vec<Value> = want_reqs
            .iter()
            .map(|r| serde_json::from_str(&r.to_string().replace("$PORT$", &port)).unwrap())
            .collect();
        let is_tele = |r: &Value| {
            r["target"]
                .as_str()
                .unwrap_or("")
                .split('?')
                .next()
                .unwrap_or("")
                .ends_with("/telemetry/send")
        };
        let go_tele = want_reqs.iter().filter(|r| is_tele(r)).count();
        let want_reqs: Vec<Value> = want_reqs.into_iter().filter(|r| !is_tele(r)).collect();
        tele.0 += go_tele;
        tele.1 += go_tele_lines;
        let rust_tele = got_reqs.iter().filter(|r| is_tele(r)).count();
        if rust_tele != 0 {
            diffs.push(format!(
                "{rust_tele} /telemetry/send request(s) (ADR-019: none)"
            ));
        }
        let (wm, wc) = norm_requests(&want_reqs, &port, true);
        let (gm, gc) = norm_requests(&got_reqs, &port, false);
        if wm != gm {
            let n = wm.len().max(gm.len());
            for i in 0..n {
                if wm.get(i) != gm.get(i) {
                    diffs.push(format!(
                        "request {i} of {}/{}: {}",
                        wm.len(),
                        gm.len(),
                        first_diff(
                            wm.get(i).map(String::as_str).unwrap_or("<none>"),
                            gm.get(i).map(String::as_str).unwrap_or("<none>")
                        )
                    ));
                    break;
                }
            }
        }
        if wc != gc {
            diffs.push(format!(
                "chunk requests differ: go {} rust {}",
                wc.len(),
                gc.len()
            ));
        }
        if diffs.is_empty() {
            same += 1;
        } else {
            failures.push(format!("{name}:\n{}", diffs.join("\n")));
        }
    }
    eprintln!(
        "replay: {same} identical, {declined} declined (Unsupported as listed); ADR-019: Go's \
         {} /telemetry/send request(s) and {} telemetry.go line(s) left out, the port sent none",
        tele.0, tele.1
    );
    assert!(
        failures.is_empty(),
        "{} case(s) differ:\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

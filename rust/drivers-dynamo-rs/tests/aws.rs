//! Differential tests against aws-sdk-go-v2 (as tbls runs it) on scripted local endpoints.
//!
//! For every `tests/fixtures/aws/cases/<case>.json` the case's servers are started
//! (`tests/support`: HTTP, HTTPS with the test CA, an HTTPS proxy terminating TLS for AWS
//! host names), its files written, and its DSN taken through datasource-rs and analyzed with
//! the case's environment and the Go probe's runtime (clock fixed at `now`, random bytes
//! 0,1,2,..., no sleeping). The error text or `output/json`, every request the servers
//! received (byte for byte: SigV4 signatures included) and the SDK's warnings must equal
//! `tests/fixtures/aws/expected/<case>.json`, recorded from the Go probe against the same
//! servers. Cases listed in `tests/fixtures/aws/unsupported.txt` are inputs Go panics on: the
//! port must record Go's panic (D7) instead.
//!
//! ADR-019 (in-band client identification): the port's `User-Agent` leaves out the tokens
//! aws-sdk-go-v2 adds for usage analytics (`os/`, `lang/`, `md/`, `exec-env/` and the
//! business-metric ids `m/...`). [`adr019_go_request`] removes exactly those tokens from the
//! `User-Agent` line of Go's recorded requests; everything else (every other header, the
//! SigV4 signature, which does not sign `User-Agent`, and the body) is compared unchanged.

mod support;

use std::path::{Path, PathBuf};

use datasource_rs::{Analysis, Dsn};
use drivers_dynamo_rs::{Env, Runtime, analyze_dynamodb_with};
use schema_rs::Error;
use serde_json::Value;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

struct Outcome {
    files: Option<Value>,
    error: Option<String>,
    json: Option<String>,
    requests: Vec<String>,
    warnings: Vec<String>,
    unsupported: Option<String>,
}

fn run(name: &str, case: &Value) -> Outcome {
    let fx = fixtures().to_string_lossy().into_owned();
    let tmp = std::env::temp_dir().join(format!("tbls-ddb-rs-{name}"));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("home")).unwrap();
    let tmps = tmp.to_string_lossy().into_owned();
    let subst = |s: &str| s.replace("$TMP", &tmps).replace("$FIXTURES", &fx);
    let norm = |s: &str| s.replace(&tmps, "$TMP").replace(&fx, "$FIXTURES");
    for (path, content) in case["files"].as_object().into_iter().flatten() {
        let p = PathBuf::from(subst(path));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, subst(content.as_str().unwrap())).unwrap();
    }
    let mut vars: Vec<(String, String)> = vec![
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("HOME".into(), format!("{tmps}/home")),
    ];
    for (k, v) in case["env"].as_object().into_iter().flatten() {
        vars.retain(|(x, _)| x != k);
        vars.push((k.clone(), subst(v.as_str().unwrap())));
    }
    let servers = support::start(case, &fixtures().join("certs").to_string_lossy());
    let dsn = subst(case["dsn"].as_str().unwrap());
    let rt = Runtime::fixed(case["now"].as_i64().unwrap(), false);
    let analysis = datasource_rs::analyze(&Dsn {
        url: dsn,
        ..Dsn::default()
    });
    let res = match analysis {
        Ok(Analysis::Dynamodb {
            region,
            schema_name,
            env,
        }) => {
            let e = Env::with_base(vars, &env);
            analyze_dynamodb_with(&region, &schema_name, &e, rt)
        }
        Ok(_) => panic!("{name}: not a DynamoDB analysis"),
        Err(datasource_rs::Error::Go(m)) => Err(Error::Go(m)),
        Err(datasource_rs::Error::Unsupported(m)) => Err(Error::Unsupported(m)),
    };
    // The warnings of a fixed runtime are returned by analyze_dynamodb_with's runtime; it is
    // consumed, so they travel through the thread-local sink.
    let warnings = drivers_dynamo_rs::rt::take_test_log();
    let requests = servers.log.lock().unwrap().clone();
    drop(servers);
    let mut o = Outcome {
        files: None,
        error: None,
        json: None,
        requests: requests.iter().map(|r| norm(r)).collect(),
        warnings: warnings.iter().map(|w| norm(w)).collect(),
        unsupported: None,
    };
    match res {
        Ok(s) => o.json = Some(String::from_utf8(s.to_json_output(false)).unwrap()),
        Err(Error::Go(e)) => o.error = Some(norm(&e)),
        Err(Error::Unsupported(u)) => o.unsupported = Some(u),
    }
    if let Some(paths) = case["check_files"].as_array() {
        let mut files = serde_json::Map::new();
        let mut dir = Vec::new();
        for (i, p) in paths.iter().enumerate() {
            let p = p.as_str().unwrap();
            let real = PathBuf::from(subst(p));
            let content = std::fs::read_to_string(&real).unwrap_or_else(|_| "<missing>".into());
            files.insert(p.to_string(), Value::String(content));
            if i == 0 {
                for e in std::fs::read_dir(real.parent().unwrap()).unwrap() {
                    dir.push(e.unwrap().file_name().to_string_lossy().into_owned());
                }
                dir.sort();
            }
        }
        let mut m = serde_json::Map::new();
        m.insert("files".into(), Value::Object(files));
        m.insert(
            "dir".into(),
            Value::Array(dir.into_iter().map(Value::String).collect()),
        );
        o.files = Some(Value::Object(m));
    }
    let _ = std::fs::remove_dir_all(&tmp);
    o
}

/// The `User-Agent` tokens ADR-019 drops (aws-sdk-go-v2's usage analytics).
const ADR019_DROPPED: [&str; 5] = ["os/", "lang/", "md/", "exec-env/", "m/"];

/// Go's recorded request with the ADR-019 tokens removed from its `User-Agent` line (only
/// that line is touched). Returns the request and whether a token was removed.
fn adr019_go_request(raw: &str) -> (String, bool) {
    let mut changed = false;
    let lines: Vec<String> = raw
        .split("\r\n")
        .map(|l| match l.strip_prefix("User-Agent: ") {
            Some(ua) if ua.starts_with("aws-sdk-go-v2/") => {
                let kept: Vec<&str> = ua
                    .split(' ')
                    .filter(|t| !ADR019_DROPPED.iter().any(|d| t.starts_with(d)))
                    .collect();
                let out = format!("User-Agent: {}", kept.join(" "));
                changed |= out != l;
                out
            }
            _ => l.to_string(),
        })
        .collect();
    (lines.join("\r\n"), changed)
}

/// The port's request must not carry any dropped token.
fn assert_no_dropped_tokens(name: &str, raw: &str) {
    for l in raw.split("\r\n") {
        if let Some(ua) = l.strip_prefix("User-Agent: ") {
            for t in ua.split(' ') {
                assert!(
                    !ADR019_DROPPED.iter().any(|d| t.starts_with(d)),
                    "{name}: dropped User-Agent token {t:?} sent"
                );
            }
        }
    }
}

#[test]
fn adr019_normalization() {
    let go = "POST / HTTP/1.1\r\nHost: h\r\nUser-Agent: aws-sdk-go-v2/1.48.0 ua/2.1 os/linux lang/go#1.27.3 md/GOOS#linux md/GOARCH#amd64 exec-env/AWS_ECS_FARGATE api/dynamodb#1.74.0 app/my-app-1 m/E,P,g\r\nX-Amz-Date: d\r\n\r\n{}";
    let (n, changed) = adr019_go_request(go);
    assert!(changed);
    assert_eq!(
        n,
        "POST / HTTP/1.1\r\nHost: h\r\nUser-Agent: aws-sdk-go-v2/1.48.0 ua/2.1 api/dynamodb#1.74.0 app/my-app-1\r\nX-Amz-Date: d\r\n\r\n{}"
    );
    // Other user agents (Go's net/http default of the ECS/HTTP credential provider) stay.
    let other = "GET / HTTP/1.1\r\nUser-Agent: Go-http-client/1.1\r\n\r\n";
    assert_eq!(adr019_go_request(other), (other.to_string(), false));
}

/// Cases whose request sequence depends on Go's goroutine timing.
const TIMING: &[&str] = &["endpoint_discovery_enabled"];

#[test]
fn aws_cases() {
    let dir = fixtures().join("aws/cases");
    let unsupported: Vec<String> = std::fs::read_to_string(fixtures().join("aws/unsupported.txt"))
        .unwrap_or_default()
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default().trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let only = std::env::var("TBLS_DDB_CASE").ok();
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| {
            let n = e.ok()?.file_name().to_string_lossy().into_owned();
            n.strip_suffix(".json").map(str::to_string)
        })
        .collect();
    names.sort();
    let (mut same, mut declined, mut failures) = (0, 0, Vec::new());
    let mut ua_normalized = 0usize;
    for name in &names {
        if only.as_ref().is_some_and(|o| o != name) {
            continue;
        }
        let case: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join(format!("{name}.json"))).unwrap(),
        )
        .unwrap();
        let exp: Value = serde_json::from_str(
            &std::fs::read_to_string(fixtures().join(format!("aws/expected/{name}.json"))).unwrap(),
        )
        .unwrap();
        let o = run(name, &case);
        if let Some(u) = &o.unsupported {
            // Only recorded Go crashes (D7) may stop a case; nothing falls back to Go.
            if unsupported.contains(name) && u.contains("panic: ") {
                declined += 1;
            } else {
                failures.push(format!("{name}: unexpectedly unsupported: {u}"));
            }
            continue;
        }
        if unsupported.contains(name) {
            failures.push(format!("{name}: listed as unsupported but answered"));
            continue;
        }
        let mut diffs = Vec::new();
        let s = |v: &Value| v.as_str().map(str::to_string);
        if o.error != s(&exp["error"]) {
            diffs.push(format!(
                "error:\n  go:   {:?}\n  rust: {:?}",
                s(&exp["error"]),
                o.error
            ));
        }
        if o.json != s(&exp["json"]) {
            diffs.push(format!(
                "json:\n  go:   {:?}\n  rust: {:?}",
                s(&exp["json"]),
                o.json
            ));
        }
        let ereq: Vec<String> = exp["requests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let (n, changed) = adr019_go_request(r.as_str().unwrap());
                ua_normalized += usize::from(changed);
                n
            })
            .collect();
        for r in &o.requests {
            assert_no_dropped_tokens(name, r);
        }
        // Go's DescribeEndpoints runs in a goroutine: which later requests use its result
        // depends on timing (class G). awscore's deterministic choice (every request to the
        // regular endpoint, no DescribeEndpoints) is compared on its output and error only.
        if TIMING.contains(&name.as_str()) {
            if diffs.is_empty() {
                same += 1;
            } else {
                failures.push(format!("{name}:\n{}", diffs.join("\n")));
            }
            continue;
        } else if o.requests != ereq {
            let n = o.requests.len().max(ereq.len());
            for i in 0..n {
                let (g, r) = (ereq.get(i), o.requests.get(i));
                if g != r {
                    diffs.push(format!(
                        "request {i} of {}/{}:\n--- go\n{}\n--- rust\n{}",
                        ereq.len(),
                        o.requests.len(),
                        g.map(String::as_str).unwrap_or("<none>"),
                        r.map(String::as_str).unwrap_or("<none>")
                    ));
                    break;
                }
            }
        }
        let ew: Vec<String> = exp["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap().to_string())
            .collect();
        if o.warnings != ew {
            diffs.push(format!(
                "warnings:\n  go:   {ew:?}\n  rust: {:?}",
                o.warnings
            ));
        }
        if let Some(f) = &o.files
            && (f["files"] != exp["files"] || f["dir"] != exp["dir"])
        {
            diffs.push(format!(
                "files:\n  go:   {} {}\n  rust: {} {}",
                exp["files"], exp["dir"], f["files"], f["dir"]
            ));
        }
        if diffs.is_empty() {
            same += 1;
        } else {
            failures.push(format!("{name}:\n{}", diffs.join("\n")));
        }
    }
    eprintln!(
        "aws cases: {same} identical, {declined} Go panics recorded as listed, {} different \
         ({ua_normalized} Go requests with ADR-019 User-Agent tokens removed)",
        failures.len()
    );
    assert!(failures.is_empty(), "\n{}", failures.join("\n\n"));
}

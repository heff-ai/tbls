//! Byte-for-byte comparison with the Go driver on the live compose DynamoDB Local.
//!
//! Gated by `TBLS_LIVE_DB=1`: for every `tests/fixtures/cases/<case>.json` the case's tables
//! are created (DynamoDB Local keeps one database per access key and region; each case has its
//! own access key, `00_compose` only reads the compose tables of access key `dummy`), each DSN
//! is taken through datasource-rs (`Analysis::Dynamodb`) and analyzed with the environment the
//! Go probe had, and the result must equal `expected/<case>.<i>.golden` and `.inline.golden`
//! (`output/json`) or `.error` (Go's `err.Error()`). Cases in `unsupported.txt` must answer
//! `Error::Unsupported`.

use std::fs;
use std::path::{Path, PathBuf};

use datasource_rs::{Analysis, Dsn};
use drivers_dynamo_rs::http::{self, Endpoint};
use drivers_dynamo_rs::{Dynamodb, Env};
use schema_rs::{Error, Schema};
use serde_json::{Value, json};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn live() -> bool {
    std::env::var("TBLS_LIVE_DB").as_deref() == Ok("1")
}

/// One setup call (DynamoDB Local reads the access key and region from the credential scope and
/// does not check the signature).
fn call(key: &str, region: &str, op: &str, body: &Value) -> Value {
    let ep = Endpoint::parse("http://localhost:18000").unwrap();
    let payload = serde_json::to_vec(body).unwrap();
    let headers = vec![
        ("Host".to_string(), ep.authority.clone()),
        (
            "Content-Type".to_string(),
            "application/x-amz-json-1.0".to_string(),
        ),
        (
            "X-Amz-Target".to_string(),
            format!("DynamoDB_20120810.{op}"),
        ),
        ("X-Amz-Date".to_string(), "20200101T000000Z".to_string()),
        (
            "Authorization".to_string(),
            format!(
                "AWS4-HMAC-SHA256 Credential={key}/20200101/{region}/dynamodb/aws4_request, SignedHeaders=host;x-amz-date, Signature=00"
            ),
        ),
        ("Content-Length".to_string(), payload.len().to_string()),
    ];
    let r = http::post(&ep, &headers, &payload).expect("setup call");
    assert_eq!(r.status, 200, "{op}: {}", String::from_utf8_lossy(&r.body));
    serde_json::from_slice(&r.body).unwrap()
}

fn regions(c: &Value) -> Vec<String> {
    let mut v = vec![c["region"].as_str().unwrap().to_string()];
    for g in c["generate"].as_array().into_iter().flatten() {
        v.push(g["region"].as_str().unwrap().to_string());
    }
    v.sort();
    v.dedup();
    v
}

fn teardown(c: &Value) {
    let key = c["access_key"].as_str().unwrap();
    if key == "dummy" {
        return; // the compose tables: never touched
    }
    for region in regions(c) {
        let mut start: Option<String> = None;
        loop {
            let body = match &start {
                None => json!({}),
                Some(s) => json!({"ExclusiveStartTableName": s}),
            };
            let r = call(key, &region, "ListTables", &body);
            for t in r["TableNames"].as_array().into_iter().flatten() {
                call(key, &region, "DeleteTable", &json!({"TableName": t}));
            }
            start = r["LastEvaluatedTableName"].as_str().map(str::to_string);
            if start.is_none() {
                break;
            }
        }
    }
}

fn setup(c: &Value) {
    let key = c["access_key"].as_str().unwrap();
    let region = c["region"].as_str().unwrap();
    for t in c["tables"].as_array().into_iter().flatten() {
        call(key, region, "CreateTable", t);
    }
    for g in c["generate"].as_array().into_iter().flatten() {
        for i in 0..g["count"].as_u64().unwrap() {
            let name = format!("{}{i:03}", g["prefix"].as_str().unwrap());
            call(
                key,
                g["region"].as_str().unwrap(),
                "CreateTable",
                &json!({
                    "TableName": name,
                    "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
                    "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
                    "BillingMode": "PAY_PER_REQUEST",
                }),
            );
        }
    }
}

/// The environment the Go probe ran with (`gen.py` `env_for`).
fn env_for(c: &Value, d: &Value) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = std::env::vars().collect();
    let mut set = |k: &str, v: &str| {
        env.retain(|(x, _)| x != k);
        env.push((k.to_string(), v.to_string()));
    };
    set("AWS_ACCESS_KEY_ID", c["access_key"].as_str().unwrap());
    set("AWS_SECRET_ACCESS_KEY", "dummy");
    set("AWS_ENDPOINT_URL", "http://localhost:18000");
    let fx = fixtures().to_string_lossy().into_owned();
    for (k, v) in d["env"].as_object().into_iter().flatten() {
        set(k, &v.as_str().unwrap().replace("$FIXTURES", &fx));
    }
    for k in d["unset"].as_array().into_iter().flatten() {
        let k = k.as_str().unwrap();
        env.retain(|(x, _)| x != k);
    }
    env
}

fn analyze(dsn: &str, base: Vec<(String, String)>) -> Result<Schema, Error> {
    let analysis = datasource_rs::analyze(&Dsn::new(dsn)).map_err(|e| match e {
        datasource_rs::Error::Go(m) => Error::Go(m),
        datasource_rs::Error::Unsupported(m) => Error::Unsupported(m),
    })?;
    let Analysis::Dynamodb {
        region,
        schema_name,
        env,
    } = analysis
    else {
        panic!("{dsn}: not a DynamoDB analysis");
    };
    let d = Dynamodb::new(&region, &Env::with_base(base, &env))?;
    let mut s = Schema::new();
    s.name = schema_name;
    d.analyze(&mut s)?;
    Ok(s)
}

#[test]
fn live_dynamodb_matches_go() {
    if !live() {
        eprintln!("skipped: set TBLS_LIVE_DB=1 with the compose DynamoDB Local running");
        return;
    }
    let unsupported: Vec<String> = fs::read_to_string(fixtures().join("unsupported.txt"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    let mut cases: Vec<PathBuf> = fs::read_dir(fixtures().join("cases"))
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    cases.sort();
    let exp = fixtures().join("expected");
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("actual");
    let _ = fs::create_dir_all(&out);
    let (mut checks, mut bad) = (0, Vec::new());
    for path in cases {
        let case = path.file_stem().unwrap().to_string_lossy().into_owned();
        let c: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        teardown(&c);
        setup(&c);
        for (i, d) in c["dsns"].as_array().unwrap().iter().enumerate() {
            let stem = format!("{case}.{i}");
            let dsn = d["dsn"].as_str().unwrap();
            let result = analyze(dsn, env_for(&c, d));
            checks += 1;
            if unsupported.contains(&stem) {
                if !matches!(result, Err(Error::Unsupported(_))) {
                    bad.push(format!("{stem}: expected Unsupported, got {result:?}"));
                }
                continue;
            }
            let err_file = exp.join(format!("{stem}.error"));
            if err_file.exists() {
                let want = fs::read_to_string(&err_file).unwrap();
                match result {
                    Err(Error::Go(got)) if got == want => {}
                    other => bad.push(format!("{stem}: expected Go error {want:?}, got {other:?}")),
                }
                continue;
            }
            let s = match result {
                Ok(s) => s,
                Err(e) => {
                    bad.push(format!("{stem}: unexpected error {e:?}"));
                    continue;
                }
            };
            for (suffix, inline) in [("golden", false), ("inline.golden", true)] {
                let want = fs::read(exp.join(format!("{stem}.{suffix}"))).unwrap();
                let got = s.to_json_output(inline);
                if got != want {
                    let _ = fs::write(out.join(format!("{stem}.{suffix}")), &got);
                    bad.push(format!(
                        "{stem}.{suffix}: differs (actual in {})",
                        out.display()
                    ));
                }
            }
        }
        teardown(&c);
    }
    assert!(
        bad.is_empty(),
        "{} of {checks} cases differ:\n{}",
        bad.len(),
        bad.join("\n")
    );
    eprintln!("{checks} cases match Go");
}

/// Offline: every DSN has exactly one expected outcome and no expected file is stray.
#[test]
fn fixtures_are_consistent() {
    let exp = fixtures().join("expected");
    let mut stems = Vec::new();
    for e in fs::read_dir(fixtures().join("cases")).unwrap() {
        let path = e.unwrap().path();
        let case = path.file_stem().unwrap().to_string_lossy().into_owned();
        let c: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        for i in 0..c["dsns"].as_array().unwrap().len() {
            let stem = format!("{case}.{i}");
            let golden = exp.join(format!("{stem}.golden")).exists();
            let error = exp.join(format!("{stem}.error")).exists();
            assert!(
                golden ^ error,
                "{stem}: needs exactly one of .golden/.error"
            );
            if golden {
                assert!(exp.join(format!("{stem}.inline.golden")).exists());
            }
            stems.push(stem);
        }
    }
    for e in fs::read_dir(&exp).unwrap() {
        let name = e.unwrap().file_name().to_string_lossy().into_owned();
        let stem: String = name.splitn(3, '.').take(2).collect::<Vec<_>>().join(".");
        assert!(stems.contains(&stem), "stray expected file {name}");
    }
}

/// Offline: configurations decided before any request.
#[test]
fn offline_unsupported() {
    let base = |extra: &[(&str, &str)]| {
        let mut v = vec![
            ("HOME".to_string(), "/nonexistent-home".to_string()),
            ("AWS_ACCESS_KEY_ID".to_string(), "k".to_string()),
            ("AWS_SECRET_ACCESS_KEY".to_string(), "s".to_string()),
            (
                "AWS_ENDPOINT_URL".to_string(),
                "http://127.0.0.1:1".to_string(),
            ),
        ];
        for (k, val) in extra {
            v.retain(|(x, _)| x != k);
            v.push((k.to_string(), val.to_string()));
        }
        v
    };
    // Nothing listens on port 1: Go retries and prints SDK-specific text.
    let d = Dynamodb::new("ap-northeast-1", &Env::with_base(base(&[]), &[])).unwrap();
    assert!(matches!(
        d.analyze(&mut Schema::new()),
        Err(Error::Unsupported(_))
    ));
    // No endpoint: real AWS over TLS.
    assert!(matches!(
        Dynamodb::new(
            "ap-northeast-1",
            &Env::with_base(base(&[("AWS_ENDPOINT_URL", "")]), &[])
        ),
        Err(Error::Unsupported(_))
    ));
}

//! Live checks over the network, skipped unless their variable is set:
//!
//! - `SPANNER_RS_LIVE_EMULATOR=<host:grpc-port>`: a Cloud Spanner emulator prepared with
//!   `tests/fixtures/emulator/setup.py http://<host:rest-port>`; every DSN of
//!   `emulator/dsns.txt` must give Go's recorded output (`emulator/expected.json.gz`).
//! - `SPANNER_RS_LIVE_SCRIPTED=<host:port>`: the scripted Go server
//!   (`fixtures/probes/fakespanner.go.txt` with `fake/scenarios.json`); every scenario must
//!   give Go's recorded output, through the real HTTP/2 transport (incl. the 30 s
//!   CreateSession deadline of `cs-unavail-forever`).
//! - `SPANNER_RS_LIVE_GOOGLE=1`: real `spanner.googleapis.com` (through `HTTPS_PROXY` when
//!   set) with a throwaway service-account key: Google's `Unauthenticated` answer must be the
//!   text Go printed.
//!
//! Run: `SPANNER_RS_LIVE_EMULATOR=localhost:9010 cargo test --test live -- --nocapture`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Read as _;

use serde_json::Value;

fn fixture(name: &str) -> Vec<u8> {
    let p = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let mut b = Vec::new();
    std::fs::File::open(&p)
        .and_then(|mut f| f.read_to_end(&mut b))
        .unwrap_or_else(|e| panic!("{p}: {e}"));
    if name.ends_with(".gz") {
        b = gohttp::http::gunzip_bytes(&b).expect("gunzip");
    }
    b
}

fn norm(s: &str) -> String {
    // requestID = "1.<16 hex>.…": the process part is random.
    let mut out = s.to_string();
    while let Some(i) = out.find("requestID = \"1.") {
        let start = i + "requestID = \"1.".len();
        if out
            .get(start..start + 16)
            .is_some_and(|h| h.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            out.replace_range(start - 2..start + 16, "R");
        } else {
            break;
        }
    }
    out
}

fn run(dsn: &str, extra_env: &[(String, String)]) -> schema_rs::Result<schema_rs::Schema> {
    let d = datasource_rs::Dsn {
        url: dsn.to_string(),
        headers: Default::default(),
        tls: None,
    };
    match datasource_rs::analyze(&d) {
        Ok(datasource_rs::Analysis::Spanner { db, env, .. }) => {
            let mut all = extra_env.to_vec();
            all.extend(env);
            drivers_spanner_rs::analyze_spanner(&db, &all)
        }
        Ok(_) => panic!("{dsn}: not spanner"),
        Err(e) => panic!("{dsn}: {e:?}"),
    }
}

fn compare(
    expected: &Value,
    extra_env: &[(String, String)],
    declined_ok: &[&str],
) -> (usize, usize) {
    let (mut same, mut declined) = (0, 0);
    for want in expected.as_array().expect("array") {
        let dsn = want["dsn"].as_str().expect("dsn");
        match run(dsn, extra_env) {
            Ok(s) => {
                assert!(
                    want["error"].is_null(),
                    "{dsn}: Go failed: {}",
                    want["error"]
                );
                assert_eq!(
                    String::from_utf8_lossy(&s.to_json_output(false)),
                    want["json"].as_str().expect("json"),
                    "{dsn}"
                );
                assert_eq!(
                    String::from_utf8_lossy(&s.to_json_output(true)),
                    want["json_inline"].as_str().expect("json_inline"),
                    "{dsn}"
                );
                same += 1;
            }
            Err(schema_rs::Error::Go(t)) => {
                assert_eq!(
                    norm(&t),
                    norm(want["error"].as_str().unwrap_or("<ok>")),
                    "{dsn}"
                );
                same += 1;
            }
            Err(schema_rs::Error::Unsupported(u)) => {
                assert!(
                    declined_ok.iter().any(|d| dsn.ends_with(d)),
                    "{dsn}: declined: {u}"
                );
                declined += 1;
            }
        }
    }
    (same, declined)
}

#[test]
fn live_emulator() {
    let Ok(host) = std::env::var("SPANNER_RS_LIVE_EMULATOR") else {
        eprintln!("SPANNER_RS_LIVE_EMULATOR not set: skipped");
        return;
    };
    let expected: Value =
        serde_json::from_slice(&fixture("emulator/expected.json.gz")).expect("json");
    let env = [("SPANNER_EMULATOR_HOST".to_string(), host)];
    let (same, declined) = compare(&expected, &env, &[]);
    eprintln!("live emulator: {same} identical, {declined} declined");
    assert_eq!(declined, 0);
}

#[test]
fn live_scripted() {
    let Ok(host) = std::env::var("SPANNER_RS_LIVE_SCRIPTED") else {
        eprintln!("SPANNER_RS_LIVE_SCRIPTED not set: skipped");
        return;
    };
    let expected: Value = serde_json::from_slice(&fixture("fake/expected.json")).expect("json");
    let env = [("SPANNER_EMULATOR_HOST".to_string(), host)];
    let (same, declined) = compare(&expected, &env, &["/q-wrong-kind"]);
    eprintln!("live scripted server: {same} identical, {declined} declined");
    assert_eq!(declined, 1);
}

#[test]
fn live_google_unauthenticated() {
    if std::env::var("SPANNER_RS_LIVE_GOOGLE").is_err() {
        eprintln!("SPANNER_RS_LIVE_GOOGLE not set: skipped");
        return;
    }
    let key = String::from_utf8(fixture("testkey.pem")).expect("pem");
    let sa = serde_json::json!({
        "type": "service_account",
        "project_id": "tbls-fake-project",
        "private_key_id": "abc123",
        "private_key": key,
        "client_email": "fake@tbls-fake-project.iam.gserviceaccount.com",
        "client_id": "1",
        "token_uri": "https://oauth2.googleapis.com/token",
    });
    let path = std::env::temp_dir().join(format!("spanner-rs-fake-sa-{}.json", std::process::id()));
    std::fs::write(&path, sa.to_string()).expect("write key");
    let expected: Value = serde_json::from_slice(&fixture("google_fake_key.json")).expect("json");
    let env = [
        (
            "GOOGLE_APPLICATION_CREDENTIALS".to_string(),
            path.display().to_string(),
        ),
        ("SPANNER_EMULATOR_HOST".to_string(), String::new()),
    ];
    let r = compare(&expected, &env, &[]);
    let _ = std::fs::remove_file(&path);
    eprintln!("live google: {} identical", r.0);
    assert_eq!(r, (1, 0));
}

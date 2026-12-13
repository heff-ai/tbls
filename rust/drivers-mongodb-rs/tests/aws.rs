//! MONGODB-AWS credential providers against the Go driver, offline.
//!
//! `tests/fixtures/aws/cases.json` (written by `generator/gencases_aws.py.txt`) lists the
//! cases: a DSN for the `standalones` scenario's MONGODB-AWS server (`tests/support/mock.rs`),
//! the environment (`$TMP` is a per-case scratch directory, `$FIXTURES` the fixture
//! directory), files, and the scripted AWS endpoints behind a proxy on 127.0.0.1:37180
//! (`tests/support/aws.rs`; the Go driver's STS, ECS and EC2 URLs are fixed, so the case's
//! `HTTP_PROXY` / `HTTPS_PROXY` send both sides there and `SSL_CERT_FILE` trusts the test CA).
//! `expected/<case>.json` is what the Go probe (`datasource.Analyze` with mongo-go-driver
//! v1.17.10) gave against the same servers (`generator/gen_aws.py.txt`): the error or
//! `output/json`, the MongoDB requests, every request the AWS endpoints received (byte for
//! byte), and the final MONGODB-AWS payloads. The port must give the same; its payloads (and
//! Go's) must carry the case's session token and be signed with the case's credentials.
//! Cases in `aws/unsupported.txt` (empty since 2026-12-13) must be declined.

#[path = "support/aws.rs"]
mod aws;
#[path = "support/mock.rs"]
mod mock;

use std::fs;
use std::path::{Path, PathBuf};

use datasource_rs::{Analysis, Dsn};
use drivers_mongodb_rs::Env;
use drivers_mongodb_rs::bson::{Bson, decode_document};
use schema_rs::{Error, Schema};
use serde_json::Value;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/aws")
}

fn analyze(dsn: &str, env: Env) -> Result<Schema, Error> {
    let analysis = datasource_rs::analyze(&Dsn::new(dsn)).map_err(|e| match e {
        datasource_rs::Error::Go(m) => Error::Go(m),
        datasource_rs::Error::Unsupported(m) => Error::Unsupported(m),
    })?;
    match analysis {
        Analysis::Mongodb {
            uri,
            db_name,
            sample_size,
            multiple_field_type,
        } => drivers_mongodb_rs::analyze_mongodb_env(
            &uri,
            &db_name,
            sample_size,
            multiple_field_type,
            env,
        ),
        other => panic!("{dsn}: not a MongoDB analysis: {other:?}"),
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Every final payload carries the case's token (`t`) and the `Authorization` of the case's
/// signing credentials for its date and server nonce.
fn check_payloads(name: &str, case: &Value, payloads: &[(Vec<u8>, Vec<u8>)]) {
    let Some(creds) = case["creds"].as_array() else {
        assert!(payloads.is_empty(), "{name}: unexpected final payloads");
        return;
    };
    assert_eq!(payloads.len(), 1, "{name}: final payloads");
    let c: Vec<&str> = creds.iter().map(|v| v.as_str().unwrap()).collect();
    for (payload, nonce) in payloads {
        let d = decode_document(payload).unwrap();
        let text = |k: &str| match d.get(k) {
            Some(Bson::String(s)) => String::from_utf8(s.clone()).unwrap(),
            _ => String::new(),
        };
        assert_eq!(
            text("t"),
            case["t"].as_str().unwrap(),
            "{name}: session token"
        );
        let want = drivers_mongodb_rs::auth::aws_authorization(
            c[0],
            c[1],
            c[2],
            "sts.us-west-2.amazonaws.com",
            &text("d"),
            nonce,
        )
        .unwrap();
        assert_eq!(text("a"), want, "{name}: Authorization");
    }
}

fn norm_uuid(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    const KEY: &str = "RoleSessionName=";
    while let Some(i) = rest.find(KEY) {
        out.push_str(&rest[..i + KEY.len()]);
        rest = &rest[i + KEY.len()..];
        let id = rest.get(..36).unwrap_or_default();
        let shape = id.len() == 36
            && id.char_indices().all(|(i, ch)| {
                if [8, 13, 18, 23].contains(&i) {
                    ch == '-'
                } else {
                    ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()
                }
            })
            && &id[14..15] == "4"
            && "89ab".contains(&id[19..20])
            && rest.get(36..37) == Some("&");
        if shape {
            out.push_str("<uuid>");
            rest = &rest[36..];
        }
    }
    out.push_str(rest);
    out
}

fn norm_rtt(e: &str) -> String {
    let mut out = String::new();
    let mut rest = e;
    while let Some(i) = rest.find("Average RTT: ") {
        out.push_str(&rest[..i + 13]);
        rest = &rest[i + 13..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        out.push_str("<rtt>");
        rest = &rest[digits..];
    }
    out.push_str(rest);
    out
}

#[test]
fn aws_credential_providers_match_go() {
    let fx = fixtures();
    let fxs = fx.to_string_lossy().into_owned();
    let cases: Vec<Value> =
        serde_json::from_str(&fs::read_to_string(fx.join("cases.json")).unwrap()).unwrap();
    let unsupported: Vec<String> = fs::read_to_string(fx.join("unsupported.txt"))
        .unwrap()
        .lines()
        .filter_map(|l| l.split('#').next())
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let only = std::env::var("TBLS_MONGO_AWS_CASE").ok();
    let m = mock::start(mock::scenario("standalones").unwrap());
    let (mut same, mut declined, mut signed) = (0, 0, 0);
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        if only.as_deref().is_some_and(|o| o != name) {
            continue;
        }
        let exp: Value = serde_json::from_str(
            &fs::read_to_string(fx.join(format!("expected/{name}.json"))).unwrap(),
        )
        .unwrap();
        let go_payloads: Vec<(Vec<u8>, Vec<u8>)> = exp["aws"]
            .as_str()
            .unwrap()
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| {
                let (p, n) = l.split_once(' ').unwrap();
                (hex(p), hex(n))
            })
            .collect();
        check_payloads(name, case, &go_payloads);

        let tmp = std::env::temp_dir().join(format!("tbls-mongo-aws-{name}"));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("home")).unwrap();
        let tmps = tmp.to_string_lossy().into_owned();
        let subst = |s: &str| s.replace("$TMP", &tmps).replace("$FIXTURES", &fxs);
        let norm = |s: &str| norm_uuid(&s.replace(&tmps, "$TMP").replace(&fxs, "$FIXTURES"));
        for (path, content) in case["files"].as_object().into_iter().flatten() {
            let p = PathBuf::from(subst(path));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, subst(content.as_str().unwrap())).unwrap();
        }
        let mut vars: Vec<(String, String)> = vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("HOME".into(), format!("{tmps}/home")),
        ];
        for (k, v) in case["env"].as_object().into_iter().flatten() {
            vars.retain(|(x, _)| x != k);
            vars.push((k.clone(), subst(v.as_str().unwrap())));
        }
        let servers = aws::start(case, &fx.join("certs").to_string_lossy());
        m.clear();
        let got = analyze(case["dsn"].as_str().unwrap(), Env::with_base(vars, &[]));
        std::thread::sleep(std::time::Duration::from_millis(100));
        let http: Vec<String> = servers
            .log
            .lock()
            .unwrap()
            .iter()
            .map(|r| norm(r))
            .collect();
        drop(servers);
        let _ = fs::remove_dir_all(&tmp);
        if unsupported.iter().any(|u| u == name) {
            assert!(
                matches!(got, Err(Error::Unsupported(_))),
                "case {name}: {got:?}"
            );
            declined += 1;
            continue;
        }
        match (&got, exp["error"].as_str()) {
            (Err(Error::Go(e)), Some(want)) => {
                assert_eq!(norm_rtt(&norm(e)), want, "case {name}")
            }
            (Ok(s), None) => {
                let json = String::from_utf8(s.to_json_output(false)).unwrap();
                assert_eq!(Some(json.as_str()), exp["json"].as_str(), "case {name}");
            }
            other => panic!("case {name}: {other:?}"),
        }
        let want_http: Vec<String> = exp["http"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(http, want_http, "case {name}: AWS endpoint requests");
        // ADR-019: the handshake fields the port does not send are removed from Go's log.
        assert_eq!(
            m.log(),
            mock::adr019_go_log(exp["requests"].as_str().unwrap()),
            "case {name}: MongoDB requests"
        );
        let payloads = m.aws.lock().unwrap().clone();
        check_payloads(name, case, &payloads);
        signed += payloads.len();
        same += 1;
    }
    if only.is_none() {
        assert_eq!(same + declined, cases.len());
    }
    eprintln!(
        "MONGODB-AWS cases: {same} identical to Go, {declined} declined as listed, 0 different ({signed} signed payloads checked)"
    );
}

//! The X.509 external-account subject token (`credential_source.certificate`) against Go's
//! `x509Provider.subjectToken` (cloud.google.com/go/auth, built from a scratch copy with an
//! exported wrapper; see the gcpauth README). Certificates: crates/gohttp test fixtures.
//!
//! `GCPAUTH_X509_PROBE=/path/to/x509probe cargo test --features gohttp --test x509_probe`.
//! Skipped when unset.
#![cfg(feature = "gohttp")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::sync::Arc;

use gcpauth::x509subject::X509Source;
use gcpauth::{Ctx, HttpError, MapEnv, ProcessState, Request, Response, SystemClock, Transport};

struct NoHttp;
impl Transport for NoHttp {
    fn round_trip(&self, _: &Request) -> Result<Response, HttpError> {
        Err(HttpError::NewRequest("no network in this test".into()))
    }
    fn lookup_host(&self, _: &str) -> Result<Vec<String>, gcpauth::http::LookupFailed> {
        Err(gcpauth::http::LookupFailed)
    }
}

fn rust(config: &str, chain: &str) -> String {
    let ctx = Ctx {
        http: Arc::new(NoHttp),
        env: Arc::new(MapEnv(Vec::new())),
        clock: Arc::new(SystemClock),
        process: Arc::new(ProcessState::new()),
    };
    let src = X509Source {
        trust_chain_path: chain.into(),
        config_file_path: config.into(),
    };
    match src.subject_token(&ctx) {
        Ok(t) => format!("OK {t}"),
        Err(gcpauth::Error::Go(t)) => format!("ERR {t}"),
        Err(e) => format!("ERR {e:?}"),
    }
}

fn go(bin: &str, config: &str, chain: &str) -> String {
    let out = std::process::Command::new(bin)
        .args([config, chain])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim_end().to_string()
}

#[test]
fn x509_subject_token_as_go() {
    let Ok(bin) = std::env::var("GCPAUTH_X509_PROBE") else {
        eprintln!("GCPAUTH_X509_PROBE unset: skipped");
        return;
    };
    let certs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../gohttp/tests/fixtures/certs");
    let c = |n: &str| certs.join(n).to_str().unwrap().to_string();
    let dir = std::env::temp_dir().join(format!("gcpauth-x509-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let w = |n: &str, s: &str| {
        let p = dir.join(n);
        std::fs::write(&p, s).unwrap();
        p.to_str().unwrap().to_string()
    };
    let cfg = |leaf: &str| {
        format!(
            "{{\"cert_configs\":{{\"workload\":{{\"cert_path\":\"{leaf}\",\"key_path\":\"{}\"}}}}}}",
            c("client.key")
        )
    };
    let good = w("good.json", &cfg(&c("client.pem")));
    let leaf_pem = std::fs::read_to_string(c("client.pem")).unwrap();
    let ca_pem = std::fs::read_to_string(c("ca.pem")).unwrap();
    let cases: Vec<(String, String)> = vec![
        (good.clone(), c("chain.pem")),
        (good.clone(), String::new()),
        (good.clone(), c("ca.pem")),
        (good.clone(), w("dup.pem", &format!("{leaf_pem}{ca_pem}"))),
        (good.clone(), w("late.pem", &format!("{ca_pem}{leaf_pem}"))),
        (
            good.clone(),
            dir.join("missing.pem").to_str().unwrap().into(),
        ),
        (good.clone(), w("garbage.pem", "not a pem")),
        (
            good.clone(),
            w(
                "bad-block.pem",
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            ),
        ),
        (
            good.clone(),
            w(
                "key.pem",
                &std::fs::read_to_string(c("client.key")).unwrap(),
            ),
        ),
        (
            w("noleaf.json", &cfg(dir.join("nope.pem").to_str().unwrap())),
            String::new(),
        ),
        (w("badleaf.json", &cfg(&w("leaf.txt", "x"))), String::new()),
        (w("broken.json", "{"), String::new()),
        (w("noworkload.json", "{\"cert_configs\":{}}"), String::new()),
        (
            dir.join("absent.json").to_str().unwrap().into(),
            String::new(),
        ),
    ];
    let mut bad = Vec::new();
    for (config, chain) in &cases {
        let (g, r) = (go(&bin, config, chain), rust(config, chain));
        if g != r {
            bad.push(format!("{config} {chain}\n  go:   {g}\n  rust: {r}"));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        bad.is_empty(),
        "{} mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

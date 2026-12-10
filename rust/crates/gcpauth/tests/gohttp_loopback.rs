#![cfg(feature = "gohttp")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
//! The `gohttp` adapter end to end over loopback (no external network): a service-account
//! token exchange and a metadata-server token through real HTTP/1.1 connections.
//! Run with `cargo test --features gohttp`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

use gcpauth::gohttp_transport::GoHttpTransport;
use gcpauth::{Ctx, MapEnv, ProcessState, Service, SystemClock};

/// A one-shot-per-connection HTTP server answering every request with `body`; returns
/// the address and a handle yielding the request heads it saw.
fn serve(body: &'static str, n: usize) -> (String, std::thread::JoinHandle<Vec<String>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let h = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..n {
            let (s, _) = l.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut head = String::new();
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                head.push_str(&line);
            }
            let mut b = vec![0; len];
            r.read_exact(&mut b).unwrap();
            head.push_str(&String::from_utf8_lossy(&b));
            seen.push(head);
            let mut s = s;
            write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        seen
    });
    (addr, h)
}

fn ctx(env: Vec<(String, String)>) -> Ctx {
    let mut p = ProcessState::new();
    p.product_name_path = "/nonexistent".into();
    Ctx {
        http: Arc::new(GoHttpTransport::new()),
        env: Arc::new(MapEnv(env)),
        clock: Arc::new(SystemClock),
        process: Arc::new(p),
    }
}

#[test]
fn service_account_over_gohttp() {
    let (addr, h) = serve(
        r#"{"access_token":"loop-tok","token_type":"Bearer","expires_in":3599}"#,
        1,
    );
    let dir = std::env::temp_dir().join(format!("gcpauth-loop-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/testkey.pem"),
    )
    .unwrap();
    let sa = serde_json::json!({
        "type": "service_account", "private_key_id": "kid", "private_key": key,
        "client_email": "sa@p.iam.gserviceaccount.com", "token_uri": format!("http://{addr}/token"),
    });
    let f = dir.join("sa.json");
    std::fs::write(&f, sa.to_string()).unwrap();
    let c = ctx(vec![
        ("HOME".into(), dir.to_string_lossy().into_owned()),
        (
            "GOOGLE_APPLICATION_CREDENTIALS".into(),
            f.to_string_lossy().into_owned(),
        ),
    ]);
    let auth = gcpauth::client_auth(Service::Bigquery, &c).unwrap();
    assert_eq!(
        auth.authorization().unwrap().as_deref(),
        Some("Bearer loop-tok")
    );
    let seen = h.join().unwrap();
    assert!(
        seen[0].starts_with("POST /token HTTP/1.1\r\n"),
        "{}",
        seen[0]
    );
    assert!(seen[0].contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn metadata_over_gohttp() {
    let (addr, h) = serve(
        r#"{"access_token":"md-loop","expires_in":3599,"token_type":"Bearer"}"#,
        1,
    );
    let c = ctx(vec![
        ("HOME".into(), "/nonexistent-home".into()),
        ("GCE_METADATA_HOST".into(), addr),
    ]);
    let auth = gcpauth::client_auth(Service::Spanner, &c).unwrap();
    assert_eq!(
        auth.authorization().unwrap().as_deref(),
        Some("Bearer md-loop")
    );
    let seen = h.join().unwrap();
    assert!(seen[0].starts_with(
        "GET /computeMetadata/v1/instance/service-accounts/default/token?scopes=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcloud-platform%2Chttps%3A%2F%2Fwww.googleapis.com%2Fauth%2Fspanner.data HTTP/1.1\r\n"
    ), "{}", seen[0]);
    assert!(seen[0].contains("Metadata-Flavor: Google\r\n"));
}

/// Live check against Google (needs real credentials; off by default):
/// `GCPAUTH_LIVE=bigquery|spanner cargo test --features gohttp live -- --nocapture`.
#[test]
fn live() {
    let Ok(svc) = std::env::var("GCPAUTH_LIVE") else {
        return;
    };
    let service = if svc == "spanner" {
        Service::Spanner
    } else {
        Service::Bigquery
    };
    let c = Ctx {
        http: Arc::new(GoHttpTransport::new()),
        env: Arc::new(gcpauth::ProcessEnv::default()),
        clock: Arc::new(SystemClock),
        process: ProcessState::global(),
    };
    let auth = gcpauth::client_auth(service, &c).unwrap();
    let a = auth.authorization().unwrap();
    eprintln!(
        "live {svc}: authorization {} (quota project {:?})",
        a.as_deref()
            .map(|s| &s[..s.len().min(16)])
            .unwrap_or("none"),
        auth.quota_project()
    );
    assert!(a.is_some());
}

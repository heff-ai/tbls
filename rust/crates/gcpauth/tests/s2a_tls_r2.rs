//! The S2A service connection (`loadMTLSMDSTransportCreds`: grpc-go `credentials.NewTLS` with
//! `MinVersion: tls.VersionTLS13`) against a TLS 1.2 server with only CBC suites (R2): Go's
//! ClientHello has nothing more to offer than rustls', so there is no ADR-031 second
//! connection; the error is Go's and the server sees one connection.
//!
//! Needs `GOHTTP_TLS_PROBE` / `GOHTTP_TLS_CERTS` (gohttp `tests/probes/tlsfallback.go.txt`);
//! skipped when unset. `cargo test --features gohttp --test s2a_tls_r2`.
#![cfg(feature = "gohttp")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn s2a_cbc_only_server_not_retried() {
    let (Ok(bin), Ok(dir)) = (
        std::env::var("GOHTTP_TLS_PROBE"),
        std::env::var("GOHTTP_TLS_CERTS"),
    ) else {
        eprintln!("GOHTTP_TLS_PROBE / GOHTTP_TLS_CERTS unset: skipped");
        return;
    };
    let dir = PathBuf::from(dir);
    let mut child = Command::new(&bin)
        .args(["server", "-dir"])
        .arg(&dir)
        .args(["-cert", "server-rsa", "-max", "1.2", "-suites", "c013"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    let addr = line.trim().strip_prefix("LISTEN ").unwrap().to_string();

    // Go's client with the S2A transport's versions.
    let go = Command::new(&bin)
        .args(["client", "-dir"])
        .arg(&dir)
        .args(["-addr", &addr, "-min", "1.3", "-alpn", "h2"])
        .output()
        .unwrap();
    let go = String::from_utf8_lossy(&go.stdout).trim().to_string();
    let go = go.strip_prefix("ERR ").unwrap_or(&go).to_string();

    // The port: `loadMTLSMDSTransportCreds` from a combined client certificate and key.
    let scratch = std::env::temp_dir().join(format!("gcpauth-s2a-r2-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();
    let key = scratch.join("client.pem");
    let mut both = std::fs::read(dir.join("client-rsa.pem")).unwrap();
    both.extend(std::fs::read(dir.join("client-rsa.key")).unwrap());
    std::fs::write(&key, both).unwrap();
    let creds = gcpauth::s2a::load_mtls_mds_creds(
        dir.join("ca.pem").to_str().unwrap(),
        key.to_str().unwrap(),
    )
    .unwrap();
    let opts = gcpauth::s2a::Options {
        address: addr.clone(),
        creds: Some(creds),
    };
    let env = gcpauth::MapEnv(Vec::new());
    let err = match gcpauth::s2a::Session::connect(
        &opts,
        &env,
        Instant::now() + Duration::from_secs(5),
    ) {
        Ok(_) => panic!("connected to a TLS 1.2 server with a TLS 1.3 minimum"),
        Err(e) => e,
    };
    assert_eq!(go, "remote error: tls: protocol version not supported");
    assert!(
        err.contains(&format!("transport: authentication handshake failed: {go}")),
        "{err}"
    );

    std::thread::sleep(Duration::from_millis(150));
    let _ = child.kill();
    let _ = child.wait();
    let mut rest = String::new();
    let _ = out.read_to_string(&mut rest);
    // Go's client and the port: one connection each.
    assert_eq!(rest.lines().filter(|l| *l == "ACCEPT").count(), 2, "{rest}");
    let _ = std::fs::remove_dir_all(&scratch);
}

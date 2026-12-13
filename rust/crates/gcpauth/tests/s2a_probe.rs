//! S2A client (including S2A-issued client certificates, signed remotely during the
//! handshake) against Go's fake S2Av2 service (github.com/google/s2a-go v0.1.11
//! `internal/v2/fakes2av2`) and a Go TLS server, compared with Go's own S2A client
//! (`s2a.NewS2ADialTLSContextFunc` on an `http.Transport`, as cloud.google.com/go/auth's
//! HTTP transport uses it).
//!
//! Needs the probe built from a scratch copy of s2a-go (see the gcpauth README, "S2A probe"):
//! `GCPAUTH_S2A_PROBE=/path/to/s2aprobe GCPAUTH_S2A_CERTS=/path/to/fakes2av2/testdata
//! cargo test --features gohttp --test s2a_probe`. Skipped when unset.
#![cfg(feature = "gohttp")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

use gcpauth::MapEnv;
use gcpauth::s2a::{self, Options};

struct Probe {
    child: Child,
    s2a: String,
    tls: String,
}

impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn probe_server(bin: &str, certs: &str, extra: &[&str]) -> Probe {
    let mut child = Command::new(bin)
        .args(["-mode", "server", "-certs", certs])
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let mut it = line.split_whitespace();
    let s2a = it.next().unwrap().to_string();
    let tls = it.next().unwrap().to_string();
    Probe { child, s2a, tls }
}

fn go_client(bin: &str, s2a: &str, url: &str) -> String {
    let out = Command::new(bin)
        .args(["-mode", "client", "-s2a", s2a, "-url", url])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim_end().to_string()
}

/// What the Rust client does for one request: the S2A configuration for the URL's host,
/// then a GET through gohttp with it (HTTP/2 as the S2A configuration offers only `h2`).
fn rust_client(s2a_addr: &str, url: &str, env: &MapEnv) -> String {
    let opts = Options {
        address: s2a_addr.into(),
        creds: None,
    };
    let host = url
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap()
        .to_string();
    let cfg = match s2a::client_config_for(&opts, env, &host).and_then(|c| c.tls_config(&[])) {
        Ok(c) => c,
        Err(e) => return format!("ERR Get \"{url}\": {e}"),
    };
    let client = gohttp::http::Client {
        transport: gohttp::http::Transport {
            tls_client_config: Some(cfg),
            force_attempt_http2: true,
            ..gohttp::http::Transport::default()
        },
        timeout: None,
    };
    match client.get(url) {
        Ok(mut r) => {
            let b = r.body.read_all().unwrap();
            format!(
                "OK {} {}",
                r.status_code,
                String::from_utf8_lossy(&b).trim_end()
            )
        }
        Err(e) => format!("ERR {e}"),
    }
}

#[test]
fn s2a_as_go() {
    let (Ok(bin), Ok(certs)) = (
        std::env::var("GCPAUTH_S2A_PROBE"),
        std::env::var("GCPAUTH_S2A_CERTS"),
    ) else {
        eprintln!("GCPAUTH_S2A_PROBE / GCPAUTH_S2A_CERTS unset: skipped");
        return;
    };
    let env = MapEnv(Vec::new());
    // S2A without a client certificate: the server chain is validated by S2A.
    let p = probe_server(&bin, &certs, &["-noclientcreds"]);
    let url = format!("https://{}/x", p.tls);
    let go = go_client(&bin, &p.s2a, &url);
    assert_eq!(go, "OK 200 ok HTTP/2.0 0");
    assert_eq!(rust_client(&p.s2a, &url, &env), go);
    // The S2A service is not reachable: Go retries within S2A_TIMEOUT, then fails the dial.
    let env_short = MapEnv(vec![("S2A_TIMEOUT".to_string(), "1s".to_string())]);
    let refused = rust_client("127.0.0.1:1", &url, &env_short);
    assert_eq!(
        refused,
        format!(
            "ERR Get \"{url}\": rpc error: code = Unavailable desc = connection error: desc = \"transport: Error while dialing: dial tcp 127.0.0.1:1: connect: connection refused\""
        )
    );
    // Token checked by the service (S2A_ACCESS_TOKEN): a wrong token ends the stream.
    let tok = format!("{}-{}", "s2a", "token");
    let p2 = probe_server(&bin, &certs, &["-noclientcreds", "-token", &tok]);
    let url2 = format!("https://{}/x", p2.tls);
    let good = MapEnv(vec![("S2A_ACCESS_TOKEN".to_string(), tok.clone())]);
    assert_eq!(rust_client(&p2.s2a, &url2, &good), "OK 200 ok HTTP/2.0 0");
    // A server certificate S2A does not trust (`-badserver`: the server presents a chain
    // that is not under S2A's roots): the handshake fails in both, with S2A's verdict.
    let p4 = probe_server(&bin, &certs, &["-noclientcreds", "-badserver"]);
    let url4 = format!("https://{}/x", p4.tls);
    let go4 = go_client(&bin, &p4.s2a, &url4);
    assert!(
        go4.starts_with(&format!(
            "ERR Get \"{url4}\": failed to offload server cert verification to S2A: 3, server peer verification failed: x509: certificate signed by unknown authority"
        )),
        "{go4}"
    );
    assert_eq!(rust_client(&p4.s2a, &url4, &env), go4);
    // S2A with a client certificate: the TLS handshake's signature is made by S2A over the
    // session (gohttp's remote-key certificate); the server sees one client certificate.
    let p3 = probe_server(&bin, &certs, &[]);
    let url3 = format!("https://{}/x", p3.tls);
    let go3 = go_client(&bin, &p3.s2a, &url3);
    assert_eq!(go3, "OK 200 ok HTTP/2.0 1");
    assert_eq!(rust_client(&p3.s2a, &url3, &env), go3);
    let cfg = s2a::client_config_for(
        &Options {
            address: p3.s2a.clone(),
            creds: None,
        },
        &env,
        "localhost",
    )
    .unwrap();
    assert_eq!(cfg.chain.len(), 1);
    let digest = [7u8; 32];
    let sig = cfg
        .session
        .sign(
            &cfg.chain[0].1,
            &digest,
            gcpauth::ecp::SignOpts::Hash(gcpauth::ecp::Hash::Sha256),
        )
        .unwrap();
    assert_eq!(sig.len(), 256);
    // An algorithm the fake signer does not support: S2A's status is reported as Go does.
    let e = cfg
        .session
        .sign(
            &cfg.chain[0].1,
            &[7u8; 48],
            gcpauth::ecp::SignOpts::Hash(gcpauth::ecp::Hash::Sha384),
        )
        .unwrap_err();
    assert_eq!(
        e,
        "failed to offload signing with private key to S2A: 3, invalid signature algorithm: S2A_SSL_SIGN_RSA_PKCS1_SHA384"
    );
    assert_eq!(cfg.tls_config(&[]).unwrap().certificates.len(), 1);
}

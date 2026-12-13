//! TLS client certificates whose key is held by an Enterprise Certificate Proxy signer
//! (`libs.ecp`): the handshake signs through the signer (gohttp's remote-key certificate),
//! compared with Go's own ECP client (`client.Cred` + `GetClientCertificate` on an
//! `http.Transport`, as cloud.google.com/go/auth's `ecpSource` uses it) against a Go TLS
//! server that requires and verifies client certificates (TLS 1.3 and TLS 1.2).
//!
//! Needs the scratch probe described in the gcpauth README ("P6R2 probe"):
//! `GCPAUTH_P6R2_PROBE=/path/to/p6r2probe GCPAUTH_P6R2_CERTS=/path/to/certs
//! cargo test --features gohttp --test ecp_tls_probe`. Skipped when unset.
#![cfg(feature = "gohttp")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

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

struct Server(Child, String);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn server(bin: &str, certs: &Path, max: &str) -> Server {
    let mut child = Command::new(bin)
        .arg("mtlsserver")
        .arg("-ca")
        .arg(certs.join("ca.pem"))
        .arg("-cert")
        .arg(certs.join("server.pem"))
        .args(["-max", max])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    Server(child, line.trim().to_string())
}

/// A `certificate_config.json` whose `libs.ecp` runs the probe's signer for `key`.
fn config(dir: &Path, bin: &str, certs: &Path, key: &str, fail: bool) -> PathBuf {
    let script = dir.join(format!("signer-{key}-{fail}.sh"));
    let env = if fail { "P6R2_ECP_FAIL=1 " } else { "" };
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\n{env}exec '{bin}' ecpsigner '{}'\n",
            certs.join(format!("{key}.pem")).display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let cfg = dir.join(format!("cfg-{key}-{fail}.json"));
    std::fs::write(
        &cfg,
        format!(
            "{{\"cert_configs\":{{}},\"libs\":{{\"ecp\":\"{}\"}}}}",
            script.display()
        ),
    )
    .unwrap();
    cfg
}

fn go_client(bin: &str, cfg: &Path, certs: &Path, url: &str) -> String {
    let out = Command::new(bin)
        .arg("ecpclient")
        .arg("-config")
        .arg(cfg)
        .arg("-ca")
        .arg(certs.join("ca.pem"))
        .args(["-url", url])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim_end().to_string()
}

fn rust_client(cfg: &Path, certs: &Path, url: &str) -> String {
    let ctx = Ctx {
        http: Arc::new(NoHttp),
        env: Arc::new(MapEnv(Vec::new())),
        clock: Arc::new(SystemClock),
        process: Arc::new(ProcessState::new()),
    };
    let key = match gcpauth::ecp::cred(&ctx, cfg.to_str().unwrap()) {
        Ok(k) => k,
        Err(e) => return format!("ERR {e:?}"),
    };
    let cert = gcpauth::cert::ClientCert::Ecp(key);
    let mut roots = gohttp::x509::CertPool::new();
    roots.append_certs_from_pem(&std::fs::read(certs.join("ca.pem")).unwrap());
    let certificates = match cert.tls_certificate() {
        Ok(c) => vec![c],
        Err(e) => return format!("ERR certificate: {e}"),
    };
    let client = gohttp::http::Client {
        transport: gohttp::http::Transport {
            tls_client_config: Some(gohttp::tls::Config {
                root_cas: Some(roots),
                certificates,
                get_client_certificate: true,
                ..gohttp::tls::Config::default()
            }),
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
fn ecp_key_tls_as_go() {
    let (Ok(bin), Ok(certs)) = (
        std::env::var("GCPAUTH_P6R2_PROBE"),
        std::env::var("GCPAUTH_P6R2_CERTS"),
    ) else {
        eprintln!("GCPAUTH_P6R2_PROBE / GCPAUTH_P6R2_CERTS unset: skipped");
        return;
    };
    let certs = PathBuf::from(certs);
    let dir = std::env::temp_dir().join(format!("gcpauth-ecp-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut n = 0;
    for max in ["13", "12"] {
        let s = server(&bin, &certs, max);
        let url = format!("https://{}/x", s.1);
        for key in ["client-rsa", "client-p256", "client-p384"] {
            for fail in [false, true] {
                let cfg = config(&dir, &bin, &certs, key, fail);
                let go = go_client(&bin, &cfg, &certs, &url);
                let rs = rust_client(&cfg, &certs, &url);
                assert_eq!(rs, go, "TLS 1.{} {key} fail={fail}", &max[1..]);
                if fail {
                    assert!(go.starts_with("ERR "), "{go}");
                } else {
                    assert!(go.ends_with(key), "{go}");
                }
                n += 1;
            }
        }
    }
    assert_eq!(n, 12);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A remote RSA key over TLS 1.0 and 1.1 (R2): crypto/tls asks the signer for
/// `crypto.MD5SHA1` (gohttp `SignHash::Md5Sha1`, passed to the ECP signer as `crypto.Hash(8)`).
/// Go's ECP client (`client.Cred` + `GetClientCertificate`, `MinVersion` lowered) and the port
/// against a Go server limited to the version that requires a client certificate and checks
/// its signature (`RequireAnyClientCert`); an ECDSA key signs `crypto.SHA1` the same way.
///
/// Needs `GOHTTP_TLS_PROBE` / `GOHTTP_TLS_CERTS` (gohttp `tests/probes/tlsfallback.go.txt`,
/// the server) and `GCPAUTH_R2_PROBE` / `GCPAUTH_R2_CERTS` (`tests/fixtures/probe/r2probe.go.txt`,
/// Go's ECP client and a signing ECP signer); skipped when unset.
#[test]
fn ecp_rsa_key_tls10_tls11_as_go() {
    let (Ok(server_bin), Ok(server_certs), Ok(bin), Ok(certs)) = (
        std::env::var("GOHTTP_TLS_PROBE"),
        std::env::var("GOHTTP_TLS_CERTS"),
        std::env::var("GCPAUTH_R2_PROBE"),
        std::env::var("GCPAUTH_R2_CERTS"),
    ) else {
        eprintln!(
            "GOHTTP_TLS_PROBE / GOHTTP_TLS_CERTS / GCPAUTH_R2_PROBE / GCPAUTH_R2_CERTS unset: skipped"
        );
        return;
    };
    let certs = PathBuf::from(certs);
    let server_certs = PathBuf::from(server_certs);
    let dir = std::env::temp_dir().join(format!("gcpauth-ecp-r2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // `libs.ecp`: the probe's signer for the RSA client key.
    let script = dir.join("signer.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nexec '{bin}' ecpsigner '{}'\n",
            certs.join("client-rsa.both.pem").display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let cfg = dir.join("cfg.json");
    std::fs::write(
        &cfg,
        format!(
            "{{\"cert_configs\":{{}},\"libs\":{{\"ecp\":\"{}\"}}}}",
            script.display()
        ),
    )
    .unwrap();
    let ca = server_certs.join("ca.pem");
    let mut n = 0;
    for (max, wire) in [("1.0", "0301"), ("1.1", "0302")] {
        let mut child = Command::new(&server_bin)
            .args(["server", "-dir"])
            .arg(&server_certs)
            .args([
                "-cert",
                "server-rsa",
                "-min",
                max,
                "-max",
                max,
                "-clientauth",
                "any",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        let addr = line.trim().strip_prefix("LISTEN ").unwrap().to_string();
        let s = Server(child, addr.clone());
        let go = Command::new(&bin)
            .arg("ecpclient")
            .arg("-config")
            .arg(&cfg)
            .arg("-ca")
            .arg(&ca)
            .args(["-addr", &addr, "-min", "1.0"])
            .output()
            .unwrap();
        let go = String::from_utf8_lossy(&go.stdout).trim_end().to_string();
        let rs = rust_tls10_client(&cfg, &ca, &addr);
        assert_eq!(rs, go, "TLS {max}");
        assert!(
            go.starts_with(&format!("OK v={wire} ")) && go.ends_with(" peer=client-rsa"),
            "TLS {max}: {go}"
        );
        drop(s);
        n += 1;
    }
    assert_eq!(n, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The port's side of [`ecp_rsa_key_tls10_tls11_as_go`]: the ECP key's certificate on a
/// gohttp TLS client that permits TLS 1.0 (as Go's `MinVersion: tls.VersionTLS10`).
fn rust_tls10_client(cfg: &Path, ca: &Path, addr: &str) -> String {
    use std::io::Read;
    let ctx = Ctx {
        http: Arc::new(NoHttp),
        env: Arc::new(MapEnv(Vec::new())),
        clock: Arc::new(SystemClock),
        process: Arc::new(ProcessState::new()),
    };
    let key = match gcpauth::ecp::cred(&ctx, cfg.to_str().unwrap()) {
        Ok(k) => k,
        Err(e) => return format!("ERR {e:?}"),
    };
    let cert = match gcpauth::cert::ClientCert::Ecp(key).tls_certificate() {
        Ok(c) => c,
        Err(e) => return format!("ERR certificate: {e}"),
    };
    let mut roots = gohttp::x509::CertPool::new();
    roots.append_certs_from_pem(&std::fs::read(ca).unwrap());
    let tcfg = gohttp::tls::Config {
        server_name: "localhost".into(),
        root_cas: Some(roots),
        min_version: gohttp::tls::VERSION_TLS10,
        certificates: vec![cert],
        get_client_certificate: true,
        ..gohttp::tls::Config::default()
    };
    let mut c = match gohttp::tls::dial("tcp", addr, &tcfg, Some(std::time::Duration::from_secs(5)))
    {
        Ok(c) => c,
        Err(e) => return format!("ERR {e}"),
    };
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\n") {
        match c.read(&mut b) {
            Ok(1) => buf.push(b[0]),
            Ok(_) => break,
            Err(e) => return format!("ERR {e}"),
        }
    }
    String::from_utf8_lossy(&buf).trim_end().to_string()
}

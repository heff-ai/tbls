//! DirectPath channels (google-c2p + xDS + ALTS/TLS) against Go-built fakes, compared with
//! grpc-go's own google-c2p client: the probe (a scratch copy of google.golang.org/grpc
//! v1.84.0 with `credentials/alts/dpprobe`, see the drivers-spanner-rs README) serves a TLS
//! xDS management server (go-control-plane), grpc-go's fake ALTS handshaker service, an ALTS
//! gRPC backend and a TLS "CFE" backend, and runs grpc-go's client with the same target.
//!
//! `SPANNER_DP_PROBE=/path/to/dpprobe cargo test --test dp_probe`. Skipped when unset.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use drivers_spanner_rs::grpc::{Call, CallError, DirectPath, H2Transport, Endpoint, Transport};

struct Probe {
    child: Child,
    v: serde_json::Value,
    dir: std::path::PathBuf,
}

impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Probe {
    fn get(&self, k: &str) -> String {
        self.v[k].as_str().unwrap().to_string()
    }
}

fn start(bin: &str, extra: &[&str]) -> Probe {
    let dir = std::env::temp_dir().join(format!(
        "spanner-dp-{}-{}",
        std::process::id(),
        extra.join("_").replace(['/', '.'], "-")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut child = Command::new(bin)
        .args(["-mode", "server", "-dir"])
        .arg(&dir)
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&line).unwrap();
    Probe { child, v, dir }
}

fn go_client(bin: &str, p: &Probe, conn: &str, authority: &str, on_gce: bool) -> String {
    let mut c = Command::new(bin);
    c.args(["-mode", "client", "-conn", conn, "-authority", authority])
        .env("SSL_CERT_FILE", p.get("ca"))
        .env(
            "GRPC_TEST_ONLY_GOOGLE_C2P_RESOLVER_TRAFFIC_DIRECTOR_URI",
            format!("dns:///{}", p.get("td")),
        )
        .env("DPPROBE_HANDSHAKER", p.get("handshaker"))
        .env("DPPROBE_METADATA", p.get("metadata"))
        .env_remove("DPPROBE_ON_GCE");
    if on_gce {
        c.env("DPPROBE_ON_GCE", "1");
    }
    let out = c.output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim_end().to_string()
}

fn rust_client(p: &Probe, target: &str, authority: &str, force_xds: bool, on_gce: bool) -> String {
    let mut roots = gohttp::x509::CertPool::new();
    roots.append_certs_from_pem(&std::fs::read(p.get("ca")).unwrap());
    let dp = DirectPath {
        plan: gcpauth::DirectPathPlan {
            target: target.into(),
            authority: authority.into(),
            force_xds,
        },
        settings: gcpauth::xds::Settings {
            td_target: format!("dns:///{}", p.get("td")),
            metadata_base: p.get("metadata"),
            roots: Some(roots),
        },
        handshaker: p.get("handshaker"),
        on_gce,
        alts_max_frame: 4096,
        token: Arc::new(|| None),
    };
    let mut t = H2Transport::new(Endpoint::DirectPath(Box::new(dp)));
    let call = Call {
        method: "/google.spanner.v1.Spanner/CreateSession",
        metadata: vec![("authorization".into(), "Bearer probe-token".into())],
        message: b"ping".to_vec(),
        deadline: Some(Instant::now() + Duration::from_secs(8)),
    };
    let code_name = |c: u32| drivers_spanner_rs::grpc::code_string(c);
    match t.call(1, &call) {
        Ok(r) if r.status.code == 0 => format!(
            "OK {}",
            String::from_utf8_lossy(r.messages.first().map(Vec::as_slice).unwrap_or_default())
        ),
        Ok(r) => format!(
            "ERR rpc error: code = {} desc = {}",
            code_name(r.status.code),
            String::from_utf8_lossy(&r.status.message)
        ),
        Err(CallError::Handshake(e)) => format!(
            "ERR rpc error: code = Unavailable desc = connection error: desc = \"transport: authentication handshake failed: {e}\""
        ),
        Err(CallError::Connect(e)) => format!(
            "ERR rpc error: code = Unavailable desc = connection error: desc = \"{}\"",
            drivers_spanner_rs::grpc::connection_desc(&e)
        ),
        Err(CallError::Unavailable(e)) => format!("ERR rpc error: code = Unavailable desc = {e}"),
        Err(CallError::Deadline) => "ERR rpc error: code = DeadlineExceeded desc = context deadline exceeded".into(),
        Err(CallError::Other(e)) => format!("ERR {e}"),
    }
}

#[test]
fn direct_path_as_go() {
    let Ok(bin) = std::env::var("SPANNER_DP_PROBE") else {
        eprintln!("SPANNER_DP_PROBE unset: skipped");
        return;
    };
    // Over Interconnect (force-xds): spanner-direct.googleapis.com, authority
    // spanner.googleapis.com; an EDS DirectPath cluster served over ALTS.
    let p = start(&bin, &["-scenario", "eds", "-target", "spanner-direct.googleapis.com"]);
    let conn = "google-c2p:///spanner-direct.googleapis.com?force-xds";
    let go = go_client(&bin, &p, conn, "spanner.googleapis.com", true);
    assert_eq!(go, "OK alts:/google.spanner.v1.Spanner/CreateSession:ping");
    let rs = rust_client(&p, "spanner-direct.googleapis.com", "spanner.googleapis.com", true, true);
    assert_eq!(rs, go);
    // Off Compute Engine ALTS is refused (as over Interconnect without GCE).
    let go = go_client(&bin, &p, conn, "spanner.googleapis.com", false);
    assert!(go.contains("ALTS: untrusted platform"), "{go}");
    let rs = rust_client(&p, "spanner-direct.googleapis.com", "spanner.googleapis.com", true, false);
    assert_eq!(rs, go);
    drop(p);

    // On Compute Engine (zone and IPv6 from the metadata server), an aggregate cluster whose
    // DirectPath endpoint is down: the CFE (LOGICAL_DNS, TLS) priority answers.
    let p = start(&bin, &["-scenario", "agg", "-target", "spanner.googleapis.com"]);
    let conn = "google-c2p:///spanner.googleapis.com";
    let go = go_client(&bin, &p, conn, "", true);
    assert_eq!(go, "OK cfe:/google.spanner.v1.Spanner/CreateSession:ping");
    let rs = rust_client(&p, "spanner.googleapis.com", "spanner.googleapis.com", false, true);
    assert_eq!(rs, go);
    drop(p);

    // A cluster grpc-go refuses (MAGLEV): both fail with Unavailable.
    let p = start(&bin, &["-scenario", "maglev", "-target", "spanner.googleapis.com"]);
    let go = go_client(&bin, &p, conn, "", true);
    let rs = rust_client(&p, "spanner.googleapis.com", "spanner.googleapis.com", false, true);
    assert!(go.starts_with("ERR rpc error: code = Unavailable desc = "), "{go}");
    assert!(rs.starts_with("ERR rpc error: code = Unavailable desc = "), "{rs}");
    assert!(go.contains("MAGLEV") && rs.contains("MAGLEV"), "{go}\n{rs}");
    drop(p);

    // No virtual host for the authority.
    let p = start(&bin, &["-scenario", "eds", "-domain", "other.example.com"]);
    let go = go_client(&bin, &p, conn, "", true);
    let rs = rust_client(&p, "spanner.googleapis.com", "spanner.googleapis.com", false, true);
    assert!(go.contains("could not find VirtualHost for \"spanner.googleapis.com\""), "{go}");
    assert!(rs.contains("could not find VirtualHost for \"spanner.googleapis.com\""), "{rs}");
}

#[test]
fn dbg_resolve() {
    let Ok(bin) = std::env::var("SPANNER_DP_PROBE") else { return };
    let p = start(&bin, &["-scenario", "agg", "-target", "spanner.googleapis.com"]);
    let mut roots = gohttp::x509::CertPool::new();
    roots.append_certs_from_pem(&std::fs::read(p.get("ca")).unwrap());
    let s = gcpauth::xds::Settings { td_target: format!("dns:///{}", p.get("td")), metadata_base: p.get("metadata"), roots: Some(roots) };
    let plan = gcpauth::DirectPathPlan { target: "spanner.googleapis.com".into(), authority: "spanner.googleapis.com".into(), force_xds: false };
    let t0 = Instant::now();
    let r = gcpauth::xds::resolve(&plan, &s, None, Some(Instant::now() + Duration::from_secs(5)));
    eprintln!("{:?} {:?}", t0.elapsed(), r.as_ref().map(|c| c.priorities(&c.route("/google.spanner.v1.Spanner/CreateSession", &[]).unwrap())));
}

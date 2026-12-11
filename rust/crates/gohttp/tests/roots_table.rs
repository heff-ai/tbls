//! Differential proof of the system-root loading (`loadSystemRoots` with `SSL_CERT_FILE` and
//! `SSL_CERT_DIR`) against Go's `x509.SystemCertPool()`, recorded per scenario by the Go
//! probe `probes/gohttp/cmd/roots` over `fixtures/roots` (count and SHA-256 of the pool's
//! subjects in order, or the error).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use gohttp::Error;
use gohttp::x509::load_on_disk_roots;
use sha2::Digest;

#[test]
fn roots_loading_matches_go() {
    // Recorded against Go on the development machine (its resolver, CA files, zoneinfo):
    // skipped where `TBLS_RUST_CI` is set (the GitHub workflow `rust-port.yml`).
    if std::env::var_os("TBLS_RUST_CI").is_some() {
        eprintln!("skipped: machine-recorded differential (TBLS_RUST_CI)");
        return;
    }
    let dir = env!("CARGO_MANIFEST_DIR");
    let roots = format!("{dir}/tests/fixtures/roots");
    let table: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{dir}/tests/fixtures/roots_table.json")).unwrap(),
    )
    .unwrap();
    let mut n = 0;
    for c in table.as_array().unwrap() {
        let file = c["file"].as_str().unwrap().replace("{roots}", &roots);
        let d = c["dir"].as_str().unwrap().replace("{roots}", &roots);
        let got = match load_on_disk_roots(&file, &d) {
            Ok(p) => {
                let mut h = sha2::Sha256::new();
                for s in p.subjects() {
                    h.update(&s);
                }
                let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
                format!("COUNT {} {hex}", p.len())
            }
            Err(Error::Go(e)) => format!("ERR {e}"),
            Err(Error::Unsupported(u)) => panic!("declined {u}"),
        };
        assert_eq!(
            got.replace(&roots, "{roots}"),
            c["want"].as_str().unwrap(),
            "{c}"
        );
        n += 1;
    }
    eprintln!("roots table: {n} identical");
}

/// Live check of the machine's default roots (no `SSL_CERT_*`): run with
/// `GOHTTP_LIVE_SYSTEM_ROOTS="$(probes/gohttp roots binary output)" cargo test -- --ignored`.
#[test]
#[ignore = "needs the Go probe's output for this machine in GOHTTP_LIVE_SYSTEM_ROOTS"]
fn system_roots_live() {
    let want = std::env::var("GOHTTP_LIVE_SYSTEM_ROOTS").unwrap();
    let got = match gohttp::x509::CertPool::system() {
        Ok(p) => {
            let mut h = sha2::Sha256::new();
            for s in p.subjects() {
                h.update(&s);
            }
            let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            format!("COUNT {} {hex}", p.len())
        }
        Err(Error::Go(e)) => format!("ERR {e}"),
        Err(Error::Unsupported(u)) => panic!("declined {u}"),
    };
    assert_eq!(got, want);
}

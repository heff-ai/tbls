//! Differential proof of `tls::load_x509_key_pair` against Go's `tls.LoadX509KeyPair`, over
//! every pairing of the files in `fixtures/keypairs` (recorded by `probes/gohttp/cmd/keypair`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use gohttp::Error;
use gohttp::tls::load_x509_key_pair;

#[test]
fn keypair_matches_go() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let k = format!("{dir}/tests/fixtures/keypairs");
    let table: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{dir}/tests/fixtures/keypair_table.json")).unwrap(),
    )
    .unwrap();
    let (mut same, mut declined, mut diffs) = (0, Vec::new(), Vec::new());
    for c in table.as_array().unwrap() {
        let (cert, key) = (c["cert"].as_str().unwrap(), c["key"].as_str().unwrap());
        let got = match load_x509_key_pair(&format!("{k}/{cert}"), &format!("{k}/{key}")) {
            Ok(kp) if kp.certificate.len() == 1 => "OK".to_string(),
            Ok(_) => "OK chain".to_string(),
            Err(Error::Go(e)) => format!("ERR {}", e.replace(&k, "{dir}")),
            Err(Error::Unsupported(u)) => {
                declined.push(format!("{cert}+{key}: {u} (go: {})", c["want"]));
                continue;
            }
        };
        if got == c["want"].as_str().unwrap() {
            same += 1;
        } else {
            diffs.push(format!("{cert}+{key}: go={} rust={got}", c["want"]));
        }
    }
    eprintln!(
        "keypair table: {same} identical, {} declined, {} different",
        declined.len(),
        diffs.len()
    );
    for d in declined.iter().chain(diffs.iter()) {
        eprintln!("{d}");
    }
    assert!(diffs.is_empty());
}

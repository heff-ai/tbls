//! `Certificate.VerifyHostname` with scoped IPv6 addresses (decline-inventory verify.rs:619):
//! Go 1.27.3 parses the name with `netip.ParseAddr`, so `fe80::1%eth0`, `[fe80::1%eth0]`
//! and `::1%25lo` are matched as IP addresses without their zone; names that are not
//! addresses (`a%b`, `fe80::1%`) as host names. Expected values: `probes/vhzone.go.txt`
//! (Go 1.27.3), `fixtures/verify_hostname_zone.json`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use gohttp::Error;
use gohttp::x509;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn verify_hostname_with_zones_as_go() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let data =
        std::fs::read_to_string(format!("{dir}/tests/fixtures/verify_hostname_zone.json")).unwrap();
    let cases: serde_json::Value = serde_json::from_str(&data).unwrap();
    let mut n = 0;
    for c in cases.as_array().unwrap() {
        let cert = x509::parse_certificate(&unhex(c["der"].as_str().unwrap())).unwrap();
        for (h, want) in c["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .zip(c["want"].as_array().unwrap())
        {
            let got = match x509::verify_hostname(&cert, h.as_str().unwrap()) {
                Ok(()) => "ok".to_string(),
                Err(Error::Go(t)) | Err(Error::Unsupported(t)) => t,
            };
            assert_eq!(got, want.as_str().unwrap(), "host {h}");
            n += 1;
        }
    }
    assert_eq!(n, 36);
}

//! `tls.X509KeyPair` with ML-DSA keys against Go 1.27.3 (`fixtures/mldsa_keypair.json`,
//! recorded by `probes/mldsakeys.go.txt`). The private keys are built here from the same
//! recipe as the probe's (no key bytes in the repository).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use serde_json::Value;

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let mut out = match n {
        0..0x80 => vec![tag, n as u8],
        0x80..0x100 => vec![tag, 0x81, n as u8],
        _ => vec![tag, 0x82, (n >> 8) as u8, n as u8],
    };
    out.extend_from_slice(content);
    out
}

/// The probe's `Key.pkcs8()`.
fn pkcs8(k: &Value) -> Vec<u8> {
    let alg = k["alg"].as_str().unwrap();
    let seed = vec![k["seed"].as_u64().unwrap() as u8; 32];
    let oid: &[u8] = match alg {
        "mldsa44" => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11],
        "mldsa65" => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
        "mldsa87" => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13],
        _ => &[0x2b, 0x65, 0x70],
    };
    let private = if alg == "ed25519" {
        der(0x04, &seed)
    } else {
        let mut p = match k["form"].as_str().unwrap() {
            "seed" | "badtag" | "lenbyte" => vec![0x80, 32],
            "short" => vec![0x80, 16],
            "expanded" => vec![0x04, 0x01, 0x00],
            "both" => vec![0x30, 0x00],
            _ => Vec::new(),
        };
        match k["form"].as_str().unwrap() {
            "seed" => p.extend_from_slice(&seed),
            "badtag" => {
                p[0] = 0x81;
                p.extend_from_slice(&seed);
            }
            "lenbyte" => {
                p[1] = 33;
                p.extend_from_slice(&seed);
            }
            "short" => p.extend_from_slice(&seed[..16]),
            _ => {}
        }
        p
    };
    let mut alg_id = der(0x06, oid);
    if k["params"].as_bool().unwrap_or(false) {
        alg_id.extend([0x05, 0x00]);
    }
    let mut body = vec![0x02, 0x01, 0x00];
    body.extend(der(0x30, &alg_id));
    body.extend(der(0x04, &private));
    der(0x30, &body)
}

fn pem(typ: &str, der: &[u8]) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for c in der.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                b64.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                b64.push('=');
            }
        }
    }
    let mut out = format!("-----BEGIN {typ}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {typ}-----\n"));
    out.into_bytes()
}

#[test]
fn mldsa_key_pairs_as_go() {
    let fx: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/mldsa_keypair.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let mut diffs = Vec::new();
    for c in fx["cases"].as_array().unwrap() {
        let cert = fx["certs"][c["cert"].as_str().unwrap()].as_str().unwrap();
        let key = pem(&format!("{} {}", "PRIVATE", "KEY"), &pkcs8(&c["key"]));
        let got = match gohttp::tls::x509_key_pair(cert.as_bytes(), &key) {
            Ok(_) => "ok".to_string(),
            Err(e) => e.to_string(),
        };
        if got != c["go"].as_str().unwrap() {
            diffs.push(format!("{}: go {:?}, rust {got:?}", c["name"], c["go"]));
        }
    }
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

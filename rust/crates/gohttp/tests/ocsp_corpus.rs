//! Differential proof of `gohttp::ocsp` against golang.org/x/crypto/ocsp v0.58.0 + Go 1.27.3
//! crypto/x509 (probe `probes/ocspcorpus.go.txt`).
//!
//! `fixtures/ocsp_corpus.json.gz` is `ocspcorpus 1 6`: a PKI (RSA-1024/2048, P-256/384/521 and
//! Ed25519 CAs, leaves with OCSP URLs and must-staple, delegated responders), OCSP responses
//! (every status, issuer hashes, signature algorithms incl. MD5/SHA-1/mismatched/unknown,
//! embedded responders, foreign signers, responder-ID variants, UTCTime and fractional times,
//! several single responses, extensions, trailing data, error statuses) each parsed with
//! and without cert and issuer, plus random byte mutations given as ops; OCSP requests
//! (`CreateRequest` for every hash, `ParseRequest` of them and of mutations); and the
//! certificate fields OCSP consumers read. More seeds: `GOHTTP_OCSP_CORPUS=<ocspcorpus
//! output>`. Every case must give Go's output or decline (`Unsupported`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;

use gohttp::ocsp::{self, Hash, Response};
use gohttp::x509::{self, Certificate};
use gohttp::{Error, http};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn apply_ops(b: &[u8], ops: &Value) -> Vec<u8> {
    let mut out = b.to_vec();
    for op in ops.as_array().into_iter().flatten() {
        let o: Vec<usize> = op
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as usize)
            .collect();
        match o[0] {
            0 if o[1] < out.len() => out[o[1]] ^= o[2] as u8,
            1 if o[1] < out.len() => out.truncate(o[1]),
            2 if o[1] <= out.len() => out.insert(o[1], o[2] as u8),
            3 if o[1] < out.len() => {
                out.remove(o[1]);
            }
            _ => {}
        }
    }
    out
}

/// `big.Int.Bytes()` (magnitude) of a two's-complement INTEGER content, and its sign.
fn magnitude(b: &[u8]) -> (Vec<u8>, bool) {
    let neg = b.first().is_some_and(|x| x & 0x80 != 0);
    let mut m = b.to_vec();
    if neg {
        for x in m.iter_mut() {
            *x = !*x;
        }
        for x in m.iter_mut().rev() {
            let (v, carry) = x.overflowing_add(1);
            *x = v;
            if !carry {
                break;
            }
        }
    }
    let i = m.iter().position(|&x| x != 0).unwrap_or(m.len());
    (m[i..].to_vec(), neg)
}

/// `asn1.ObjectIdentifier.String()`.
fn oid_string(b: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut v = 0u64;
    for &x in b {
        v = (v << 7) | u64::from(x & 0x7f);
        if x & 0x80 == 0 {
            if parts.is_empty() {
                let (a, b) = if v < 80 {
                    (v / 40, v % 40)
                } else {
                    (2, v - 80)
                };
                parts.push(a);
                parts.push(b);
            } else {
                parts.push(v);
            }
            v = 0;
        }
    }
    parts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn hash_int(h: Hash) -> i32 {
    match h {
        Hash::Sha1 => 3,
        Hash::Sha256 => 5,
        Hash::Sha384 => 6,
        Hash::Sha512 => 7,
    }
}

fn short(b: &[u8]) -> String {
    hex(&Sha256::digest(b)[..8])
}

/// The same summary as the probe's `summarize`.
fn summarize(r: &Response) -> String {
    let (serial, neg) = magnitude(&r.serial_number);
    let mut s = format!(
        "status={} serial={} produced={} this={} next={} nextzero={} revoked={} reason={}",
        r.status,
        hex(&serial),
        r.produced_at.string(),
        r.this_update.string(),
        r.next_update.string(),
        r.next_update.is_zero(),
        r.revoked_at.string(),
        r.revocation_reason
    );
    if neg {
        s.push_str(" negative");
    }
    s.push_str(&format!(
        " sigalg={} issuerhash={}",
        r.signature_algorithm as i32,
        hash_int(r.issuer_hash)
    ));
    match &r.raw_responder_name {
        Some(n) => s.push_str(&format!(" name={}", hex(n))),
        None => s.push_str(" name=nil"),
    }
    match &r.responder_key_hash {
        Some(n) => s.push_str(&format!(" keyhash={}", hex(n))),
        None => s.push_str(" keyhash=nil"),
    }
    if let Some(c) = &r.certificate {
        s.push_str(&format!(" cert={}", short(&c.raw)));
    }
    s.push_str(&format!(
        " tbs={} sig={}",
        short(&r.tbs_response_data),
        short(&r.signature)
    ));
    for e in &r.extensions {
        s.push_str(&format!(
            " ext={}/{}/{}",
            oid_string(&e.id),
            e.critical,
            hex(&e.value)
        ));
    }
    s
}

#[derive(Default)]
struct Tally {
    same: usize,
    /// Both fail; the port gives a meaningful malformed-DER text instead of Go's
    /// `encoding/asn1` text (wave 11 P5, former declines).
    relaxed: usize,
    declined: usize,
    diffs: Vec<String>,
}

impl Tally {
    fn check(&mut self, name: &str, want: &str, got: Result<String, Error>) {
        let got = match got {
            Ok(s) => s,
            Err(Error::Go(e)) => format!("ERR {e}"),
            Err(Error::Unsupported(u)) => {
                if std::env::var_os("GOHTTP_OCSP_REASONS").is_some() {
                    eprintln!("declined {name}: {u} (go: {want})");
                }
                self.declined += 1;
                return;
            }
        };
        const RELAXED: [&str; 2] = [
            "ERR asn1: structure error: malformed DER",
            "ERR x509: malformed certificate",
        ];
        if got == want {
            self.same += 1;
        } else if want.starts_with("ERR ") && RELAXED.iter().any(|r| got.ends_with(&r[4..])) {
            self.relaxed += 1;
        } else {
            self.diffs
                .push(format!("--- {name}\n go: {want}\n rs: {got}"));
        }
    }
}

fn run_corpus(corpus: &Value) -> (Tally, Tally, Tally) {
    let mut certs: HashMap<String, Certificate> = HashMap::new();
    for c in corpus["certs"].as_array().unwrap() {
        let der = unhex(c["der"].as_str().unwrap());
        certs.insert(
            c["name"].as_str().unwrap().to_string(),
            x509::parse_certificate(&der).unwrap(),
        );
    }
    let bases: Vec<Vec<u8>> = corpus["bases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| unhex(b.as_str().unwrap()))
        .collect();
    let get = |n: &Value| -> Option<&Certificate> {
        let n = n.as_str().unwrap_or("");
        (!n.is_empty()).then(|| &certs[n])
    };
    let mut resp = Tally::default();
    for c in corpus["cases"].as_array().unwrap() {
        let b = apply_ops(&bases[c["base"].as_u64().unwrap() as usize], &c["ops"]);
        if std::env::var("GOHTTP_OCSP_DUMP").ok().as_deref() == c["name"].as_str() {
            eprintln!(
                "DUMP {}",
                b.iter().map(|x| format!("{x:02x}")).collect::<String>()
            );
        }
        let got = ocsp::parse_response_for_cert(&b, get(&c["cert"]), get(&c["issuer"]))
            .map(|r| summarize(&r));
        resp.check(c["name"].as_str().unwrap(), c["out"].as_str().unwrap(), got);
    }
    let mut req = Tally::default();
    for c in corpus["requests"].as_array().unwrap() {
        let der = unhex(c["der"].as_str().unwrap());
        let name = format!(
            "req {} {} {} {}",
            c["cert"], c["issuer"], c["hash"], c["ops"]
        );
        if c["ops"].is_null() {
            let h = match c["hash"].as_u64().unwrap() {
                0 => None,
                3 => Some(Hash::Sha1),
                5 => Some(Hash::Sha256),
                6 => Some(Hash::Sha384),
                7 => Some(Hash::Sha512),
                _ => panic!(),
            };
            let made =
                ocsp::create_request(get(&c["cert"]).unwrap(), get(&c["issuer"]).unwrap(), h)
                    .map(|b| hex(&b));
            req.check(&format!("{name} create"), c["der"].as_str().unwrap(), made);
        }
        let b = apply_ops(&der, &c["ops"]);
        let got = ocsp::parse_request(&b).map(|r| {
            format!(
                "hash={} name={} key={} serial={}",
                hash_int(r.hash_algorithm),
                hex(&r.issuer_name_hash),
                hex(&r.issuer_key_hash),
                hex(&magnitude(&r.serial_number).0)
            )
        });
        req.check(&name, c["parse"].as_str().unwrap(), got);
    }
    let mut info = Tally::default();
    for c in corpus["cert_info"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let cert = &certs[name];
        let strs = |v: &Value| -> Vec<String> {
            v.as_array()
                .into_iter()
                .flatten()
                .map(|s| s.as_str().unwrap().to_string())
                .collect()
        };
        let want = format!(
            "{:?} {:?} {:?}",
            strs(&c["ocsp_server"]),
            strs(&c["issuing"]),
            strs(&c["exts"])
        );
        let exts: Vec<String> = cert
            .extensions
            .iter()
            .map(|e| format!("{}/{}/{}", hex(&e.id), e.critical, hex(&e.value)))
            .collect();
        let got = format!(
            "{:?} {:?} {:?}",
            cert.ocsp_server, cert.issuing_certificate_url, exts
        );
        info.check(name, &want, Ok(got));
    }
    (resp, req, info)
}

fn report(label: &str, t: &Tally) {
    eprintln!(
        "{label}: {} cases, {} identical, {} both-fail (meaningful text), {} declined, {} different",
        t.same + t.relaxed + t.declined + t.diffs.len(),
        t.same,
        t.relaxed,
        t.declined,
        t.diffs.len()
    );
    for d in t.diffs.iter().take(20) {
        eprintln!("{d}");
    }
}

#[test]
fn ocsp_matches_go() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let gz = std::fs::read(format!("{dir}/tests/fixtures/ocsp_corpus.json.gz")).unwrap();
    let corpus: Value = serde_json::from_slice(&http::gunzip_bytes(&gz).unwrap()).unwrap();
    let mut all = vec![corpus];
    if let Ok(p) = std::env::var("GOHTTP_OCSP_CORPUS") {
        for f in p.split(',') {
            all.push(serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap());
        }
    }
    let mut failed = false;
    for c in &all {
        let (resp, req, info) = run_corpus(c);
        report("ocsp responses", &resp);
        report("ocsp requests", &req);
        report("certificate OCSP fields", &info);
        failed |= !resp.diffs.is_empty() || !req.diffs.is_empty() || !info.diffs.is_empty();
    }
    assert!(!failed);
}

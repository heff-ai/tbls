//! Shared helpers of the differential tests: fixture paths, the Go probe's pipeline
//! (config load + JSON schema + ModifySchema) and a SHA-256 (the fixtures record the
//! digest of each Go output).

#![allow(dead_code)]

use config_rs::{Config, ShowColumnTypes};
use output_rs::{Dot, Error, Mermaid, Output, PlantUml};
use schema_rs::Schema;
use serde_json::Value;
use std::path::PathBuf;

pub fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

/// The repository's `testdata/` (read only).
pub fn testdata_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

pub fn read(rel: &str) -> Vec<u8> {
    std::fs::read(fixture(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

pub fn no_env(_: &str) -> config_rs::Result<Option<String>> {
    Ok(None)
}

/// Go `config.New()` + `Load(path)` with no TBLS_* environment.
pub fn load_config(rel: &str) -> Result<Config, Error> {
    let mut c = Config::new()?;
    let p = fixture(rel);
    let p = p.to_str().expect("utf-8 path");
    c.load_with_env(p, &[], &no_env)?;
    Ok(c)
}

/// Apply a probe variant (`{"comment":..,"hideDef":..,"sct":{..},"distance":..,"sort":..}`).
pub fn apply_variant(c: &mut Config, v: &Value) {
    if v["comment"].as_bool() == Some(true) {
        c.er.comment = true;
    }
    if v["hideDef"].as_bool() == Some(true) {
        c.er.hide_def = true;
    }
    if let Some(sct) = v.get("sct") {
        c.er.show_column_types = Some(ShowColumnTypes {
            related: sct["Related"].as_bool().unwrap_or(false),
            primary: sct["Primary"].as_bool().unwrap_or(false),
        });
    }
    if let Some(d) = v["distance"].as_i64() {
        c.er.distance = Some(d);
    }
    if v["sort"].as_bool() == Some(true) {
        c.format.sort = true;
    }
}

/// Result of one rendering: output bytes (partial on a Go error) and the error.
pub struct Got {
    pub out: Vec<u8>,
    pub err: Option<Error>,
}

pub fn run(f: impl FnOnce(&mut Vec<u8>) -> output_rs::Result<()>) -> Got {
    let mut out = Vec::new();
    let err = f(&mut out).err();
    Got { out, err }
}

/// Render the output named by a probe key (`dot/schema`, `mermaid/table/3`,
/// `dot/viewpoint/1`, `plantuml/vpschema/0`).
pub fn render_key(c: &Config, s: &Schema, key: &str) -> Got {
    let parts: Vec<&str> = key.split('/').collect();
    // The Go probe ran in testdata/ (user templates are read relative to it).
    let cwd = testdata_dir();
    let o: Box<dyn Output + '_> = match parts[0] {
        "dot" => Box::new(Dot::new(c).with_cwd(&cwd)),
        "plantuml" => Box::new(PlantUml::new(c).with_cwd(&cwd)),
        "mermaid" => Box::new(Mermaid::new(c).with_cwd(&cwd)),
        f => panic!("format {f}"),
    };
    let idx = || -> usize { parts[2].parse().expect("index") };
    match parts[1] {
        "schema" => run(|w| o.output_schema(w, s)),
        "table" => run(|w| o.output_table(w, s, s.tables[idx()])),
        "vpschema" => {
            let vs = s.viewpoints[idx()]
                .schema
                .as_deref()
                .expect("viewpoint schema");
            run(|w| o.output_schema(w, vs))
        }
        "viewpoint" => run(|w| {
            Dot::new(c)
                .with_cwd(&cwd)
                .output_viewpoint(w, &s.viewpoints[idx()])
        }),
        k => panic!("kind {k}"),
    }
}

/// SHA-256 (FIPS 180-4), hex.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

#[test]
fn sha256_known() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

//! The Rust side of the config corpus differential (`tests/fixtures/generator/corpus.py.txt`):
//! reads the same JSON lines as the Go probe's `loadb` mode (`{"id", "b64", "env", "mode"}`)
//! and prints one JSON line per case: `{"id", "config"}`, `{"id", "error"}` or
//! `{"id", "unsupported"}`.
//!
//! `cargo run --release --example load_probe < cases.jsonl > rust.jsonl`

#[path = "../tests/common/mod.rs"]
mod common;

use config_rs::{Config, Error};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};

fn b64(s: &str) -> Vec<u8> {
    let val = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            _ => 63,
        }
    };
    let mut out = Vec::new();
    for chunk in s.as_bytes().chunks(4) {
        let pads = chunk.iter().filter(|&&c| c == b'=').count();
        let mut n = 0u32;
        for &c in chunk {
            n = (n << 6) | if c == b'=' { 0 } else { val(c) };
        }
        let b = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&b[..3 - pads]);
    }
    out
}

fn main() {
    let dir = common::work_dir("load-probe");
    let path = dir.join("case.yml");
    let p = path.to_str().expect("utf-8 path").to_string();
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout());
    for line in stdin.lock().lines() {
        let line = line.expect("read");
        if line.trim().is_empty() {
            continue;
        }
        let c: Value = serde_json::from_str(&line).expect("json");
        let id = c["id"].as_str().unwrap_or_default().to_string();
        let y = b64(c["b64"].as_str().unwrap_or_default());
        let env: BTreeMap<String, String> = common::env_map(&c["env"]);
        let look = |k: &str| -> config_rs::Result<Option<String>> {
            if k == "TBLS_DSN" || k == "TBLS_DOC_PATH" {
                return Ok(env.get(k).cloned());
            }
            Ok(env.get(k).cloned())
        };
        let mut cfg = Config::new().expect("new");
        let r = if c["mode"].as_str() == Some("loadconfig") {
            cfg.load_config_with_env(&y, &look)
        } else {
            std::fs::write(&path, &y).expect("write");
            let r = cfg.load_with_env(&p, &[], &look);
            if cfg.path == p {
                cfg.path = "<PATH>".into();
            }
            r
        };
        let mut m = Map::new();
        m.insert("id".into(), json!(id));
        match r {
            Ok(()) => {
                m.insert("config".into(), common::dump_config(&cfg));
            }
            Err(Error::Go(e)) => {
                m.insert("error".into(), json!(e));
            }
            Err(Error::Unsupported(u)) => {
                m.insert("unsupported".into(), json!(u));
            }
        }
        writeln!(out, "{}", Value::Object(m)).expect("write");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

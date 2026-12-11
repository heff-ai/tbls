//! Config decoding corpus against Go (`tests/fixtures/corpus.jsonl`, 43,658 configs): the
//! systematic value x position corpus and whole-file transforms of `features.py.txt`,
//! 6,000 random and mutated configs of `corpus.py.txt` (seed 7), and 3,738 cases of an
//! independent verification (`"e": "v"` and the last lines: hand-written adversarial
//! configs of `verify_adv.py.txt`, multi-document inputs of `verify_docs.py.txt` whose
//! `...` makes Go's document slices share one array, and maps of 199 to 1,000 entries,
//! which Go's parser parses by recursing once per entry), each run through
//! `config.New()` + `Load(path)` by the Go probe (`probe_main.go.txt`, mode `loadb`) and
//! packed by `pack_corpus.py.txt` (FNV-1a 64 of Go's canonical result JSON).
//!
//! Every case must give Go's exact config dump or error text; the port may decline
//! (`Unsupported`) only where Go panics (`"k": "panic"`) or the fixture flags it (`"u"`).

mod common;

use common::*;
use config_rs::{Config, Error};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

fn env(which: &str) -> BTreeMap<String, String> {
    let pairs: &[(&str, &str)] = if which == "v" {
        &[
            ("ZZA", "hello"),
            ("ZZN", ""),
            ("ZZC", "a: b"),
            ("ZZQ", "it's \"q\""),
            ("ZZNL", "line1\nline2"),
            ("ZZH", "x # y"),
            ("ZZU", "\u{e9}\u{1F600}"),
            ("ZZL", "[1, 2]"),
            ("ZZT", "\ttab"),
            ("ZZD", "$ZZA"),
            ("ZZB", "${ZZA}"),
            ("ZZBS", "a\\nb"),
            ("ZZCOLON", "x:y"),
            ("ZZDASH", "- x"),
        ]
    } else if which == "f" {
        &[
            ("ZZA", "hello"),
            ("ZZE", ""),
            ("ZZN", "123"),
            ("ZZC", "a: b"),
            ("ZZL", "x\ny"),
            ("ZZJ", "[\"a\"]"),
            ("ZZ\u{e9}", "accent"),
            ("ZZU", "\u{e9}"),
        ]
    } else {
        &[
            ("ZZA", "hello"),
            ("ZZE", ""),
            ("ZZN", "123"),
            ("ZZF", "1.5"),
            ("ZZB", "true"),
            ("ZZC", "a: b"),
            ("ZZQ", "\""),
            ("ZZS", "'"),
            ("ZZL", "x\ny"),
            ("ZZJ", "[\"a\", \"b\"]"),
            ("ZZO", "{\"a\": 1}"),
            ("ZZH", "#c"),
            ("ZZD", "sqlite://./x.db"),
            ("ZZU", "\u{e9}\u{3042}"),
            ("ZZP", "${ZZA}"),
            ("ZZT", "- a"),
            ("ZZK", "k: [1"),
            ("ZZBS", "a\\b"),
        ]
    };
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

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

/// Python's `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
fn canonical(v: &Value) -> String {
    fn sort(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let sorted: BTreeMap<&String, Value> =
                    m.iter().map(|(k, v)| (k, sort(v))).collect();
                let mut out = Map::new();
                for (k, v) in sorted {
                    out.insert(k.clone(), v);
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort).collect()),
            v => v.clone(),
        }
    }
    serde_json::to_string(&sort(v)).expect("json")
}

fn fnv(s: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// The front door runs on the main thread (8 MiB stack); the parser recurses once per nesting
/// level as Go's does, so run the corpus with a main-thread-sized stack, not the 2 MiB of a
/// test thread (the deepest flagged inputs overflowed it).
#[test]
fn corpus_matches_go() {
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(corpus_matches_go_inner)
        .expect("thread")
        .join()
        .expect("corpus");
}

fn corpus_matches_go_inner() {
    let text = std::fs::read_to_string(fixtures().join("corpus.jsonl")).expect("corpus");
    let envs = [("c", env("c")), ("f", env("f")), ("v", env("v"))];
    let dir = work_dir("corpus");
    let path = dir.join("case.yml");
    let p = path.to_str().expect("utf-8 path").to_string();
    let (mut same, mut declined, mut panics) = (0usize, 0usize, 0usize);
    let mut failures = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let c: Value = serde_json::from_str(line).expect("json");
        let y = b64(c["b64"].as_str().unwrap_or_default());
        let e = &envs
            .iter()
            .find(|(n, _)| Some(*n) == c["e"].as_str())
            .expect("env")
            .1;
        let look = |k: &str| -> config_rs::Result<Option<String>> { Ok(e.get(k).cloned()) };
        std::fs::write(&path, &y).expect("write");
        let mut cfg = Config::new().expect("new");
        let r = cfg.load_with_env(&p, &[], &look);
        if cfg.path == p {
            cfg.path = "<PATH>".into();
        }
        let kind = c["k"].as_str().unwrap_or_default();
        let flagged = c.get("u").is_some();
        let got = match r {
            Err(Error::Unsupported(why)) => {
                if kind == "panic" {
                    panics += 1;
                } else if flagged {
                    declined += 1;
                } else {
                    failures.push(format!("case {i}: unexpected Unsupported: {why}"));
                }
                continue;
            }
            Ok(()) => json!({"config": dump_config(&cfg)}),
            Err(Error::Go(msg)) => json!({"error": msg}),
        };
        if kind == "panic" {
            failures.push(format!("case {i}: Go panics, Rust answered {got}"));
            continue;
        }
        if c["h"].as_str() == Some(fnv(&canonical(&got)).as_str()) {
            same += 1;
        } else {
            failures.push(format!(
                "case {i}: {:?}: got {}",
                String::from_utf8_lossy(&y),
                canonical(&got)
            ));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!(
        "corpus: {same} identical, {panics} Go panics declined, {declined} flagged declines, {} failures",
        failures.len()
    );
    for f in failures.iter().take(20) {
        eprintln!("  FAIL {f}");
    }
    assert!(failures.is_empty());
}

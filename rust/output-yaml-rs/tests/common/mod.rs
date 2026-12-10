//! Shared helpers of the differential tests.
#![allow(dead_code)]

use config_rs::{Config, ConfigOption};
use output_yaml_rs::{Error, output_config, output_schema, output_table};
use schema_rs::Schema;
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// `tests/fixtures`, or the directory in `OUTPUT_YAML_FIXTURES` (a scratch corpus made
/// by the generator in `tests/fixtures/generator/`).
pub fn fixtures_dir() -> PathBuf {
    if let Ok(d) = std::env::var("OUTPUT_YAML_FIXTURES") {
        return PathBuf::from(d);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn read_jsonl(p: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    text.split('\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).expect("jsonl"))
        .collect()
}

pub fn read_blobs(p: &Path) -> HashMap<String, String> {
    read_jsonl(p)
        .into_iter()
        .map(|v| {
            (
                v["h"].as_str().expect("h").to_string(),
                v["text"].as_str().expect("text").to_string(),
            )
        })
        .collect()
}

/// FNV-1a 64 and the length, as the probe's run.py writes them.
pub fn fnv(b: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for x in b {
        h ^= u64::from(*x);
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}-{}", b.len())
}

#[derive(Debug, Default)]
pub struct Tally {
    pub cases: usize,
    pub compared: usize,
    pub compared_yaml: usize,
    pub compared_yaml_errors: usize,
    pub compared_table: usize,
    pub compared_config: usize,
    pub compared_config_errors: usize,
    pub crash_unsupported: usize,
    pub skipped_upstream_go_error: usize,
    pub skipped_upstream_unsupported: usize,
    pub unsupported: usize,
}

pub enum CaseResult {
    Ok,
    Mismatch(String),
    Unsupported(String),
}

fn empty_env(_: &str) -> schema_rs::Result<Option<String>> {
    Ok(None)
}

pub fn schema_text(dir: &Path, c: &Value) -> Vec<u8> {
    if let Some(t) = c["template"].as_str() {
        let tpl = std::fs::read_to_string(dir.join(format!("inputs/templates/{t}.json")))
            .expect("template");
        let v = serde_json::to_string(c["value"].as_str().expect("value")).expect("json");
        tpl.replace("\"@@V@@\"", &v).into_bytes()
    } else {
        std::fs::read(dir.join(c["schema"].as_str().expect("schema"))).expect("schema file")
    }
}

fn short(r: &str) -> String {
    r.chars().take(110).collect()
}

/// Compare one Rust result with the recorded Go result (`{"h": hash}` or `{"e": err}`).
fn compare(
    what: &str,
    id: &str,
    got: Result<Vec<u8>, Error>,
    want: &Value,
    blobs: &HashMap<String, String>,
) -> Result<(), CaseResult> {
    match got {
        Err(Error::Unsupported(r)) => {
            Err(CaseResult::Unsupported(format!("{what}: {}", short(&r))))
        }
        Ok(b) => {
            let Some(h) = want["h"].as_str() else {
                return Err(CaseResult::Mismatch(format!(
                    "{id} {what}: Go error {:?}, Rust output {:?}",
                    want["e"],
                    String::from_utf8_lossy(&b)
                )));
            };
            if fnv(&b) == h {
                return Ok(());
            }
            let go = blobs.get(h).cloned().unwrap_or_else(|| "<hashed>".into());
            Err(CaseResult::Mismatch(format!(
                "{id} {what}: output differs\n--- go\n{go}\n--- rust\n{}",
                String::from_utf8_lossy(&b)
            )))
        }
        Err(Error::Go(m)) => match want["e"].as_str() {
            Some(e) if e == m => Ok(()),
            _ => Err(CaseResult::Mismatch(format!(
                "{id} {what}: Go {want}, Rust error {m:?}"
            ))),
        },
    }
}

pub fn run_case(
    dir: &Path,
    c: &Value,
    e: &Value,
    blobs: &HashMap<String, String>,
    t: &mut Tally,
) -> CaseResult {
    t.cases += 1;
    let id = c["id"].as_str().unwrap_or("?");
    // Upstream steps (config-rs / schema-rs): skip what Go itself rejects.
    if e.get("load_err").is_some() || e.get("schema_err").is_some() {
        t.skipped_upstream_go_error += 1;
        return CaseResult::Ok;
    }
    let mut cfg = match Config::new() {
        Ok(c) => c,
        Err(err) => return CaseResult::Mismatch(format!("{id}: Config::new {err}")),
    };
    if let Some(cf) = c["config"].as_str() {
        let mut opts = vec![
            ConfigOption::Distance(0),
            ConfigOption::Include(vec![]),
            ConfigOption::Exclude(vec![]),
            ConfigOption::IncludeLabels(vec![]),
        ];
        let dsn = c["dsn"].as_str().unwrap_or("");
        if !dsn.is_empty() {
            opts.push(ConfigOption::DsnUrl(dsn.to_string()));
        }
        let path = dir.join(cf);
        let path = path.to_string_lossy().to_string();
        match cfg.load_with_env(&path, &opts, &empty_env) {
            Ok(()) => {}
            Err(Error::Unsupported(_)) => {
                t.skipped_upstream_unsupported += 1;
                return CaseResult::Ok;
            }
            Err(err) => return CaseResult::Mismatch(format!("{id}: config load {err}")),
        }
    }
    let mut s = match Schema::load_json(&schema_text(dir, c)) {
        Ok(s) => s,
        Err(Error::Unsupported(_)) => {
            t.skipped_upstream_unsupported += 1;
            return CaseResult::Ok;
        }
        Err(err) => return CaseResult::Mismatch(format!("{id}: schema load {err}")),
    };
    if c["modify"].as_bool() == Some(true) {
        let r = cfg.modify_schema(&mut s);
        if e.get("modify_err").is_some() {
            t.skipped_upstream_go_error += 1;
            return CaseResult::Ok;
        }
        match r {
            Ok(()) => {}
            Err(Error::Unsupported(_)) => {
                t.skipped_upstream_unsupported += 1;
                return CaseResult::Ok;
            }
            Err(err) => return CaseResult::Mismatch(format!("{id}: modify {err}")),
        }
    }
    let mut res = CaseResult::Ok;
    let mut note = |r: Result<(), CaseResult>, t: &mut Tally| match r {
        Ok(()) => t.compared += 1,
        Err(CaseResult::Unsupported(u)) => {
            t.unsupported += 1;
            if matches!(res, CaseResult::Ok) {
                res = CaseResult::Unsupported(u);
            }
        }
        Err(m) => res = m,
    };
    if let Some(want) = e.get("yaml") {
        let got = output_schema(&s);
        if want.get("e").is_some() {
            t.compared_yaml_errors += 1;
        }
        t.compared_yaml += 1;
        note(compare("yaml", id, got, want, blobs), t);
    }
    if let Some(want) = e.get("table") {
        let name = c["table"].as_str().unwrap_or("");
        match s.find_table_by_name(name) {
            Ok(tid) => {
                t.compared_table += 1;
                note(compare("table", id, output_table(&s, tid), want, blobs), t);
            }
            Err(err) => note(
                Err(CaseResult::Mismatch(format!("{id}: table lookup {err}"))),
                t,
            ),
        }
    }
    if let Some(want) = e.get("cfg") {
        let got = output_config(&cfg, &s);
        if want.get("crash").is_some() {
            match got {
                Err(Error::Unsupported(_)) => t.crash_unsupported += 1,
                other => note(
                    Err(CaseResult::Mismatch(format!(
                        "{id}: Go crashes, Rust returned {:?}",
                        other.map(|b| String::from_utf8_lossy(&b).to_string())
                    ))),
                    t,
                ),
            }
        } else {
            if want.get("e").is_some() {
                t.compared_config_errors += 1;
            }
            t.compared_config += 1;
            note(compare("config", id, got, want, blobs), t);
        }
    }
    res
}

/// Debug: the id and reason of every Unsupported answer.
pub fn unsupported_ids(dir: &Path, cases: &[Value]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for c in cases {
        if c.get("config").map(|v| !v.is_null()).unwrap_or(false) {
            continue;
        }
        let Ok(s) = Schema::load_json(&schema_text(dir, c)) else {
            continue;
        };
        if let Err(Error::Unsupported(r)) = output_schema(&s) {
            out.push((c["id"].as_str().unwrap_or("?").to_string(), r));
        }
    }
    out
}

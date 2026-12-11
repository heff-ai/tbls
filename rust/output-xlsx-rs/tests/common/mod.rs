//! Shared helpers of the differential tests: the case runner and a zip reader that looks at
//! the raw records, as `tests/fixtures/generator/run.py.txt` does for the Go workbooks.
#![allow(dead_code)]

use config_rs::{Config, ConfigOption};
use schema_rs::{Error, Schema};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// `tests/fixtures`, or the directory in `OUTPUT_XLSX_FIXTURES` (a corpus the generator
/// wrote elsewhere, e.g. with `BIG=1`).
pub fn fixtures_dir() -> PathBuf {
    if let Ok(d) = std::env::var("OUTPUT_XLSX_FIXTURES") {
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

/// FNV-1a 64 and the length, as run.py writes them.
pub fn fnv(b: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for x in b {
        h ^= u64::from(*x);
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}-{}", b.len())
}

fn u16_at(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}

fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}

/// One stored part: name, uncompressed bytes, CRC-32 from the central directory.
pub struct Part {
    pub name: String,
    pub body: Vec<u8>,
    pub crc: u32,
}

/// The shape string (every record field but sizes and offsets) and the parts, checking
/// sizes and CRC-32s like run.py does.
pub fn read_zip(data: &[u8]) -> (String, Vec<Part>) {
    let eocd = data
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .expect("end of central directory");
    let (d1, d2, n1, n2) = (
        u16_at(data, eocd + 4),
        u16_at(data, eocd + 6),
        u16_at(data, eocd + 8),
        u16_at(data, eocd + 10),
    );
    let cdsize = u32_at(data, eocd + 12) as usize;
    let cdoff = u32_at(data, eocd + 16) as usize;
    let clen = u16_at(data, eocd + 20);
    let py = |b: bool| if b { "True" } else { "False" };
    let mut shape = vec![format!(
        "eocd|{d1}|{d2}|{n1}|{n2}|{clen}|{}|{}",
        py(eocd + 22 == data.len()),
        py(cdoff + cdsize == eocd)
    )];
    let mut parts = Vec::new();
    let mut off = cdoff;
    for _ in 0..n1 {
        assert_eq!(u32_at(data, off), 0x0201_4b50);
        let made = u16_at(data, off + 4);
        let need = u16_at(data, off + 6);
        let flags = u16_at(data, off + 8);
        let meth = u16_at(data, off + 10);
        let tm = u16_at(data, off + 12);
        let dt = u16_at(data, off + 14);
        let crc = u32_at(data, off + 16);
        let cs = u32_at(data, off + 20) as usize;
        let us = u32_at(data, off + 24) as usize;
        let nl = u16_at(data, off + 28) as usize;
        let el = u16_at(data, off + 30) as usize;
        let cl = u16_at(data, off + 32) as usize;
        let disk = u16_at(data, off + 34);
        let ia = u16_at(data, off + 36);
        let ea = u32_at(data, off + 38);
        let lo = u32_at(data, off + 42) as usize;
        let name = String::from_utf8(data[off + 46..off + 46 + nl].to_vec()).expect("name");
        off += 46 + nl + el + cl;
        assert_eq!(u32_at(data, lo), 0x0403_4b50);
        let lneed = u16_at(data, lo + 4);
        let lflags = u16_at(data, lo + 6);
        let lmeth = u16_at(data, lo + 8);
        let ltm = u16_at(data, lo + 10);
        let ldt = u16_at(data, lo + 12);
        let lcrc = u32_at(data, lo + 14);
        let lcs = u32_at(data, lo + 18);
        let lus = u32_at(data, lo + 22);
        let lnl = u16_at(data, lo + 26) as usize;
        let lel = u16_at(data, lo + 28) as usize;
        let start = lo + 30 + lnl + lel;
        let body =
            miniz_oxide::inflate::decompress_to_vec(&data[start..start + cs]).expect("inflate");
        assert_eq!(body.len(), us, "{name}: size");
        assert_eq!(output_xlsx_rs::zip::crc32(&body), crc, "{name}: crc");
        let dd = start + cs;
        shape.push(format!(
            "{name}|{made}|{need}|{flags}|{meth}|{tm}|{dt}|{el}|{cl}|{disk}|{ia}|{ea}|L{lneed}|{lflags}|{lmeth}|{ltm}|{ldt}|{lcrc}|{lcs}|{lus}|{lel}|D{}|{}|{}|{}",
            py(u32_at(data, dd) == 0x0807_4b50),
            py(u32_at(data, dd + 4) == crc),
            py(u32_at(data, dd + 8) as usize == cs),
            py(u32_at(data, dd + 12) as usize == us),
        ));
        parts.push(Part { name, body, crc });
    }
    (shape.join("\n") + "\n", parts)
}

/// Go's relationship id: "rId" + 15 digits + 1 to 13 base-36 digits.
fn rid_len(b: &[u8], i: usize) -> Option<usize> {
    let rest = b.get(i..)?;
    if !rest.starts_with(b"rId") {
        return None;
    }
    let digits = rest[3..]
        .iter()
        .take(15)
        .take_while(|c| c.is_ascii_digit())
        .count();
    if digits != 15 {
        return None;
    }
    let tail = rest[18..]
        .iter()
        .take_while(|c| c.is_ascii_digit() || c.is_ascii_lowercase())
        .count();
    if tail == 0 {
        return None;
    }
    // Python's regex is greedy up to 13: a longer run still matches its first 13.
    Some(18 + tail.min(13))
}

fn replace_rids(b: &[u8], ids: &mut Vec<Vec<u8>>, add: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if let Some(n) = rid_len(b, i) {
            let id = b[i..i + n].to_vec();
            let pos = match ids.iter().position(|x| *x == id) {
                Some(p) => Some(p),
                None if add => {
                    ids.push(id);
                    Some(ids.len() - 1)
                }
                None => None,
            };
            match pos {
                Some(p) => out.extend_from_slice(format!("rId@{p}").as_bytes()),
                None => out.extend_from_slice(b"rId@UNKNOWN"),
            }
            i += n;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// `[[name, fnv(canonical), crc or null]]` for a workbook Go wrote: run.py's `canon` (Go's
/// clock-and-random ids numbered by first appearance in `xl/_rels/workbook.xml.rels`).
pub fn canon_go(parts: &[Part]) -> Value {
    let mut ids = Vec::new();
    if let Some(r) = parts
        .iter()
        .find(|p| p.name == "xl/_rels/workbook.xml.rels")
    {
        replace_rids(&r.body, &mut ids, true);
    }
    let v: Vec<Value> = parts
        .iter()
        .map(|p| {
            let c = replace_rids(&p.body, &mut ids, false);
            let crc = if c == p.body {
                Value::from(p.crc)
            } else {
                Value::Null
            };
            Value::Array(vec![Value::from(p.name.clone()), Value::from(fnv(&c)), crc])
        })
        .collect();
    Value::Array(v)
}

/// The relationship ids of a Rust workbook (ADR-028, D15): `xl/_rels/workbook.xml.rels`
/// must hold `rId1` (styles), `rId2` (theme), then `rId3`, `rId4`, ... in order. Returns how
/// many numbered ids follow the fixed two.
pub fn rust_ids(parts: &[Part]) -> usize {
    let rels = parts
        .iter()
        .find(|p| p.name == "xl/_rels/workbook.xml.rels")
        .expect("workbook rels");
    let text = String::from_utf8_lossy(&rels.body);
    let ids: Vec<&str> = text
        .split(" Id=\"")
        .skip(1)
        .map(|t| t.split('"').next().unwrap_or(""))
        .collect();
    let want: Vec<String> = (1..=ids.len()).map(|n| format!("rId{n}")).collect();
    assert_eq!(ids, want, "relationship ids are not numbered");
    ids.len() - 2
}

/// A Rust workbook's numbered ids (`rId3` ...) as the placeholders `canon` gives Go's
/// clock-and-random ids (`rId@0` ...). Only the id attributes are renumbered (` Id="..."` in
/// `xl/_rels/workbook.xml.rels`, ` r:id="..."` in `xl/workbook.xml`, the only places ids
/// stand): attribute values escape `"`, so these patterns cannot come from user text, and a
/// sheet or cell that says `"rId3"` keeps its text, as in Go's canonical form.
fn number_rust_ids(b: &[u8], n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let attr = [&b" Id=\"rId"[..], &b" r:id=\"rId"[..]]
            .into_iter()
            .find(|a| b[i..].starts_with(a));
        if let Some(a) = attr {
            let at = i + a.len();
            let digits = b[at..].iter().take_while(|c| c.is_ascii_digit()).count();
            let end = at + digits;
            if digits > 0 && b.get(end) == Some(&b'"') {
                let k: usize = std::str::from_utf8(&b[at..end])
                    .ok()
                    .and_then(|d| d.parse().ok())
                    .unwrap_or(0);
                if (3..n + 3).contains(&k) {
                    out.extend_from_slice(&a[..a.len() - 3]);
                    out.extend_from_slice(format!("rId@{}\"", k - 3).as_bytes());
                    i = end + 1;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// `[[name, fnv(canonical), crc or null]]`, as run.py's `canon`, for a Rust workbook: its
/// numbered ids become the placeholders Go's ids get, then run.py's renumbering runs (it
/// still turns id-shaped user text into `rId@UNKNOWN`, as for Go).
pub fn canon(parts: &[Part]) -> Value {
    let n = rust_ids(parts);
    let mut ids = Vec::new();
    let v: Vec<Value> = parts
        .iter()
        .map(|p| {
            let c = replace_rids(&number_rust_ids(&p.body, n), &mut ids, false);
            let crc = if c == p.body {
                Value::from(p.crc)
            } else {
                Value::Null
            };
            Value::Array(vec![Value::from(p.name.clone()), Value::from(fnv(&c)), crc])
        })
        .collect();
    Value::Array(v)
}

#[derive(Debug, Default)]
pub struct Tally {
    pub cases: usize,
    pub workbooks: usize,
    pub parts: usize,
    pub go_panics: usize,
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

/// Compare a Rust workbook with the recorded Go one.
fn compare(
    what: &str,
    id: &str,
    got: schema_rs::Result<Vec<u8>>,
    want: &Value,
    t: &mut Tally,
) -> Result<(), CaseResult> {
    match got {
        Err(Error::Unsupported(r)) => Err(CaseResult::Unsupported(format!("{what}: {r}"))),
        Err(Error::Go(m)) => match want["e"].as_str() {
            Some(e) if e == m => Ok(()),
            _ => Err(CaseResult::Mismatch(format!(
                "{id} {what}: Go {want}, Rust error {m:?}"
            ))),
        },
        Ok(bytes) => {
            if want.get("e").is_some() {
                return Err(CaseResult::Mismatch(format!(
                    "{id} {what}: Go error {}, Rust wrote a workbook",
                    want["e"]
                )));
            }
            let (shape, parts) = read_zip(&bytes);
            if fnv(shape.as_bytes()) != want["shape"].as_str().unwrap_or("") {
                return Err(CaseResult::Mismatch(format!(
                    "{id} {what}: zip record shape differs:\n{shape}"
                )));
            }
            let got = canon(&parts);
            let listing: String = got
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|p| {
                            let crc = p[2].as_u64().map_or("-".to_string(), |c| c.to_string());
                            format!(
                                "{}\t{}\t{crc}\n",
                                p[0].as_str().unwrap_or(""),
                                p[1].as_str().unwrap_or("")
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            let digest_ok = fnv(listing.as_bytes()) == want["digest"].as_str().unwrap_or("");
            let parts_ok = want.get("parts").is_none_or(|p| *p == got);
            if !digest_ok || !parts_ok {
                if let Ok(d) = std::env::var("OUTPUT_XLSX_DUMP") {
                    let dir = PathBuf::from(d).join(id.replace('/', "_"));
                    for p in &parts {
                        let f = dir.join(&p.name);
                        if let Some(parent) = f.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        let _ = std::fs::write(f, &p.body);
                    }
                }
                return Err(CaseResult::Mismatch(format!(
                    "{id} {what}: parts differ\n--- go\n{}\n--- rust\n{listing}",
                    want.get("parts")
                        .map_or("(digest only: rerun the probe)".to_string(), |p| p
                            .to_string())
                )));
            }
            t.workbooks += 1;
            t.parts += parts.len();
            Ok(())
        }
    }
}

pub fn run_case(dir: &Path, c: &Value, e: &Value, t: &mut Tally) -> CaseResult {
    t.cases += 1;
    let id = c["id"].as_str().unwrap_or("?");
    if e.get("skip").is_some() {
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
        let path = dir.join(cf).to_string_lossy().to_string();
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
            if e.get("panic").is_some() {
                t.go_panics += 1;
            }
            return CaseResult::Ok;
        }
        Err(err) => return CaseResult::Mismatch(format!("{id}: schema load {err}")),
    };
    if c["modify"].as_bool() == Some(true) {
        match cfg.modify_schema(&mut s) {
            Ok(()) => {}
            Err(Error::Unsupported(_)) => {
                t.skipped_upstream_unsupported += 1;
                return CaseResult::Ok;
            }
            Err(err) => return CaseResult::Mismatch(format!("{id}: modify {err}")),
        }
    }
    if e.get("panic").is_some() {
        t.go_panics += 1;
        return CaseResult::Mismatch(format!("{id}: Go panics, Rust loaded the schema"));
    }
    let mut res = CaseResult::Ok;
    let mut note = |r: Result<(), CaseResult>, t: &mut Tally| match r {
        Ok(()) => {}
        Err(CaseResult::Unsupported(u)) => {
            t.unsupported += 1;
            if matches!(res, CaseResult::Ok) {
                res = CaseResult::Unsupported(u);
            }
        }
        Err(m) => res = m,
    };
    let got = output_xlsx_rs::output_schema(&cfg, &s);
    note(compare("schema", id, got, &e["schema"], t), t);
    if let Some(want) = e.get("table") {
        let name = c["table"].as_str().unwrap_or("");
        match s.find_table_by_name(name) {
            Ok(tid) => {
                let got = output_xlsx_rs::output_table(&cfg, &s, tid);
                note(compare("table", id, got, want, t), t);
            }
            Err(_) => note(
                Err(CaseResult::Mismatch(format!(
                    "{id}: table {name:?} not found"
                ))),
                t,
            ),
        }
    }
    res
}

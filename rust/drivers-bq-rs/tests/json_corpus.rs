//! `json.Unmarshal` of BigQuery responses into the Go API types plus the client's
//! conversions (`bqToDatasetMetadata`, `bqToTable`, `bqToTableMetadata`) and
//! `googleapi.CheckResponseWithBody` error texts, against the Go oracle
//! (`tests/probes/jsoncheck.go.txt`, Go 1.27.3, cloud.google.com/go/bigquery v1.86.2) over a
//! random mutation corpus of realistic bodies (`tests/fixtures/json/corpus.jsonl`, generated
//! by `tests/probes/gen_corpus.py`). A Go panic must be a Rust `Unsupported`; any other
//! Rust decline is counted and must stay within the documented list.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use drivers_bq_rs::model;
use drivers_bq_rs::testing;
use drivers_bq_rs::{Error, gojson::DecodeError};
use serde_json::{Value, json};

fn b64(s: &str) -> Vec<u8> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut n = 0;
    for c in s.bytes() {
        let Some(v) = T.iter().position(|&t| t == c) else {
            continue;
        };
        buf = (buf << 6) | v as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((buf >> n) as u8);
            buf &= (1 << n) - 1;
        }
    }
    out
}

enum Out {
    Value(Value),
    Unsupported(String),
}

fn labels(l: Vec<(String, String)>) -> Value {
    let mut v: Vec<String> = l.into_iter().map(|(k, v)| format!("{k}\u{0}{v}")).collect();
    v.sort();
    json!(v)
}

fn cols(fs: &[model::FieldSchema]) -> Value {
    let v: Vec<Value> = fs
        .iter()
        .map(|f| {
            let mut o = json!({"name": f.name, "desc": f.description, "required": f.required, "type": f.r#type});
            if !f.schema.is_empty() {
                o["fields"] = cols(&f.schema);
            }
            o
        })
        .collect();
    json!(v)
}

fn run(root: &str, doc: &[u8], status: u16) -> Out {
    let ty = match root {
        "Dataset" => testing::DATASET,
        "TableList" => testing::TABLE_LIST,
        "Table" => testing::TABLE,
        _ => {
            return match drivers_bq_rs::api::check_response_with_body(status, doc) {
                Ok(e) => {
                    let reasons: Vec<String> = e.errors.iter().map(|(r, _)| r.clone()).collect();
                    Out::Value(json!({"code": e.code, "err": e.text(),
                        "reasons": if reasons.is_empty() { Value::Null } else { json!(reasons) }}))
                }
                Err(Error::Go(t)) => Out::Value(json!({"err": t})),
                Err(Error::Unsupported(u)) => Out::Unsupported(u),
            };
        }
    };
    let v = match testing::unmarshal(doc, ty) {
        Ok(v) => v,
        Err(DecodeError::Go(t)) => return Out::Value(json!({"err": t})),
        Err(DecodeError::Unsupported(u)) => return Out::Unsupported(u),
    };
    let conv = |e: Error| match e {
        Error::Go(t) => Out::Value(json!({"convErr": t})),
        Error::Unsupported(u) => Out::Unsupported(u),
    };
    match root {
        "Dataset" => match model::dataset_metadata(&v) {
            Ok(m) => Out::Value(json!({"desc": m.description, "labels": labels(m.labels)})),
            Err(e) => conv(e),
        },
        "TableList" => match model::table_list(&v) {
            Ok((refs, next)) => {
                let t: Vec<Value> = refs
                    .iter()
                    .map(|r| match r {
                        Some(r) => json!([r.project_id, r.dataset_id, r.table_id]),
                        None => Value::Null,
                    })
                    .collect();
                Out::Value(json!({"next": next, "tables": t}))
            }
            Err(e) => conv(e),
        },
        _ => match model::table_metadata(&v) {
            Ok(m) => Out::Value(
                json!({"id": m.full_id, "desc": m.description, "type": m.r#type,
                "view": m.view_query, "labels": labels(m.labels),
                "schema": if m.schema.is_empty() { Value::Null } else { cols(&m.schema) }}),
            ),
            Err(e) => conv(e),
        },
    }
}

#[test]
fn json_corpus_matches_go() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/json");
    let inputs = std::fs::read_to_string(format!("{dir}/corpus.jsonl")).unwrap();
    let outputs = std::fs::read_to_string(format!("{dir}/go.jsonl")).unwrap();
    let (mut same, mut panics, mut declined, mut bad) = (0, 0, Vec::new(), Vec::new());
    for (i, (inp, out)) in inputs.lines().zip(outputs.lines()).enumerate() {
        let x: Value = serde_json::from_str(inp).unwrap();
        let go: Value = serde_json::from_str(out).unwrap();
        let doc = match x.get("doc_b64") {
            Some(Value::String(b)) => b64(b),
            _ => x["doc"].as_str().unwrap_or("").as_bytes().to_vec(),
        };
        let root = x["root"].as_str().unwrap();
        let status = x["status"].as_u64().unwrap_or(200) as u16;
        let _ = godiag::crash::take();
        let out = run(root, &doc, status);
        // ADR-024: Go's panic is recorded with Go's message.
        let crash = godiag::crash::take();
        match out {
            Out::Value(v) if v == go => same += 1,
            Out::Unsupported(_)
                if go.get("panic").is_some()
                    && crash.as_ref().map(|c| c.first_line())
                        == go["panic"].as_str().map(|p| format!("panic: {p}")) =>
            {
                panics += 1
            }
            Out::Unsupported(u) => declined.push((i, u, go)),
            Out::Value(v) => bad.push((i, v, go)),
        }
    }
    for (i, v, go) in bad.iter().take(20) {
        eprintln!("line {}: rust {v}\n         go   {go}", i + 1);
    }
    for (i, u, go) in declined.iter().take(20) {
        eprintln!("line {}: declined ({u}); go {go}", i + 1);
    }
    eprintln!(
        "{} cases: {same} identical, {panics} Go panics reproduced (first line), {} other declines, {} mismatches",
        inputs.lines().count(),
        declined.len(),
        bad.len()
    );
    assert!(bad.is_empty(), "{} mismatches", bad.len());
    // Other declines: error bodies with invalid UTF-8 (Go prints the raw bytes) and gensupport
    // float errors after another decoding error (precedence in json/v2's legacy mode).
    assert!(
        declined.iter().all(|(_, u, _)| u.contains("gensupport")
            || u.contains("custom UnmarshalJSON")
            || u.contains("not valid UTF-8")),
        "unexpected declines"
    );
}

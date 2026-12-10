//! Shared helpers: the Rust mirror of the Go probe's `dump` (see the probe sources
//! described in tests/fixtures/README.md).
#![allow(dead_code)]

use schema_rs::*;
use serde_json::{Value, json};
use std::path::PathBuf;

pub fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn fnv(b: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for &x in b {
        h ^= u64::from(x);
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

pub fn rel_key(s: &Schema, r: RelationId) -> String {
    let rel = s.relation(r);
    let names = |cs: &[ColumnId]| {
        cs.iter()
            .map(|&c| s.column(c).name.clone())
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "{}({})->{}({})",
        s.table(rel.table).name,
        names(&rel.columns),
        s.table(rel.parent_table).name,
        names(&rel.parent_columns)
    )
}

pub fn rel_idx(s: &Schema, r: RelationId) -> i64 {
    s.relations
        .iter()
        .position(|&x| x == r)
        .map_or(-1, |i| i as i64)
}

pub fn rel_ref(s: &Schema, r: RelationId) -> Value {
    json!({"idx": rel_idx(s, r), "key": rel_key(s, r)})
}

pub fn table_ref(s: &Schema, t: TableId) -> Value {
    let idx = s
        .tables
        .iter()
        .position(|&x| x == t)
        .map_or(-1, |i| i as i64);
    json!({"idx": idx, "name": s.table(t).name})
}

pub fn dump(s: &Schema) -> Value {
    let tables: Vec<Value> = s
        .tables
        .iter()
        .map(|&t| {
            let cols: Vec<Value> = s
                .table_columns(t)
                .map(|(_, c)| {
                    json!({
                        "name": c.name,
                        "parents": c.parent_relations.iter().map(|&r| rel_ref(s, r)).collect::<Vec<_>>(),
                        "children": c.child_relations.iter().map(|&r| rel_ref(s, r)).collect::<Vec<_>>(),
                    })
                })
                .collect();
            let rts: Vec<Value> = s
                .table(t)
                .referenced_tables
                .iter()
                .map(|&rt| {
                    let mut v = table_ref(s, rt);
                    v["external"] = json!(s.table(rt).external);
                    v
                })
                .collect();
            json!({"name": s.table(t).name, "columns": cols, "referenced": rts})
        })
        .collect();
    let rels: Vec<Value> = s
        .relations
        .iter()
        .map(|&r| {
            let rel = s.relation(r);
            json!({
                "key": rel_key(s, r),
                "table": table_ref(s, rel.table),
                "parent": table_ref(s, rel.parent_table),
                "cardinality": rel.cardinality.as_str(),
                "pcard": rel.parent_cardinality.as_str(),
            })
        })
        .collect();
    let vps: Vec<Value> = s
        .viewpoints
        .iter()
        .map(|v| json!({"name": v.name, "tables": v.tables, "labels": v.labels, "has_schema": v.schema.is_some()}))
        .collect();
    let j = s.to_json_output(true);
    json!({"tables": tables, "relations": rels, "viewpoints": vps, "json_fnv": fnv(&j), "json_len": j.len()})
}

/// Show the first differing line of two byte strings.
pub fn first_diff(a: &[u8], b: &[u8]) -> String {
    let a = String::from_utf8_lossy(a);
    let b = String::from_utf8_lossy(b);
    for (i, (x, y)) in a.lines().zip(b.lines()).enumerate() {
        if x != y {
            return format!("line {}: rust {:?} go {:?}", i + 1, x, y);
        }
    }
    format!("length rust {} go {}", a.len(), b.len())
}

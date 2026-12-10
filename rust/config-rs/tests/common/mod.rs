//! Shared helpers of the differential tests: the same dumps as the Go probe
//! (`tests/fixtures/generator/probe_dump.go.txt`), as `serde_json::Value`s.

#![allow(dead_code)]

use config_rs::{Config, Error, Result};
use schema_rs::{RelationId, Schema};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn read_fixture(name: &str) -> Value {
    let p = fixtures().join(name);
    let b = std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
    serde_json::from_slice(&b).unwrap_or_else(|e| panic!("parse {}: {e}", p.display()))
}

pub fn env_map(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// A scratch directory for config files written by the tests.
pub fn work_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("config-rs-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).expect("create work dir");
    d
}

fn sl(v: &[String]) -> Value {
    json!(v)
}

fn sm(m: &BTreeMap<String, String>) -> Value {
    json!(m)
}

pub fn dump_config(c: &Config) -> Value {
    let l = &c.lint;
    let lint = json!({
        "requireTableComment": {"enabled": l.require_table_comment.enabled, "allOrNothing": l.require_table_comment.all_or_nothing, "exclude": sl(&l.require_table_comment.exclude)},
        "requireColumnComment": {"enabled": l.require_column_comment.enabled, "allOrNothing": l.require_column_comment.all_or_nothing, "exclude": sl(&l.require_column_comment.exclude), "excludeTables": sl(&l.require_column_comment.exclude_tables)},
        "requireIndexComment": {"enabled": l.require_index_comment.enabled, "allOrNothing": l.require_index_comment.all_or_nothing, "exclude": sl(&l.require_index_comment.exclude), "excludeTables": sl(&l.require_index_comment.exclude_tables)},
        "requireConstraintComment": {"enabled": l.require_constraint_comment.enabled, "allOrNothing": l.require_constraint_comment.all_or_nothing, "exclude": sl(&l.require_constraint_comment.exclude), "excludeTables": sl(&l.require_constraint_comment.exclude_tables)},
        "requireTriggerComment": {"enabled": l.require_trigger_comment.enabled, "allOrNothing": l.require_trigger_comment.all_or_nothing, "exclude": sl(&l.require_trigger_comment.exclude), "excludeTables": sl(&l.require_trigger_comment.exclude_tables)},
        "requireTableLabels": {"enabled": l.require_table_labels.enabled, "allOrNothing": l.require_table_labels.all_or_nothing, "exclude": sl(&l.require_table_labels.exclude)},
        "unrelatedTable": {"enabled": l.unrelated_table.enabled, "allOrNothing": l.unrelated_table.all_or_nothing, "exclude": sl(&l.unrelated_table.exclude)},
        "columnCount": {"enabled": l.column_count.enabled, "max": l.column_count.max, "exclude": sl(&l.column_count.exclude)},
        "requireColumns": {"enabled": l.require_columns.enabled, "columns": l.require_columns.columns.iter().map(|c| json!({"name": c.name, "exclude": sl(&c.exclude)})).collect::<Vec<_>>()},
        "duplicateRelations": {"enabled": l.duplicate_relations.enabled},
        "requireForeignKeyIndex": {"enabled": l.require_foreign_key_index.enabled, "exclude": sl(&l.require_foreign_key_index.exclude)},
        "labelStyleBigQuery": {"enabled": l.label_style_big_query.enabled, "exclude": sl(&l.label_style_big_query.exclude)},
        "requireViewpoints": {"enabled": l.require_viewpoints.enabled, "exclude": sl(&l.require_viewpoints.exclude)},
    });
    let tls = match &c.dsn.tls {
        Some(t) => json!({"ca": t.ca, "cert": t.cert, "key": t.key, "verify": t.verify}),
        None => Value::Null,
    };
    let sct = match &c.er.show_column_types {
        Some(s) => json!({"related": s.related, "primary": s.primary}),
        None => Value::Null,
    };
    let vps: Vec<Value> = c
        .viewpoints
        .iter()
        .map(|v| {
            let gs: Vec<Value> = v
                .groups
                .iter()
                .map(|g| json!({"name": g.name, "desc": g.desc, "labels": sl(&g.labels), "tables": sl(&g.tables), "color": g.color}))
                .collect();
            json!({"id": v.id, "name": v.name, "desc": v.desc, "labels": sl(&v.labels), "tables": sl(&v.tables), "groups": gs, "distance": v.distance})
        })
        .collect();
    let rels: Vec<Value> = c
        .relations
        .iter()
        .map(|r| json!({"table": r.table, "columns": sl(&r.columns), "cardinality": r.cardinality, "parentTable": r.parent_table, "parentColumns": sl(&r.parent_columns), "parentCardinality": r.parent_cardinality, "def": r.def, "override": r.r#override}))
        .collect();
    let cms: Vec<Value> = c
        .comments
        .iter()
        .map(|cm| json!({"table": cm.table, "tableComment": cm.table_comment, "columnComments": sm(&cm.column_comments), "columnLabels": json!(cm.column_labels), "indexComments": sm(&cm.index_comments), "constraintComments": sm(&cm.constraint_comments), "triggerComments": sm(&cm.trigger_comments), "labels": sl(&cm.labels)}))
        .collect();
    let t = &c.templates;
    json!({
        "name": c.name, "desc": c.desc, "labels": sl(&c.labels),
        "dsn": {"url": c.dsn.url, "headers": sm(&c.dsn.headers), "tls": tls},
        "docPath": c.doc_path,
        "format": {"adjust": c.format.adjust, "sort": c.format.sort, "number": c.format.number, "showOnlyFirstParagraph": c.format.show_only_first_paragraph, "hideColumnsWithoutValues": sl(&c.format.hide_columns_without_values)},
        "er": {"skip": c.er.skip, "format": c.er.format, "comment": c.er.comment, "hideDef": c.er.hide_def, "showColumnTypes": sct, "distance": c.er.distance, "font": c.er.font},
        "include": sl(&c.include), "exclude": sl(&c.exclude), "distance": c.distance,
        "lint": lint, "lintExclude": sl(&c.lint_exclude),
        "viewpoints": vps, "relations": rels, "comments": cms,
        "dict": json!(c.dict.dump()), "mergedDict": json!(c.merged_dict.dump()),
        "templates": {
            "md": {"index": t.md.index, "table": t.md.table, "viewpoint": t.md.viewpoint, "enum": t.md.r#enum},
            "dot": {"schema": t.dot.schema, "table": t.dot.table},
            "puml": {"schema": t.puml.schema, "table": t.puml.table},
            "mermaid": {"schema": t.mermaid.schema, "table": t.mermaid.table},
        },
        "detectVirtualRelations": {"enabled": c.detect_virtual_relations.enabled, "strategy": c.detect_virtual_relations.strategy},
        "baseUrl": c.base_url, "requiredVersion": c.required_version, "disableOutputSchema": c.disable_output_schema,
        "path": c.path,
    })
}

fn rel_desc(s: &Schema, r: RelationId) -> Value {
    let r = s.relation(r);
    let cols: Vec<&str> = r
        .columns
        .iter()
        .map(|&c| s.column(c).name.as_str())
        .collect();
    let pcols: Vec<&str> = r
        .parent_columns
        .iter()
        .map(|&c| s.column(c).name.as_str())
        .collect();
    json!({"table": s.table(r.table).name, "columns": cols, "parentTable": s.table(r.parent_table).name, "parentColumns": pcols, "cardinality": r.cardinality.as_str(), "parentCardinality": r.parent_cardinality.as_str(), "def": r.def, "virtual": r.is_virtual, "hideForER": r.hide_for_er})
}

/// What the JSON output does not show (PK/FK/HideForER, column relation links, table
/// viewpoints).
pub fn hidden(s: &Schema) -> Value {
    let ts: Vec<Value> = s
        .iter_tables()
        .map(|(tid, t)| {
            let cs: Vec<Value> = s
                .table_columns(tid)
                .map(|(_, c)| {
                    let prs: Vec<Value> = c.parent_relations.iter().map(|&r| rel_desc(s, r)).collect();
                    let crs: Vec<Value> = c.child_relations.iter().map(|&r| rel_desc(s, r)).collect();
                    json!({"name": c.name, "pk": c.pk, "fk": c.fk, "hideForER": c.hide_for_er, "parentRelations": prs, "childRelations": crs})
                })
                .collect();
            let tvs: Vec<Value> = t
                .viewpoints
                .iter()
                .map(|v| json!({"index": v.index, "id": v.id, "name": v.name, "desc": v.desc}))
                .collect();
            json!({"name": t.name, "columns": cs, "viewpoints": tvs})
        })
        .collect();
    let rs: Vec<Value> = s.relations.iter().map(|&r| rel_desc(s, r)).collect();
    json!({"tables": ts, "relations": rs})
}

/// The Go probe's view of a result: `{"error": msg}` / `{key: value}`.
pub enum Outcome {
    Value(Map<String, Value>),
    Unsupported(String),
}

pub fn err_or<T>(r: Result<T>, key: &str) -> std::result::Result<T, Outcome> {
    r.map_err(|e| match e {
        Error::Unsupported(m) => Outcome::Unsupported(m),
        e => {
            let mut m = Map::new();
            m.insert(key.to_string(), json!(e.to_string()));
            Outcome::Value(m)
        }
    })
}

/// Tally of a differential run.
#[derive(Default)]
pub struct Tally {
    pub matched: usize,
    pub unsupported_expected: usize,
    pub flagged_but_matched: usize,
    pub failures: Vec<String>,
}

impl Tally {
    pub fn report(&self, what: &str) {
        eprintln!(
            "{what}: {} matched (of which {} flagged as exotic), {} expected Unsupported, {} failures",
            self.matched,
            self.flagged_but_matched,
            self.unsupported_expected,
            self.failures.len()
        );
        for f in self.failures.iter().take(40) {
            eprintln!("  FAIL {f}");
        }
        assert!(
            self.failures.is_empty(),
            "{what}: {} failures",
            self.failures.len()
        );
    }

    /// Record one case: `got` is the Rust outcome, `want` Go's.
    pub fn record(&mut self, id: &str, flagged: bool, got: Outcome, want: &Value) {
        match got {
            Outcome::Unsupported(reason) => {
                if std::env::var_os("CONFIG_RS_VERBOSE").is_some() {
                    eprintln!("  unsupported {id}: {reason}");
                }
                if flagged {
                    self.unsupported_expected += 1;
                } else {
                    self.failures
                        .push(format!("{id}: unexpected Unsupported: {reason}"));
                }
            }
            Outcome::Value(m) => {
                if Value::Object(m.clone()) == *want {
                    self.matched += 1;
                    if flagged && std::env::var_os("CONFIG_RS_VERBOSE").is_some() {
                        eprintln!("  flagged but matched {id}");
                    }
                    if flagged {
                        self.flagged_but_matched += 1;
                    }
                } else {
                    if let Some(d) = std::env::var_os("CONFIG_RS_FAIL_DUMP") {
                        let f = std::path::Path::new(&d)
                            .join(format!("{}.json", id.replace(['/', ' ', '(', ')'], "_")));
                        let _ = std::fs::write(
                            f,
                            json!({"got": Value::Object(m.clone()), "want": want}).to_string(),
                        );
                    }
                    self.failures.push(format!(
                        "{id}: mismatch\n    got:  {}\n    want: {}",
                        trunc(&Value::Object(m).to_string()),
                        trunc(&want.to_string())
                    ));
                }
            }
        }
    }
}

fn trunc(s: &str) -> String {
    if s.len() > 3000 {
        let mut e = 3000;
        while !s.is_char_boundary(e) {
            e -= 1;
        }
        format!("{}...", &s[..e])
    } else {
        s.to_string()
    }
}

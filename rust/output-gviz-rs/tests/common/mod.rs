//! Shared helpers: the recorded cases (`tests/fixtures/cases.json`, made by the Go probe,
//! see `tests/fixtures/README.md`) and the Go `cmd/doc.go` pipeline up to the ER images:
//! `config.New` + `Load(configPath, loadDocArgs(args)...)`, the analyzed schema (as JSON)
//! and `ModifySchema`.

#![allow(dead_code)]

use config_rs::{Config, ConfigOption};
use schema_rs::Schema;
use serde_json::Value;
use std::path::PathBuf;

pub fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

pub fn read(rel: &str) -> Vec<u8> {
    std::fs::read(fixture(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

pub fn read_str(rel: &str) -> String {
    String::from_utf8(read(rel)).expect("utf-8")
}

pub fn cases() -> Vec<Value> {
    serde_json::from_slice::<Value>(&read("cases.json"))
        .expect("cases.json")
        .as_array()
        .expect("array")
        .clone()
}

pub fn case(name: &str) -> Value {
    cases()
        .into_iter()
        .find(|c| c["case"] == name)
        .unwrap_or_else(|| panic!("case {name}"))
}

/// The repository's `testdata/` (the M+ font of `font_test_tbls.yml`).
pub fn repo_testdata(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(rel)
}

/// Go `cmd/doc.go`: the flags the recorded cases use, then `loadDocArgs`.
fn doc_options(args: &[String]) -> (String, Vec<ConfigOption>) {
    let (mut config, mut dsn, mut er_format, mut base_url) =
        (String::new(), String::new(), String::new(), String::new());
    let (mut adjust, mut sort, mut without_er) = (false, false, false);
    let mut tables: Vec<String> = Vec::new();
    let mut pos: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().expect("flag value");
        match a.as_str() {
            "-c" | "--config" => config = val(),
            "--dsn" => dsn = val(),
            "-t" | "--er-format" => er_format = val(),
            "-b" | "--base-url" => base_url = val(),
            "--table" => tables.push(val()),
            "-j" | "--adjust-table" => adjust = true,
            "--sort" => sort = true,
            "--without-er" => without_er = true,
            "-f" | "--force" | "--rm-dist" => {}
            s if s.starts_with('-') => panic!("flag {s} not handled"),
            s => pos.push(s.to_string()),
        }
    }
    let mut o = Vec::new();
    if adjust {
        o.push(ConfigOption::Adjust(true));
    }
    if sort {
        o.push(ConfigOption::Sort(true));
    }
    o.push(ConfigOption::ErFormat(er_format));
    if without_er {
        o.push(ConfigOption::ErSkip(true));
    }
    o.push(ConfigOption::BaseUrl(base_url));
    o.push(ConfigOption::Include(tables));
    o.push(ConfigOption::Exclude(Vec::new()));
    o.push(ConfigOption::IncludeLabels(Vec::new()));
    if pos.len() == 2 {
        o.push(ConfigOption::DsnUrl(pos[0].clone()));
        o.push(ConfigOption::DocPath(pos[1].clone()));
    }
    if pos.len() == 1 {
        o.push(ConfigOption::DsnUrl(pos[0].clone()));
    }
    if !dsn.is_empty() {
        o.push(ConfigOption::DsnUrl(dsn));
    }
    (config, o)
}

/// The config and the modified schema of a recorded case, as Go's `tbls doc` had them
/// when it called `gviz.Output`.
pub fn load_case(c: &Value) -> (Config, Schema) {
    let args: Vec<String> = c["args"]
        .as_array()
        .expect("args")
        .iter()
        .map(|a| a.as_str().expect("arg").to_string())
        .collect();
    let (config_path, options) = doc_options(&args);
    let config_path = if config_path.is_empty() {
        String::new()
    } else {
        let name = PathBuf::from(&config_path)
            .file_name()
            .expect("name")
            .to_string_lossy()
            .to_string();
        fixture(&format!("testdata/{name}"))
            .to_string_lossy()
            .to_string()
    };
    let env = c["env"].clone();
    let lookup = move |k: &str| -> config_rs::Result<Option<String>> {
        Ok(env[k].as_str().map(str::to_string))
    };
    let mut cfg = Config::new().expect("config.New");
    cfg.load_with_env(&config_path, &options, &lookup)
        .unwrap_or_else(|e| panic!("{}: load: {e}", c["case"]));
    let name = c["case"].as_str().expect("case");
    let mut s = load_analyzed(name);
    cfg.modify_schema(&mut s)
        .unwrap_or_else(|e| panic!("{name}: modify_schema: {e}"));
    (cfg, s)
}

/// The analyzed schema of a case (`datasource.Analyze`, before `ModifySchema`).
///
/// A foreign key to a table of another database (MySQL `drivers/mysql/mysql.go`): the
/// driver keeps it with an external `&schema.Table{Name, External: true}` that is not in
/// `Tables` and placeholder parent columns `&schema.Column{Name}`. Go's JSON cannot carry
/// such a table (`Repair`: "not found table"), so these relations are taken out of the
/// JSON and rebuilt here exactly as the driver builds them, at their place in the list.
pub fn load_analyzed(name: &str) -> Schema {
    let mut v: Value =
        serde_json::from_slice(&read(&format!("schemas/{name}.json"))).expect("schema json");
    let names: Vec<String> = v["tables"]
        .as_array()
        .expect("tables")
        .iter()
        .map(|t| t["name"].as_str().expect("name").to_string())
        .collect();
    let mut external: Vec<(usize, Value)> = Vec::new();
    if let Some(rels) = v["relations"].as_array_mut() {
        let mut i = 0;
        rels.retain(|r| {
            let keep = names.iter().any(|n| r["parent_table"] == n.as_str());
            if !keep {
                external.push((i, r.clone()));
            }
            i += 1;
            keep
        });
    }
    let bytes = serde_json::to_vec(&v).expect("json");
    let mut s = Schema::load_json(&bytes).unwrap_or_else(|e| panic!("{name}: load_json: {e}"));
    for (at, r) in external {
        let t = s
            .find_table_by_name(r["table"].as_str().expect("table"))
            .expect("child table");
        let parent = s.alloc_table(schema_rs::Table {
            name: r["parent_table"].as_str().expect("parent").to_string(),
            external: true,
            ..Default::default()
        });
        let mut rel = schema_rs::Relation::new(t, parent);
        rel.def = r["def"].as_str().unwrap_or_default().to_string();
        for c in r["columns"].as_array().expect("columns") {
            rel.columns.push(
                s.find_column_by_name(t, c.as_str().expect("column"))
                    .expect("child column"),
            );
        }
        for c in r["parent_columns"].as_array().expect("parent columns") {
            rel.parent_columns.push(s.alloc_column(schema_rs::Column {
                name: c.as_str().expect("column").to_string(),
                ..Default::default()
            }));
        }
        let cols = rel.columns.clone();
        let id = s.alloc_relation(rel);
        for col in cols {
            s.column_mut(col).parent_relations.push(id);
        }
        let at = at.min(s.relations.len());
        s.relations.insert(at, id);
    }
    s
}

/// The images of a case: (kind, DOT fixture path, file Go wrote, image entry).
pub fn images(c: &Value) -> Vec<Value> {
    c["images"].as_array().expect("images").clone()
}

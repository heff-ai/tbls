//! The recorded CLI cases of `rust/app-cases` (copied to `tests/fixtures/app-cases`) that
//! print a dot / PlantUML / Mermaid diagram, rendered by this crate from the schema JSON
//! tbls printed for the same database, compared byte for byte.
//!
//! The schema JSON does not carry everything `ModifySchema` derived on the live schema:
//! `Column.PK`, `Column.FK` and `HideForER` are not serialized, and re-running
//! `ModifySchema` with the same config on the JSON is not what the live run did (the
//! `relations:` of the config would be added a second time, and `detectPKFK` would see the
//! virtual relations that the live run only added after it). So these tests rebuild the
//! flags the way the live run got them (see `replay_flags`); this was checked against the
//! Go original with a probe before being written here (see the README).

mod common;

use common::*;
use config_rs::{Config, ConfigOption};
use output_rs::{Dot, Mermaid, Output, PlantUml};
use schema_rs::Schema;

const DBS: [(&str, &str); 14] = [
    ("azuresql", "test_tbls_azuresql.yml"),
    ("clickhouse", "empty.yml"),
    ("detect-relations", "test_tbls_detect_relations.yml"),
    (
        "detect-relations-singular",
        "test_tbls_detect_relations_singular.yml",
    ),
    ("dynamodb", "test_tbls_dynamodb.yml"),
    ("mariadb", "test_tbls.yml"),
    ("mongo", "empty.yml"),
    ("mssql", "test_tbls_mssql.yml"),
    ("mysql", "test_tbls.yml"),
    ("mysql56", "test_tbls.yml"),
    ("postgres", "test_tbls_postgres.yml"),
    ("postgres18", "empty.yml"),
    ("postgres95", "test_tbls_postgres.yml"),
    ("sqlite", "test_tbls.yml"),
];

/// The flags `ModifySchema` set on the live schema: `detectPKFK` ran before the config's
/// relations and the detected relations were added (so only non-virtual relations made a
/// column FK), and `detectShowColumnsForER` ran last.
fn replay_flags(c: &Config, s: &mut Schema) {
    for ti in 0..s.tables.len() {
        let t = s.tables[ti];
        let pk_cols: Vec<String> = s
            .table(t)
            .indexes
            .iter()
            .filter(|i| i.def.contains("PRIMARY"))
            .flat_map(|i| i.columns.clone().unwrap_or_default())
            .collect();
        for name in pk_cols {
            if let Ok(col) = s.find_column_by_name(t, &name) {
                s.column_mut(col).pk = true;
            }
        }
        let cols = s.table(t).columns.clone();
        for col in cols {
            let fk = !s.column(col).pk
                && s.column(col)
                    .parent_relations
                    .iter()
                    .any(|&r| !s.relation(r).is_virtual);
            if fk {
                s.column_mut(col).fk = true;
            }
        }
    }
    if let Some(sct) = &c.er.show_column_types {
        for ti in 0..s.tables.len() {
            let cols = s.table(s.tables[ti]).columns.clone();
            for col in cols {
                let cc = s.column(col).clone();
                if sct.related
                    && (!cc.child_relations.is_empty() || !cc.parent_relations.is_empty())
                    || sct.primary && cc.pk
                {
                    s.column_mut(col).hide_for_er = false;
                } else {
                    s.column_mut(col).hide_for_er = true;
                    for r in cc.child_relations.iter().chain(&cc.parent_relations) {
                        s.relation_mut(*r).hide_for_er = true;
                    }
                }
            }
        }
    }
}

/// The JSON tbls printed for `db`, loaded as the live run's schema.
fn live_schema(db: &str, c: &Config) -> Schema {
    let mut json =
        String::from_utf8(read(&format!("app-cases/out-{db}-json.stdout"))).expect("utf-8");
    let external = db == "detect-relations";
    if external {
        // The live schema has a relation to `testdb.users`, a table of another database that
        // is not in `tables` (Go's own JSON of it does not load: "failed to repair relation:
        // not found table 'testdb.users'"). Load it as a table, then take it out of the list.
        json = json.replacen(
            "\"tables\": [",
            "\"tables\": [{\"name\": \"testdb.users\", \"type\": \"\", \"comment\": \"\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]},",
            1,
        );
    }
    let mut s = Schema::load_json(json.as_bytes()).expect("load json");
    if external {
        let ext = s.tables[0];
        s.tables.retain(|&t| t != ext);
    }
    replay_flags(c, &mut s);
    s
}

fn render(format: &str, c: &Config, s: &Schema) -> Vec<u8> {
    let mut out = Vec::new();
    match format {
        "dot" => Dot::new(c).output_schema(&mut out, s),
        "plantuml" => PlantUml::new(c).output_schema(&mut out, s),
        "mermaid" => Mermaid::new(c).output_schema(&mut out, s),
        f => panic!("{f}"),
    }
    .expect("render");
    out
}

fn assert_same(what: &str, got: &[u8], want: &[u8]) {
    if got != want {
        panic!(
            "{what} differs\n--- got\n{}\n--- want\n{}",
            String::from_utf8_lossy(got),
            String::from_utf8_lossy(want)
        );
    }
}

#[test]
fn out_db_formats_match_recorded_cli() {
    let mut n = 0;
    for (db, cfg) in DBS {
        let c = load_config(&format!("configs/{cfg}")).expect("config");
        let s = live_schema(db, &c);
        for f in ["dot", "plantuml", "mermaid"] {
            let want = read(&format!("app-cases/out-{db}-{f}.stdout"));
            assert_same(&format!("out-{db}-{f}"), &render(f, &c, &s), &want);
            n += 1;
        }
    }
    assert_eq!(n, 42);
}

/// `tbls out sq://... -c testdata/test_tbls.yml -t dot --table posts --distance 1`.
#[test]
fn out_sqlite_dot_table_distance() {
    let mut c = Config::new().expect("config");
    let p = fixture("configs/test_tbls.yml");
    c.load_with_env(
        p.to_str().expect("path"),
        &[
            ConfigOption::Distance(1),
            ConfigOption::Include(vec!["posts".into()]),
        ],
        &no_env,
    )
    .expect("load");
    let mut s = live_schema("sqlite", &c);
    c.filter_tables(&mut s).expect("filter");
    let want = read("app-cases/out-sqlite-dot-table-distance.stdout");
    assert_same(
        "out-sqlite-dot-table-distance",
        &render("dot", &c, &s),
        &want,
    );
}

/// `tbls out my://... -c testdata/test_tbls_viewpoints.yml -t mermaid --viewpoint 1`
/// (Mermaid `OutputSchema` of the viewpoint's schema), from `sample/viewpoints/schema.json`.
#[test]
fn out_viewpoints_mermaid_1() {
    let c = load_config("configs/test_tbls_viewpoints.yml").expect("config");
    let s = Schema::load_json(&read("app-cases/sample-viewpoints-schema.json")).expect("json");
    // Viewpoint schemas are JSON round trips of the schema (Go `CloneWithoutViewpoints`):
    // they never carry PK/FK; `detectShowColumnsForER` is a no-op without showColumnTypes.
    let (v, _) = s.find_viewpoint("1").expect("viewpoint");
    let vs = v.schema.as_deref().expect("viewpoint schema");
    let want = read("app-cases/out-viewpoints-mermaid-1.stdout");
    assert_same(
        "out-viewpoints-mermaid-1",
        &render("mermaid", &c, vs),
        &want,
    );
}

/// The ```mermaid blocks `tbls doc --er-format mermaid` embedded in README.md and in each
/// table's page (`fmt.Sprintf("```mermaid\n%s```", ...)`).
#[test]
fn doc_mermaid_blocks_match_recorded_cli() {
    let mut n = 0;
    for dir in ["doc-mermaid", "doc-sqlite-rm-dist"] {
        let c = load_config("configs/test_tbls.yml").expect("config");
        let mut s =
            Schema::load_json(&read(&format!("app-cases/{dir}/schema.json"))).expect("json");
        replay_flags(&c, &mut s);
        let block = |page: &str| -> Vec<u8> {
            let md = String::from_utf8(read(&format!("app-cases/{dir}/{page}"))).expect("utf-8");
            let start = md.find("```mermaid\n").expect("mermaid block") + "```mermaid\n".len();
            let len = md[start..].find("```").expect("end of block");
            md.as_bytes()[start..start + len].to_vec()
        };
        let mut out = Vec::new();
        Mermaid::new(&c)
            .output_schema(&mut out, &s)
            .expect("schema");
        assert_same(&format!("{dir}/README.md"), &out, &block("README.md"));
        n += 1;
        for &t in &s.tables {
            let name = &s.table(t).name;
            let mut out = Vec::new();
            Mermaid::new(&c)
                .output_table(&mut out, &s, t)
                .expect("table");
            assert_same(
                &format!("{dir}/{name}.md"),
                &out,
                &block(&format!("{name}.md")),
            );
            n += 1;
        }
    }
    assert_eq!(n, 2 + 11 + 15);
}

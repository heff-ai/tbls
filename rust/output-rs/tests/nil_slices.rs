//! Go's nil versus empty slices in user template data (`ne .Relations nil`,
//! `eq .Tables .Tables`, `printf "%#v" .Tables`), and the address-keyed records of a run
//! (they must not leak into a later run). Expected values are Go's: the same templates are
//! cases of `output-md-rs/tests/user_templates.rs` (Go corpus, `t556`, `t711`, `t735`,
//! `t1004`, `t1273`, `t1632`, `t1085`).

mod common;

use common::*;
use config_rs::Config;
use output_rs::tmpl::{NonNil, note_non_nil_slices};
use output_rs::{Dot, Error, Mermaid, Output, PlantUml};
use schema_rs::Schema;

/// A user template file for one test (removed on drop).
struct Tmpl(std::path::PathBuf);

impl Tmpl {
    fn new(name: &str, text: &str) -> Tmpl {
        let p =
            std::env::temp_dir().join(format!("output-rs-nil-{}-{name}.tmpl", std::process::id()));
        std::fs::write(&p, text).expect("write template");
        Tmpl(p)
    }
    fn path(&self) -> String {
        self.0.to_str().expect("utf-8").to_string()
    }
}

impl Drop for Tmpl {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn text(r: output_rs::Result<()>, out: Vec<u8>) -> Result<String, Error> {
    r.map(|()| String::from_utf8(out).expect("utf-8"))
}

const TWO_TABLES: &str = r#"{"name":"n","tables":[
 {"name":"a","type":"t","columns":[{"name":"id","type":"int","nullable":false}]},
 {"name":"b","type":"t","columns":[{"name":"id","type":"int","nullable":false}]}],
 "viewpoints":[{"name":"only a","desc":"","tables":["a"]},{"name":"all","desc":""}]}"#;

fn loaded(json: &str) -> (Schema, Config) {
    let mut c = Config::new().expect("config");
    let mut s = Schema::load_json(json.as_bytes()).expect("json");
    c.modify_schema(&mut s).expect("modify");
    (s, c)
}

/// Table templates: `tables[1:]` and the relations of `CollectTablesAndRelations` are built
/// with `[]*T{}`: never nil, also when empty (dot, PlantUML, Mermaid).
#[test]
fn table_template_slices_are_not_nil() {
    let t = Tmpl::new(
        "table",
        r#"{{ne .Tables nil}}|{{ne .Relations nil}}|{{printf "%#v" .Tables}}|{{eq .Relations .Relations}}"#,
    );
    let (s, mut c) = loaded(TWO_TABLES);
    c.templates.dot.table = t.path();
    c.templates.puml.table = t.path();
    c.templates.mermaid.table = t.path();
    let want: output_rs::Result<()> = Err(Error::Go(
        "template: a:1:68: executing \"a\" at <eq .Relations .Relations>: error calling eq: non-comparable type []: []*schema.Relation"
            .into(),
    ));
    let outputs: [Box<dyn Output>; 3] = [
        Box::new(Dot::new(&c)),
        Box::new(PlantUml::new(&c)),
        Box::new(Mermaid::new(&c)),
    ];
    for o in outputs {
        let mut out = Vec::new();
        let r = o.output_table(&mut out, &s, s.tables[0]);
        assert_eq!(
            String::from_utf8(out.clone()).expect("utf-8"),
            "true|true|[]*schema.Table{}|"
        );
        assert_eq!(r, want.clone());
    }
}

/// A viewpoint whose filter excluded a table: `excludeTableFromSchema` rebuilt `Tables`,
/// `Relations` and the columns' relations as `[]*T{}`; without an exclusion the clone's
/// empty `Relations` stays nil.
#[test]
fn viewpoint_schema_slices_follow_the_filter() {
    let t = Tmpl::new(
        "viewpoint",
        r#"{{ne .Tables nil}}|{{ne .Relations nil}}|{{ne (index (index .Tables 0).Columns 0).ChildRelations nil}}"#,
    );
    let (s, mut c) = loaded(TWO_TABLES);
    c.templates.dot.schema = t.path();
    let render = |i: usize| {
        let mut out = Vec::new();
        let r = Dot::new(&c).output_viewpoint_of(&mut out, &s, &s.viewpoints[i]);
        text(r, out).expect("render")
    };
    assert_eq!(render(0), "true|true|true");
    assert_eq!(render(1), "true|false|false");
}

/// The top-level schema's slices: nil when empty unless the caller (which knows the data
/// source) records them as Go's `[]*T{}`; the record ends with the run.
#[test]
fn source_slices_recorded_for_one_run() {
    let t = Tmpl::new(
        "schema",
        r#"{{printf "%#v" .Tables}}|{{printf "%#v" .Relations}}"#,
    );
    // No `tables` key: nil in Go (`"tables": []` decodes non-nil, `Schema::non_nil_slices`).
    let (s, mut c) = loaded(r#"{"name":"empty"}"#);
    c.templates.dot.schema = t.path();
    let render = || {
        let mut out = Vec::new();
        let r = Dot::new(&c).output_schema(&mut out, &s);
        text(r, out).expect("render")
    };
    assert_eq!(render(), "[]*schema.Table(nil)|[]*schema.Relation(nil)");
    note_non_nil_slices(
        &s,
        NonNil {
            tables: true,
            relations: false,
            column_relations: false,
        },
    );
    assert_eq!(render(), "[]*schema.Table{}|[]*schema.Relation(nil)");
    // Recorded for that run only (a later schema can reuse the address).
    assert_eq!(render(), "[]*schema.Table(nil)|[]*schema.Relation(nil)");
}

/// Integration pass: what the data source recorded in the schema itself
/// (`Schema::set_non_nil_slices`: JSON `"tables": []`, a driver's `[]*T{}`) lasts beyond the
/// run.
#[test]
fn schema_records_its_non_nil_slices() {
    let t = Tmpl::new(
        "schema",
        r#"{{printf "%#v" .Tables}}|{{printf "%#v" .Relations}}"#,
    );
    let (mut s, mut c) = loaded(r#"{"name":"empty","tables":[]}"#);
    c.templates.dot.schema = t.path();
    let render = |s: &schema_rs::Schema| {
        let mut out = Vec::new();
        let r = Dot::new(&c).output_schema(&mut out, s);
        text(r, out).expect("render")
    };
    assert_eq!(render(&s), "[]*schema.Table{}|[]*schema.Relation(nil)");
    s.set_non_nil_slices(schema_rs::NonNilSlices {
        tables: true,
        relations: true,
        column_relations: false,
    });
    assert_eq!(render(&s), "[]*schema.Table{}|[]*schema.Relation{}");
    assert_eq!(render(&s), "[]*schema.Table{}|[]*schema.Relation{}");
}

/// Group table names Go normalizes in place while rendering a viewpoint are not carried
/// into a later run (the Go corpus' `t1085`: an address reused by a later schema made the
/// groups of an unrelated schema read as normalized).
#[test]
fn normalized_groups_do_not_leak_into_a_later_run() {
    let raw = read("schemas/f5291e7351fe6690.json");
    let mut c = load_config("configs/empty.yml").expect("config");
    let mut s = Schema::load_json(&raw).expect("schema");
    c.modify_schema(&mut s).expect("modify");
    let t = Tmpl::new(
        "groups",
        "{{range .Schema.Viewpoints}}{{range .Groups}}{{.Tables}}{{end}}|{{end}}",
    );
    let mut pc = c.clone();
    pc.templates.puml.schema = t.path();
    let groups = || {
        let mut out = Vec::new();
        let r = PlantUml::new(&pc).output_schema(&mut out, &s);
        text(r, out).expect("render")
    };
    let before = groups();
    assert!(before.starts_with("[t0][t1]"), "{before}");
    let mut out = Vec::new();
    Dot::new(&c)
        .output_viewpoint_of(&mut out, &s, &s.viewpoints[0])
        .expect("viewpoint");
    assert_eq!(groups(), before);
}

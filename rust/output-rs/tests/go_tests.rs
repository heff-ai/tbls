//! Ports of the Go tests of `output/dot`, `output/plantuml`, `output/mermaid` and
//! `output/output_test.go`, against copies of their golden files
//! (`tests/fixtures/go-tests`). The Go tests build their schema with
//! `testutil.NewSchema`; `tests/fixtures/schemas/testutil.json` is that schema marshaled
//! by Go (`json.Marshal`), loaded here with Decode + Repair.

mod common;

use common::*;
use config_rs::{Config, ShowColumnTypes};
use output_rs::{Dot, Error, Mermaid, Output, PlantUml};
use schema_rs::Schema;

fn testutil_schema() -> Schema {
    Schema::load_json(&read("schemas/testutil.json")).expect("testutil schema")
}

/// `config.New()` + `LoadConfigFile(testdata/<name>)`.
fn config_file(name: &str) -> Config {
    let mut c = Config::new().expect("config");
    let p = fixture(&format!("configs/{name}"));
    c.load_config_file_with_env(p.to_str().expect("path"), &no_env)
        .expect("load config file");
    c
}

fn golden(name: &str) -> String {
    String::from_utf8(read(&format!("go-tests/{name}.golden"))).expect("utf-8")
}

fn text(out: Vec<u8>) -> String {
    String::from_utf8(out).expect("utf-8")
}

fn output_schema_cases(format: &str, files: [&str; 3]) {
    let cases: [(bool, Option<ShowColumnTypes>, &str); 3] = [
        (false, None, files[0]),
        (true, None, files[1]),
        (
            false,
            Some(ShowColumnTypes {
                related: true,
                primary: false,
            }),
            files[2],
        ),
    ];
    for (hide_def, sct, want) in cases {
        let mut s = testutil_schema();
        let mut c = config_file("out_test_tbls.yml");
        c.er.hide_def = hide_def;
        c.er.show_column_types = sct;
        c.modify_schema(&mut s).expect("modify");
        let mut out = Vec::new();
        match format {
            "dot" => Dot::new(&c).output_schema(&mut out, &s),
            "plantuml" => PlantUml::new(&c).output_schema(&mut out, &s),
            _ => Mermaid::new(&c).output_schema(&mut out, &s),
        }
        .expect("output");
        assert_eq!(text(out), golden(want), "{want}");
    }
}

fn output_table_case(format: &str, want: &str) {
    let mut s = testutil_schema();
    let c = config_file("out_test_tbls.yml");
    c.merge_additional_data(&mut s).expect("merge");
    let ta = s.tables[0];
    let mut out = Vec::new();
    match format {
        "dot" => Dot::new(&c).output_table(&mut out, &s, ta),
        "plantuml" => PlantUml::new(&c).output_table(&mut out, &s, ta),
        _ => Mermaid::new(&c).output_table(&mut out, &s, ta),
    }
    .expect("output");
    assert_eq!(text(out), golden(want), "{want}");
}

#[test]
fn dot_output_schema() {
    output_schema_cases(
        "dot",
        [
            "dot_test_schema.dot",
            "dot_test_schema.dot.hidedef",
            "dot_test_schema.dot.hide_not_related_column",
        ],
    );
}

#[test]
fn dot_output_table() {
    output_table_case("dot", "dot_test_a.dot");
}

#[test]
fn dot_output_viewpoint() {
    let s = testutil_schema();
    assert_eq!(s.viewpoints.len(), 4);
    for (i, v) in s.viewpoints.iter().enumerate() {
        let c = Config::new().expect("config");
        let mut out = Vec::new();
        Dot::new(&c).output_viewpoint(&mut out, v).expect("output");
        assert_eq!(
            text(out),
            golden(&format!("dot_test_viewpoint_{i}.dot")),
            "{i}"
        );
    }
}

#[test]
fn plantuml_output_schema() {
    output_schema_cases(
        "plantuml",
        [
            "plantuml_test_schema.puml",
            "plantuml_test_schema.puml.hidedef",
            "plantuml_test_schema.puml.hide_not_related_column",
        ],
    );
}

#[test]
fn plantuml_output_table() {
    output_table_case("plantuml", "plantuml_test_a.puml");
}

#[test]
fn mermaid_output_schema() {
    output_schema_cases(
        "mermaid",
        [
            "mermaid_test_schema",
            "mermaid_test_schema.hidedef",
            "mermaid_test_schema.hide_not_related_column",
        ],
    );
}

#[test]
fn mermaid_output_table() {
    output_table_case("mermaid", "mermaid_test_a");
}

/// `TestOutputSchemaTemplate` / `TestOutputTableTemplate` of dot, plantuml and mermaid:
/// the user templates of testdata/templates (run on crates/gotemplate) against Go's
/// golden files in testdata/.
#[test]
fn user_templates_golden() {
    let testdata = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let join = |p: &str| testdata.join(p).to_str().expect("path").to_string();
    let golden_td =
        |n: &str| std::fs::read_to_string(testdata.join(format!("{n}.golden"))).expect("golden");
    for (format, schema_golden, table_golden) in [
        (
            "dot",
            "dot_template_test_schema.dot",
            "dot_template_test_a.dot",
        ),
        (
            "plantuml",
            "plantuml_template_test_schema.puml",
            "plantuml_template_test_a.puml",
        ),
        (
            "mermaid",
            "mermaid_template_test_schema",
            "mermaid_template_test_a",
        ),
    ] {
        // Schema: ModifySchema; table: MergeAdditionalData (as the Go tests).
        let mut s = testutil_schema();
        let mut c = config_file("out_templates_test_tbls.yml");
        c.templates.dot.schema = join(&c.templates.dot.schema);
        c.templates.puml.schema = join(&c.templates.puml.schema);
        c.templates.mermaid.schema = join(&c.templates.mermaid.schema);
        c.modify_schema(&mut s).expect("modify");
        let o: Box<dyn Output> = match format {
            "dot" => Box::new(Dot::new(&c)),
            "plantuml" => Box::new(PlantUml::new(&c)),
            _ => Box::new(Mermaid::new(&c)),
        };
        let mut out = Vec::new();
        o.output_schema(&mut out, &s).expect("schema");
        assert_eq!(text(out), golden_td(schema_golden), "{format} schema");

        let mut s = testutil_schema();
        let mut c = config_file("out_templates_test_tbls.yml");
        c.templates.dot.table = join(&c.templates.dot.table);
        c.templates.puml.table = join(&c.templates.puml.table);
        c.templates.mermaid.table = join(&c.templates.mermaid.table);
        c.merge_additional_data(&mut s).expect("merge");
        let o: Box<dyn Output> = match format {
            "dot" => Box::new(Dot::new(&c)),
            "plantuml" => Box::new(PlantUml::new(&c)),
            _ => Box::new(Mermaid::new(&c)),
        };
        let mut out = Vec::new();
        o.output_table(&mut out, &s, s.tables[0]).expect("table");
        assert_eq!(text(out), golden_td(table_golden), "{format} table");
    }
}

/// `output_test.go` `TestDistance` (`CollectTablesAndRelations` on testdata/testdb.json).
#[test]
fn distance() {
    let s = Schema::load_json(&read("go-tests/testdb.json")).expect("testdb.json");
    let ut = s.find_table_by_name("public.users").expect("users");
    for (d, tables, relations) in [(0, 1, 0), (1, 7, 6), (2, 7, 11)] {
        let (ts, rs) = s
            .collect_tables_and_relations(ut, d, true)
            .expect("collect");
        assert_eq!((ts.len(), rs.len()), (tables, relations), "distance {d}");
    }
}

/// A nil `er.distance` (Go dereferences it and panics) and a viewpoint without a schema
/// are `Unsupported`.
#[test]
fn go_panics_are_unsupported() {
    let s = testutil_schema();
    let mut c = Config::new().expect("config");
    c.er.distance = None;
    let mut out = Vec::new();
    assert!(matches!(
        Mermaid::new(&c).output_table(&mut out, &s, s.tables[0]),
        Err(Error::Unsupported(_))
    ));
    let mut v = s.viewpoints[0].clone();
    v.schema = None;
    assert!(matches!(
        Dot::new(&c).output_viewpoint(&mut out, &v),
        Err(Error::Unsupported(_))
    ));
    assert!(out.is_empty());
}

/// A failing `index` writes the partial output, then returns Go's message (the template
/// name quoted with Go's `strconv.Quote`), also for a name holding `%`.
#[test]
fn template_error_partial_output_and_unquotable_name() {
    let json = r#"{"name":"n","tables":[{"name":"a","type":"t","columns":[{"name":"id","type":"int","nullable":false}]},{"name":"b","type":"t","columns":[{"name":"aid","type":"int","nullable":false}]}],
"relations":[{"table":"b","columns":["aid"],"parent_table":"a","parent_columns":[],"def":"d"}]}"#;
    let mut s = Schema::load_json(json.as_bytes()).expect("json");
    let c = Config::new().expect("config");
    let mut out = Vec::new();
    let err = Dot::new(&c)
        .output_schema(&mut out, &s)
        .expect_err("index error");
    assert_eq!(
        err,
        Error::Go(
            "template: n:41:111: executing \"n\" at <index $r.ParentColumns 0>: error calling index: reflect: slice index out of range"
                .into()
        )
    );
    assert!(text(out).ends_with("\n\n  // Relations\n  \"b\":\"aid\" -> \"a\":"));
    s.name = "n\u{2028}".into();
    let mut out = Vec::new();
    let err = Dot::new(&c)
        .output_schema(&mut out, &s)
        .expect_err("index error");
    assert_eq!(
        err,
        Error::Go(
            "template: n\u{2028}:41:111: executing \"n\\u2028\" at <index $r.ParentColumns 0>: error calling index: reflect: slice index out of range"
                .into()
        )
    );
    // A name holding `%`: both fail at the same point after the same partial output (exit 1).
    // Go splices the location into `errorf`'s format string and prints
    // `template: n%!d(string=index):41:111: ... error calling reflect: slice index out of
    // range: %!w(MISSING)`; gotemplate prints the name as written (a meaningful text for an
    // error both report, RULES feature-parity wording).
    s.name = "n%d".into();
    let mut out = Vec::new();
    let err = Dot::new(&c)
        .output_schema(&mut out, &s)
        .expect_err("index error");
    assert_eq!(
        err,
        Error::Go(
            "template: n%d:41:111: executing \"n%d\" at <index $r.ParentColumns 0>: error calling index: reflect: slice index out of range"
                .into()
        )
    );
    assert!(text(out).ends_with("\n\n  // Relations\n  \"b\":\"aid\" -> \"a\":"));
}

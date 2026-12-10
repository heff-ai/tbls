//! Ports of the Go package tests (`output/yaml/yaml_test.go`, `output/config/config_test.go`,
//! golden files from `testdata/`) and replays of the recorded CLI cases of
//! `rust/app-cases` (`tbls out -t yaml` / `-t config` against 14 databases).

mod common;

use config_rs::{Config, ConfigOption};
use output_yaml_rs::{Error, output_config, output_schema};
use schema_rs::{Column, Constraint, Index, Relation, Schema, Table, Trigger};
use std::path::Path;

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// `TestOutputSchema` of output/yaml: testutil.NewSchema against
/// testdata/yaml_output_schema.golden.
#[test]
fn yaml_output_schema_golden() {
    let dir = common::fixtures_dir();
    let input = std::fs::read(dir.join("go/testutil_schema.json")).expect("schema");
    let s = Schema::decode_json(&input).expect("decode");
    let got = output_schema(&s).expect("output");
    let want = read(&dir.join("go/yaml_output_schema.golden"));
    assert_eq!(String::from_utf8_lossy(&got), want);
}

/// `newTestSchema` of output/config/config_test.go.
fn config_test_schema() -> Schema {
    let mut s = Schema::new();
    s.name = "testschema".into();
    let ta = s.push_table(Table {
        name: "a".into(),
        comment: "table a".into(),
        ..Default::default()
    });
    let ca = s.push_column(
        ta,
        Column {
            name: "a".into(),
            comment: "column a".into(),
            ..Default::default()
        },
    );
    s.push_column(
        ta,
        Column {
            name: "a2".into(),
            comment: "column a2".into(),
            ..Default::default()
        },
    );
    {
        let t = s.table_mut(ta);
        t.indexes.push(Index {
            name: "PRIMARY KEY".into(),
            def: "PRIMARY KEY(a)".into(),
            table: Some("a".into()),
            columns: Some(vec!["a".into()]),
            comment: String::new(),
        });
        t.constraints.push(Constraint {
            name: "PRIMARY".into(),
            table: Some("a".into()),
            def: "PRIMARY KEY (a)".into(),
            ..Default::default()
        });
        t.triggers.push(Trigger {
            name: "update_a_a2".into(),
            def: "CREATE CONSTRAINT TRIGGER update_a_a2 AFTER INSERT OR UPDATE ON a".into(),
            comment: String::new(),
        });
    }
    let tb = s.push_table(Table {
        name: "b".into(),
        comment: "table b".into(),
        ..Default::default()
    });
    let cb = s.push_column(
        tb,
        Column {
            name: "b".into(),
            comment: "column b".into(),
            ..Default::default()
        },
    );
    s.push_column(
        tb,
        Column {
            name: "b2".into(),
            comment: "column b2".into(),
            ..Default::default()
        },
    );
    let mut r = Relation::new(ta, tb);
    r.columns = vec![ca];
    r.parent_columns = vec![cb];
    let rid = s.push_relation(r);
    s.column_mut(ca).parent_relations.push(rid);
    s.column_mut(cb).child_relations.push(rid);
    s
}

/// `TestOutputSchema` of output/config against testdata/config_test.yml.golden.
#[test]
fn config_output_schema_golden() {
    let dir = common::fixtures_dir();
    let c = Config::new().expect("config");
    let got = output_config(&c, &config_test_schema()).expect("output");
    let want = read(&dir.join("go/config_test.yml.golden"));
    assert_eq!(String::from_utf8_lossy(&got), want);
}

/// What tbls prints for a result: the output, or `err.Error()` and a newline.
fn printed(r: Result<Vec<u8>, Error>) -> Option<(String, i32)> {
    match r {
        Ok(b) => Some((String::from_utf8_lossy(&b).to_string(), 0)),
        Err(Error::Go(m)) => Some((format!("{m}\n"), 1)),
        Err(Error::Unsupported(_)) => None,
    }
}

fn toml_args(toml: &str) -> Vec<String> {
    let line = toml
        .lines()
        .find(|l| l.starts_with("args = "))
        .expect("args");
    serde_json::from_str(line.trim_start_matches("args = ")).expect("args json")
}

fn toml_status(toml: &str) -> i32 {
    toml.lines()
        .find_map(|l| l.strip_prefix("status.code = "))
        .and_then(|v| v.trim().parse().ok())
        .expect("status")
}

fn empty_env(_: &str) -> schema_rs::Result<Option<String>> {
    Ok(None)
}

/// Every recorded `tbls out <dsn> [-c cfg] -t yaml|config` case: the schema is the one the
/// same command printed with `-t json` (after the config's ModifySchema).
#[test]
fn recorded_cli_cases() {
    let dir = common::fixtures_dir();
    let ac = dir.join("app-cases");
    let mut checked = 0;
    let mut names: Vec<String> = std::fs::read_dir(&ac)
        .expect("app-cases")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".toml"))
        .collect();
    names.sort();
    for name in names {
        let base = name.trim_end_matches(".toml");
        let (db, format) = if let Some(d) = base.strip_suffix("-yaml") {
            (d, "yaml")
        } else if let Some(d) = base.strip_suffix("-config") {
            (d, "config")
        } else {
            continue;
        };
        let toml = read(&ac.join(&name));
        let want_out = read(&ac.join(format!("{base}.stdout")));
        let want_status = toml_status(&toml);
        let json = std::fs::read(ac.join(format!("{db}-json.stdout"))).expect("json");
        // Some recorded schemas do not pass Repair (json:// would refuse them); the
        // in-memory schema of the original command is what Decode builds.
        let s = Schema::load_json(&json)
            .or_else(|_| Schema::decode_json(&json))
            .expect("schema");
        let got = if format == "yaml" {
            printed(output_schema(&s))
        } else {
            let args = toml_args(&toml);
            let mut cfg_path = String::new();
            let mut dsn = String::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "-c" => {
                        cfg_path = dir
                            .join("inputs/configs")
                            .join(Path::new(&args[i + 1]).file_name().expect("name"))
                            .to_string_lossy()
                            .to_string();
                        i += 2;
                    }
                    "-t" => i += 2,
                    a => {
                        dsn = a.to_string();
                        i += 1;
                    }
                }
            }
            let mut c = Config::new().expect("config");
            let opts = vec![
                ConfigOption::Distance(0),
                ConfigOption::Include(vec![]),
                ConfigOption::Exclude(vec![]),
                ConfigOption::IncludeLabels(vec![]),
                ConfigOption::DsnUrl(dsn),
            ];
            c.load_with_env(&cfg_path, &opts, &empty_env)
                .expect("config load");
            // `getSchemaFromJSONorDSN` ran `ModifySchema`, which also normalizes the
            // config's table lists in place (aliasing); replay that side effect on a copy
            // of the (already modified) schema.
            let mut again = s.clone();
            c.modify_schema(&mut again).expect("modify");
            printed(output_config(&c, &s))
        };
        let (out, status) = got.unwrap_or_else(|| panic!("{base}: Unsupported"));
        assert_eq!(status, want_status, "{base}: exit status");
        assert_eq!(out, want_out, "{base}: stdout");
        checked += 1;
    }
    assert_eq!(checked, 28);
}

/// The Go original crashes (stack overflow, exit 2) on `out -t config` with
/// `hideColumnsWithoutValues` (testdata/hide_test_tbls.yml) or DSN headers/TLS.
#[test]
fn config_crash_is_unsupported() {
    let dir = common::fixtures_dir();
    let mut c = Config::new().expect("config");
    let p = dir.join("inputs/configs/hide_test_tbls.yml");
    c.load_with_env(&p.to_string_lossy(), &[], &empty_env)
        .expect("load");
    let s = config_test_schema();
    assert!(matches!(output_config(&c, &s), Err(Error::Unsupported(_))));
    let mut c = Config::new().expect("config");
    c.dsn.headers.insert("X-Key".into(), "v".into());
    assert!(matches!(output_config(&c, &s), Err(Error::Unsupported(_))));
}

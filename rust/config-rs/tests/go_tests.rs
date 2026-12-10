//! Ports of the Go tests of `config/` (`config_test.go`, `cardinality_regression_test.go`,
//! `naming_test.go`; the lint tests of `lint_test.go` are out of scope). Their inputs are
//! copies of the repo's `testdata/` files under `tests/fixtures/go_testdata/`.

use config_rs::{
    AdditionalComment, AdditionalRelation, Config, Dsn, Er, NamingStrategy, ShowColumnTypes, Tls,
    Viewpoint, merge_detected_relations, select_naming_strategy,
};
use schema_rs::{Cardinality, Column, Constraint, Index, Relation, Schema, Table, Trigger};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn testdata_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/go_testdata")
}

fn testdata(name: &str) -> String {
    testdata_dir().join(name).to_string_lossy().into_owned()
}

fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> config_rs::Result<Option<String>> {
    let m: BTreeMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |k: &str| Ok(m.get(k).cloned())
}

fn no_env(_: &str) -> config_rs::Result<Option<String>> {
    Ok(None)
}

/// Go `newTestSchemaViaJSON`: decode `testdata/test_schema.json` and `Repair`.
fn new_test_schema_via_json() -> Schema {
    let b = std::fs::read(testdata_dir().join("test_schema.json")).expect("read test_schema.json");
    Schema::load_json(&b).expect("load test_schema.json")
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

#[test]
fn test_load_default() {
    let mut config = Config::new().unwrap();
    config
        .load_with_env(&testdata("empty.yml"), &[], &no_env)
        .unwrap();
    assert_eq!(config.dsn.url, "");
    assert_eq!(config.doc_path, "dbdoc");
    assert_eq!(config.er.format, "svg");
    assert_eq!(config.er.distance, Some(1));
}

#[test]
fn test_load_config_file() {
    let env = env_of(&[
        ("TBLS_TEST_PG_PASS", "pgpass"),
        ("TBLS_TEST_PG_DOC_PATH", "sample/pg"),
    ]);
    let mut config = Config::new().unwrap();
    config
        .load_config_file_with_env(&testdata("config_test_tbls_2.yml"), &env)
        .unwrap();
    assert_eq!(
        config.dsn.url,
        "pg://root:pgpass@localhost:55432/testdb?sslmode=disable"
    );
    assert_eq!(config.doc_path, "sample/pg");
    assert_eq!(config.merged_dict.lookup("Indexes"), "INDEX");
}

#[test]
fn test_duplicate_config_file() {
    let mut config = Config::default();
    config.set_root(testdata("config"));
    let got = config.load_config_file_with_env("", &no_env);
    let want = "duplicate config file [.tbls.yml, tbls.yml, .tbls.yaml, tbls.yaml]";
    assert_eq!(got.map_err(|e| e.to_string()), Err(want.to_string()));
}

#[test]
fn test_merge_aditional_data() {
    let mut sc = Schema::new();
    sc.name = "testschema".to_string();
    let users = sc.push_table(Table {
        name: "users".to_string(),
        comment: "users comment".to_string(),
        indexes: vec![Index {
            name: "user_index".to_string(),
            ..Default::default()
        }],
        constraints: vec![Constraint {
            name: "PRIMARY".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    });
    for (n, t) in [("id", "serial"), ("username", "text")] {
        sc.push_column(
            users,
            Column {
                name: n.to_string(),
                r#type: t.to_string(),
                ..Default::default()
            },
        );
    }
    let posts = sc.push_table(Table {
        name: "posts".to_string(),
        comment: "posts comment".to_string(),
        triggers: vec![Trigger {
            name: "update_posts_title".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    });
    for (n, t) in [("id", "serial"), ("user_id", "int"), ("title", "text")] {
        sc.push_column(
            posts,
            Column {
                name: n.to_string(),
                r#type: t.to_string(),
                ..Default::default()
            },
        );
    }

    let mut c = Config::new().unwrap();
    c.load_config_file_with_env(&testdata("config_test_tbls.yml"), &no_env)
        .unwrap();
    c.merge_additional_data(&mut sc).unwrap();
    assert_eq!(sc.relations.len(), 1);
    let users = sc.find_table_by_name("users").unwrap();
    assert_eq!(sc.table(users).comment, "users comment by tbls");
    let posts = sc.find_table_by_name("posts").unwrap();
    let title = sc.find_column_by_name(posts, "title").unwrap();
    assert_eq!(sc.column(title).comment, "post title");
    let index = sc.find_index_by_name(users, "user_index").unwrap();
    assert_eq!(sc.table(users).indexes[index].comment, "user index");
    let constraint = sc.find_constraint_by_name(users, "PRIMARY").unwrap();
    assert_eq!(
        sc.table(users).constraints[constraint].comment,
        "PRIMARY(id)"
    );
    let trigger = sc
        .find_trigger_by_name(posts, "update_posts_title")
        .unwrap();
    assert_eq!(
        sc.table(posts).triggers[trigger].comment,
        "update posts title"
    );
}

#[test]
fn test_filter_tables() {
    let mut c = Config::new().unwrap();
    #[allow(clippy::type_complexity)]
    let tests: Vec<(&[&str], &[&str], &[&str], i64, usize, usize)> = vec![
        (&[], &[], &[], 0, 5, 3),
        (&[], &["schema_migrations"], &[], 0, 4, 3),
        (&[], &["users"], &[], 0, 4, 1),
        (&["users"], &[], &[], 0, 1, 0),
        (&["user*"], &[], &[], 0, 2, 1),
        (&["*options"], &[], &[], 0, 1, 0),
        (&["*"], &["user_options"], &[], 0, 4, 2),
        (&["not_exist"], &[], &[], 0, 0, 0),
        (&["not_exist", "*"], &[], &[], 0, 5, 3),
        (&["users"], &["*"], &[], 0, 1, 0),
        (&["use*"], &["use*"], &[], 0, 2, 1),
        (&["use*"], &["user*"], &[], 0, 0, 0),
        (&["user*"], &["user_*"], &[], 0, 1, 0),
        (&["*", "user*"], &["user_*"], &[], 0, 4, 2),
        (&["users"], &[], &[], 1, 3, 2),
        (&["user_options"], &[], &[], 1, 2, 1),
        (&["user_options"], &[], &[], 2, 3, 2),
        (&["user_options"], &[], &[], 3, 4, 3),
        (&[], &[], &[], 9, 5, 3),
        (&["posts"], &[], &[], 9, 4, 3),
        (&[""], &["*"], &[], 9, 0, 0),
        (&[], &[], &["private"], 0, 2, 1),
        (&[], &[], &["option"], 0, 2, 0),
        (&[], &[], &["public", "private"], 0, 4, 3),
        (&[], &["users"], &["private"], 0, 1, 0),
        (&[], &["user*"], &["option"], 0, 1, 0),
        (&["users"], &[], &["private"], 0, 2, 1),
        (&[], &[], &["p*"], 0, 4, 3),
        (&["users"], &[], &["pri*"], 0, 2, 1),
    ];
    for (i, (include, exclude, labels, distance, want_tables, want_relations)) in
        tests.into_iter().enumerate()
    {
        let mut sc = new_test_schema_via_json();
        c.include = s(include);
        c.exclude = s(exclude);
        c.set_include_labels(s(labels));
        c.distance = distance;
        c.filter_tables(&mut sc).unwrap();
        assert_eq!(sc.tables.len(), want_tables, "case {i} tables");
        assert_eq!(sc.relations.len(), want_relations, "case {i} relations");
    }
}

#[test]
fn test_modify_schema() {
    let mut c = Config::new().unwrap();
    let rel = |table: &str, ptable: &str, cols: &[&str], pcols: &[&str]| AdditionalRelation {
        table: table.to_string(),
        parent_table: ptable.to_string(),
        columns: s(cols),
        parent_columns: s(pcols),
        ..Default::default()
    };
    let tests: Vec<(&str, &str, Vec<AdditionalRelation>, usize)> = vec![
        ("", "", vec![], 3),
        ("mod_name_and_desc", "this is test schema", vec![], 3),
        (
            "relations",
            "",
            vec![rel("users", "categories", &["id"], &["id"])],
            4,
        ),
        (
            "not_override",
            "",
            vec![AdditionalRelation {
                def: "Additional Relation".to_string(),
                r#override: false,
                ..rel("users", "posts", &["id"], &["user_id"])
            }],
            4,
        ),
        (
            "override",
            "",
            vec![AdditionalRelation {
                cardinality: "Zero or one".to_string(),
                parent_cardinality: "1+".to_string(),
                def: "Override Relation".to_string(),
                r#override: true,
                ..rel("posts", "users", &["user_id"], &["id"])
            }],
            3,
        ),
    ];
    for (name, desc, relations, want_rel) in tests {
        c.name = name.to_string();
        c.desc = desc.to_string();
        c.labels = vec![];
        c.comments = Vec::<AdditionalComment>::new();
        c.relations = relations;
        // Like the Go test, the viewpoints accumulate across the subtests.
        c.viewpoints.push(Viewpoint {
            name: "A".to_string(),
            desc: "Viewpoint A".to_string(),
            tables: s(&["users", "posts"]),
            ..Default::default()
        });
        c.viewpoints.push(Viewpoint {
            name: "B".to_string(),
            desc: "Viewpoint B".to_string(),
            tables: s(&["users", "user_options"]),
            ..Default::default()
        });
        let mut sc = new_test_schema_via_json();
        c.modify_schema(&mut sc).unwrap();
        // json.MarshalIndent(s, "", "  ") == the Encoder output without its newline.
        let mut got = sc.to_json_output(false);
        assert_eq!(got.pop(), Some(b'\n'));
        let golden = std::fs::read(testdata_dir().join(format!("modify_schema_{name}.golden")))
            .expect("read golden");
        assert!(
            got == golden,
            "golden mismatch for {name:?}:\n{}",
            String::from_utf8_lossy(&got)
        );
        assert_eq!(sc.relations.len(), want_rel, "{name}");
    }
}

#[test]
fn test_masked_dsn() {
    let tests = [
        (
            "pg://root:pgpass@localhost:5432/testdb?sslmode=disable",
            "pg://root:*****@localhost:5432/testdb?sslmode=disable",
        ),
        (
            "pg://root@localhost:5432/testdb?sslmode=disable",
            "pg://root@localhost:5432/testdb?sslmode=disable",
        ),
        (
            "pg://localhost:5432/testdb?sslmode=disable",
            "pg://localhost:5432/testdb?sslmode=disable",
        ),
        (
            "bq://project-id/dataset-id?creds=/path/to/google_application_credentials.json",
            "bq://project-id/dataset-id?creds=/path/to/google_application_credentials.json",
        ),
        (
            "azuresql://client-id@tenant-id:client-secret@myworkspace.datawarehouse.fabric.microsoft.com/mydb",
            "azuresql://client-id%40tenant-id:*****@myworkspace.datawarehouse.fabric.microsoft.com/mydb",
        ),
    ];
    for (url, want) in tests {
        let mut config = Config::new().unwrap();
        config.dsn.url = url.to_string();
        assert_eq!(config.masked_dsn().unwrap(), want);
    }
}

#[test]
fn test_modify_schema_rejects_relation_without_columns() {
    let base = AdditionalRelation {
        table: "users".to_string(),
        parent_table: "categories".to_string(),
        ..Default::default()
    };
    let tests = [
        (
            "no columns",
            AdditionalRelation {
                parent_columns: s(&["id"]),
                ..base.clone()
            },
        ),
        (
            "no parentColumns",
            AdditionalRelation {
                columns: s(&["id"]),
                ..base.clone()
            },
        ),
        ("neither", base.clone()),
    ];
    for (name, relation) in tests {
        let mut c = Config::new().unwrap();
        c.relations = vec![relation];
        let mut sc = new_test_schema_via_json();
        let want = sc.relations.len();
        let err = c.modify_schema(&mut sc).expect_err(name);
        assert!(
            err.to_string()
                .contains("columns and parentColumns are required"),
            "{name}: got {err}"
        );
        assert_eq!(sc.relations.len(), want, "{name}");
    }
}

#[test]
fn test_merge_detected_relations() {
    let mk = |cols: &[(&str, &str)], posts_cols: &[(&str, &str)]| {
        let mut sc = Schema::new();
        sc.name = "testschema".to_string();
        for (tname, comment, cs) in [
            ("users", "users comment", cols),
            ("posts", "posts comment", posts_cols),
        ] {
            let t = sc.push_table(Table {
                name: tname.to_string(),
                comment: comment.to_string(),
                ..Default::default()
            });
            for (n, ty) in cs {
                sc.push_column(
                    t,
                    Column {
                        name: n.to_string(),
                        r#type: ty.to_string(),
                        ..Default::default()
                    },
                );
            }
        }
        sc
    };
    let mut s1 = mk(
        &[("id", "serial"), ("username", "text")],
        &[("id", "serial"), ("user_id", "int"), ("title", "text")],
    );
    let mut s2 = mk(
        &[("id", "serial")],
        &[("id", "serial"), ("uid", "int"), ("title", "text")],
    );
    let strategy = select_naming_strategy("default").unwrap();

    // The relation the Go test builds by hand.
    let table = s1.find_table_by_name("posts").unwrap();
    let column = s1.find_column_by_name(table, "user_id").unwrap();
    let parent_table = s1
        .find_table_by_name(&strategy.parent_table_name("user_id").unwrap())
        .unwrap();
    let parent_column = s1
        .find_column_by_name(parent_table, &strategy.parent_column_name("users"))
        .unwrap();
    let mut want = Relation::new(table, parent_table);
    want.is_virtual = true;
    want.def = "Detected Relation".to_string();
    want.columns.push(column);
    want.parent_columns.push(parent_column);

    // "Detect relation succeed"
    merge_detected_relations(&mut s1, strategy).unwrap();
    assert_eq!(s1.relations.len(), 1);
    let rid = s1.relations[0];
    assert_eq!(s1.relation(rid), &want);
    assert_eq!(s1.column(column).parent_relations, vec![rid]);
    assert_eq!(s1.column(parent_column).child_relations, vec![rid]);

    // "Detect relation failed"
    merge_detected_relations(&mut s2, strategy).unwrap();
    assert!(s2.relations.is_empty());
}

#[test]
fn test_validate() {
    for (er_format, want_err) in [
        ("", true),
        ("png", false),
        ("mermaid", false),
        ("invalid", true),
    ] {
        let mut c = Config::new().unwrap();
        c.er.format = er_format.to_string();
        assert_eq!(c.validate().is_err(), want_err, "{er_format:?}");
    }
}

#[test]
fn test_validate_viewpoint_id() {
    let vp = |id: &str, name: &str, desc: &str| Viewpoint {
        id: id.to_string(),
        name: name.to_string(),
        desc: desc.to_string(),
        ..Default::default()
    };
    let tests = [
        ("no id", vec![vp("", "A", "a"), vp("", "B", "b")], false),
        (
            "unique ids",
            vec![vp("a", "A", "a"), vp("b", "B", "b")],
            false,
        ),
        (
            "empty ids are not duplicated",
            vec![vp("", "A", "a"), vp("", "B", "b"), vp("", "C", "c")],
            false,
        ),
        (
            "duplicated ids",
            vec![vp("a", "A", "a"), vp("a", "B", "b")],
            true,
        ),
        ("id with slash", vec![vp("../../pwned", "A", "a")], true),
        ("id with backslash", vec![vp("a\\b", "A", "a")], true),
        ("id with nested slash", vec![vp("a/b", "A", "a")], true),
        (
            "id collides with index-based name",
            vec![vp("", "A", "a"), vp("0", "B", "b")],
            true,
        ),
        (
            "id matching own index is fine",
            vec![vp("0", "A", "a"), vp("", "B", "b")],
            false,
        ),
    ];
    for (name, viewpoints, want_err) in tests {
        let mut c = Config::new().unwrap();
        c.viewpoints = viewpoints;
        assert_eq!(c.validate().is_err(), want_err, "{name}");
    }
}

#[test]
fn test_modify_schema_viewpoint_id() {
    let mut c = Config::new().unwrap();
    c.viewpoints = vec![
        Viewpoint {
            id: "users-overview".to_string(),
            name: "Users".to_string(),
            desc: "users overview".to_string(),
            tables: s(&["users"]),
            ..Default::default()
        },
        Viewpoint {
            name: "Posts".to_string(),
            desc: "posts".to_string(),
            tables: s(&["posts"]),
            ..Default::default()
        },
    ];
    let mut sc = new_test_schema_via_json();
    c.modify_schema(&mut sc).unwrap();
    assert_eq!(sc.viewpoints.0[0].id, "users-overview");
    assert_eq!(sc.viewpoints.0[1].id, "");
    let tb = sc.find_table_by_name("users").unwrap();
    let mut found = false;
    for tv in &sc.table(tb).viewpoints {
        if tv.name != "Users" {
            continue;
        }
        found = true;
        assert_eq!(tv.id, "users-overview");
    }
    assert!(found, "users table viewpoint 'Users' not found");
}

#[test]
fn test_check_version() {
    let tests = [
        ("1.42.3", ">= 1.42", None),
        ("1.42.3", "", None),
        ("1.42.3", ">= 1.42, < 2", None),
        ("1.42.3", "> 1.42", None),
        ("1.42.3", "1.42.3", None),
        (
            "1.42.3",
            "1.42.4",
            Some(
                "the required tbls version for the configuration is '1.42.4'. however, the running tbls version is '1.42.3'",
            ),
        ),
    ];
    for (v, cons, want) in tests {
        let mut cfg = Config::new().unwrap();
        cfg.required_version = cons.to_string();
        let got = cfg.check_version(v).err().map(|e| e.to_string());
        assert_eq!(got.as_deref(), want, "{v} {cons}");
    }
}

#[test]
fn test_need_to_generate_er_images() {
    let with_er = |er: Er| {
        let mut c = Config::default();
        c.er = er;
        c
    };
    let tests = [
        (
            with_er(Er {
                skip: true,
                ..Default::default()
            }),
            false,
        ),
        (
            with_er(Er {
                format: "png".to_string(),
                ..Default::default()
            }),
            true,
        ),
        (
            with_er(Er {
                format: "mermaid".to_string(),
                ..Default::default()
            }),
            false,
        ),
    ];
    for (i, (c, want)) in tests.into_iter().enumerate() {
        assert_eq!(c.need_to_generate_er_images(), want, "{i}");
    }
}

#[test]
fn test_dsn_tls_config() {
    let mut c = Config::new().unwrap();
    let input = b"
dsn:
  url: my://dbuser:dbpass@hostname:3306/dbname
  tls:
    ca: /path/to/ca.pem
    cert: /path/to/client-cert.pem
    key: /path/to/client-key.pem
    verify: identity
";
    c.load_config_with_env(input, &no_env).unwrap();
    assert_eq!(c.dsn.url, "my://dbuser:dbpass@hostname:3306/dbname");
    let want = Tls {
        ca: "/path/to/ca.pem".to_string(),
        cert: "/path/to/client-cert.pem".to_string(),
        key: "/path/to/client-key.pem".to_string(),
        verify: "identity".to_string(),
    };
    assert_eq!(c.dsn.tls, Some(want));
}

#[test]
fn test_dsn_tls_config_empty_values() {
    let mut c = Config::new().unwrap();
    let env = env_of(&[("TBLS_TEST_TLS_CA", "")]);
    let input = b"
dsn:
  url: my://dbuser:dbpass@hostname:3306/dbname
  tls:
    ca: ${TBLS_TEST_TLS_CA}
";
    c.load_config_with_env(input, &env).unwrap();
    assert_eq!(
        c.dsn,
        Dsn {
            url: "my://dbuser:dbpass@hostname:3306/dbname".to_string(),
            headers: BTreeMap::new(),
            tls: Some(Tls::default()),
        }
    );
}

#[test]
fn test_detect_show_columns_for_er() {
    let tests = [
        (None, 13, 3),
        (
            Some(ShowColumnTypes {
                related: true,
                primary: false,
            }),
            5,
            3,
        ),
        (
            Some(ShowColumnTypes {
                related: false,
                primary: true,
            }),
            0,
            0,
        ),
        (
            Some(ShowColumnTypes {
                related: true,
                primary: true,
            }),
            5,
            3,
        ),
    ];
    for (show, want_columns, want_relations) in tests {
        let mut c = Config::new().unwrap();
        c.er.show_column_types = show.clone();
        let mut sc = new_test_schema_via_json();
        c.modify_schema(&mut sc).unwrap();
        let mut got_columns = 0;
        for &t in &sc.tables {
            for &cc in &sc.table(t).columns {
                if !sc.column(cc).hide_for_er {
                    got_columns += 1;
                }
            }
        }
        let got_relations = sc
            .relations
            .iter()
            .filter(|&&r| !sc.relation(r).hide_for_er)
            .count();
        assert_eq!(got_columns, want_columns, "{show:?}");
        assert_eq!(got_relations, want_relations, "{show:?}");
    }
}

/// Go `parentCardinalitySchema`.
fn parent_cardinality_schema(nullable: &[bool], parent_name: &str, def: &str) -> Schema {
    let mut sc = Schema::new();
    let child = sc.push_table(Table {
        name: "children".to_string(),
        ..Default::default()
    });
    let parent = sc.push_table(Table {
        name: parent_name.to_string(),
        ..Default::default()
    });
    let mut rel = Relation::new(child, parent);
    for (i, &allows_null) in nullable.iter().enumerate() {
        let name = char::from(b'a' + i as u8).to_string();
        rel.columns.push(sc.push_column(
            child,
            Column {
                name: name.clone(),
                r#type: "integer".to_string(),
                nullable: allows_null,
                ..Default::default()
            },
        ));
        rel.parent_columns.push(sc.push_column(
            parent,
            Column {
                name,
                r#type: "integer".to_string(),
                ..Default::default()
            },
        ));
    }
    rel.def = def.to_string();
    sc.push_relation(rel);
    sc
}

#[test]
fn test_modify_schema_parent_cardinality() {
    use Cardinality::{ExactlyOne, ZeroOrOne};
    let simple = "FOREIGN KEY (a, b) REFERENCES parents(a, b)";
    let explicit_simple = "FOREIGN KEY (a, b) REFERENCES parents(a, b) MATCH SIMPLE";
    let full = "FOREIGN KEY (a, b) REFERENCES parents(a, b) MATCH FULL";
    let single = "FOREIGN KEY (a) REFERENCES parents(a)";
    let tests: [(&str, &[bool], &str, &str, Cardinality); 12] = [
        ("single_required", &[false], single, "parents", ExactlyOne),
        ("single_nullable", &[true], single, "parents", ZeroOrOne),
        (
            "simple_required",
            &[false, false],
            simple,
            "parents",
            ExactlyOne,
        ),
        (
            "simple_first_nullable",
            &[true, false],
            simple,
            "parents",
            ZeroOrOne,
        ),
        (
            "simple_second_nullable",
            &[false, true],
            simple,
            "parents",
            ZeroOrOne,
        ),
        (
            "simple_all_nullable",
            &[true, true],
            simple,
            "parents",
            ZeroOrOne,
        ),
        (
            "explicit_simple_mixed",
            &[true, false],
            explicit_simple,
            "parents",
            ZeroOrOne,
        ),
        (
            "full_required",
            &[false, false],
            full,
            "parents",
            ExactlyOne,
        ),
        (
            "full_first_nullable",
            &[true, false],
            full,
            "parents",
            ExactlyOne,
        ),
        (
            "full_second_nullable",
            &[false, true],
            full,
            "parents",
            ExactlyOne,
        ),
        (
            "full_all_nullable",
            &[true, true],
            full,
            "parents",
            ZeroOrOne,
        ),
        (
            "quoted_parent_name",
            &[true, false],
            "FOREIGN KEY (a, b) REFERENCES \"MATCH FULL\"(a, b)",
            "MATCH FULL",
            ZeroOrOne,
        ),
    ];
    for (name, nullable, def, parent_name, want) in tests {
        let mut sc = parent_cardinality_schema(nullable, parent_name, def);
        let mut c = Config::new().unwrap();
        c.modify_schema(&mut sc).unwrap();
        assert_eq!(
            sc.relation(sc.relations[0]).parent_cardinality,
            want,
            "{name}"
        );
    }
}

#[test]
fn test_modify_schema_parent_cardinality_override() {
    let mut sc = parent_cardinality_schema(
        &[true, false],
        "parents",
        "FOREIGN KEY (a, b) REFERENCES parents(a, b)",
    );
    let mut c = Config::new().unwrap();
    c.relations = vec![AdditionalRelation {
        table: "children".to_string(),
        columns: s(&["a", "b"]),
        parent_table: "parents".to_string(),
        parent_columns: s(&["a", "b"]),
        parent_cardinality: "exactly one".to_string(),
        r#override: true,
        ..Default::default()
    }];
    c.modify_schema(&mut sc).unwrap();
    assert_eq!(
        sc.relation(sc.relations[0]).parent_cardinality,
        Cardinality::ExactlyOne
    );
}

#[test]
fn test_singular_table_parent_table_namer() {
    let n = NamingStrategy::SingularTableName;
    assert_eq!(n.parent_table_name("user_id").unwrap(), "user");
}

#[test]
fn test_singular_table_parent_column_namer() {
    let n = NamingStrategy::SingularTableName;
    assert_eq!(n.parent_column_name("user_id"), "id");
}

#[test]
fn test_identical_parent_column_namer() {
    let n = NamingStrategy::Identical;
    assert_eq!(n.parent_column_name("user_id"), "user_id");
}

#[test]
fn test_inverted_singular_table_parent_table_namer() {
    let n = NamingStrategy::InvertedSingularTableName;
    for (name, want) in [
        ("id_user", "user"),
        ("id_category", "category"),
        ("id_users", "user"),
        ("user_id", ""),
        ("id", ""),
        ("userid", ""),
    ] {
        assert_eq!(n.parent_table_name(name).unwrap(), want, "{name}");
    }
}

#[test]
fn test_select_naming_strategy_inverted_singular_table_name() {
    let strategy = select_naming_strategy("invertedSingularTableName").unwrap();
    for (column, want_table, want_col) in
        [("id_user", "user", "id"), ("id_category", "category", "id")]
    {
        assert_eq!(strategy.parent_table_name(column).unwrap(), want_table);
        assert_eq!(strategy.parent_column_name(column), want_col);
    }
}

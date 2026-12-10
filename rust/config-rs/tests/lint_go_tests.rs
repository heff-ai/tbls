//! Ports of `config/lint_test.go`. `newTestSchema` is `fixtures/lint/schemas/synth_lint_test.json`
//! (the same schema as JSON); the variants are built from it as the Go helpers do.

// The case tables mirror Go's anonymous structs.
#![allow(clippy::type_complexity)]

use config_rs::*;
use schema_rs::Schema;
use std::path::PathBuf;

fn new_test_schema() -> Schema {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/lint/schemas/synth_lint_test.json");
    Schema::load_json(&std::fs::read(p).expect("read")).expect("load")
}

fn new_test_no_comment_schema() -> Schema {
    let mut s = new_test_schema();
    for tid in s.tables.clone() {
        let t = s.table_mut(tid);
        t.comment.clear();
        t.indexes.iter_mut().for_each(|i| i.comment.clear());
        t.constraints.iter_mut().for_each(|c| c.comment.clear());
        t.triggers.iter_mut().for_each(|t| t.comment.clear());
        for cid in s.table(tid).columns.clone() {
            s.column_mut(cid).comment.clear();
        }
    }
    s
}

fn new_test_no_relation_schema() -> Schema {
    let mut s = new_test_schema();
    for tid in s.tables.clone() {
        for cid in s.table(tid).columns.clone() {
            let c = s.column_mut(cid);
            c.child_relations.clear();
            c.parent_relations.clear();
        }
    }
    s.relations.clear();
    s
}

fn sv(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[test]
fn test_require_table_comment() {
    let tests: &[(bool, bool, &[&str], &[&str], usize, usize)] = &[
        (true, false, &[], &[], 1, 3),
        (false, false, &[], &[], 0, 0),
        (true, false, &[], &["table_a"], 0, 2),
        (true, false, &["table_a"], &[], 0, 2),
        (true, false, &["*_a"], &[], 0, 2),
        (true, true, &[], &[], 1, 0),
        (false, true, &[], &[], 0, 0),
        (true, true, &[], &["table_a"], 0, 0),
        (true, true, &["table_a"], &[], 0, 0),
        (true, true, &["*_a"], &[], 0, 0),
    ];
    for (i, (en, aon, le, ex, want, want_nc)) in tests.iter().enumerate() {
        let r = RequireTableComment {
            enabled: *en,
            all_or_nothing: *aon,
            exclude: sv(ex),
        };
        assert_eq!(r.check(&new_test_schema(), &sv(le)).len(), *want, "{i}");
        assert_eq!(
            r.check(&new_test_no_comment_schema(), &sv(le)).len(),
            *want_nc,
            "{i} (no comment)"
        );
    }
}

type ChildCase = (
    bool,
    bool,
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
    usize,
    usize,
);

#[test]
fn test_require_column_comment() {
    let tests: &[ChildCase] = &[
        (true, false, &[], &[], &[], 1, 8),
        (false, false, &[], &[], &[], 0, 0),
        (true, false, &[], &["column_b1"], &[], 0, 7),
        (true, false, &[], &["table_b.column_b1"], &[], 0, 7),
        (true, false, &[], &["table_a.colmun_b1"], &[], 1, 8),
        (true, false, &[], &[], &["table_b"], 0, 6),
        (true, false, &["table_b"], &[], &[], 0, 6),
        (true, false, &[], &["*_b1"], &[], 0, 7),
        (true, false, &[], &["table_b.*_b1"], &[], 0, 7),
        (true, true, &[], &[], &[], 1, 0),
        (false, true, &[], &[], &[], 0, 0),
        (true, true, &[], &["column_b1"], &[], 0, 0),
        (true, true, &[], &["table_b.column_b1"], &[], 0, 0),
        (true, true, &[], &["table_a.colmun_b1"], &[], 1, 0),
        (true, true, &[], &[], &["table_b"], 0, 0),
        (true, true, &["table_b"], &[], &[], 0, 0),
        (true, true, &[], &["*_b1"], &[], 0, 0),
        (true, true, &[], &["table_b.*_b1"], &[], 0, 0),
    ];
    for (i, (en, aon, le, ex, et, want, want_nc)) in tests.iter().enumerate() {
        let r = RequireColumnComment {
            enabled: *en,
            all_or_nothing: *aon,
            exclude: sv(ex),
            exclude_tables: sv(et),
        };
        assert_eq!(r.check(&new_test_schema(), &sv(le)).len(), *want, "{i}");
        assert_eq!(
            r.check(&new_test_no_comment_schema(), &sv(le)).len(),
            *want_nc,
            "{i} (no comment)"
        );
    }
}

#[test]
fn test_require_index_comment() {
    let tests: &[ChildCase] = &[
        (true, false, &[], &[], &[], 1, 1),
        (false, false, &[], &[], &[], 0, 0),
        (true, false, &["table_a"], &[], &[], 0, 0),
        (true, false, &[], &["a2_idx"], &[], 0, 0),
        (true, false, &[], &["table_a.a2_idx"], &[], 0, 0),
        (true, false, &[], &[], &["table_a"], 0, 0),
        (true, true, &[], &[], &[], 0, 0),
        (false, true, &[], &[], &[], 0, 0),
        (true, true, &["table_a"], &[], &[], 0, 0),
        (true, true, &[], &["a2_idx"], &[], 0, 0),
        (true, true, &[], &["table_a.a2_idx"], &[], 0, 0),
        (true, true, &[], &[], &["table_a"], 0, 0),
    ];
    for (i, (en, aon, le, ex, et, want, want_nc)) in tests.iter().enumerate() {
        let r = RequireIndexComment {
            enabled: *en,
            all_or_nothing: *aon,
            exclude: sv(ex),
            exclude_tables: sv(et),
        };
        assert_eq!(r.check(&new_test_schema(), &sv(le)).len(), *want, "{i}");
        assert_eq!(
            r.check(&new_test_no_comment_schema(), &sv(le)).len(),
            *want_nc,
            "{i} (no comment)"
        );
    }
}

#[test]
fn test_require_constraint_comment() {
    let tests: &[ChildCase] = &[
        (true, false, &[], &[], &[], 1, 2),
        (false, false, &[], &[], &[], 0, 0),
        (true, false, &["table_a"], &[], &[], 0, 0),
        (true, false, &[], &["a1_b1_fk"], &[], 1, 1),
        (true, false, &[], &["a1_unique"], &[], 0, 1),
        (true, false, &[], &["table_a.a1_b1_fk"], &[], 1, 1),
        (true, true, &[], &[], &[], 1, 0),
        (false, true, &[], &[], &[], 0, 0),
        (true, true, &["table_a"], &[], &[], 0, 0),
        (true, true, &[], &["a1_b1_fk"], &[], 0, 0),
        (true, true, &[], &["a1_unique"], &[], 0, 0),
        (true, true, &[], &["table_a.a1_b1_fk"], &[], 0, 0),
    ];
    for (i, (en, aon, le, ex, et, want, want_nc)) in tests.iter().enumerate() {
        let r = RequireConstraintComment {
            enabled: *en,
            all_or_nothing: *aon,
            exclude: sv(ex),
            exclude_tables: sv(et),
        };
        assert_eq!(r.check(&new_test_schema(), &sv(le)).len(), *want, "{i}");
        assert_eq!(
            r.check(&new_test_no_comment_schema(), &sv(le)).len(),
            *want_nc,
            "{i} (no comment)"
        );
    }
}

#[test]
fn test_require_trigger_comment() {
    let tests: &[ChildCase] = &[
        (true, false, &[], &[], &[], 1, 2),
        (false, false, &[], &[], &[], 0, 0),
        (true, false, &["table_a"], &[], &[], 0, 0),
        (true, false, &[], &["update_table_a_column_a2"], &[], 0, 1),
        (
            true,
            false,
            &[],
            &["table_a.update_table_a_column_a2"],
            &[],
            0,
            1,
        ),
        (true, false, &[], &[], &["table_a"], 0, 0),
        (true, true, &[], &[], &[], 1, 0),
        (false, true, &[], &[], &[], 0, 0),
        (true, true, &["table_a"], &[], &[], 0, 0),
        (true, true, &[], &["update_table_a_column_a2"], &[], 0, 0),
        (
            true,
            true,
            &[],
            &["table_a.update_table_a_column_a2"],
            &[],
            0,
            0,
        ),
        (true, true, &[], &[], &["table_a"], 0, 0),
    ];
    for (i, (en, aon, le, ex, et, want, want_nc)) in tests.iter().enumerate() {
        let r = RequireTriggerComment {
            enabled: *en,
            all_or_nothing: *aon,
            exclude: sv(ex),
            exclude_tables: sv(et),
        };
        assert_eq!(r.check(&new_test_schema(), &sv(le)).len(), *want, "{i}");
        assert_eq!(
            r.check(&new_test_no_comment_schema(), &sv(le)).len(),
            *want_nc,
            "{i} (no comment)"
        );
    }
}

#[test]
fn test_unrelated_table() {
    let m = "unrelated (isolated) table exists. [table_c]";
    let tests: &[(bool, bool, &[&str], &[&str], usize, &str, usize)] = &[
        (true, false, &[], &[], 1, m, 1),
        (false, false, &[], &[], 0, "", 0),
        (true, false, &[], &["table_b"], 1, m, 1),
        (true, false, &[], &["table_c"], 0, "", 1),
        (true, false, &["table_c"], &[], 0, "", 1),
        (true, false, &[], &["*_c"], 0, "", 1),
        (true, false, &["*_c"], &[], 0, "", 1),
        (true, true, &[], &[], 1, m, 0),
        (false, true, &[], &[], 0, "", 0),
        (true, true, &[], &["table_b"], 1, m, 0),
        (true, true, &[], &["table_c"], 0, "", 0),
        (true, true, &["table_c"], &[], 0, "", 0),
        (true, true, &[], &["*_c"], 0, "", 0),
        (true, true, &["*_c"], &[], 0, "", 0),
    ];
    for (i, (en, aon, le, ex, want, msg, want_nr)) in tests.iter().enumerate() {
        let r = UnrelatedTable {
            enabled: *en,
            all_or_nothing: *aon,
            exclude: sv(ex),
        };
        let warns = r.check(&new_test_schema(), &sv(le)).expect("check");
        assert_eq!(warns.len(), *want, "{i}");
        if let Some(w) = warns.first() {
            assert_eq!(w.message, *msg, "{i}");
            assert_eq!(w.target, "testschema", "{i}");
        }
        // With no relation, Go's message lists 3 (or 2) tables in random map order: the
        // port declines unless at most one table is listed or allOrNothing hides it.
        match r.check(&new_test_no_relation_schema(), &sv(le)) {
            Ok(w) => assert_eq!(w.len(), *want_nr, "{i} (no relation)"),
            Err(Error::Unsupported(_)) => assert_eq!(*want_nr, 1, "{i} (no relation)"),
            Err(e) => panic!("{i}: {e:?}"),
        }
    }
}

#[test]
fn test_column_count() {
    let tests: &[(bool, &[&str], &[&str], usize)] = &[
        (true, &[], &[], 1),
        (false, &[], &[], 0),
        (true, &[], &["table_c"], 0),
        (true, &["table_c"], &[], 0),
        (true, &[], &["*_c"], 0),
        (true, &["*_c"], &[], 0),
    ];
    for (i, (en, le, ex, want)) in tests.iter().enumerate() {
        let r = ColumnCount {
            enabled: *en,
            exclude: sv(ex),
            max: 3,
        };
        let w = r.check(&new_test_schema(), &sv(le));
        assert_eq!(w.len(), *want, "{i}");
        if let Some(w) = w.first() {
            assert_eq!(w.message, "too many columns. [4/3]");
        }
    }
}

#[test]
fn test_require_columns() {
    let tests: &[(bool, &[&str], &[&str], &[&str], usize)] = &[
        (true, &[], &[], &[], 4),
        (false, &[], &[], &[], 0),
        (true, &[], &["table_c"], &["table_c"], 2),
        (
            true,
            &[],
            &["table_b", "table_c"],
            &["table_a", "table_c"],
            0,
        ),
        (true, &["table_c"], &[], &[], 2),
        (true, &[], &["table_*"], &["table_*"], 0),
    ];
    for (i, (en, le, ea2, eb2, want)) in tests.iter().enumerate() {
        let r = RequireColumns {
            enabled: *en,
            columns: vec![
                RequireColumnsColumn {
                    name: "column_a2".into(),
                    exclude: sv(ea2),
                },
                RequireColumnsColumn {
                    name: "column_b2".into(),
                    exclude: sv(eb2),
                },
            ],
        };
        assert_eq!(r.check(&new_test_schema(), &sv(le)).len(), *want, "{i}");
    }
}

#[test]
fn test_require_table_labels() {
    let tests: &[(bool, bool, &[&str], &[&str], usize)] = &[
        (true, false, &[], &[], 2),
        (false, false, &[], &[], 0),
        (true, true, &[], &[], 2),
        (true, true, &["table_b"], &[], 1),
        (true, true, &["table_*"], &[], 0),
        (true, true, &[], &["table_c"], 1),
        (true, true, &[], &["table_*"], 0),
    ];
    for (i, (en, aon, ex, le, want)) in tests.iter().enumerate() {
        let r = RequireTableLabels {
            enabled: *en,
            all_or_nothing: *aon,
            exclude: sv(ex),
        };
        assert_eq!(r.check(&new_test_schema(), &sv(le)).len(), *want, "{i}");
    }
}

#[test]
fn test_duplicate_relations() {
    let tests: &[(bool, &[&str], usize)] = &[
        (true, &[], 1),
        (false, &[], 0),
        (true, &["table_a"], 0),
        (true, &["*_a"], 0),
    ];
    for (i, (en, le, want)) in tests.iter().enumerate() {
        let r = DuplicateRelations { enabled: *en };
        let mut s = new_test_schema();
        let r0 = s.relations[0];
        let mut copy = s.relation(r0).clone();
        copy.def = "copy".into();
        s.push_relation(copy);
        // copy2 points at a copy of the table (outside Schema.Tables) named other_table.
        let mut copy2 = s.relation(r0).clone();
        copy2.def = "copy2".into();
        let mut t = s.table(copy2.table).clone();
        t.name = "other_table".into();
        copy2.table = s.alloc_table(t);
        s.push_relation(copy2);
        let w = r.check(&s, &sv(le));
        assert_eq!(w.len(), *want, "{i}");
        if let Some(w) = w.first() {
            assert_eq!(w.target, "table_a");
            assert_eq!(w.message, "duplicate relations. [table_a -> table_b]");
        }
    }
}

#[test]
fn test_require_foreign_key_index() {
    let tests: &[(bool, &[&str], &[&str], usize)] = &[
        (true, &[], &[], 1),
        (false, &[], &[], 0),
        (true, &[], &["table_a.column_a1"], 0),
        (true, &[], &["column_a1"], 0),
        (true, &["table_a"], &[], 0),
        (true, &[], &["*_a1"], 0),
        (true, &["*_a"], &[], 0),
    ];
    for (i, (en, le, ex, want)) in tests.iter().enumerate() {
        let r = RequireForeignKeyIndex {
            enabled: *en,
            exclude: sv(ex),
        };
        assert_eq!(r.check(&new_test_schema(), &sv(le)).len(), *want, "{i}");
    }
}

#[test]
fn test_label_style_big_query() {
    let tests: &[(bool, &[&str], usize)] =
        &[(true, &[], 2), (false, &[], 0), (true, &["table_a"], 1)];
    for (i, (en, le, want)) in tests.iter().enumerate() {
        let r = LabelStyleBigQuery {
            enabled: *en,
            exclude: Vec::new(),
        };
        assert_eq!(r.check(&new_test_schema(), &sv(le)).len(), *want, "{i}");
    }
}

#[test]
fn test_check_label_style_big_query() {
    let tests = [
        ("env:prod", true),
        ("env:", true),
        ("e:p", true),
        ("env", false),
        (":prod", false),
        ("Env:prod", false),
        ("0nv:prod", false),
        ("env:0rod", true),
        ("-nv:prod", false),
        ("env:-rod", true),
        ("(nv:prod", false),
        ("en v:prod", false),
        ("env:pr od", false),
        ("env:テスト", true),
        ("e変数:テスト", true),
    ];
    for (label, want) in tests {
        assert_eq!(check_label_style_big_query(label), want, "{label}");
    }
}

#[test]
fn test_require_viewpoints() {
    let tests: &[(bool, &[&str], &[&str], usize)] = &[
        (true, &[], &[], 2),
        (false, &[], &[], 0),
        (true, &["table_a"], &[], 1),
        (true, &["*_a"], &[], 1),
        (true, &[], &["table_b"], 1),
    ];
    for (i, (en, le, ex, want)) in tests.iter().enumerate() {
        let r = RequireViewpoints {
            enabled: *en,
            exclude: sv(ex),
        };
        let mut s = new_test_schema();
        let t0 = s.tables[0];
        s.table_mut(t0).r#type = "VIEW".into();
        assert_eq!(r.check(&s, &sv(le)).len(), *want, "{i}");
    }
}

#[test]
fn report_format() {
    let warns = vec![
        RuleWarn {
            target: "t.c".into(),
            message: "column comment required.".into(),
        },
        RuleWarn {
            target: "db".into(),
            message: "unrelated (isolated) table exists. [x]".into(),
        },
    ];
    assert_eq!(format_lint_report(&[], false), "");
    assert_eq!(format_lint_report(&[], true), "");
    assert_eq!(
        format_lint_report(&warns, false),
        "t.c: column comment required.\ndb: unrelated (isolated) table exists. [x]\n\n2 detected\n"
    );
    assert_eq!(
        format_lint_report(&warns, true),
        "\x1b[36mt.c\x1b[0m\x1b[37;1m: column comment required.\x1b[0m\n\
         \x1b[36mdb\x1b[0m\x1b[37;1m: unrelated (isolated) table exists. [x]\x1b[0m\n\
         \x1b[37;1m\n2 detected\x1b[0m\n"
    );
}

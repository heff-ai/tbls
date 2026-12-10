//! Differential proof of Sort / Filter / SeparateTablesThatAreIncludedOrNot /
//! SeparateFunctionsThatAreIncludedOrNot / CollectTablesAndRelations / FindViewpoint /
//! ViewpointName / FindTableByName / MatchTablesByName / NormalizeTableName / ShowColumn /
//! FindRelation / Find*ByName / Clone / CloneWithoutViewpoints / Repair / Labels.Merge /
//! OutputTable against results recorded from the Go package.

mod common;
use common::*;
use schema_rs::*;
use serde_json::{Value, json};
use std::fs;

fn strs(v: &Value, k: &str) -> Vec<String> {
    v[k].as_array()
        .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

fn find_table(s: &Schema, name: &str) -> TableId {
    s.tables
        .iter()
        .copied()
        .find(|&t| s.table(t).name == name)
        .unwrap()
}

fn err_val<T>(r: &Result<T>) -> Value {
    match r {
        Ok(_) => Value::Null,
        Err(e) => json!(e.to_string()),
    }
}

fn step(s: &mut Schema, st: &Value) -> Value {
    let op = st["op"].as_str().unwrap();
    let name = st["name"].as_str().unwrap_or("");
    let distance = st["distance"].as_i64().unwrap_or(0);
    let root = st["root"].as_bool().unwrap_or(false);
    let mut opt = FilterOption {
        include: strs(st, "include"),
        exclude: strs(st, "exclude"),
        include_labels: strs(st, "labels"),
        distance,
    };
    let names = |s: &Schema, ts: &[TableId]| -> Vec<String> {
        ts.iter().map(|&t| s.table(t).name.clone()).collect()
    };
    let table = || st["table"].as_str().unwrap();
    match op {
        "sort" => err_val(&s.sort()),
        "filter" => {
            let r = s.filter(&mut opt);
            json!({"err": err_val(&r), "include": opt.include, "exclude": opt.exclude})
        }
        "separate" => {
            let r = s.separate_tables_that_are_included_or_not(&mut opt);
            let (i, e) = r.clone().unwrap_or_default();
            json!({"err": err_val(&r), "in": names(s, &i), "ex": names(s, &e), "include": opt.include, "exclude": opt.exclude})
        }
        "separate_functions" => {
            let r = s.separate_functions_that_are_included_or_not(&mut opt);
            let (i, e) = r.clone().unwrap_or_default();
            let f = |idx: &[usize]| -> Vec<String> {
                idx.iter()
                    .map(|&i| format!("{}|{}", s.functions[i].name, s.functions[i].arguments))
                    .collect()
            };
            json!({"err": err_val(&r), "in": f(&i), "ex": f(&e)})
        }
        "collect" => {
            let t = find_table(s, table());
            let r = s.collect_tables_and_relations(t, distance, root);
            let (ts, rs) = r.clone().unwrap_or_default();
            json!({
                "err": err_val(&r),
                "tables": ts.iter().map(|&t| table_ref(s, t)).collect::<Vec<_>>(),
                "relations": rs.iter().map(|&r| rel_ref(s, r)).collect::<Vec<_>>(),
            })
        }
        "find_viewpoint" => match s.find_viewpoint(name) {
            Ok((v, i)) => json!({"name": v.name, "index": i}),
            Err(e) => json!({"err": e.to_string()}),
        },
        "viewpoint_name" => json!(viewpoint_name(name, distance)),
        "find_table" => match s.find_table_by_name(name) {
            Ok(t) => json!({"table": table_ref(s, t)}),
            Err(e) => json!({"err": e.to_string()}),
        },
        "match_tables" => match s.match_tables_by_name(name) {
            Ok(ts) => json!({"tables": ts.iter().map(|&t| table_ref(s, t)).collect::<Vec<_>>()}),
            Err(e) => json!({"err": e.to_string()}),
        },
        "normalize" => json!(s.normalize_table_name(name)),
        "show_column" => json!(s.show_column(find_table(s, table()), name, &strs(st, "hide"))),
        "has_table_with_labels" => json!(s.has_table_with_labels()),
        "find_relation" => {
            let r = s.relation(s.relations[st["rel"].as_u64().unwrap() as usize]);
            let (mut cs, mut pcs) = (r.columns.clone(), r.parent_columns.clone());
            if st["swap"].as_bool().unwrap_or(false) {
                std::mem::swap(&mut cs, &mut pcs);
            }
            match s.find_relation(&cs, &pcs) {
                Some(r) => json!(rel_idx(s, r)),
                None => json!(-1),
            }
        }
        "find_column" => match s.find_column_by_name(find_table(s, table()), name) {
            Ok(c) => json!(s.column(c).name),
            Err(e) => json!({"err": e.to_string()}),
        },
        "find_index" => {
            let t = find_table(s, table());
            match s.find_index_by_name(t, name) {
                Ok(i) => json!(s.table(t).indexes[i].name),
                Err(e) => json!({"err": e.to_string()}),
            }
        }
        "find_constraint" => {
            let t = find_table(s, table());
            match s.find_constraint_by_name(t, name) {
                Ok(i) => json!(s.table(t).constraints[i].name),
                Err(e) => json!({"err": e.to_string()}),
            }
        }
        "find_trigger" => {
            let t = find_table(s, table());
            match s.find_trigger_by_name(t, name) {
                Ok(i) => json!(s.table(t).triggers[i].name),
                Err(e) => json!({"err": e.to_string()}),
            }
        }
        "constraints_by_column" => {
            let t = find_table(s, table());
            let v: Vec<String> = s
                .find_constrains_by_column_name(t, name)
                .into_iter()
                .map(|i| s.table(t).constraints[i].name.clone())
                .collect();
            json!(v)
        }
        "clone" | "clone_without_viewpoints" => {
            let r = if op == "clone" {
                s.clone_schema()
            } else {
                s.clone_without_viewpoints()
            };
            match r {
                Ok(c) => {
                    *s = c;
                    Value::Null
                }
                Err(e) => json!({"err": e.to_string()}),
            }
        }
        "repair" => err_val(&s.repair()),
        "viewpoint_schema" => {
            let i = st["rel"].as_u64().unwrap() as usize;
            *s = match &s.viewpoints[i].schema {
                Some(v) => (**v).clone(),
                None => Schema::new(),
            };
            Value::Null
        }
        "table_json" => {
            let t = find_table(s, table());
            json!(String::from_utf8(s.table_to_json_output(t, root)).unwrap())
        }
        "labels_merge" => {
            let t = find_table(s, table());
            let l = std::mem::take(&mut s.table_mut(t).labels).merge(name);
            s.table_mut(t).labels = l;
            json!(s.table(t).labels.contains(name))
        }
        other => panic!("unknown op {other}"),
    }
}

#[test]
fn ops_fixtures_match_go() {
    let dir = fixtures().join("ops");
    let mut names: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| {
            let n = e.unwrap().file_name().into_string().unwrap();
            n.strip_suffix(".spec.json").map(str::to_string)
        })
        .collect();
    names.sort();
    let (mut checks, mut mismatches) = (0usize, Vec::new());
    for name in &names {
        let input = fs::read(fixtures().join(format!("roundtrip/{name}.input.json"))).unwrap();
        let spec: Value =
            serde_json::from_slice(&fs::read(dir.join(format!("{name}.spec.json"))).unwrap())
                .unwrap();
        let expected: Value =
            serde_json::from_slice(&fs::read(dir.join(format!("{name}.expected.json"))).unwrap())
                .unwrap();
        for (ci, (case, want)) in spec
            .as_array()
            .unwrap()
            .iter()
            .zip(expected.as_array().unwrap())
            .enumerate()
        {
            let mut s = Schema::load_json(&input).unwrap();
            for (si, (st, w)) in case["steps"]
                .as_array()
                .unwrap()
                .iter()
                .zip(want["results"].as_array().unwrap())
                .enumerate()
            {
                checks += 1;
                let got = step(&mut s, st);
                if &got != w {
                    mismatches.push(format!(
                        "{name} case {ci} step {si} {st}: rust {got} go {w}"
                    ));
                }
            }
            if case["dump"].as_bool().unwrap() {
                checks += 1;
                let got = dump(&s);
                if got != want["dump"] {
                    mismatches.push(format!(
                        "{name} case {ci} dump: rust {got} go {}",
                        want["dump"]
                    ));
                }
            }
        }
    }
    eprintln!(
        "ops: {} schemas, {checks} checks, {} mismatches",
        names.len(),
        mismatches.len()
    );
    for m in mismatches.iter().take(20) {
        eprintln!("{}", &m[..m.len().min(1500)]);
    }
    assert!(mismatches.is_empty(), "{} mismatches", mismatches.len());
}

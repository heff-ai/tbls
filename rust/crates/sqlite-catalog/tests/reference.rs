//! Differential test against real SQLite: every corpus under `tests/fixtures/<corpus>/` was
//! built by SQLite 3.54.1 (mattn/go-sqlite3 v1.14.53, outside this crate's dependency tree)
//! and `tests/fixtures/<corpus>.jsonl` holds the answers go-sqlite3 gave to the statements of
//! the tbls SQLite driver (see `tests/fixtures/generator/main.go.txt`).
//!
//! An answer must be identical to SQLite's (rows, or error text), or `Unsupported`. A
//! different answer is a failure. `Unsupported` is allowed only where the crate documents it:
//! view columns this port does not model, and files SQLite itself would first repair or reject
//! (hot journals, corruption).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value as J;
use sqlite_catalog::{Database, Error, Rows, Value, sql};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// The directory holding `<corpus>.jsonl` and `<corpus>/`: the committed fixtures, or for
/// the held-out `views4` corpus (kept outside the repository) `SQLITE_CATALOG_EXTRA_FIXTURES`.
fn base(corpus: &str) -> Option<PathBuf> {
    if matches!(corpus, "views4" | "views6" | "mutated2" | "journals2") {
        return std::env::var_os("SQLITE_CATALOG_EXTRA_FIXTURES").map(PathBuf::from);
    }
    Some(fixtures())
}

/// The statement of a reference entry: (SQL text, parameters).
fn statement(kind: &str, args: &[String]) -> Option<(String, Vec<String>)> {
    let a0 = args.first().cloned().unwrap_or_default();
    Some(match kind {
        "v" => (sql::VERSION.into(), vec![]),
        "m" => (sql::MASTER_TABLES.into(), vec![]),
        "x" => (format!("PRAGMA table_xinfo(`{a0}`)"), vec![]),
        "f" => (format!("PRAGMA foreign_key_list(`{a0}`)"), vec![]),
        "l" => (format!("PRAGMA index_list(`{a0}`)"), vec![]),
        "i" => (format!("PRAGMA index_info(`{a0}`)"), vec![]),
        "s" => (sql::INDEX_SQL.into(), args.to_vec()),
        "t" => (sql::TRIGGERS.into(), args.to_vec()),
        "p" => (sql::PK_COLUMNS.into(), args.to_vec()),
        _ => return None,
    })
}

fn value_matches(got: &Value, want: &J) -> bool {
    match (got, want) {
        (Value::Null, J::Null) => true,
        (Value::Integer(i), J::Number(n)) => n.as_i64() == Some(*i),
        (Value::Text(s), J::String(w)) => s == w,
        (Value::Real(f), J::Object(o)) => o
            .get("r")
            .and_then(J::as_str)
            .and_then(|r| r.parse::<f64>().ok())
            .is_some_and(|r| r.to_bits() == f.to_bits()),
        (Value::Blob(b), J::Object(o)) => o.get("b").and_then(J::as_str).is_some_and(|h| {
            h.len() == b.len() * 2
                && b.iter()
                    .zip(h.as_bytes().chunks(2))
                    .all(|(x, c)| format!("{x:02x}").as_bytes() == c)
        }),
        _ => false,
    }
}

fn rows_match(got: &Rows, cols: Option<&J>, want: &J) -> bool {
    if let Some(J::Array(c)) = cols {
        let c: Vec<&str> = c.iter().filter_map(J::as_str).collect();
        if c != got.columns.iter().map(String::as_str).collect::<Vec<_>>() {
            return false;
        }
    }
    let Some(want) = want.as_array() else {
        return false;
    };
    want.len() == got.rows.len()
        && want.iter().zip(&got.rows).all(|(w, g)| {
            w.as_array().is_some_and(|w| {
                w.len() == g.len() && w.iter().zip(g).all(|(wv, gv)| value_matches(gv, wv))
            })
        })
}

#[derive(Default, Debug)]
struct Stats {
    dbs: usize,
    statements: usize,
    identical: usize,
    unsupported: usize,
    mismatches: Vec<String>,
    unsupported_by_kind: BTreeMap<String, usize>,
    unsupported_examples: Vec<String>,
    dbs_identical: usize,
}

fn open(corpus: &str, db: &str) -> Result<Database, Error> {
    let dir = base(corpus).unwrap_or_else(fixtures).join(corpus);
    let file = if db == "testdb" {
        "testdb.sqlite3".to_string()
    } else {
        format!("{db}.db")
    };
    Database::open(dir.join(file))
}

fn run_corpus(corpus: &str) -> Stats {
    let text = base(corpus)
        .map(|b| fs::read_to_string(b.join(format!("{corpus}.jsonl"))).unwrap_or_default())
        .unwrap_or_default();
    let mut st = Stats::default();
    for line in text.lines() {
        let Ok(d) = serde_json::from_str::<J>(line) else {
            st.mismatches
                .push(format!("bad reference line in {corpus}"));
            continue;
        };
        let name = d.get("db").and_then(J::as_str).unwrap_or("").to_string();
        let cols = d.get("cols");
        let opened = open(corpus, &name);
        st.dbs += 1;
        let mut all_identical = true;
        for q in d.get("q").and_then(J::as_array).into_iter().flatten() {
            let kind = q.get("k").and_then(J::as_str).unwrap_or("");
            let args: Vec<String> = q
                .get("a")
                .and_then(J::as_array)
                .into_iter()
                .flatten()
                .filter_map(|a| a.as_str().map(str::to_string))
                .collect();
            let Some((sql, params)) = statement(kind, &args) else {
                continue;
            };
            st.statements += 1;
            let params: Vec<&str> = params.iter().map(String::as_str).collect();
            let got = match &opened {
                Ok(db) => db.query(&sql, &params),
                Err(e) => Err(e.clone()),
            };
            let want_err = q.get("e").and_then(J::as_str);
            let at_next = q.get("at").is_some();
            let ctx = format!("{corpus}/{name}: {} {:?}", kind, args);
            match got {
                Err(Error::Unsupported(why)) => {
                    st.unsupported += 1;
                    all_identical = false;
                    // A name with a backtick spliced into ``PRAGMA ...(`name`)`` is a different
                    // statement; the driver answers Unsupported before asking.
                    let class = if opened.is_err() {
                        format!("{kind} (database)")
                    } else if sql.starts_with("PRAGMA") && args.iter().any(|a| a.contains('`')) {
                        format!("{kind} (backtick name)")
                    } else {
                        kind.to_string()
                    };
                    *st.unsupported_by_kind.entry(class).or_default() += 1;
                    if st.unsupported_examples.len() < 5000 {
                        st.unsupported_examples.push(format!(
                            "{ctx}: {why} [sqlite: {}]",
                            want_err.unwrap_or("rows")
                        ));
                    }
                }
                Err(Error::Sqlite(m)) => {
                    if want_err == Some(m.as_str()) && !at_next {
                        st.identical += 1;
                    } else {
                        all_identical = false;
                        st.mismatches.push(format!(
                            "{ctx}: got error {m:?}, SQLite: {:?}",
                            want_err.unwrap_or("rows")
                        ));
                    }
                }
                Ok(rows) => {
                    let want_rows = q.get("r").cloned().unwrap_or(J::Null);
                    let want_cols = q.get("c").or_else(|| cols.and_then(|c| c.get(kind)));
                    if want_err.is_none() && rows_match(&rows, want_cols, &want_rows) {
                        st.identical += 1;
                    } else {
                        all_identical = false;
                        st.mismatches.push(format!(
                            "{ctx}: got {:?}, SQLite: {} {}",
                            rows.rows,
                            want_err.unwrap_or(""),
                            serde_json::to_string(&want_rows).unwrap_or_default()
                        ));
                    }
                }
            }
        }
        if all_identical {
            st.dbs_identical += 1;
        }
    }
    st
}

fn report(corpus: &str, st: &Stats) {
    eprintln!(
        "{corpus}: {} databases ({} fully identical), {} statements: {} identical, {} unsupported {:?}, {} mismatches",
        st.dbs,
        st.dbs_identical,
        st.statements,
        st.identical,
        st.unsupported,
        st.unsupported_by_kind,
        st.mismatches.len()
    );
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("reference-{corpus}.txt"));
    let mut text = format!("{st:#?}\n");
    text.push_str(&st.unsupported_examples.join("\n"));
    let _ = fs::write(&out, text);
}

/// View-column statements (`x` and `p` on views) are the only ones allowed to be
/// `Unsupported` on files SQLite reads without repairing them.
fn check(corpus: &str, st: &Stats, allow_db_unsupported: bool) {
    report(corpus, st);
    assert!(
        st.mismatches.is_empty(),
        "{corpus}: {} mismatches:\n{}",
        st.mismatches.len(),
        st.mismatches.join("\n")
    );
    for (k, n) in &st.unsupported_by_kind {
        let ok = k == "x"
            || k == "p"
            || k.ends_with("(backtick name)")
            || (allow_db_unsupported && k.ends_with("(database)"));
        assert!(ok, "{corpus}: {n} unsupported answers of kind {k}");
    }
    assert!(st.statements > 0, "{corpus}: no statements");
}

#[test]
fn drivers_corpus() {
    let st = run_corpus("drivers");
    check("drivers", &st, false);
}

#[test]
fn heldout1_corpus() {
    let st = run_corpus("heldout1");
    check("heldout1", &st, false);
}

#[test]
fn heldout2_corpus() {
    let st = run_corpus("heldout2");
    check("heldout2", &st, false);
}

#[test]
fn formats_corpus() {
    let st = run_corpus("formats");
    report("formats", &st);
    assert!(
        st.mismatches.is_empty(),
        "formats mismatches:\n{}",
        st.mismatches.join("\n")
    );
    // Only the database with a hot journal is unsupported as a whole.
    for k in st.unsupported_by_kind.keys() {
        assert!(
            k == "x" || k == "p" || k.ends_with("(database)"),
            "formats: unsupported {k}"
        );
    }
    let hot = st
        .unsupported_examples
        .iter()
        .filter(|e| !e.starts_with("formats/hot_journal"))
        .count();
    assert_eq!(
        hot,
        0,
        "formats: unexpected unsupported answers:\n{}",
        st.unsupported_examples.join("\n")
    );
}

#[test]
fn mutated_corpus() {
    // Corrupted files: Unsupported is always allowed, a different answer never is.
    let st = run_corpus("mutated");
    report("mutated", &st);
    assert!(
        st.mismatches.is_empty(),
        "mutated mismatches:\n{}",
        st.mismatches.join("\n")
    );
    // What remains Unsupported: text that is not valid in the database encoding, and build
    // errors whose message is not known to be SQLite's.
    assert!(
        st.unsupported <= 160,
        "mutated: {} unsupported answers",
        st.unsupported
    );
}

#[test]
#[ignore = "held-out corpus kept outside the repository (see tests/fixtures/README.md)"]
fn mutated2_corpus() {
    if base("mutated2").is_none() {
        eprintln!("mutated2: SQLITE_CATALOG_EXTRA_FIXTURES is not set; skipped");
        return;
    }
    let st = run_corpus("mutated2");
    report("mutated2", &st);
    assert!(
        st.mismatches.is_empty(),
        "mutated2 mismatches:\n{}",
        st.mismatches.join("\n")
    );
}

#[test]
fn views3_corpus() {
    let st = run_corpus("views3");
    check("views3", &st, false);
}

#[test]
fn journals_corpus() {
    // Hot rollback journals (real ones and damaged variants): answered as SQLite answers after
    // rolling the journal back.
    let st = run_corpus("journals");
    report("journals", &st);
    assert!(
        st.mismatches.is_empty(),
        "journals: {} mismatches:\n{}",
        st.mismatches.len(),
        st.mismatches.join("\n")
    );
    // A journal that is not played back leaves torn pages; only text that is not valid in
    // the database encoding is left Unsupported there.
    for e in &st.unsupported_examples {
        assert!(
            e.contains("not valid in the database encoding"),
            "journals: unexpected unsupported answer {e}"
        );
    }
}

#[test]
fn names_corpus() {
    // Names with a backtick or NUL spliced into the driver's PRAGMAs.
    let st = run_corpus("names");
    report("names", &st);
    assert!(
        st.mismatches.is_empty(),
        "names: {} mismatches:\n{}",
        st.mismatches.len(),
        st.mismatches.join("\n")
    );
    // Only the statements this crate does not run (EXPLAIN, other pragmas, the temp schema)
    // may be Unsupported.
    for e in &st.unsupported_examples {
        assert!(
            e.contains("EXPLAIN") || e.contains("journal_mode") || e.contains("temp."),
            "names: unexpected unsupported answer {e}"
        );
    }
}

#[test]
fn views5_corpus() {
    let st = run_corpus("views5");
    check("views5", &st, false);
}

#[test]
#[ignore = "held-out corpus kept outside the repository (see tests/fixtures/README.md)"]
fn views6_corpus() {
    if base("views6").is_none() {
        eprintln!("views6: SQLITE_CATALOG_EXTRA_FIXTURES is not set; skipped");
        return;
    }
    let st = run_corpus("views6");
    check("views6", &st, false);
}

#[test]
#[ignore = "held-out corpus kept outside the repository (see tests/fixtures/README.md)"]
fn views4_corpus() {
    if base("views4").is_none() {
        eprintln!("views4: SQLITE_CATALOG_EXTRA_FIXTURES is not set; skipped");
        return;
    }
    let st = run_corpus("views4");
    check("views4", &st, false);
}

/// More than five result columns of one name: SQLite names the sixth and later ones with a
/// random suffix (`sqlite3_randomness`). By default those views are `Unsupported`; with
/// `Database::set_deterministic_suffixes` they answer SQLite's names with the counter going
/// on (`a:5`, `a:6`, ...) in place of the random numbers, everything else identical.
#[test]
fn random_suffix_views() {
    let text = fs::read_to_string(fixtures().join("views5.jsonl")).unwrap_or_default();
    let split = |n: &str| -> (String, Option<String>) {
        match n.rsplit_once(':') {
            Some((b, d)) if !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()) => {
                (b.to_string(), Some(d.to_string()))
            }
            _ => (n.to_string(), None),
        }
    };
    let mut checked = 0;
    for line in text.lines() {
        let Ok(d) = serde_json::from_str::<J>(line) else {
            continue;
        };
        let name = d.get("db").and_then(J::as_str).unwrap_or("");
        let Ok(db) = open("views5", name) else {
            continue;
        };
        for q in d.get("q").and_then(J::as_array).into_iter().flatten() {
            if q.get("k").and_then(J::as_str) != Some("x") {
                continue;
            }
            let arg = q
                .get("a")
                .and_then(J::as_array)
                .and_then(|a| a.first())
                .and_then(J::as_str)
                .unwrap_or("");
            let sql = format!("PRAGMA table_xinfo(`{arg}`)");
            let default = db.query(&sql, &[]);
            let Err(Error::Unsupported(why)) = &default else {
                continue;
            };
            if !why.contains("random suffix") {
                continue;
            }
            db.set_deterministic_suffixes(true);
            let got = db.query(&sql, &[]);
            db.set_deterministic_suffixes(false);
            assert!(
                got.is_ok(),
                "{name} {arg}: deterministic mode failed: {got:?}"
            );
            let Ok(got) = got else { continue };
            let want: Vec<&str> = q
                .get("r")
                .and_then(J::as_array)
                .into_iter()
                .flatten()
                .filter_map(|r| r.get(1).and_then(J::as_str))
                .collect();
            let have: Vec<String> = got
                .rows
                .iter()
                .map(|r| match r.get(1) {
                    Some(Value::Text(s)) => s.clone(),
                    _ => String::new(),
                })
                .collect();
            assert_eq!(want.len(), have.len(), "{name} {arg}");
            for (w, h) in want.iter().zip(&have) {
                if *w == h {
                    continue;
                }
                // Only a random suffix may differ, and ours is the counter.
                let (wb, ws) = split(w);
                let (hb, hs) = split(h);
                assert!(
                    wb == hb
                        && ws.is_some_and(|d| d.len() > 1 || d.as_str() > "4")
                        && hs.is_some_and(|d| d.parse::<u32>().is_ok_and(|v| v >= 5)),
                    "{name} {arg}: {w} vs {h}"
                );
            }
            checked += 1;
        }
    }
    assert!(checked > 0, "no view with a random suffix in views5");
}

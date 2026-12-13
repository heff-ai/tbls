//! Differential test against real SQLite: every corpus under `tests/fixtures/<corpus>/` was
//! built by SQLite 3.54.1 (mattn/go-sqlite3 v1.14.53, outside this crate's dependency tree)
//! and `tests/fixtures/<corpus>.jsonl` holds the answers go-sqlite3 gave to the statements of
//! the tbls SQLite driver (see `tests/fixtures/generator/main.go.txt`).
//!
//! An answer must be identical to SQLite's (rows, or error text), or a documented internal
//! error. A different answer is a failure. An internal error is allowed only where the crate
//! documents it (statements the driver never sends, the random-suffix model):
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
        // TEXT that is not valid UTF-8 (ADR-018): the bytes Go got, carried as escapes.
        (Value::Text(s), J::Object(o)) => o
            .get("tx")
            .and_then(J::as_str)
            .is_some_and(|h| hex(&go_bytes(s)) == h),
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

/// The bytes Go holds for a value carried with escapes (U+10FF00 + byte, see `text.rs`).
fn go_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for c in s.chars() {
        let u = u32::from(c);
        if (0x10_FF80..=0x10_FFFF).contains(&u) {
            out.push((u - 0x10_FF00) as u8);
        } else {
            let mut b = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
        }
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// An error text as the generator's JSON holds it: Go's encoder writes U+FFFD for each byte
/// `utf8.DecodeRune` rejects.
fn go_json_text(s: &str) -> String {
    let b = go_bytes(s);
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let rest = b.get(i..).unwrap_or_default();
        let valid = match std::str::from_utf8(rest) {
            Ok(v) => v,
            Err(e) => std::str::from_utf8(rest.get(..e.valid_up_to()).unwrap_or_default())
                .unwrap_or_default(),
        };
        out.push_str(valid);
        i += valid.len();
        if i < b.len() {
            out.push('\u{FFFD}');
            i += 1;
        }
    }
    out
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

/// Open a corpus database with SQLite's own column naming: the sixth and later result columns
/// of one name carry a modelled random suffix and answer `not answered (internal)` (the reference answers
/// hold SQLite's random digits). `deterministic_corpus` checks the deterministic names (ADR-017).
fn open(corpus: &str, db: &str) -> Result<Database, Error> {
    let db = open_deterministic(corpus, db)?;
    db.set_deterministic_suffixes(false);
    Ok(db)
}

/// Open a corpus database as the tbls driver does (deterministic suffixes, the default).
fn open_deterministic(corpus: &str, db: &str) -> Result<Database, Error> {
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
            // SQLite's own message of an OS error is the prefix (go-sqlite3 appends the errno);
            // an internal error never equals an answer of SQLite.
            let got = got.map_err(|e| match e {
                Error::Os { prefix, .. } => Error::Sqlite(prefix),
                // The driver escapes names (ADR-029 point 1): a statement a backtick turns into
                // something other than one PRAGMA never reaches the crate from the driver.
                Error::Internal(m)
                    if m.starts_with("statement other than PRAGMA")
                        || m.contains("random suffix") =>
                {
                    Error::Internal(m)
                }
                Error::Internal(m) => Error::Sqlite(format!("internal error: {m}")),
                e => e,
            });
            let want_err = q.get("e").and_then(J::as_str);
            let at_next = q.get("at").is_some();
            let ctx = format!("{corpus}/{name}: {} {:?}", kind, args);
            match got {
                // Not answered here: the driver escapes names, and the random suffix is the
                // test model of SQLite's random draw (the driver names deterministically).
                Err(Error::Internal(why)) => {
                    st.unsupported += 1;
                    all_identical = false;
                    // A name with a backtick spliced into ``PRAGMA ...(`name`)`` is a different
                    // statement; the driver answers not answered (internal) before asking.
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
                Err(Error::Os { prefix: m, .. } | Error::Sqlite(m)) => {
                    if want_err == Some(go_json_text(&m).as_str()) && !at_next {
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
/// `not answered (internal)` on files SQLite reads without repairing them.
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
    // Corrupted files: not answered (internal) is always allowed, a different answer never is.
    let st = run_corpus("mutated");
    report("mutated", &st);
    assert!(
        st.mismatches.is_empty(),
        "mutated mismatches:\n{}",
        st.mismatches.join("\n")
    );
    // What remains not answered (internal): text that is not valid in the database encoding, and build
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
    // the database encoding is left not answered (internal) there.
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
    // may be not answered (internal).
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

/// More than five result columns of one name (ADR-017): SQLite names the sixth and later ones
/// with a random suffix (`sqlite3_randomness`); the tbls driver uses the counter instead.
/// Over a whole corpus, every statement answers exactly as the SQLite model (`open`) does,
/// except that a view whose columns carried a random suffix now answers: the same names with
/// the random digits replaced by a counter of 5 or more, unique (case-insensitively), and
/// leaving the names of every other column as SQLite gave them. Returns (statements, views
/// that answered with a counter suffix, other differences).
fn deterministic_corpus(corpus: &str) -> (usize, usize, Vec<String>) {
    let text = base(corpus)
        .map(|b| fs::read_to_string(b.join(format!("{corpus}.jsonl"))).unwrap_or_default())
        .unwrap_or_default();
    let split = |n: &str| -> (String, Option<String>) {
        match n.rsplit_once(':') {
            Some((b, d)) if !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()) => {
                (b.to_string(), Some(d.to_string()))
            }
            _ => (n.to_string(), None),
        }
    };
    let (mut statements, mut suffixed, mut other) = (0, 0, Vec::new());
    for line in text.lines() {
        let Ok(d) = serde_json::from_str::<J>(line) else {
            continue;
        };
        let name = d.get("db").and_then(J::as_str).unwrap_or("");
        let (Ok(model), Ok(det)) = (open(corpus, name), open_deterministic(corpus, name)) else {
            continue;
        };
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
            statements += 1;
            let params: Vec<&str> = params.iter().map(String::as_str).collect();
            let want = model.query(&sql, &params);
            let got = det.query(&sql, &params);
            let ctx = format!("{corpus}/{name}: {kind} {args:?}");
            match &want {
                Err(Error::Internal(why)) if why.contains("random suffix") => {}
                _ => {
                    if want != got {
                        other.push(format!("{ctx}: model {want:?}, deterministic {got:?}"));
                    }
                    continue;
                }
            }
            let Ok(got) = got else {
                other.push(format!("{ctx}: deterministic mode failed: {got:?}"));
                continue;
            };
            if kind != "x" {
                // `p` (pk columns) of a view has no rows.
                continue;
            }
            let wanted: Vec<&str> = q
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
            if wanted.len() != have.len() {
                other.push(format!("{ctx}: {wanted:?} vs {have:?}"));
                continue;
            }
            let mut seen = std::collections::HashSet::new();
            for (w, h) in wanted.iter().zip(&have) {
                if !seen.insert(h.to_ascii_lowercase()) {
                    other.push(format!("{ctx}: duplicate name {h}"));
                }
                if *w == h {
                    continue;
                }
                // Only a random suffix may differ, and ours is the counter.
                let (wb, ws) = split(w);
                let (hb, hs) = split(h);
                if !(wb == hb
                    && ws.is_some_and(|d| d.len() > 1 || d.as_str() > "4")
                    && hs.is_some_and(|d| d.parse::<u32>().is_ok_and(|v| v >= 5)))
                {
                    other.push(format!("{ctx}: {w} vs {h}"));
                }
            }
            suffixed += 1;
        }
    }
    (statements, suffixed, other)
}

#[test]
fn deterministic_suffix_views5() {
    let (n, suffixed, other) = deterministic_corpus("views5");
    eprintln!("views5 deterministic: {n} statements, {suffixed} views with a counter suffix");
    assert!(suffixed > 0, "no view with a random suffix in views5");
    assert!(other.is_empty(), "{}", other.join("\n"));
}

#[test]
#[ignore = "held-out corpus kept outside the repository (see tests/fixtures/README.md)"]
fn deterministic_suffix_views6() {
    if base("views6").is_none() {
        eprintln!("views6: SQLITE_CATALOG_EXTRA_FIXTURES is not set; skipped");
        return;
    }
    let (n, suffixed, other) = deterministic_corpus("views6");
    eprintln!("views6 deterministic: {n} statements, {suffixed} views with a counter suffix");
    assert!(other.is_empty(), "{}", other.join("\n"));
}

#[test]
fn suffix_corpus() {
    // The SQLite model answers every statement of `suffix/` as SQLite did, the views with a
    // random suffix excepted (not answered (internal) there).
    let st = run_corpus("suffix");
    check("suffix", &st, false);
    let (_, suffixed, other) = deterministic_corpus("suffix");
    assert!(
        suffixed >= 10,
        "suffix: {suffixed} views with a counter suffix"
    );
    // v_ref: `"a:5"` names no column in SQLite (the 6th column is `a:<random>`), so SQLite
    // reads it as a string literal; with the counter it is the column `a:5` (ADR-017).
    assert!(
        other.len() == 1 && other.iter().all(|o| o.contains("v_ref")),
        "{}",
        other.join("\n")
    );
}

/// ADR-017 (user qualification: collision-free). The deterministic names of the `suffix/`
/// views, by hand from `sqlite3ColumnsFromExprList` with the draw replaced by the counter
/// advanced past every name in the result; names before the first draw are SQLite's (see
/// `suffix.jsonl`).
#[test]
fn deterministic_suffix_names() {
    let db = open_deterministic("suffix", "suffix");
    assert!(db.is_ok(), "suffix.db: {db:?}");
    let Ok(db) = db else { return };
    let names = |v: &str| -> Vec<String> {
        match db.query(&format!("PRAGMA table_xinfo(`{v}`)"), &[]) {
            Ok(r) => r
                .rows
                .iter()
                .map(|r| match r.get(1) {
                    Some(Value::Text(s)) => s.clone(),
                    _ => String::new(),
                })
                .collect(),
            Err(e) => vec![format!("error: {e}")],
        }
    };
    let many: Vec<String> = std::iter::once("a".to_string())
        .chain((1..20).map(|i| format!("a:{i}")))
        .collect();
    let cases: Vec<(&str, Vec<String>)> = vec![
        (
            "v_seven",
            s(&["a", "a:1", "a:2", "a:3", "a:4", "a:5", "a:6"]),
        ),
        // The user's own `a:5` and `a:6` (later in the result) keep their names.
        (
            "v_literal",
            s(&["a", "a:1", "a:2", "a:3", "a:4", "a:7", "a:5", "a:6"]),
        ),
        // An earlier `a:5` is stepped over like any assigned name.
        (
            "v_literal_first",
            s(&["a:5", "a", "a:1", "a:2", "a:3", "a:4", "a:6", "a:7"]),
        ),
        // `'a:5'` (an expression, named by its text with the quotes) is another name; the
        // alias `'a:6'` is the name a:6.
        (
            "v_quoted",
            s(&["a", "a:1", "a:2", "a:3", "a:4", "a:5", "'a:5'", "a:6"]),
        ),
        // Names compare case-insensitively: `A:5` and `a:6` are taken.
        (
            "v_case",
            s(&["a", "A:1", "a:2", "A:3", "a:4", "A:7", "A:5", "a:6"]),
        ),
        ("v_many", many),
        (
            "v_two",
            s(&[
                "a", "b", "a:1", "b:1", "a:2", "b:2", "a:3", "b:3", "a:4", "b:4", "a:5", "b:6",
                "a:6", "b:7", "b:5",
            ]),
        ),
        // The fifth `x:1` already draws (x:1..x:4 are taken).
        (
            "v_digits",
            s(&["x:1", "x:2", "x:3", "x:4", "x:5", "x:6", "x:7"]),
        ),
        // Propagated through `*` unchanged (the names are already unique).
        (
            "v_nested",
            s(&["a", "a:1", "a:2", "a:3", "a:4", "a:5", "a:6"]),
        ),
        (
            "v_join",
            s(&[
                "a", "a:1", "a:2", "a:3", "a:4", "a:5", "a:6", "a:7", "a:8", "a:9", "a:10", "a:11",
                "a:12", "a:13",
            ]),
        ),
        (
            "v_sub",
            s(&["a", "a:1", "a:2", "a:3", "a:4", "a:5", "a:6", "a:7"]),
        ),
        ("v_ref", s(&["a:5"])),
        ("v_ref4", s(&["a:4"])),
    ];
    for (v, want) in cases {
        let got = names(v);
        assert_eq!(got, want, "{v}");
        let mut seen = std::collections::HashSet::new();
        assert!(
            got.iter().all(|n| seen.insert(n.to_ascii_lowercase())),
            "{v}: names collide: {got:?}"
        );
        // The same on every run and every connection.
        let again = open_deterministic("suffix", "suffix");
        let Ok(again) = again else {
            unreachable!("suffix.db opened above")
        };
        let r = again.query(&format!("PRAGMA table_xinfo(`{v}`)"), &[]);
        assert!(r.is_ok_and(|r| r.rows.len() == got.len()), "{v}");
    }
}

/// ADR-017 at SQLite's limit: 2,000 result columns of one name (and of `a`/`A`), named in
/// well under a second, unique and the same on every run; and SQLite's case folding is ASCII
/// only (`Ä` and `ä` are two names, as `PRAGMA table_info` of C SQLite shows:
/// `Ä, ä, Ä:1, Ä:2, Ä:3, Ä:4, Ä:<random>, ä:1`). `suffix/wide.db` was written by C SQLite.
#[test]
fn deterministic_suffix_wide() {
    let open = || open_deterministic("suffix", "wide");
    let Ok(db) = open() else {
        unreachable!("suffix/wide.db: {:?}", open().err())
    };
    let names = |db: &Database, v: &str| -> Vec<String> {
        match db.query(&format!("PRAGMA table_xinfo(`{v}`)"), &[]) {
            Ok(r) => r
                .rows
                .iter()
                .map(|r| match r.get(1) {
                    Some(Value::Text(s)) => s.clone(),
                    _ => String::new(),
                })
                .collect(),
            Err(e) => vec![format!("error: {e}")],
        }
    };
    let start = std::time::Instant::now();
    let wide = names(&db, "v_wide");
    let want: Vec<String> = std::iter::once("a".to_string())
        .chain((1..2000).map(|i| format!("a:{i}")))
        .collect();
    assert_eq!(wide, want);
    let case = names(&db, "v_wide_case");
    let mut seen = std::collections::HashSet::new();
    assert!(
        case.len() == 2000 && case.iter().all(|n| seen.insert(n.to_ascii_lowercase())),
        "v_wide_case: {} names, collisions",
        case.len()
    );
    assert_eq!(
        case.get(..6),
        Some(&s(&["a", "A:1", "a:2", "A:3", "a:4", "A:5"])[..])
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "naming 4,000 columns took {:?}",
        start.elapsed()
    );
    assert_eq!(
        names(&db, "v_fold"),
        s(&["Ä", "ä", "Ä:1", "Ä:2", "Ä:3", "Ä:4", "Ä:5", "ä:1"])
    );
    let Ok(again) = open() else {
        unreachable!("opened above")
    };
    assert_eq!(names(&again, "v_wide_case"), case);
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_string()).collect()
}

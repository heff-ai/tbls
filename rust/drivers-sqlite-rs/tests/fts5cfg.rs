//! ADR-029 point 2: an FTS5 table whose `%_config` shadow table was replaced by a view or a
//! virtual table. go-sqlite3's `sqlite3Fts5ConfigLoad` runs `SELECT k, v FROM
//! 'main'.'<t>_config'` and keeps the last `version` row; sqlite-catalog evaluates the
//! statement itself (`src/eval`). Each database of `tests/fixtures/fts5cfg/` (built by
//! `gen.py.txt` from `cases.json`; the `p4r_*` cases cover JSON, date/time, `pragma_*`
//! table-valued functions, UTF-16, rtree, fts content tables, generated columns, defaults and
//! the other P4R pieces; the `w11v_aux_*` / `w11v_vocab_*` cases the rows of fts4aux and
//! fts5vocab tables) was analyzed by Go's `./tbls out -t json`;
//! `expected.jsonl` holds Go's error text or the FNV-1a hash of its JSON. Cases listed in
//! `deviations.txt` are the approved ADR-031 point 3 deviation (the order of disagreeing
//! `version` rows is SQLite's query planner's choice; Rust reads them in plain scan order) and
//! must give the Rust answer listed there; every other case must match Go exactly.

use std::fs;
use std::path::{Path, PathBuf};

use drivers_sqlite_rs::{Error, Sqlite};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fts5cfg")
}

fn fnv1a64(b: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &c in b {
        h ^= u64::from(c);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

#[test]
fn fts5_config_views_match_go() {
    let text = fs::read_to_string(fixtures().join("expected.jsonl")).expect("expected.jsonl");
    let deviations: Vec<(String, String)> = fs::read_to_string(fixtures().join("deviations.txt"))
        .expect("deviations.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| l.split_once('\t'))
        .map(|(c, a)| (format!("{c}.db"), a.to_string()))
        .collect();
    let base =
        std::env::temp_dir().join(format!("drivers-sqlite-rs-fts5cfg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    schema_rs::gostr::allow_go_bytes(true);
    let mut bad = Vec::new();
    let (mut n, mut n_deviations) = (0, 0);
    for (i, line) in text.lines().enumerate() {
        let case: serde_json::Value = serde_json::from_str(line).expect("json line");
        let file = case["file"].as_str().expect("file");
        let dir = base.join(i.to_string());
        fs::create_dir_all(&dir).expect("dir");
        let db = dir.join("x");
        fs::copy(fixtures().join(file), &db).expect("copy");
        let r = Sqlite::open(db.to_str().expect("utf-8")).and_then(|d| {
            let mut s = schema_rs::Schema::new();
            s.name = "x".into();
            d.analyze_with_shadow_tables(&mut s, &mut Vec::new())?;
            Ok(s)
        });
        let listed = deviations.iter().find(|(f, _)| f == file).map(|(_, a)| a);
        let answer = match &r {
            Ok(s) => format!("json_fnv: {}", fnv1a64(&s.to_json_output(false))),
            Err(Error::Go(m)) => format!("error: {m}"),
            Err(e) => format!("other: {e:?}"),
        };
        let ok = match listed {
            Some(a) => {
                n_deviations += 1;
                answer == *a
            }
            None => match (&r, case["go"]["error"].as_str()) {
                (Err(Error::Go(m)), Some(g)) => m == g,
                (Ok(_), None) => {
                    answer
                        == format!(
                            "json_fnv: {}",
                            case["go"]["json_fnv"].as_str().unwrap_or("")
                        )
                }
                _ => false,
            },
        };
        if !ok {
            bad.push(format!(
                "{file}: {} => {r:?} vs Go {}",
                case["sql"].as_str().unwrap_or(""),
                case["go"]
            ));
        }
        n += 1;
        let _ = fs::remove_dir_all(&dir);
    }
    let _ = fs::remove_dir_all(&base);
    eprintln!("{n} cases, {n_deviations} listed deviations (ADR-031 point 3)");
    assert!(n > 0);
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

/// `PRAGMA integrity_check` on a read-only connection (`file:...?mode=ro`): SQLite does not
/// load CHECK constraints there (`sqlite3AddCheckConstraint` on a read-only b-tree), so the
/// check reports `ok`; Go's `./tbls out -t json "sq://file:<db>?mode=ro"` answers the same
/// error as below (recorded 2026-12-13), while the read-write open matches `expected.jsonl`.
#[test]
fn integrity_check_on_a_read_only_connection_ignores_check_constraints() {
    let dir = std::env::temp_dir().join(format!("drivers-sqlite-rs-s3ro-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("dir");
    let db = dir.join("x");
    fs::copy(fixtures().join("s3_ic_t_check.db"), &db).expect("copy");
    schema_rs::gostr::allow_go_bytes(true);
    let r = Sqlite::open(&format!("file:{}?mode=ro", db.display())).and_then(|d| {
        let mut s = schema_rs::Schema::new();
        s.name = "x".into();
        d.analyze_with_shadow_tables(&mut s, &mut Vec::new())?;
        Ok(s)
    });
    let _ = fs::remove_dir_all(&dir);
    match r {
        Err(Error::Go(m)) => assert_eq!(
            m,
            "invalid fts5 file format (found 100, expected 4 or 5) - run 'rebuild'"
        ),
        other => panic!("unexpected: {other:?}"),
    }
}

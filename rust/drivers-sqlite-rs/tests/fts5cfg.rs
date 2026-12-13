//! ADR-029 point 2: an FTS5 table whose `%_config` shadow table was replaced by a view or a
//! virtual table. go-sqlite3's `sqlite3Fts5ConfigLoad` runs `SELECT k, v FROM
//! 'main'.'<t>_config'` and keeps the last `version` row; sqlite-catalog evaluates the
//! statement itself (`src/eval`). Each database of `tests/fixtures/fts5cfg/` (built by
//! `gen.py.txt` from `cases.json`; the `p4r_*` cases cover JSON, date/time, `pragma_*`
//! table-valued functions, UTF-16, rtree, fts content tables, generated columns, defaults and
//! the other P4R pieces; the `w11v_aux_*` / `w11v_vocab_*` cases the rows of fts4aux and
//! fts5vocab tables) was analyzed by Go's `./tbls out -t json`;
//! `expected.jsonl` holds Go's error text or the FNV-1a hash of its JSON. Cases listed in
//! `unsupported.txt` need SQLite's query planner (rust/research/fts5-config-view.md) and must
//! answer `Unsupported`; every other case must match Go exactly.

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
    let unsupported: Vec<String> = fs::read_to_string(fixtures().join("unsupported.txt"))
        .unwrap_or_default()
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let base =
        std::env::temp_dir().join(format!("drivers-sqlite-rs-fts5cfg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    schema_rs::gostr::allow_go_bytes(true);
    let mut bad = Vec::new();
    let (mut n, mut n_unsupported) = (0, 0);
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
        let listed = unsupported.iter().any(|u| format!("{u}.db") == file);
        let ok = match (&r, listed) {
            (Err(Error::Unsupported(_)), true) => {
                n_unsupported += 1;
                true
            }
            (_, true) => false,
            (Err(Error::Go(m)), false) => case["go"]["error"].as_str() == Some(m.as_str()),
            (Ok(s), false) => {
                case["go"]["json_fnv"].as_str() == Some(fnv1a64(&s.to_json_output(false)).as_str())
            }
            (Err(Error::Unsupported(_)), false) => false,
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
    eprintln!("{n} cases, {n_unsupported} Unsupported (listed)");
    assert!(n > 0);
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

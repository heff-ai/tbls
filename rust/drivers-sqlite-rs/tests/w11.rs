//! Wave 11 (feature parity, P4): schemas that the Go build reads but this crate used to hand
//! to the Go original (`Unsupported`). Each database of `tests/fixtures/w11/` was analyzed by
//! the Go probe (go-sqlite3 v1.14.53, `sql.Open` + `Ping` + `drivers/sqlite` `Analyze` +
//! `output/json`); `expected.jsonl` holds Go's error text or the FNV-1a hash of Go's JSON.
//! Groups: `exp` (CREATE TABLE AS / TEMP rows, REAL and UTF-16 BLOB schema values, RAISE and
//! parameters in views, fts3tokenize arguments, eponymous modules declared as tables, fts5
//! config versions and tables, fts4 `content=` views and virtual tables, PRAGMAs reached
//! through spliced table names), `exp2` (trigger, index, CHECK, generated column and DEFAULT
//! build errors of the schema load), `exp3` (REAL text `%!.17g`), `exp4` (rtree shadow
//! tables), `deep` (expression height across inlined views). `adr029_escaped` rows are the
//! spliced-name databases: Go runs the SQL a crafted table name carries, this crate escapes the
//! name (ADR-029 point 1, approved) and reads the real schema; `rust` holds that answer.

use std::fs;
use std::path::{Path, PathBuf};

use drivers_sqlite_rs::{Error, Sqlite};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/w11")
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
fn w11_corpus_matches_go() {
    let text = fs::read_to_string(fixtures().join("expected.jsonl")).expect("expected.jsonl");
    let base = std::env::temp_dir().join(format!("drivers-sqlite-rs-w11-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    schema_rs::gostr::allow_go_bytes(true);
    let mut bad = Vec::new();
    let mut n = 0;
    for (i, line) in text.lines().enumerate() {
        let case: serde_json::Value = serde_json::from_str(line).expect("json line");
        let file = case["file"].as_str().expect("file");
        let dir = base.join(i.to_string());
        fs::create_dir_all(&dir).expect("dir");
        let db = dir.join("x.db");
        fs::copy(fixtures().join(file), &db).expect("copy");
        let r = Sqlite::open(db.to_str().expect("utf-8")).and_then(|d| {
            let mut s = schema_rs::Schema::new();
            s.name = "x".into();
            d.analyze_with_shadow_tables(&mut s, &mut Vec::new())?;
            Ok(s)
        });
        // ADR-029 point 1: names are escaped, so a name carrying SQL reads its own object
        // instead of running that SQL as Go does; these rows record Rust's answer.
        if case["verdict"] == "adr029_escaped" {
            let got = match &r {
                Ok(s) => serde_json::json!({ "json_fnv": fnv1a64(&s.to_json_output(false)) }),
                Err(Error::Go(m)) => serde_json::json!({ "error": m }),
                Err(e) => serde_json::json!({ "other": format!("{e:?}") }),
            };
            if std::env::var_os("W11_PRINT_RUST").is_some() {
                eprintln!("RUST {file} {got}");
            }
            if got != case["rust"] {
                bad.push(format!(
                    "{file}: {got} vs recorded Rust answer {}",
                    case["rust"]
                ));
            }
            n += 1;
            let _ = fs::remove_dir_all(&dir);
            continue;
        }
        let approval = case["verdict"] == "needs_approval";
        let ok = match (&r, approval) {
            (Err(Error::Unsupported(_)), true) => true,
            (_, true) => false,
            (Err(Error::Go(m)), false) => case["go"]["error"].as_str() == Some(m.as_str()),
            (Ok(s), false) => {
                case["go"]["json_fnv"].as_str() == Some(fnv1a64(&s.to_json_output(false)).as_str())
            }
            (Err(Error::Unsupported(_)), false) => false,
        };
        if !ok {
            bad.push(format!("{file}: {r:?} vs Go {}", case["go"]));
        }
        n += 1;
        let _ = fs::remove_dir_all(&dir);
    }
    let _ = fs::remove_dir_all(&base);
    assert!(n > 150, "{n} cases");
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

//! Replay of the open/DSN differential (`tests/fixtures/open/`): every case of
//! `expected.jsonl` that needs no shell setup and no other user was run by the Go probe
//! (go-sqlite3 v1.14.53: `sql.Open`, `Ping`, `drivers/sqlite` `Analyze`, `output/json`)
//! in a fresh directory holding copies of the listed files. Here the same DSN is opened and
//! analyzed by this crate in a fresh directory, and the result must be Go's error text, or
//! JSON with the same FNV-1a 64 hash as Go's; the cases the differential recorded as
//! declined must still be `Unsupported`. The whole differential (shell setup, permissions as
//! another user, locks held by other processes, the files left behind) is
//! `tests/fixtures/open/generator/harness.py.txt`.

use std::fs;
use std::path::{Path, PathBuf};

use drivers_sqlite_rs::{Error, Sqlite};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/open")
}

/// `@corpus/file` is a database of the sqlite-catalog fixtures; anything else is under
/// `tests/fixtures/open/`.
fn source(spec: &str) -> PathBuf {
    match spec.strip_prefix('@') {
        Some(rest) => Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../crates/sqlite-catalog/tests/fixtures")
            .join(rest),
        None => fixtures().join(spec),
    }
}

fn fnv1a64(b: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &c in b {
        h ^= u64::from(c);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// A driver's text as the recorded JSON holds it: U+FFFD for each byte that is not UTF-8.
fn lossy(m: &str) -> String {
    let _go_bytes = schema_rs::gostr::Scope::new(true);
    schema_rs::gostr::go_lossy(m).into_owned()
}

#[test]
fn open_differential_replay() {
    let text = fs::read_to_string(fixtures().join("expected.jsonl")).expect("expected.jsonl");
    let base = std::env::temp_dir().join(format!("drivers-sqlite-rs-open-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let mut bad = Vec::new();
    let (mut same, mut declined, mut newly, mut escaped) = (0, 0, 0, 0);
    // ADR-018: text that is not UTF-8 is answered as Go's bytes (the `out`/`doc` commands).
    schema_rs::gostr::allow_go_bytes(true);
    for (n, line) in text.lines().enumerate() {
        let case: serde_json::Value = serde_json::from_str(line).expect("json line");
        let dir = base.join(n.to_string());
        fs::create_dir_all(&dir).expect("case dir");
        for f in case["files"].as_array().expect("files") {
            let f = f.as_str().expect("file");
            let (src, dst) = f.split_once(':').unwrap_or((f, ""));
            let src_path = source(src);
            let dst = if dst.is_empty() {
                src_path.file_name().expect("name").to_owned()
            } else {
                dst.into()
            };
            fs::copy(&src_path, dir.join(dst)).unwrap_or_else(|e| panic!("{f}: {e}"));
        }
        let d = dir.to_str().expect("utf-8 dir");
        let dsn = case["dsn"].as_str().expect("dsn").replace("{d}", d);
        let result = Sqlite::open(&dsn).and_then(|db| {
            let mut s = schema_rs::Schema::new();
            s.name = "x".into();
            // A fresh Go process each: no shadow-table names leak in from earlier cases.
            db.analyze_with_shadow_tables(&mut s, &mut Vec::new())?;
            Ok(s)
        });
        let want_declined = case["verdict"] == "declined";
        match result {
            // Wave 11: nothing is handed to the Go original any more.
            Err(Error::Unsupported(why)) => {
                let _ = &mut declined;
                bad.push(format!("{n} {dsn}: Unsupported({why})"));
            }
            // A case declined when the corpus was recorded may be answered now: it must be
            // Go's answer.
            Err(Error::Go(m)) if want_declined => {
                let m = lossy(&m).replace(d, "{d}");
                if case["go"]["error"].as_str() == Some(m.as_str()) {
                    newly += 1;
                } else {
                    bad.push(format!("{n} {dsn}: error {m:?}, Go {}", case["go"]));
                }
            }
            Ok(s) if want_declined => {
                let h = fnv1a64(&s.to_json_output(false));
                if case["go"]["json_fnv"].as_str() == Some(h.as_str()) {
                    newly += 1;
                } else {
                    bad.push(format!("{n} {dsn}: JSON {h}, Go {}", case["go"]));
                }
            }
            Err(Error::Go(m)) => {
                // The recorded texts are JSON: U+FFFD for each byte that is not UTF-8.
                let m = lossy(&m).replace(d, "{d}");
                let go_err = case["go"]["error"].as_str().unwrap_or("");
                let tokenizer = |e: &str| {
                    e.ends_with("syntax error")
                        || e == "incomplete input"
                        || e.starts_with("unrecognized token")
                };
                if case["go"]["error"].as_str() == Some(m.as_str()) {
                    same += 1;
                } else if tokenizer(go_err) && tokenizer(&m) && dir_has_backtick(&dir) {
                    // ADR-029 point 1: a name holding a backtick and a NUL fails in both (the
                    // NUL still ends the SQL SQLite sees), with the tokenizer error of the
                    // escaped text instead of the spliced one.
                    escaped += 1;
                } else {
                    bad.push(format!("{n} {dsn}: error {m:?}, Go {}", case["go"]));
                }
            }
            Ok(s) => {
                let json = s.to_json_output(false);
                let h = fnv1a64(&json);
                let go_err = case["go"]["error"].as_str().unwrap_or("");
                if case["go"]["json_fnv"].as_str() == Some(h.as_str()) {
                    same += 1;
                } else if go_err.ends_with("syntax error") && json.contains(&b'`') {
                    // ADR-029 point 1 (approved): Go splices a name holding a backtick into its
                    // PRAGMA unescaped and fails on the broken SQL; the name is escaped here and
                    // the real schema is read.
                    escaped += 1;
                } else {
                    bad.push(format!("{n} {dsn}: JSON {h}, Go {}", case["go"]));
                }
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
    let _ = fs::remove_dir_all(&base);
    eprintln!(
        "open replay: {same} identical, {newly} declined when recorded and identical now, {declined} declined, {escaped} backtick names read (ADR-029)"
    );
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
    assert!(same > 0);
}

/// Whether a file of the case holds a backtick (a table or index name with one).
fn dir_has_backtick(dir: &std::path::Path) -> bool {
    fs::read_dir(dir)
        .map(|it| {
            it.filter_map(Result::ok)
                .any(|e| fs::read(e.path()).is_ok_and(|b| b.contains(&b'`')))
        })
        .unwrap_or(false)
}

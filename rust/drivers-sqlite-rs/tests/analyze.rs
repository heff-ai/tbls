//! Byte-for-byte comparison with the Go driver: the database of every
//! `tests/fixtures/sql/<case>.sql` (built by real SQLite, go-sqlite3 v1.14.53, and committed
//! as `rust/crates/sqlite-catalog/tests/fixtures/drivers/<case>.db`) is copied, analyzed, and
//! written with `output/json` (`to_json_output`); the result must equal what the Go probe
//! printed for the same script (`tests/fixtures/expected/<case>.golden`, `.inline.golden`, or
//! `.error`).

use std::fs;
use std::path::{Path, PathBuf};

use drivers_sqlite_rs::{Error, Sqlite};
use schema_rs::Schema;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("drivers-sqlite-rs-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// The databases SQLite built from the scripts (see the sqlite-catalog crate's fixtures).
fn databases() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/sqlite-catalog/tests/fixtures/drivers")
}

/// `<dir>/<case>.db`: a copy of the database SQLite built from the case's script (what the
/// probe does with `db.Exec`).
fn build(dir: &Path, case: &str) -> PathBuf {
    let path = dir.join(format!("{case}.db"));
    let _ = fs::remove_file(&path);
    fs::copy(databases().join(format!("{case}.db")), &path)
        .unwrap_or_else(|e| panic!("{case}: no database fixture: {e}"));
    path
}

fn unsupported_cases() -> Vec<String> {
    fs::read_to_string(fixtures().join("unsupported.txt"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

/// Compare one analysis with `expected/<stem>.*`. Returns (checks, mismatch descriptions).
fn compare(
    stem: &str,
    case: &str,
    result: Result<Schema, Error>,
    unsupported: &[String],
) -> (usize, Vec<String>) {
    let exp = fixtures().join("expected");
    let mut bad = Vec::new();
    let mut checks = 0;
    let error_file = exp.join(format!("{stem}.error"));
    if unsupported.iter().any(|u| u == case) {
        checks += 1;
        match result {
            Err(Error::Unsupported(_)) => {}
            other => bad.push(format!("{stem}: expected Unsupported, got {other:?}")),
        }
        return (checks, bad);
    }
    if error_file.exists() {
        let want = fs::read_to_string(&error_file).expect("read error");
        checks += 1;
        match result {
            Err(Error::Go(got)) if got == want => {}
            other => bad.push(format!("{stem}: expected Go error {want:?}, got {other:?}")),
        }
        return (checks, bad);
    }
    let s = match result {
        Ok(s) => s,
        Err(e) => {
            bad.push(format!("{stem}: unexpected error {e:?}"));
            return (1, bad);
        }
    };
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("actual");
    let _ = fs::create_dir_all(&out);
    for (suffix, inline) in [("golden", false), ("inline.golden", true)] {
        let want_path = exp.join(format!("{stem}.{suffix}"));
        let Ok(want) = fs::read(&want_path) else {
            continue;
        };
        checks += 1;
        let got = s.to_json_output(inline);
        if got != want {
            let _ = fs::write(out.join(format!("{stem}.{suffix}")), &got);
            bad.push(format!(
                "{stem}.{suffix}: output differs (actual written to {})",
                out.display()
            ));
        }
    }
    (checks, bad)
}

fn analyze(path: &Path, shadow: &mut Vec<String>) -> Result<Schema, Error> {
    let driver = Sqlite::open(&path.to_string_lossy())?;
    let mut s = Schema::new();
    s.name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    driver.analyze_with_shadow_tables(&mut s, shadow)?;
    Ok(s)
}

fn cases() -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(fixtures().join("sql"))
        .expect("sql dir")
        .filter_map(|e| {
            let name = e.ok()?.file_name().to_string_lossy().into_owned();
            name.strip_suffix(".sql").map(str::to_string)
        })
        .collect();
    v.sort();
    v
}

#[test]
fn every_script_matches_go() {
    let dir = scratch("single");
    let unsupported = unsupported_cases();
    let cases = cases();
    assert!(cases.len() >= 196, "fixture scripts missing");
    let (mut checks, mut bad) = (0, Vec::new());
    for case in &cases {
        let path = build(&dir, case);
        let (c, b) = compare(case, case, analyze(&path, &mut Vec::new()), &unsupported);
        checks += c;
        bad.extend(b);
    }
    eprintln!(
        "{} scripts, {checks} checks, {} mismatches",
        cases.len(),
        bad.len()
    );
    assert!(bad.is_empty(), "mismatches:\n{}", bad.join("\n"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sequences_leak_shadow_tables_like_go() {
    let dir = scratch("seq");
    let unsupported = unsupported_cases();
    let seqs: Vec<Vec<String>> = serde_json::from_str(
        &fs::read_to_string(fixtures().join("sequences.json")).expect("sequences.json"),
    )
    .expect("parse sequences.json");
    let (mut checks, mut bad) = (0, Vec::new());
    for (i, seq) in seqs.iter().enumerate() {
        let mut shadow = Vec::new();
        for (j, case) in seq.iter().enumerate() {
            let sub = dir.join(format!("{i}-{j}"));
            fs::create_dir_all(&sub).expect("dir");
            let path = build(&sub, case);
            let (c, b) = compare(
                &format!("seq{i}-{j}-{case}"),
                case,
                analyze(&path, &mut shadow),
                &unsupported,
            );
            checks += c;
            bad.extend(b);
        }
    }
    eprintln!(
        "{} sequences, {checks} checks, {} mismatches",
        seqs.len(),
        bad.len()
    );
    assert!(bad.is_empty(), "mismatches:\n{}", bad.join("\n"));
    let _ = fs::remove_dir_all(&dir);
}

/// The process-wide list behind `Sqlite::analyze` behaves like Go's package variable. This
/// is the only test in this binary that touches it.
#[test]
fn global_shadow_tables() {
    let dir = scratch("global");
    let unsupported = unsupported_cases();
    let mut bad = Vec::new();
    for (j, case) in ["fts", "shadow_victim"].iter().enumerate() {
        let path = build(&dir, case);
        let result = Sqlite::open(&path.to_string_lossy()).and_then(|d| {
            let mut s = Schema::new();
            s.name = format!("{case}.db");
            d.analyze(&mut s).map(|()| s)
        });
        bad.extend(compare(&format!("seq0-{j}-{case}"), case, result, &unsupported).1);
    }
    let shadow = drivers_sqlite_rs::shadow_tables().expect("lock");
    assert!(shadow.contains(&"docs_fts5_data".to_string()));
    assert!(bad.is_empty(), "mismatches:\n{}", bad.join("\n"));
    let _ = fs::remove_dir_all(&dir);
}

/// `driver.database_version` is the version of the Go build's SQLite.
#[test]
fn reports_the_go_build_version() {
    assert_eq!(drivers_sqlite_rs::GO_SQLITE_VERSION, "3.54.1");
    let dir = scratch("version");
    let path = build(&dir, "empty");
    let d = Sqlite::open(&path.to_string_lossy()).and_then(|d| d.info());
    assert_eq!(
        d.map(|d| d.database_version).ok().as_deref(),
        Some("3.54.1")
    );
    let _ = fs::remove_dir_all(&dir);
}

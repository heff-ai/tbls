//! D10 (read-only hot-journal recovery), `pager_delsuper`: a hot journal written by a
//! multi-database commit names a super-journal. Go's go-sqlite3 plays the journal back,
//! deletes it, then reads the super-journal's child list and deletes the super-journal; a
//! super-journal (or a child) that is a directory fails the open with
//! `disk I/O error: is a directory` after the rollback (recorded with Go `./tbls out -t json`
//! on `journals/alter.db`, exit 1). This crate gives the same answer and never writes.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};

use drivers_sqlite_rs::Sqlite;

const MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/sqlite-catalog/tests/fixtures/journals")
        .join(name)
}

/// `writeSuperJournal`'s record appended to a journal: PAGER_SJ_PGNO, the name, its length,
/// its checksum (sum of the signed chars) and the journal magic.
fn with_super(j: &[u8], name: &str) -> Vec<u8> {
    let ps = u32::from_be_bytes([j[24], j[25], j[26], j[27]]);
    let mut out = j.to_vec();
    out.extend_from_slice(&(0x4000_0000 / ps + 1).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(name.len() as u32).to_be_bytes());
    let ck = name
        .bytes()
        .fold(0u32, |a, c| a.wrapping_add(i32::from(c as i8) as u32));
    out.extend_from_slice(&ck.to_be_bytes());
    out.extend_from_slice(&MAGIC);
    out
}

fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<_> = fs::read_dir(dir)
        .expect("dir")
        .flatten()
        .filter(|e| e.path().is_file())
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                fs::read(e.path()).expect("read"),
            )
        })
        .collect();
    v.sort();
    v
}

/// The open's answer: `Ok(each table's name and definition)` or the error text.
fn analyze(db: &Path) -> Result<Vec<String>, String> {
    Sqlite::open(db.to_str().expect("utf-8"))
        .and_then(|d| {
            let mut s = schema_rs::Schema::new();
            s.name = "x".into();
            d.analyze_with_shadow_tables(&mut s, &mut Vec::new())?;
            Ok(s.tables
                .iter()
                .map(|&t| {
                    let t = s.table(t);
                    format!("{} {}", t.name, t.def)
                })
                .collect())
        })
        .map_err(|e| e.to_string())
}

#[test]
fn super_journal_cases() {
    let base = std::env::temp_dir().join(format!("drivers-sqlite-rs-sj-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let sj = base.join("sj");
    fs::create_dir_all(sj.join("d-mj0A1B2C9D7")).expect("dir");
    let journal = fs::read(fixture("alter.db-journal")).expect("journal");
    let sjs = sj.to_str().expect("utf-8");
    // (case, super-journal name, its content if a file, expected: Ok = the rollback's tables)
    let cases: Vec<(&str, String, Option<Vec<u8>>, bool)> = vec![
        ("plain", String::new(), None, true),
        ("missing", format!("{sjs}/m-mj0A1B2C9D7"), None, true),
        ("dir", format!("{sjs}/d-mj0A1B2C9D7"), None, false),
        (
            "child_dir",
            format!("{sjs}/c-mj0A1B2C9D7"),
            Some(format!("{sjs}/nope\0{sjs}/d-mj0A1B2C9D7\0").into_bytes()),
            false,
        ),
        (
            "child_missing",
            format!("{sjs}/e-mj0A1B2C9D7"),
            Some(format!("{sjs}/nope\0").into_bytes()),
            true,
        ),
    ];
    let mut plain = None;
    let mut missing = None;
    for (case, name, content, ok) in cases {
        let run = base.join(case);
        fs::create_dir_all(&run).expect("run dir");
        let db = run.join("a.db");
        fs::copy(fixture("alter.db"), &db).expect("copy");
        let j = if name.is_empty() {
            journal.clone()
        } else {
            with_super(&journal, &name)
        };
        fs::write(run.join("a.db-journal"), j).expect("journal");
        if let Some(c) = &content {
            fs::write(&name, c).expect("super-journal");
        }
        let before = (files(&run), files(&sj));
        let got = analyze(&db);
        assert_eq!(before, (files(&run), files(&sj)), "{case}: files changed");
        match case {
            "plain" => plain = Some(got.clone()),
            "missing" => missing = Some(got.clone()),
            _ => {}
        }
        if ok {
            assert!(got.is_ok(), "{case}: {got:?}");
        } else {
            assert_eq!(
                got,
                Err("disk I/O error: is a directory".to_string()),
                "{case}"
            );
        }
        if content.is_some() {
            let _ = fs::remove_file(&name);
        }
    }
    // A missing super-journal: the transaction committed, nothing is played back.
    assert_ne!(
        plain, missing,
        "the rollback and the committed state differ"
    );
    let _ = fs::remove_dir_all(&base);
}

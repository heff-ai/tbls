//! Opening like go-sqlite3: `?_loc=auto` (which dburl appends to every sqlite3 DSN) and the
//! other go-sqlite3 parameters, `file:` URIs, the open errors Go prints. Opening a missing
//! file creates it (0 bytes), as go-sqlite3's READWRITE|CREATE open does, and it analyzes as
//! an empty schema. The differential proof against Go is `tests/fixtures/open/`.

use drivers_sqlite_rs::{Error, Sqlite};

fn go_err(dsn: &str) -> String {
    match Sqlite::open(dsn) {
        Err(Error::Go(m)) => m,
        Err(e) => panic!("{dsn}: {e:?}"),
        Ok(_) => panic!("{dsn}: opened"),
    }
}

#[test]
fn open_like_go_sqlite3() {
    let dir = std::env::temp_dir().join(format!("tbls-loc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("a.sqlite3");
    let _ = std::fs::remove_file(&path);
    let p = path.to_str().unwrap();
    let db = Sqlite::open(&format!("{p}?_loc=auto")).unwrap();
    assert!(path.exists());
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    let mut s = schema_rs::Schema::new();
    db.analyze(&mut s).unwrap();
    assert!(s.tables.is_empty());
    assert_eq!(
        s.driver.as_ref().map(|d| d.database_version.as_str()),
        Some("3.54.1")
    );
    for dsn in [
        format!("{p}?_loc=UTC"),
        format!("{p}?_loc=auto&mode=ro"),
        format!("file:{p}?_loc=auto&mode=ro"),
        format!("file:{p}?immutable=1"),
        format!("file:{p}"),
    ] {
        assert!(Sqlite::open(&dsn).is_ok(), "{dsn}");
    }
    assert_eq!(
        go_err(&format!("{p}?_loc=Nowhere/City")),
        "Invalid _loc: Nowhere/City: unknown time zone Nowhere/City"
    );
    assert_eq!(
        go_err(&format!("{p}?_fk=maybe")),
        "Invalid _foreign_keys: maybe, expecting boolean value of '0 1 false true no yes off on'"
    );
    assert_eq!(
        go_err(&format!("file:{p}?mode=rx")),
        "no such access mode: rx"
    );
    assert_eq!(go_err(&format!("{p}?vfs=nope")), "no such vfs: nope");
    // A directory cannot be opened as a database.
    assert_eq!(
        go_err(dir.to_str().unwrap()),
        "unable to open database file: is a directory"
    );
    // A missing parent directory.
    let missing = dir.join("no-such-dir").join("x.db");
    assert_eq!(
        go_err(missing.to_str().unwrap()),
        "unable to open database file: no such file or directory"
    );
    // mode=ro does not create.
    let missing = dir.join("b.db");
    assert_eq!(
        go_err(&format!("file:{}?mode=ro", missing.to_str().unwrap())),
        "unable to open database file: no such file or directory"
    );
    assert!(!missing.exists());
    // In-memory databases are empty.
    for dsn in [
        ":memory:",
        "file::memory:",
        "file:x?mode=memory",
        "x?vfs=memdb",
    ] {
        let mut s = schema_rs::Schema::new();
        Sqlite::open(dsn).unwrap().analyze(&mut s).unwrap();
        assert!(s.tables.is_empty(), "{dsn}");
    }
    assert!(!std::path::Path::new("x").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

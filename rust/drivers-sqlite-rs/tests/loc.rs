//! `?_loc=auto`, which dburl appends to every sqlite3 DSN, opens the same database; any other
//! go-sqlite3 parameter is still Unsupported. Opening a missing file creates it (0 bytes), as
//! go-sqlite3's READWRITE|CREATE open does, and it analyzes as an empty schema.

use drivers_sqlite_rs::{Error, Sqlite};

#[test]
fn loc_auto_is_stripped_other_parameters_are_not() {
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
        format!("file:{p}?_loc=auto"),
        format!("file:{p}"),
    ] {
        assert!(
            matches!(Sqlite::open(&dsn), Err(Error::Unsupported(_))),
            "{dsn}"
        );
    }
    // A directory cannot be opened as a database.
    assert!(matches!(
        Sqlite::open(dir.to_str().unwrap()),
        Err(Error::Unsupported(_))
    ));
    // A missing parent directory is an open error (Unsupported: Go prints an errno).
    let missing = dir.join("no-such-dir").join("x.db");
    assert!(matches!(
        Sqlite::open(missing.to_str().unwrap()),
        Err(Error::Unsupported(_))
    ));
    // In-memory databases are empty.
    let mut s = schema_rs::Schema::new();
    Sqlite::open(":memory:").unwrap().analyze(&mut s).unwrap();
    assert!(s.tables.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

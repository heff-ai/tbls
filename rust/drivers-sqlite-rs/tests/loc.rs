//! `?_loc=auto`, which dburl appends to every sqlite3 DSN, opens the same database; any other
//! go-sqlite3 parameter is still Unsupported.

use drivers_sqlite_rs::{Error, Sqlite};

#[test]
fn loc_auto_is_stripped_other_parameters_are_not() {
    let dir = std::env::temp_dir().join(format!("tbls-loc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("a.sqlite3");
    let p = path.to_str().unwrap();
    let db = Sqlite::open(&format!("{p}?_loc=auto")).unwrap();
    db.connection()
        .execute_batch("CREATE TABLE t (id INTEGER);")
        .unwrap();
    assert!(path.exists());
    for dsn in [
        format!("{p}?_loc=UTC"),
        format!("{p}?_loc=auto&mode=ro"),
        format!("file:{p}?_loc=auto"),
    ] {
        assert!(
            matches!(Sqlite::open(&dsn), Err(Error::Unsupported(_))),
            "{dsn}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

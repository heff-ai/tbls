//! Wave 11 (P4) open paths that used to be handed to the Go original, checked against what
//! the Go build answered for the same setup (observed with the Go probe, see
//! `tests/fixtures/open/README.md`).
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use drivers_sqlite_rs::{Error, Sqlite};

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "drivers-sqlite-rs-w11o-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).expect("dir");
    d
}

fn plain(d: &std::path::Path) -> PathBuf {
    let p = d.join("plain.db");
    fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crates/sqlite-catalog/tests/fixtures/drivers/testdata_sqlite.db"
        ),
        &p,
    )
    .expect("copy");
    p
}

fn analyze(dsn: &str) -> Result<String, Error> {
    let db = Sqlite::open(dsn)?;
    let mut s = schema_rs::Schema::new();
    s.name = "x".into();
    db.analyze_with_shadow_tables(&mut s, &mut Vec::new())?;
    Ok(String::from_utf8_lossy(&s.to_json_output(false)).into_owned())
}

fn go_err(r: Result<String, Error>) -> String {
    match r {
        Err(Error::Go(m)) => m,
        other => panic!("expected a Go error, got {other:?}"),
    }
}

#[test]
fn nul_in_dsn_cuts_the_name() {
    let d = dir("nul");
    let p = plain(&d);
    let whole = analyze(p.to_str().expect("utf-8")).expect("plain");
    // C.CString(dsn): SQLite sees the name up to its first NUL.
    let cut = analyze(&format!("{}\0junk", p.display())).expect("cut");
    assert_eq!(whole, cut);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn modeof_sets_the_mode_of_a_new_file() {
    let d = dir("modeof");
    let reference = d.join("ref");
    fs::write(&reference, b"x").expect("ref");
    fs::set_permissions(&reference, fs::Permissions::from_mode(0o600)).expect("chmod");
    let dsn = format!("file:{}/new.db?modeof={}", d.display(), reference.display());
    analyze(&dsn).expect("empty database");
    let mode = fs::metadata(d.join("new.db"))
        .expect("created")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    // findCreateFileMode: the modeof file is stat'ed first.
    let dsn = format!("file:{}/new.db?modeof={}/missing", d.display(), d.display());
    assert_eq!(
        go_err(analyze(&dsn)),
        "disk I/O error: no such file or directory"
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn special_files() {
    let d = dir("special");
    // A FIFO: pread() fails with ESPIPE (the Go build: `disk I/O error: illegal seek`).
    let fifo = d.join("fifo");
    nix_mkfifo(&fifo);
    assert_eq!(
        go_err(analyze(fifo.to_str().expect("utf-8"))),
        "disk I/O error: illegal seek"
    );
    // A character device reports size 0: an empty database.
    assert!(analyze("/dev/null").is_ok());
    let _ = fs::remove_dir_all(&d);
}

fn nix_mkfifo(p: &std::path::Path) {
    let st = std::process::Command::new("mkfifo")
        .arg(p)
        .status()
        .expect("mkfifo");
    assert!(st.success());
}

#[test]
fn dotfile_lock_held_elsewhere() {
    let d = dir("dotfile");
    let p = plain(&d);
    fs::create_dir(d.join("plain.db.lock")).expect("lock dir");
    let dsn = format!("file:{}?vfs=unix-dotfile&_busy_timeout=30", p.display());
    assert_eq!(go_err(analyze(&dsn)), "database is locked");
    fs::remove_dir(d.join("plain.db.lock")).expect("unlock");
    // Unlocked, the first connection's lock blocks tbls' second one at the first nested query.
    assert_eq!(go_err(analyze(&dsn)), "database is locked");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn overlong_names() {
    let long = "a".repeat(1100);
    assert_eq!(
        go_err(analyze(&format!("file:/{long}?vfs=memdb"))),
        "unable to open database file: invalid argument"
    );
    let d = dir("long");
    let mut p = d.clone();
    for _ in 0..3 {
        p = p.join("d".repeat(200));
    }
    fs::create_dir_all(&p).expect("deep dir");
    let db = p.join("x.db");
    assert_eq!(
        go_err(analyze(db.to_str().expect("utf-8"))),
        "unable to open database file: invalid argument"
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn busy_wait_gives_up_after_the_timeout() {
    let t = std::time::Instant::now();
    assert_eq!(
        go_err(analyze(&format!(
            "file:{}?vfs=unix-dotfile&_busy_timeout=120",
            plain(&dir("busy")).display()
        ))),
        "database is locked"
    );
    assert!(t.elapsed() >= std::time::Duration::from_millis(120));
}

/// P4R: an escaped run (argv/DSN bytes that are not UTF-8) hands the driver Go's bytes as
/// `schema_rs::gostr` escapes; SQLite opens exactly those bytes (Go: `sq:///tmp/d/x\xff.db`
/// reads the file whose name holds byte 0xff, and creates it when missing).
#[test]
fn escaped_byte_path_opens_go_bytes() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let d = dir("bytes");
    let p = plain(&d);
    let mut raw = d.as_os_str().as_bytes().to_vec();
    raw.extend_from_slice(b"/x\xff.db");
    let target = PathBuf::from(OsStr::from_bytes(&raw));
    fs::copy(&p, &target).expect("copy to byte name");
    let escaped = schema_rs::gostr::from_go_bytes(&raw).into_owned();
    assert!(schema_rs::gostr::has_escapes(&escaped));
    let whole = analyze(p.to_str().expect("utf-8")).expect("plain");
    assert_eq!(analyze(&escaped).expect("byte path"), whole);
    // file: URIs too (percent-decoding happens inside sqlite3ParseUri).
    assert_eq!(
        analyze(&format!("file:{escaped}?mode=ro")).expect("uri"),
        whole
    );
    // A missing byte name is created (no file with the U+FFFD or escape spelling appears).
    let mut raw2 = d.as_os_str().as_bytes().to_vec();
    raw2.extend_from_slice(b"/new\xfe.db");
    let escaped2 = schema_rs::gostr::from_go_bytes(&raw2).into_owned();
    let _ = analyze(&escaped2);
    assert!(PathBuf::from(OsStr::from_bytes(&raw2)).exists());
    let names: Vec<_> = fs::read_dir(&d)
        .expect("read_dir")
        .filter_map(|e| e.ok().map(|e| e.file_name()))
        .collect();
    assert_eq!(names.len(), 3, "{names:?}");
    let _ = fs::remove_dir_all(&d);
}

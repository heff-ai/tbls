//! The SQLite library must behave like the one the Go original links: go-sqlite3 v1.14.53
//! bundles SQLite 3.54.1, built with the options below (`PRAGMA compile_options` of
//! the Go build with tags `sqlite_fts5 sqlite_json1`, minus `COMPILER=`). The crate's
//! `.cargo/config.toml` sets `LIBSQLITE3_FLAGS` so the bundled libsqlite3-sys build matches;
//! a build without it (another crate linking this one without the same variable) answers
//! `Unsupported` rather than risk different output (extra virtual-table modules such as
//! `dbstat`, a different `sqlite_version()`, ...).

use std::sync::OnceLock;

use rusqlite::Connection;
use schema_rs::{Error, Result};

/// `sqlite_version()` of the Go build (it is printed as `driver.database_version`).
pub const GO_SQLITE_VERSION: &str = "3.54.1";

/// `PRAGMA compile_options` of the Go build, in SQLite's order, without `COMPILER=...`.
pub const GO_COMPILE_OPTIONS: &[&str] = &[
    "ATOMIC_INTRINSICS=1",
    "DEFAULT_AUTOVACUUM",
    "DEFAULT_CACHE_SIZE=-2000",
    "DEFAULT_FILE_FORMAT=4",
    "DEFAULT_JOURNAL_SIZE_LIMIT=-1",
    "DEFAULT_MMAP_SIZE=0",
    "DEFAULT_PAGE_SIZE=4096",
    "DEFAULT_PCACHE_INITSZ=20",
    "DEFAULT_RECURSIVE_TRIGGERS",
    "DEFAULT_SECTOR_SIZE=4096",
    "DEFAULT_SYNCHRONOUS=2",
    "DEFAULT_WAL_AUTOCHECKPOINT=1000",
    "DEFAULT_WAL_SYNCHRONOUS=1",
    "DEFAULT_WORKER_THREADS=0",
    "DIRECT_OVERFLOW_READ",
    "ENABLE_FTS3",
    "ENABLE_FTS3_PARENTHESIS",
    "ENABLE_FTS5",
    "ENABLE_RTREE",
    "ENABLE_UPDATE_DELETE_LIMIT",
    "MALLOC_SOFT_LIMIT=1024",
    "MAX_ATTACHED=10",
    "MAX_COLUMN=2000",
    "MAX_COMPOUND_SELECT=500",
    "MAX_DEFAULT_PAGE_SIZE=8192",
    "MAX_EXPR_DEPTH=1000",
    "MAX_FUNCTION_ARG=1000",
    "MAX_LENGTH=1000000000",
    "MAX_LIKE_PATTERN_LENGTH=50000",
    "MAX_MMAP_SIZE=0x7fff0000",
    "MAX_PAGE_COUNT=0xfffffffe",
    "MAX_PAGE_SIZE=65536",
    "MAX_SCHEMA=10000000",
    "MAX_SQL_LENGTH=1000000000",
    "MAX_TRIGGER_DEPTH=1000",
    "MAX_VARIABLE_NUMBER=32766",
    "MAX_VDBE_OP=250000000",
    "MAX_WORKER_THREADS=8",
    "MUTEX_PTHREADS",
    "OMIT_DEPRECATED",
    "SYSTEM_MALLOC",
    "TEMP_STORE=1",
    "THREADSAFE=1",
];

static CHECK: OnceLock<std::result::Result<(), String>> = OnceLock::new();

/// The version and compile options of the linked SQLite, as the probe prints them.
pub fn linked_sqlite(conn: &Connection) -> rusqlite::Result<(String, Vec<String>)> {
    let version: String = conn.query_row("SELECT sqlite_version()", [], |r| r.get(0))?;
    let mut stmt = conn.prepare("PRAGMA compile_options")?;
    let options = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    Ok((version, options))
}

/// `Unsupported` unless the linked SQLite is the Go build's version with its options.
pub(crate) fn check_build(conn: &Connection) -> Result<()> {
    CHECK
        .get_or_init(|| {
            let (version, options) = linked_sqlite(conn).map_err(|e| e.to_string())?;
            if version != GO_SQLITE_VERSION {
                return Err(format!(
                    "linked SQLite is {version}, the Go build bundles {GO_SQLITE_VERSION}"
                ));
            }
            let options: Vec<&str> = options
                .iter()
                .map(String::as_str)
                .filter(|o| !o.starts_with("COMPILER="))
                .collect();
            if options != GO_COMPILE_OPTIONS {
                return Err(format!(
                    "linked SQLite compile options differ from the Go build's (set LIBSQLITE3_FLAGS as in drivers-sqlite-rs/.cargo/config.toml): {options:?}"
                ));
            }
            Ok(())
        })
        .clone()
        .map_err(Error::Unsupported)
}

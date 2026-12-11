//! `sqlite-catalog`: a read-only, pure-Rust reader of SQLite database files that answers the
//! catalog statements the tbls SQLite driver sends exactly as SQLite 3.54.1 (the SQLite of
//! tbls' Go build, mattn/go-sqlite3 v1.14.53) answers them.
//!
//! It is not an SQL engine. It reads `sqlite_schema`, rebuilds the in-memory schema the way
//! SQLite does when it loads a database (a port of the parser and build.c), and answers:
//!
//! | statement | method |
//! | --- | --- |
//! | `SELECT sqlite_version();` | [`Database::sqlite_version`] (always [`SQLITE_VERSION`]) |
//! | `SELECT name, type, sql FROM sqlite_master WHERE name != 'sqlite_sequence' AND (type = 'table' OR type = 'view');` | [`Database::master_tables`] |
//! | ``PRAGMA table_xinfo(`T`)`` / `table_info` | [`Database::table_xinfo`], [`Database::table_info`] |
//! | ``PRAGMA foreign_key_list(`T`)`` | [`Database::foreign_key_list`] |
//! | ``PRAGMA index_list(`T`)`` | [`Database::index_list`] |
//! | ``PRAGMA index_info(`I`)`` | [`Database::index_info`] |
//! | `SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND name = ?;` | [`Database::index_sql`] |
//! | `SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ? ORDER BY rowid;` | [`Database::triggers`] |
//! | `SELECT name FROM pragma_table_info(?) WHERE pk > 0 ORDER BY pk;` | [`Database::pk_columns`] |
//!
//! [`Database::query`] accepts exactly those statement texts, and any other text the way
//! go-sqlite3 runs the driver's spliced ``PRAGMA ...(`name`)`` (a name with a backtick or NUL
//! changes the SQL: syntax errors, several statements, other pragmas; see `gostmt.rs`). Every
//! answer is either the rows SQLite returns, the error message SQLite reports
//! ([`Error::Sqlite`]), or [`Error::Unsupported`] when this crate cannot be sure to answer like
//! SQLite. Callers fall back to real SQLite (for tbls: the Go original) on `Unsupported`.
//!
//! Text that is not valid UTF-8 (in a UTF-8 database, or after SQLite's own UTF-16 to UTF-8
//! translation) is answered as the bytes SQLite hands go-sqlite3, carried in Rust strings as
//! escape characters (U+10FF00 + byte, see [`text`]; ADR-018). The sixth and later result columns
//! of one name are named with a counter instead of SQLite's random number (ADR-017, see
//! [`Database::set_deterministic_suffixes`]).
//!
//! What is still `Unsupported`: view columns whose name carries SQLite's random suffix (only
//! with [`Database::set_deterministic_suffixes`] off), a BLOB in a UTF-16 database's schema
//! table, a corrupt cell
//! that makes SQLite read past the end of a page buffer, schema statements whose build errors
//! are not known to be SQLite's text (CREATE TEMP, a CHECK constraint or generated column that
//! does not resolve to plain columns and known functions, a trigger body that does not parse),
//! statements a spliced name turns into other than PRAGMA (EXPLAIN, SELECT ...).
//!
//! # Compatibility target
//!
//! The behavior reproduced is SQLite 3.54.1 built with the options of tbls' Go build (tags
//! `sqlite_fts5 sqlite_json1`): FTS3/FTS4/FTS5/R*Tree modules, the function list of that build
//! (math functions and `soundex()` are not compiled in; go-sqlite3 adds the `auth_*`
//! functions). `sqlite_version()` reports `3.54.1`, the version that build bundles, because the
//! answers are that version's.
//!
//! # Files
//!
//! Page sizes 512..65536, reserved bytes, UTF-8 and UTF-16le/be databases, auto-vacuum
//! (pointer-map pages are never part of the schema B-tree), overflow pages and multi-level
//! B-trees are read. A `-wal` file is recovered the way `walIndexRecover` does (salt and
//! checksum chain, frames up to the last commit frame); uncommitted frames are ignored. A hot
//! `-journal` (`hasHotJournal`) is played back in memory as `pager_playback` would before
//! reading (nothing is written). The schema is loaded the way `sqlite3InitOne` loads it:
//! `lockBtree`'s header checks (`file is not a database`, `database disk image is
//! malformed`), `unsupported file format`, the scan of `sqlite_schema` with SQLite's B-tree,
//! cell and record checks (`scan.rs`) and `sqlite3InitCallback`'s `malformed database schema
//! (...)` messages; when the schema cannot be loaded every statement fails with that message,
//! as with SQLite. The reader takes no file locks; it re-reads the header change counter and
//! the WAL and journal sizes after loading and answers `Unsupported` if a writer changed them
//! meanwhile (whether another process holds SQLite's locks is the caller's check; the tbls
//! driver makes it). [`Database::open_with`] reads the file as a connection opened with
//! [`OpenOptions`]: read-only (a hot journal is then `attempt to write a readonly
//! database`) or `immutable=1` (the database file alone, without `-wal` or `-journal`). Parsing and view resolution run on a thread with a large stack (nesting as deep
//! as SQLite accepts never depends on the caller's stack).

#![forbid(unsafe_code)]

mod ast;
mod file;
mod functions;
mod gostmt;
mod parser;
mod resolve;
mod scan;
mod schema;
pub mod text;
mod token;
mod vtab;

use std::collections::HashMap;
use std::fmt;
use std::path::Path;

pub use file::{MasterRow, Value, super_journal_name};

use file::Pager;
use schema::{Column, IDX_APPDEF, IDX_PK, IDX_UNIQUE, Schema, TabKind, Table, stricmp};

/// Stack size of the thread that parses schemas and resolves view columns: both recurse once
/// per nesting level of the SQL (SQLite allows expressions 1000 deep and parser stacks of
/// 2500 entries), far beyond what a caller's thread may have.
const DEEP_STACK: usize = 512 << 20;

/// Run `f` on a thread with a [`DEEP_STACK`] stack (the reader's recursion never depends on
/// the caller's stack size).
fn on_deep_stack<T: Send>(f: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .name("sqlite-catalog".into())
            .stack_size(DEEP_STACK)
            .spawn_scoped(s, f)
            // A thread the OS cannot create (out of memory or threads): SQLite's answer to a
            // failed allocation.
            .map_err(|_| Error::Sqlite("out of memory".into()))?
            .join()
            .unwrap_or_else(|_| Err(Error::Internal("the reader thread panicked".into())))
    })
}

/// The bytes of the database file at `path` as SQLite leaves them after rolling back a hot
/// rollback journal (`pager_playback`), computed in memory: the files are never written. A
/// file without a hot journal is returned as it is. For tests that compare the in-memory
/// rollback with the file SQLite itself rolled back (D10).
pub fn rolled_back_image(path: impl AsRef<Path>) -> Result<Vec<u8>> {
    Pager::open(path.as_ref(), OpenOptions::default())?.file_image()
}

/// `column = ?` with a bound text parameter: byte equality in a UTF-8 database; in a UTF-16
/// database SQLite translates the parameter (`READ_UTF8`) and compares the code units.
fn param_eq(stored: &Value, units: Option<&Vec<u16>>, param: &str) -> bool {
    match (stored, units) {
        (Value::Text(_), Some(u)) => *u == text::utf8_to_utf16(&text::to_go_bytes(param)),
        (Value::Text(s), None) => s == param,
        _ => false,
    }
}

/// The SQLite version whose behavior this crate reproduces (and `sqlite_version()` reports).
pub const SQLITE_VERSION: &str = "3.54.1";

/// Why a statement has no rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The error SQLite reports for the statement (`sqlite3_errmsg`), e.g. `no such column: x`.
    Sqlite(String),
    /// An operating-system error SQLite reports with the errno of the failed call
    /// (`sqlite3_system_errno`): go-sqlite3 prints `prefix: <errno text>`. `code` is the raw OS
    /// error code (the caller formats it as Go's `syscall.Errno`); `detail` is the Rust text,
    /// used when there is no code.
    Os {
        prefix: String,
        code: Option<i32>,
        detail: String,
    },
    /// A broken internal invariant of this crate (never an answer SQLite gives).
    Internal(String),
    /// A statement this crate cannot run: a table or index name spliced into the driver's
    /// PRAGMA that turns it into another kind of statement (go-sqlite3 runs it; this crate has
    /// no SQL engine). Reported to the user for approval (feature-parity ledger, P4).
    Unsupported(String),
}

impl Error {
    /// `prefix: <errno text>` for an I/O error (SQLite's `disk I/O error`, `unable to open
    /// database file`, ...).
    pub fn os(prefix: &str, e: &std::io::Error) -> Error {
        Error::Os {
            prefix: prefix.to_string(),
            code: e.raw_os_error(),
            detail: e.to_string(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Sqlite(m) => f.write_str(m),
            Error::Os { prefix, detail, .. } => write!(f, "{prefix}: {detail}"),
            Error::Internal(m) => write!(f, "internal error: {m}"),
            Error::Unsupported(m) => write!(f, "unsupported: {m}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// How the SQLite connection that reads the file was opened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenOptions {
    /// The connection is read-only (`mode=ro`, or a file the process may not write): a hot
    /// rollback journal makes every statement fail with `attempt to write a readonly
    /// database` (`SQLITE_READONLY_ROLLBACK`) instead of being rolled back.
    pub read_only: bool,
    /// The `immutable=1` URI parameter: SQLite reads the database file like a temporary file,
    /// ignoring its `-wal` and `-journal` files (and takes no locks).
    pub immutable: bool,
}

/// The answer to one statement: column names (as SQLite names them) and rows.
#[derive(Debug, Clone, PartialEq)]
pub struct Rows {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
}

impl Rows {
    fn new(columns: &[&str], rows: Vec<Vec<Value>>) -> Rows {
        Rows {
            columns: columns.iter().map(|c| (*c).to_string()).collect(),
            rows,
        }
    }
}

/// The statements of the tbls SQLite driver, verbatim.
pub mod sql {
    pub const VERSION: &str = "SELECT sqlite_version();";
    pub const MASTER_TABLES: &str = "\nSELECT name, type, sql\nFROM sqlite_master\nWHERE name != 'sqlite_sequence' AND (type = 'table' OR type = 'view');";
    pub const INDEX_SQL: &str =
        "SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND name = ?;\n";
    pub const TRIGGERS: &str = "\nSELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ? ORDER BY rowid;\n";
    pub const PK_COLUMNS: &str = "SELECT name FROM pragma_table_info(?) WHERE pk > 0 ORDER BY pk;";
}

/// A snapshot of a database's schema, loaded once; it answers statements like one SQLite
/// connection (view columns computed by one statement are remembered for the next).
#[derive(Debug)]
pub struct Database {
    master: Vec<MasterRow>,
    schema: Schema,
    /// xConnect result of every virtual table (lower-case name).
    vtabs: HashMap<String, Result<Vec<Column>>>,
    views: std::sync::Mutex<resolve::ViewCache>,
}

struct PagerRows<'a>(std::cell::RefCell<&'a mut Pager>);

impl vtab::RowReader for PagerRows<'_> {
    fn rows(&self, table: &Table) -> Result<Vec<(i64, Vec<Value>)>> {
        let mut pager = self.0.borrow_mut();
        let pager: &mut Pager = &mut pager;
        let mut out = Vec::new();
        if table.without_rowid {
            // Records hold the PRIMARY KEY columns, then the other non-VIRTUAL columns.
            let Some(pk) = table.pk_index() else {
                return Err(Error::Unsupported(
                    "WITHOUT ROWID table without PRIMARY KEY".into(),
                ));
            };
            let mut order: Vec<usize> = Vec::new();
            for &c in &pk.cols {
                let c = usize::try_from(c).map_err(|_| Error::Unsupported("PK column".into()))?;
                order.push(c);
            }
            for (i, c) in table.cols.iter().enumerate() {
                if !order.contains(&i) && c.generated != 2 {
                    order.push(i);
                }
            }
            for rec in pager.index_rows(table.tnum)? {
                let vals = pager.record(&rec)?;
                let mut row = vec![Value::Null; table.cols.len()];
                for (v, &c) in vals.into_iter().zip(order.iter()) {
                    if let Some(slot) = row.get_mut(c) {
                        *slot = v;
                    }
                }
                out.push((0, row));
            }
        } else {
            for (rowid, rec) in pager.table_rows(table.tnum)? {
                let mut vals = pager.record(&rec)?.into_iter();
                let mut row = Vec::with_capacity(table.cols.len());
                for (i, c) in table.cols.iter().enumerate() {
                    if c.generated == 2 {
                        row.push(Value::Null);
                        continue;
                    }
                    let v = vals.next().unwrap_or(Value::Null);
                    if i32::try_from(i).ok() == Some(table.ipkey) {
                        row.push(Value::Integer(rowid));
                    } else {
                        row.push(v);
                    }
                }
                out.push((rowid, row));
            }
        }
        Ok(out)
    }
}

impl Database {
    /// Open the database at `path` read-only (with its `-wal`) and load its schema.
    pub fn open(path: impl AsRef<Path>) -> Result<Database> {
        Database::open_with(path, OpenOptions::default())
    }

    /// [`Database::open`] for a connection opened with `opts` (see [`OpenOptions`]).
    pub fn open_with(path: impl AsRef<Path>, opts: OpenOptions) -> Result<Database> {
        let path = path.as_ref();
        for _ in 0..3 {
            let (db, fingerprint, empty) = on_deep_stack(|| {
                let mut pager = Pager::open(path, opts)?;
                let db = Database::load(&mut pager)?;
                Ok((db, pager.fingerprint.clone(), pager.n_pages == 0))
            })?;
            if Pager::current_fingerprint(path, opts) == fingerprint || empty {
                return Ok(db);
            }
        }
        Err(Error::Unsupported(
            "the database changed while it was read".into(),
        ))
    }

    /// Load from in-memory images of the database file and its `-wal` file.
    pub fn from_bytes(db: &[u8], wal: Option<&[u8]>) -> Result<Database> {
        Database::from_images(db, wal, None)
    }

    /// Load from in-memory images of the database file, its `-wal` and its `-journal` file
    /// (a hot journal is played back in memory, as SQLite would before reading).
    pub fn from_images(db: &[u8], wal: Option<&[u8]>, journal: Option<&[u8]>) -> Result<Database> {
        on_deep_stack(|| {
            let mut pager = Pager::from_images(
                db.to_vec(),
                wal.map(<[u8]>::to_vec),
                journal.map(<[u8]>::to_vec),
            )?;
            Database::load(&mut pager)
        })
    }

    fn load(pager: &mut Pager) -> Result<Database> {
        // sqlite3InitOne: the scan of sqlite_schema feeds sqlite3InitCallback row by row; a
        // malformed-schema message of an earlier row wins over a later read error.
        let scanned = scan::schema_scan(pager);
        let schema = schema::load(&scanned.rows, pager.n_pages)?;
        if let Some(e) = scanned.error {
            return Err(e);
        }
        let master = scanned.rows;
        let mut vtabs = HashMap::new();
        {
            let reader = PagerRows(std::cell::RefCell::new(pager));
            for t in &schema.tables {
                if let TabKind::Virtual { module, args } = &t.kind {
                    vtabs.insert(
                        t.name.to_ascii_lowercase(),
                        vtab::connect(&schema, t, module, args, &reader),
                    );
                }
            }
        }
        Ok(Database {
            master,
            schema,
            vtabs,
            views: std::sync::Mutex::new(resolve::ViewCache::new(true)),
        })
    }

    /// Name the sixth and later result columns of one name in a view deterministically (the
    /// default, ADR-017, approved by the user on 2026-12-11).
    ///
    /// SQLite (`sqlite3ColumnsFromExprList`) names them `name:N` with `N` drawn from
    /// `sqlite3_randomness`, a generator seeded once per process from the operating system
    /// (`/dev/urandom`): the names change from one run to the next, so no fixed answer can
    /// match them. With this switch on, the draw is the counter, advanced past every name
    /// already given to a column of the result and every name a later column of the result
    /// starts from, so the names continue `name:5`, `name:6`, ... and never collide or
    /// rename a later column: one of the answers SQLite can give, the same on every run.
    /// Off, the draw is modelled by a number SQLite can never print, and a view whose
    /// columns carry one answers `Unsupported` (the exact model of SQLite the differential
    /// tests against SQLite use, where an error or an outer query hides the suffix).
    pub fn set_deterministic_suffixes(&self, on: bool) {
        if let Ok(mut v) = self.views.lock()
            && v.deterministic_suffixes != on
        {
            // Views computed under the other rule are computed again.
            *v = resolve::ViewCache::new(on);
        }
    }

    /// The rows of `sqlite_schema` in rowid order.
    pub fn schema_rows(&self) -> &[MasterRow] {
        &self.master
    }

    /// `SELECT sqlite_version();`
    pub fn sqlite_version(&self) -> Rows {
        Rows::new(
            &["sqlite_version()"],
            vec![vec![Value::Text(SQLITE_VERSION.into())]],
        )
    }

    /// `SELECT name, type, sql FROM sqlite_master WHERE name != 'sqlite_sequence' AND (type =
    /// 'table' OR type = 'view');`
    pub fn master_tables(&self) -> Rows {
        let rows = self
            .master
            .iter()
            .filter(|m| {
                !matches!(&m.name, Value::Null) && m.name != Value::Text("sqlite_sequence".into())
            })
            .filter(|m| matches!(&m.typ, Value::Text(t) if t == "table" || t == "view"))
            .map(|m| vec![m.name.clone(), m.typ.clone(), m.sql.clone()])
            .collect();
        Rows::new(&["name", "type", "sql"], rows)
    }

    /// `SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND name = ?;`
    pub fn index_sql(&self, tbl_name: &str, name: &str) -> Rows {
        let rows = self
            .master
            .iter()
            .filter(|m| {
                m.typ == Value::Text("index".into())
                    && param_eq(&m.tbl_name, m.utf16.as_ref().map(|u| &u.1), tbl_name)
                    && param_eq(&m.name, m.utf16.as_ref().map(|u| &u.0), name)
            })
            .map(|m| vec![m.sql.clone()])
            .collect();
        Rows::new(&["sql"], rows)
    }

    /// `SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ? ORDER BY
    /// rowid;`
    pub fn triggers(&self, tbl_name: &str) -> Rows {
        let rows = self
            .master
            .iter()
            .filter(|m| {
                m.typ == Value::Text("trigger".into())
                    && param_eq(&m.tbl_name, m.utf16.as_ref().map(|u| &u.1), tbl_name)
            })
            .map(|m| vec![m.name.clone(), m.sql.clone()])
            .collect();
        Rows::new(&["name", "sql"], rows)
    }

    /// `sqlite3LocateTable(LOCATE_NOERR)` for the pragmas: a schema table, the schema table
    /// itself, or None.
    fn locate(&self, name: &str) -> Lookup {
        if let Some(t) = self.schema.find_table(name) {
            return Lookup::Table(t.clone());
        }
        let l = name.to_ascii_lowercase();
        if matches!(
            l.as_str(),
            "sqlite_master" | "sqlite_schema" | "sqlite_temp_master" | "sqlite_temp_schema"
        ) {
            return Lookup::Table(std::sync::Arc::new(schema::schema_table()));
        }
        match vtab::eponymous(name) {
            Some(Ok(cols)) => Lookup::Eponymous(cols),
            Some(Err(e)) => Lookup::Error(e),
            None => Lookup::None,
        }
    }

    /// The columns of a table, view or virtual table as `PRAGMA table_xinfo` lists them:
    /// (column, hidden code, pk position).
    fn xinfo_cols(&self, t: &Table) -> Result<Vec<(Column, i64, i64)>> {
        match &t.kind {
            TabKind::Ordinary => {
                let pk = t.pk_index();
                let mut out = Vec::new();
                for (i, c) in t.cols.iter().enumerate() {
                    let hidden = if c.generated != 0 {
                        i64::from(c.generated)
                    } else {
                        i64::from(c.hidden)
                    };
                    let k = if !c.primkey {
                        0
                    } else if let Some(pk) = pk {
                        let pos = pk
                            .cols
                            .iter()
                            .position(|&x| usize::try_from(x).ok() == Some(i));
                        match pos {
                            Some(p) => i64::try_from(p + 1).unwrap_or(0),
                            None => {
                                return Err(Error::Unsupported(
                                    "PRIMARY KEY column outside the key".into(),
                                ));
                            }
                        }
                    } else {
                        1
                    };
                    let mut c = c.clone();
                    if hidden >= 2 {
                        c.dflt = None;
                    }
                    out.push((c, hidden, k));
                }
                Ok(out)
            }
            TabKind::Virtual { .. } => {
                let cols = self
                    .vtabs
                    .get(&t.name.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_else(|| {
                        Err(Error::Unsupported("virtual table not connected".into()))
                    })?;
                Ok(cols
                    .into_iter()
                    .map(|c| {
                        let h = i64::from(c.hidden);
                        (c, h, 0)
                    })
                    .collect())
            }
            TabKind::View { .. } | TabKind::Ephemeral => {
                if let Some((_, why)) = self
                    .schema
                    .opaque_views
                    .iter()
                    .find(|(n, _)| stricmp(n, &t.name))
                {
                    return Err(Error::Unsupported(format!("view {}: {why}", t.name)));
                }
                let mut cache = self
                    .views
                    .lock()
                    .map_err(|_| Error::Unsupported("view cache lock poisoned".into()))?;
                let cache = &mut *cache;
                let cols =
                    on_deep_stack(|| resolve::view_columns(&self.schema, &self.vtabs, cache, t))?;
                Ok(cols
                    .into_iter()
                    .map(|(name, decl)| {
                        let c = Column {
                            name,
                            typ: decl,
                            ..Default::default()
                        };
                        (c, 0, 0)
                    })
                    .collect())
            }
        }
    }

    fn table_info_rows(&self, name: &str, x: bool) -> Result<Rows> {
        let mut cols = vec!["cid", "name", "type", "notnull", "dflt_value", "pk"];
        if x {
            cols.push("hidden");
        }
        let t = match self.locate(name) {
            Lookup::Table(t) => t,
            Lookup::Eponymous(cols) => {
                let mut t = Table::new(name.to_string(), TabKind::Ordinary);
                t.cols = cols;
                std::sync::Arc::new(t)
            }
            Lookup::Error(e) => return Err(e),
            Lookup::None => return Ok(Rows::new(&cols, Vec::new())),
        };
        let mut rows = Vec::new();
        let mut n_hidden = 0i64;
        for (i, (c, hidden, pk)) in self.xinfo_cols(&t)?.into_iter().enumerate() {
            if hidden != 0 && !x {
                n_hidden += 1;
                continue;
            }
            let mut r = vec![
                Value::Integer(i64::try_from(i).unwrap_or(0) - n_hidden),
                Value::Text(c.name.clone()),
                Value::Text(c.decltype().unwrap_or_default()),
                Value::Integer(i64::from(c.notnull != 0)),
                c.dflt.clone().map(Value::Text).unwrap_or(Value::Null),
                Value::Integer(pk),
            ];
            if x {
                r.push(Value::Integer(hidden));
            }
            rows.push(r);
        }
        Ok(Rows::new(&cols, rows))
    }

    /// ``PRAGMA table_xinfo(`T`)``.
    pub fn table_xinfo(&self, table: &str) -> Result<Rows> {
        self.table_info_rows(table, true)
    }

    /// ``PRAGMA table_info(`T`)``.
    pub fn table_info(&self, table: &str) -> Result<Rows> {
        self.table_info_rows(table, false)
    }

    /// `SELECT name FROM pragma_table_info(?) WHERE pk > 0 ORDER BY pk;`
    pub fn pk_columns(&self, table: &str) -> Result<Rows> {
        // pragmaVtabFilter splices the argument into "PRAGMA table_info=%Q" as a C string.
        let table = table.split('\0').next().unwrap_or_default();
        match self.locate(table) {
            // Columns of eponymous virtual tables are never part of a PRIMARY KEY.
            Lookup::Eponymous(_) => return Ok(Rows::new(&["name"], Vec::new())),
            Lookup::Error(e) => return Err(e),
            _ => {}
        }
        let info = self.table_info(table)?;
        let mut keyed: Vec<(i64, Value)> = Vec::new();
        for r in info.rows {
            if let (Some(Value::Integer(pk)), Some(name)) = (r.get(5), r.get(1))
                && *pk > 0
            {
                keyed.push((*pk, name.clone()));
            }
        }
        let mut pks: Vec<i64> = keyed.iter().map(|(k, _)| *k).collect();
        pks.sort_unstable();
        if pks.windows(2).any(|w| w.first() == w.get(1)) {
            return Err(Error::Unsupported(
                "PRIMARY KEY positions tie (sorter order)".into(),
            ));
        }
        keyed.sort_by_key(|(k, _)| *k);
        Ok(Rows::new(
            &["name"],
            keyed.into_iter().map(|(_, n)| vec![n]).collect(),
        ))
    }

    /// ``PRAGMA foreign_key_list(`T`)``.
    pub fn foreign_key_list(&self, table: &str) -> Result<Rows> {
        let cols = [
            "id",
            "seq",
            "table",
            "from",
            "to",
            "on_update",
            "on_delete",
            "match",
        ];
        let mut rows = Vec::new();
        if let Some(t) = self.schema.find_table(table)
            && matches!(t.kind, TabKind::Ordinary)
        {
            for (id, fk) in t.fks.iter().enumerate() {
                for (seq, (from, to)) in fk.cols.iter().enumerate() {
                    let from = t
                        .cols
                        .get(*from)
                        .map(|c| c.name.clone())
                        .unwrap_or_default();
                    rows.push(vec![
                        Value::Integer(i64::try_from(id).unwrap_or(0)),
                        Value::Integer(i64::try_from(seq).unwrap_or(0)),
                        Value::Text(fk.to.clone()),
                        Value::Text(from),
                        to.clone().map(Value::Text).unwrap_or(Value::Null),
                        Value::Text(action(fk.on_update).into()),
                        Value::Text(action(fk.on_delete).into()),
                        Value::Text("NONE".into()),
                    ]);
                }
            }
        }
        Ok(Rows::new(&cols, rows))
    }

    /// ``PRAGMA index_list(`T`)``.
    pub fn index_list(&self, table: &str) -> Result<Rows> {
        let cols = ["seq", "name", "unique", "origin", "partial"];
        let mut rows = Vec::new();
        if let Some(t) = self.schema.find_table(table) {
            for (k, ix) in t.indexes.iter().enumerate() {
                let origin = match ix.idx_type {
                    IDX_APPDEF => "c",
                    IDX_UNIQUE => "u",
                    _ => "pk",
                };
                rows.push(vec![
                    Value::Integer(i64::try_from(k).unwrap_or(0)),
                    Value::Text(ix.name.clone()),
                    Value::Integer(i64::from(ix.on_error != parser::oe::NONE)),
                    Value::Text(origin.into()),
                    Value::Integer(i64::from(ix.partial)),
                ]);
            }
        }
        Ok(Rows::new(&cols, rows))
    }

    /// ``PRAGMA index_info(`I`)``.
    pub fn index_info(&self, index: &str) -> Result<Rows> {
        let cols = ["seqno", "cid", "name"];
        let found = match self.schema.find_index(index) {
            Some((t, ix)) => Some((t.clone(), ix.clone())),
            None => match self.locate(index) {
                Lookup::Table(t) if t.without_rowid => {
                    t.pk_index().cloned().map(|ix| (t.clone(), ix))
                }
                _ => None,
            },
        };
        let mut rows = Vec::new();
        if let Some((t, ix)) = found {
            for (k, &c) in ix.cols.iter().enumerate() {
                let name = usize::try_from(c)
                    .ok()
                    .and_then(|c| t.cols.get(c))
                    .map(|c| Value::Text(c.name.clone()))
                    .unwrap_or(Value::Null);
                rows.push(vec![
                    Value::Integer(i64::try_from(k).unwrap_or(0)),
                    Value::Integer(i64::from(c)),
                    name,
                ]);
            }
            let _ = IDX_PK;
        }
        Ok(Rows::new(&cols, rows))
    }

    /// `sqlite3Pragma` for the pragmas the driver sends (any other known pragma is
    /// `Unsupported`; an unknown one is a no-op).
    fn pragma(&self, schema: Option<&str>, name: &str, arg: Option<&str>) -> Result<Rows> {
        if let Some(db) = schema {
            // sqlite3TwoPartName / sqlite3FindDb.
            let d = token::dequote(db);
            if d.eq_ignore_ascii_case("temp") {
                return Err(Error::Unsupported("PRAGMA on the temp schema".into()));
            }
            if !d.eq_ignore_ascii_case("main") {
                return Err(Error::Sqlite(format!("unknown database {db}")));
            }
        }
        let lower = name.to_ascii_lowercase();
        let cols: &[&str] = match lower.as_str() {
            "table_xinfo" => &[
                "cid",
                "name",
                "type",
                "notnull",
                "dflt_value",
                "pk",
                "hidden",
            ],
            "table_info" => &["cid", "name", "type", "notnull", "dflt_value", "pk"],
            "foreign_key_list" => &[
                "id",
                "seq",
                "table",
                "from",
                "to",
                "on_update",
                "on_delete",
                "match",
            ],
            "index_list" => &["seq", "name", "unique", "origin", "partial"],
            "index_info" => &["seqno", "cid", "name"],
            _ if vtab::is_pragma(&lower) => {
                return Err(Error::Unsupported(format!("PRAGMA {name} is not ported")));
            }
            // pragmaLocate found nothing: the statement does nothing.
            _ => return Ok(Rows::new(&[], Vec::new())),
        };
        let Some(arg) = arg else {
            // The result columns are declared, but without an argument there is no row.
            return Ok(Rows::new(cols, Vec::new()));
        };
        match lower.as_str() {
            "table_xinfo" => self.table_xinfo(arg),
            "table_info" => self.table_info(arg),
            "foreign_key_list" => self.foreign_key_list(arg),
            "index_list" => self.index_list(arg),
            _ => self.index_info(arg),
        }
    }

    /// Answer one of the driver's statements (see the crate documentation). Any other
    /// statement is `Unsupported`.
    pub fn query(&self, sql: &str, params: &[&str]) -> Result<Rows> {
        let p = |i: usize| params.get(i).copied();
        let n = params.len();
        if sql == sql::VERSION && n == 0 {
            return Ok(self.sqlite_version());
        }
        if sql == sql::MASTER_TABLES && n == 0 {
            return Ok(self.master_tables());
        }
        if sql == sql::INDEX_SQL && n == 2 {
            return Ok(self.index_sql(p(0).unwrap_or(""), p(1).unwrap_or("")));
        }
        if sql == sql::TRIGGERS && n == 1 {
            return Ok(self.triggers(p(0).unwrap_or("")));
        }
        if sql == sql::PK_COLUMNS && n == 1 {
            return self.pk_columns(p(0).unwrap_or(""));
        }
        if n > 0 {
            return Err(Error::Unsupported(format!("statement not ported: {sql}")));
        }
        // Any other text: the driver's spliced ``PRAGMA ...(`name`)``, run as go-sqlite3 runs
        // it (a name with a backtick or NUL can make it several statements, or none).
        let mut answer = Rows::new(&[], Vec::new());
        for stmt in gostmt::statements(sql)? {
            answer = match stmt {
                gostmt::Stmt::Empty => Rows::new(&[], Vec::new()),
                gostmt::Stmt::Pragma { schema, name, arg } => {
                    self.pragma(schema.as_deref(), &name, arg.as_deref())?
                }
            };
        }
        Ok(answer)
    }
}

enum Lookup {
    Table(std::sync::Arc<Table>),
    /// An eponymous virtual table (its declared columns).
    Eponymous(Vec<Column>),
    /// An eponymous virtual table whose xConnect fails.
    Error(Error),
    None,
}

/// `actionName`.
fn action(a: u8) -> &'static str {
    match a {
        parser::oe::SET_NULL => "SET NULL",
        parser::oe::SET_DFLT => "SET DEFAULT",
        parser::oe::CASCADE => "CASCADE",
        parser::oe::RESTRICT => "RESTRICT",
        _ => "NO ACTION",
    }
}

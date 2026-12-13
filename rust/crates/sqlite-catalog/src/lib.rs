//! `sqlite-catalog`: a read-only, pure-Rust reader of SQLite database files that answers the
//! catalog statements the tbls SQLite driver sends exactly as SQLite 3.54.1 (the SQLite of
//! tbls' Go build, mattn/go-sqlite3 v1.14.53) answers them.
//!
//! The reader never writes. [`write`] computes the pages SQLite writes for the open-time
//! pragmas the user asks for (`auto_vacuum`, `journal_mode` into or out of WAL, a new
//! database's page 1, the full auto-vacuum at commit); the driver writes them (ADR-029
//! point 3). `pragma_integrity_check` includes the fts3/fts4/fts5 `xIntegrity` checks
//! (`ftsck`).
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
//! ([`Error::Sqlite`]), an OS error with its errno ([`Error::Os`]: go-sqlite3 appends the
//! errno text), or [`Error::Internal`] for a broken invariant of this crate (or a statement
//! the driver never sends). There is no SQLite to fall back to, and nothing is declined.
//!
//! Text that is not valid UTF-8 (in a UTF-8 database, or after SQLite's own UTF-16 to UTF-8
//! translation) is answered as the bytes SQLite hands go-sqlite3, carried in Rust strings as
//! escape characters (U+10FF00 + byte, see [`text`]; ADR-018). The sixth and later result columns
//! of one name are named with a counter instead of SQLite's random number (ADR-017, see
//! [`Database::set_deterministic_suffixes`]).
//!
//! Where SQLite's query planner alone would decide the order of fts5 `%_config` rows that
//! disagree, the evaluator's plain scan order is the answer (ADR-031 point 3, approved). The
//! sixth and later same-named view columns get SQLite's random suffix only with
//! [`Database::set_deterministic_suffixes`] off (the model the tests against C SQLite use; it
//! answers `Error::Internal` there); the driver never switches it off. The driver escapes the
//! names it puts in its PRAGMAs (ADR-029 point 1), so a statement other than one PRAGMA is an
//! internal error here. `PRAGMA integrity_check` / `quick_check` (through `pragma_*`
//! table-valued functions) run SQLite's checks (`integrity.rs`), subtypes cross subqueries
//! the way the query flattener lets them (`eval/flatten.rs`), and Windows `localtime` follows
//! the C runtime (`eval/localtime.rs`, `gosys::wintz`).
//! SQLite's limits are reproduced (expression height 1000 across subqueries and inlined
//! views, VIEW/subquery nesting 1000, the parser's `Recursion limit`), and the schema load's
//! build errors are SQLite's (CREATE TABLE AS, TEMP rows, triggers, CHECK and generated column
//! resolution, non-constant DEFAULT, NULLS FIRST/LAST, REAL and BLOB schema values).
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
//! the WAL and journal sizes after loading and reads again if a writer changed them meanwhile
//! (three times, then `database is locked`); whether another process holds SQLite's locks is
//! the caller's check (the tbls driver makes it, [`OpenOptions::journal_not_hot`]). [`Database::open_with`] reads the file as a connection opened with
//! [`OpenOptions`]: read-only (a hot journal is then `attempt to write a readonly
//! database`) or `immutable=1` (the database file alone, without `-wal` or `-journal`). Parsing and view resolution run on a thread with a large stack (nesting as deep
//! as SQLite accepts never depends on the caller's stack).

#![forbid(unsafe_code)]

mod ast;
mod eval;
mod file;
mod ftsck;
mod functions;
mod gostmt;
mod integrity;
mod parser;
mod resolve;
mod scan;
mod schema;
mod sqlhash;
pub mod text;
mod token;
mod vtab;
pub mod write;

use std::collections::HashMap;
use std::fmt;
use std::path::Path;

pub use file::{MasterRow, Value, WalFrames, super_journal_name, wal_frames};

use file::Pager;
use schema::{Column, IDX_APPDEF, IDX_PK, IDX_UNIQUE, Schema, TabKind, Table};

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

/// The bytes SQLite's `pager_playback` leaves in a database file whose content is `db` when
/// `journal` (its `-journal`) is hot, computed in memory (the caller writes them: a
/// connection that must write first rolls the hot journal back, ADR-029 point 3).
pub fn rolled_back_image_of(db: Vec<u8>, journal: Vec<u8>) -> Result<Vec<u8>> {
    Pager::from_images(db, None, Some(journal))?.file_image()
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

/// The bytes of a path (as the OS holds them).
fn path_bytes(p: &Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        p.as_os_str().as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        p.to_string_lossy().into_owned().into_bytes()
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
    /// A broken internal invariant of this crate (never an answer SQLite gives), or a
    /// statement the tbls driver never sends (a PRAGMA a crafted name would turn into another
    /// statement: the driver escapes names, ADR-029 point 1). There is no other kind of
    /// answer: nothing is left for a fallback.
    Internal(String),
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
    /// Another process holds the RESERVED lock (`hasHotJournal`): the `-journal` belongs to a
    /// live writer and is not played back; the database file is read as it is.
    pub journal_not_hot: bool,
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
    /// The first 100 bytes of page 1 as the reader sees it (zeros for an empty database).
    header: Vec<u8>,
    n_pages: u32,
    /// `PRAGMA database_list`'s file of main (the full path; empty in memory).
    file: String,
    /// The `pragma_*` modules this connection registered so far (first use first).
    modules: Vec<String>,
}

/// What module constructors read while the schema loads: rows of ordinary tables, and the
/// columns of views and of the virtual tables connected so far (or connected on demand).
struct PagerRows<'a> {
    pager: std::cell::RefCell<&'a mut Pager>,
    schema: &'a Schema,
    vtabs: std::cell::RefCell<HashMap<String, Result<Vec<Column>>>>,
    /// Virtual tables being connected (a module reading its own content table).
    busy: std::cell::RefCell<Vec<String>>,
    /// The `pragma_*` modules registered so far (`sqlite3PragmaVtabRegister`).
    pragma_modules: std::cell::RefCell<Vec<String>>,
    /// Tables whose VIRTUAL generated columns are being computed (their stored values are
    /// read raw meanwhile).
    computing: std::cell::RefCell<Vec<String>>,
}

impl PagerRows<'_> {
    /// `sqlite3VtabCallConnect` of `t` (once per table).
    fn connect(&self, t: &Table) -> Result<Vec<Column>> {
        let key = t.name.to_ascii_lowercase();
        if let Some(r) = self.vtabs.borrow().get(&key) {
            return r.clone();
        }
        let TabKind::Virtual { module, args } = &t.kind else {
            return Err(Error::Internal(format!(
                "{} is not a virtual table",
                t.name
            )));
        };
        if self.busy.borrow().contains(&key) {
            // A constructor reading its own table: SQLite reports the table as not usable
            // yet (`vtable constructor failed`).
            return Err(Error::Sqlite(format!(
                "vtable constructor failed: {}",
                t.name
            )));
        }
        // SQLite keeps no record of a failed constructor: a failure caused by a table that is
        // being connected (a module reading another module's rows) is tried again later.
        let nested = !self.busy.borrow().is_empty();
        self.busy.borrow_mut().push(key.clone());
        let r = vtab::connect(self.schema, t, module, args, self);
        self.busy.borrow_mut().retain(|k| k != &key);
        if r.is_ok() || !nested {
            self.vtabs.borrow_mut().insert(key, r.clone());
        }
        r
    }
}

impl eval::Source for PagerRows<'_> {
    fn schema(&self) -> &Schema {
        self.schema
    }

    fn table_rows(&self, t: &Table) -> Result<Vec<(i64, Vec<Value>)>> {
        let key = t.name.to_ascii_lowercase();
        if t.cols.iter().any(|c| c.generated == 2) && !self.computing.borrow().contains(&key) {
            self.computing.borrow_mut().push(key.clone());
            let r = self.computed_rows(t);
            self.computing.borrow_mut().retain(|k| k != &key);
            return r;
        }
        vtab::RowReader::rows(self, t)
    }

    fn query_sql(&self, sql: &str) -> Result<Vec<Vec<Value>>> {
        let select = parser::Parser::new(sql)
            .and_then(|mut p| p.select())
            .map_err(Error::Sqlite)?;
        let t = Table::new(
            "\u{0}module statement".into(),
            TabKind::View {
                select: Box::new(select),
                cols: None,
            },
        );
        match self.query_table(&t, &[])? {
            Some(q) => Ok(q.rows),
            None => Err(Error::Sqlite(format!("cannot run: {sql}"))),
        }
    }

    /// `pragmaVtabFilter`: `PRAGMA [schema.]name[=arg]` run on this connection.
    fn pragma_rows(
        &self,
        schema: Option<&str>,
        name: &str,
        arg: Option<&str>,
    ) -> Result<Vec<Vec<Value>>> {
        {
            let m = format!("pragma_{}", name.to_ascii_lowercase());
            let mut reg = self.pragma_modules.borrow_mut();
            if !reg.contains(&m) {
                reg.push(m);
            }
        }
        let main = schema.is_none_or(|s| s.eq_ignore_ascii_case("main"));
        if name.eq_ignore_ascii_case("foreign_key_check") && main {
            return self.foreign_key_check(arg);
        }
        let lname = name.to_ascii_lowercase();
        if (lname == "integrity_check" || lname == "quick_check") && main {
            return self.integrity_check(lname == "quick_check", arg);
        }
        // Every virtual table's columns (as sqlite3_prepare connects them on demand).
        for t in &self.schema.tables {
            if matches!(t.kind, TabKind::Virtual { .. }) {
                let _ = self.connect(t);
            }
        }
        let (header, n_pages, file) = {
            let mut p = self.pager.borrow_mut();
            let n_pages = p.n_pages;
            let header = if n_pages > 0 {
                p.page(1)?
                    .get(..100)
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default()
            } else {
                vec![0; 100]
            };
            (header, n_pages, p.file_name.clone())
        };
        let db = Database {
            master: Vec::new(),
            schema: self.schema.clone(),
            vtabs: self.vtabs.borrow().clone(),
            views: std::sync::Mutex::new(resolve::ViewCache::new(true)),
            header,
            n_pages,
            file,
            modules: self.pragma_modules.borrow().clone(),
        };
        let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
        Ok(db.pragma(schema.map(q).as_deref(), name, arg)?.rows)
    }

    fn vtab_columns(&self, t: &Table) -> Result<Vec<Column>> {
        self.connect(t)
    }
}

impl PagerRows<'_> {
    /// `PRAGMA foreign_key_check[=table]` (pragma.c): for each table in the schema hash's
    /// order (or the named one), each row and each foreign key (`pFKey` order), a row
    /// `(table, rowid, parent, fkid)` when the child key has no NULL and no parent row
    /// matches (parent rowid through `OP_SeekRowid`, else the parent key's index with its
    /// affinity and collations; a missing parent table matches nothing).
    fn foreign_key_check(&self, arg: Option<&str>) -> Result<Vec<Vec<Value>>> {
        use eval::value::{V, apply_affinity, mem_compare};
        let tables: Vec<&Table> = match arg {
            Some(a) => match self.schema.find_table(a) {
                Some(t) => vec![&**t],
                None => return Err(Error::Sqlite(format!("no such table: {a}"))),
            },
            None => {
                let mut keys = vec!["sqlite_master"];
                keys.extend(self.schema.tables.iter().map(|t| t.name.as_str()));
                sqlhash::order(&keys)
                    .into_iter()
                    .filter_map(|k| self.schema.find_table(k))
                    .map(|t| &**t)
                    .collect()
            }
        };
        let mut out = Vec::new();
        for t in tables {
            if !matches!(t.kind, TabKind::Ordinary) || t.fks.is_empty() {
                continue;
            }
            let mut lookups: Vec<Option<FkLookup>> = Vec::new();
            for fk in &t.fks {
                match self.schema.find_table(&fk.to) {
                    None => lookups.push(None),
                    Some(p) => lookups.push(Some(fk_locate_index(t, p, fk)?)),
                }
            }
            let rows = vtab::RowReader::rows(self, t)?;
            let mut parent_rows: HashMap<String, Vec<(i64, Vec<Value>)>> = HashMap::new();
            for (rowid, vals) in &rows {
                for (i, (fk, lk)) in t.fks.iter().zip(&lookups).enumerate() {
                    let child: Vec<V> = fk
                        .cols
                        .iter()
                        .map(|(from, _)| vals.get(*from).map(V::from_value).unwrap_or(V::Null))
                        .collect();
                    if child.iter().any(V::is_null) {
                        continue;
                    }
                    let found = match lk {
                        None => false,
                        Some(FkLookup::Rowid(p)) => {
                            let v = apply_affinity(
                                child.first().cloned().unwrap_or(V::Null),
                                schema::AFF_NUMERIC,
                            );
                            match v {
                                V::Int(key) => {
                                    if !parent_rows.contains_key(&p.name) {
                                        parent_rows.insert(
                                            p.name.clone(),
                                            vtab::RowReader::rows(self, p)?,
                                        );
                                    }
                                    parent_rows
                                        .get(&p.name)
                                        .is_some_and(|r| r.iter().any(|(id, _)| *id == key))
                                }
                                _ => false,
                            }
                        }
                        Some(FkLookup::Key(p, cols)) => {
                            if !parent_rows.contains_key(&p.name) {
                                parent_rows.insert(p.name.clone(), vtab::RowReader::rows(self, p)?);
                            }
                            let keyed: Vec<V> = child
                                .iter()
                                .zip(cols)
                                .map(|(v, (_, aff, _))| apply_affinity(v.clone(), *aff))
                                .collect();
                            parent_rows.get(&p.name).is_some_and(|r| {
                                r.iter().any(|(_, pv)| {
                                    keyed.iter().zip(cols).all(|(k, (pc, _, coll))| {
                                        let x = pv.get(*pc).map(V::from_value).unwrap_or(V::Null);
                                        !x.is_null()
                                            && mem_compare(k, &x, *coll)
                                                == std::cmp::Ordering::Equal
                                    })
                                })
                            })
                        }
                    };
                    if !found {
                        out.push(vec![
                            Value::Text(t.name.clone()),
                            if t.without_rowid {
                                Value::Null
                            } else {
                                Value::Integer(*rowid)
                            },
                            Value::Text(fk.to.clone()),
                            Value::Integer(i64::try_from(i).unwrap_or(0)),
                        ]);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Connect the virtual tables a view's statement refers to (SQLite connects them while it
    /// prepares the statement), following views, subqueries and CTE bodies.
    fn connect_referenced(
        &self,
        sel: &ast::Select,
        seen: &mut Vec<String>,
        results: &mut HashMap<String, Result<Vec<Column>>>,
    ) {
        fn names(sel: &ast::Select, out: &mut Vec<String>) {
            let mut p = Some(sel);
            while let Some(s) = p {
                for it in &s.src {
                    if let Some(n) = &it.name {
                        out.push(n.clone());
                    }
                    if let Some(sub) = &it.subquery {
                        names(sub, out);
                    }
                    for a in it.func_args.iter().flatten() {
                        expr_names(a, out);
                    }
                    if let Some(on) = &it.on {
                        expr_names(on, out);
                    }
                }
                for c in s.with.iter().flatten() {
                    names(&c.select, out);
                }
                for it in s.elist.iter().chain(s.group_by.iter().flatten()) {
                    expr_names(&it.expr, out);
                }
                for e in [&s.where_, &s.having, &s.limit, &s.offset]
                    .into_iter()
                    .flatten()
                {
                    expr_names(e, out);
                }
                for t in s.order_by.iter().flatten() {
                    expr_names(&t.expr, out);
                }
                p = s.prior.as_deref();
            }
        }
        fn expr_names(e: &ast::Expr, out: &mut Vec<String>) {
            if let Some(s) = &e.select {
                names(s, out);
            }
            for x in [e.left.as_deref(), e.right.as_deref()]
                .into_iter()
                .flatten()
            {
                expr_names(x, out);
            }
            for x in e.list.iter().flatten() {
                expr_names(x, out);
            }
        }
        let mut found = Vec::new();
        names(sel, &mut found);
        for n in found {
            let key = n.to_ascii_lowercase();
            if seen.contains(&key) {
                continue;
            }
            seen.push(key.clone());
            let Some(t) = self.schema.find_table(&n) else {
                continue;
            };
            match &t.kind {
                TabKind::Virtual { .. } => {
                    // A failure while another table is being connected is not cached; the
                    // statement still sees it.
                    results.insert(key, self.connect(t));
                }
                TabKind::View { select, .. } => self.connect_referenced(select, seen, results),
                _ => {}
            }
        }
    }

    /// [`vtab::RowReader::query`].
    fn query_table(&self, table: &Table, cols: &[&str]) -> Result<Option<vtab::QueryRows>> {
        let (arena, sel, names, vtab): (Vec<Table>, Option<ast::Select>, Vec<String>, bool) =
            match &table.kind {
                TabKind::View { select, .. } => {
                    let mut seen = vec![table.name.to_ascii_lowercase()];
                    let mut results = HashMap::new();
                    self.connect_referenced(select, &mut seen, &mut results);
                    let mut vtabs = self.vtabs.borrow().clone();
                    for (k, r) in results {
                        vtabs.entry(k).or_insert(r);
                    }
                    match resolve::resolve_view(self.schema, &vtabs, table) {
                        Ok((arena, sel, names)) => (arena, Some(sel), names, false),
                        Err(Error::Sqlite(_)) => return Ok(None),
                        Err(e) => return Err(e),
                    }
                }
                TabKind::Virtual { .. } => match self.connect(table) {
                    Ok(c) => {
                        let names = c.iter().map(|c| c.name.clone()).collect();
                        let mut t = table.clone();
                        t.cols = c;
                        (vec![t], None, names, true)
                    }
                    Err(Error::Sqlite(_)) => return Ok(None),
                    Err(e) => return Err(e),
                },
                _ => return Err(Error::Internal(format!("{} is not a view", table.name))),
            };
        // In a UTF-16 database SQLite keeps TEXT in that encoding: BINARY comparisons, hex()
        // and casts between TEXT and BLOB see UTF-16 (eval::value::ENC).
        let enc = u8::try_from(self.pager.borrow().encoding).unwrap_or(1);
        let _enc = eval::value::EncGuard::new(enc);
        let mut idx = Vec::new();
        if cols.is_empty() {
            idx = (0..names.len()).collect();
        }
        for c in cols {
            match names.iter().position(|n| schema::stricmp(n, c)) {
                Some(i) => idx.push(i),
                None => return Ok(None),
            }
        }
        let engine = eval::Engine::new(self, &arena);
        let r = match (&sel, vtab) {
            (Some(s), _) => engine.select(s),
            (None, _) => match arena.first() {
                Some(t) => engine.scan(t),
                None => return Ok(None),
            },
        };
        let rows = match r {
            Ok(r) => r,
            Err(Error::Sqlite(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        // Where SQLite's query planner could visit the rows in another order
        // (`engine.uncertainty()`), the evaluator's plain scan order is the answer (ADR-031
        // point 3: deterministic, documented; identical to SQLite whenever the order is fixed
        // by the statement or does not change the result).
        let out = rows
            .rows
            .iter()
            .map(|r| {
                idx.iter()
                    .map(|&i| r.get(i).map(|v| v.to_value()).unwrap_or(Value::Null))
                    .collect()
            })
            .collect();
        Ok(Some(vtab::QueryRows {
            rows: out,
            // Informative only (the development example marks such rows): whether the rows
            // and their order are certainly the ones SQLite's planner produces.
            ordered: rows.ordered && engine.uncertainty().is_none(),
        }))
    }
}

impl vtab::RowReader for PagerRows<'_> {
    fn select_star(&self, table: &Table) -> Result<Vec<String>> {
        match &table.kind {
            TabKind::Ordinary => Ok(table.cols.iter().map(|c| c.name.clone()).collect()),
            TabKind::Virtual { .. } => Ok(self
                .connect(table)?
                .into_iter()
                .filter(|c| !c.hidden)
                .map(|c| c.name)
                .collect()),
            TabKind::View { .. } | TabKind::Ephemeral => {
                let vtabs = self.vtabs.borrow().clone();
                let mut cache = resolve::ViewCache::new(true);
                Ok(
                    resolve::view_columns(self.schema, &vtabs, &mut cache, table)?
                        .into_iter()
                        .map(|(n, _)| n)
                        .collect(),
                )
            }
        }
    }

    fn query(&self, table: &Table, cols: &[&str]) -> Result<Option<vtab::QueryRows>> {
        self.query_table(table, cols)
    }

    fn rows(&self, table: &Table) -> Result<Vec<(i64, Vec<Value>)>> {
        // Cells a record does not hold (columns added by ALTER TABLE ADD COLUMN after the row
        // was written): OP_Column gives the column's DEFAULT with its affinity.
        let mut missing: Vec<(usize, usize)> = Vec::new();
        let mut out = Vec::new();
        {
            let mut pager = self.pager.borrow_mut();
            let pager: &mut Pager = &mut pager;
            if table.without_rowid {
                // Records hold the PRIMARY KEY columns, then the other non-VIRTUAL columns. A
                // WITHOUT ROWID table always has one (the load reports `PRIMARY KEY missing`).
                let Some(pk) = table.pk_index() else {
                    return Err(Error::Internal(format!(
                        "WITHOUT ROWID table {} without PRIMARY KEY",
                        table.name
                    )));
                };
                let mut order: Vec<usize> = Vec::new();
                for &c in &pk.cols {
                    let c = usize::try_from(c).map_err(|_| {
                        Error::Internal(format!("PRIMARY KEY of {} on an expression", table.name))
                    })?;
                    order.push(c);
                }
                for (i, c) in table.cols.iter().enumerate() {
                    if !order.contains(&i) && c.generated != 2 {
                        order.push(i);
                    }
                }
                for rec in pager.index_rows(table.tnum)? {
                    let vals = pager.record(&rec)?;
                    let n = vals.len();
                    let mut row = vec![Value::Null; table.cols.len()];
                    for (v, &c) in vals.into_iter().zip(order.iter()) {
                        if let Some(slot) = row.get_mut(c) {
                            *slot = v;
                        }
                    }
                    for &c in order.iter().skip(n) {
                        missing.push((out.len(), c));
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
                        let v = vals.next();
                        if i32::try_from(i).ok() == Some(table.ipkey) {
                            row.push(Value::Integer(rowid));
                        } else {
                            if v.is_none() {
                                missing.push((out.len(), i));
                            }
                            row.push(v.unwrap_or(Value::Null));
                        }
                    }
                    out.push((rowid, row));
                }
            }
        }
        if !missing.is_empty() {
            let mut defaults: HashMap<usize, Value> = HashMap::new();
            for &(r, c) in &missing {
                if let std::collections::hash_map::Entry::Vacant(slot) = defaults.entry(c) {
                    let v = match table.cols.get(c).and_then(|col| col.dflt.clone()) {
                        None => Value::Null,
                        Some(d) => {
                            let rows = eval::Source::query_sql(self, &format!("SELECT {d}"))?;
                            let v = rows
                                .first()
                                .and_then(|r| r.first())
                                .map(eval::value::V::from_value)
                                .unwrap_or(eval::value::V::Null);
                            let aff = table.cols.get(c).map(|col| col.affinity).unwrap_or(0);
                            eval::value::apply_affinity(v, aff).to_value()
                        }
                    };
                    slot.insert(v);
                }
                if let (Some(row), Some(v)) = (out.get_mut(r), defaults.get(&c))
                    && let Some(slot) = row.1.get_mut(c)
                {
                    *slot = v.clone();
                }
            }
        }
        Ok(out)
    }
}

impl PagerRows<'_> {
    /// The rows of a table with VIRTUAL generated columns: `SELECT rowid, <columns> FROM T
    /// ORDER BY rowid` with each VIRTUAL column's expression in its place (SQLite computes
    /// them when it reads the row).
    fn computed_rows(&self, table: &Table) -> Result<Vec<(i64, Vec<Value>)>> {
        let q = |x: &str| format!("\"{}\"", x.replace('"', "\"\""));
        let key = if table.without_rowid {
            match table.pk_index() {
                Some(pk) => pk
                    .cols
                    .iter()
                    .filter_map(|&c| usize::try_from(c).ok())
                    .filter_map(|c| table.cols.get(c))
                    .map(|c| q(&c.name))
                    .collect::<Vec<_>>()
                    .join(", "),
                None => "1".into(),
            }
        } else {
            "rowid".into()
        };
        let mut sql = format!("SELECT {}", if table.without_rowid { "0" } else { "rowid" });
        for c in &table.cols {
            sql.push_str(", ");
            sql.push_str(&if c.generated == 2 {
                "NULL".to_string()
            } else {
                q(&c.name)
            });
        }
        sql.push_str(&format!(" FROM 'main'.{} ORDER BY {key}", q(&table.name)));
        let mut select = parser::Parser::new(&sql)
            .and_then(|mut p| p.select())
            .map_err(Error::Sqlite)?;
        // VIRTUAL column name -> expression (a VIRTUAL column used by another is computed
        // in place too).
        let mut virt: HashMap<String, ast::Expr> = HashMap::new();
        let mut gens = table.gen_exprs.iter();
        for c in &table.cols {
            let g = if c.generated != 0 { gens.next() } else { None };
            if c.generated == 2
                && let Some(g) = g
            {
                virt.insert(c.name.to_ascii_lowercase(), g.clone());
            }
        }
        fn subst(e: &mut ast::Expr, virt: &HashMap<String, ast::Expr>, depth: u32) {
            if depth > 100 {
                return;
            }
            if e.op == token::tk::ID
                && let Some(g) = virt.get(&e.token.to_ascii_lowercase())
            {
                let mut g = g.clone();
                subst(&mut g, virt, depth + 1);
                *e = g;
                return;
            }
            if let Some(l) = e.left.as_mut() {
                subst(l, virt, depth);
            }
            if let Some(r) = e.right.as_mut() {
                subst(r, virt, depth);
            }
            for x in e.list.iter_mut().flatten() {
                subst(x, virt, depth);
            }
        }
        for (i, c) in table.cols.iter().enumerate() {
            if c.generated == 2
                && let (Some(g), Some(item)) = (
                    virt.get(&c.name.to_ascii_lowercase()),
                    select.elist.get_mut(i + 1),
                )
            {
                let mut g = g.clone();
                subst(&mut g, &virt, 0);
                item.expr = g;
            }
        }
        let t = Table::new(
            "\u{0}generated columns".into(),
            TabKind::View {
                select: Box::new(select),
                cols: None,
            },
        );
        let Some(qr) = self.query_table(&t, &[])? else {
            return Err(Error::Sqlite(format!("cannot read {}", table.name)));
        };
        Ok(qr
            .rows
            .into_iter()
            .map(|mut r| {
                let rowid = match r.first() {
                    Some(Value::Integer(i)) => *i,
                    _ => 0,
                };
                if !r.is_empty() {
                    r.remove(0);
                }
                (rowid, r)
            })
            .collect())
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
                pager.file_name = text::from_go_bytes(&path_bytes(path)).into_owned();
                let db = Database::load(&mut pager)?;
                Ok((db, pager.fingerprint.clone(), pager.n_pages == 0))
            })?;
            if Pager::current_fingerprint(path, opts) == fingerprint || empty {
                let mut db = db;
                db.file = text::from_go_bytes(&path_bytes(path)).into_owned();
                return Ok(db);
            }
        }
        // A writer changed the files three times while they were read: SQLite's reader would
        // have waited on the writer's lock and given up (SQLITE_BUSY).
        Err(Error::Sqlite("database is locked".into()))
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

    /// Evaluate `SELECT * FROM <name>` (a view or a virtual table) for each name with the
    /// evaluator that module constructors use (ADR-029 point 2): the rows and whether their
    /// order is the one SQLite must produce, `None` when the statement fails. For
    /// differential tests.
    #[doc(hidden)]
    #[allow(clippy::type_complexity)]
    pub fn eval_tables(
        db: &[u8],
        names: &[String],
    ) -> Result<Vec<Result<Option<(Vec<Vec<Value>>, bool)>>>> {
        on_deep_stack(|| {
            let mut pager = Pager::from_images(db.to_vec(), None, None)?;
            let scanned = scan::schema_scan(&mut pager);
            let schema = schema::load(&scanned.rows, pager.n_pages, pager.encoding)?;
            let reader = PagerRows {
                pager: std::cell::RefCell::new(&mut pager),
                schema: &schema,
                vtabs: std::cell::RefCell::new(HashMap::new()),
                busy: std::cell::RefCell::new(Vec::new()),
                pragma_modules: std::cell::RefCell::new(Vec::new()),
                computing: std::cell::RefCell::new(Vec::new()),
            };
            for t in &schema.tables {
                if matches!(t.kind, TabKind::Virtual { .. }) {
                    let _ = reader.connect(t);
                }
            }
            Ok(names
                .iter()
                .map(|name| {
                    let Some(t) = schema.find_table(name) else {
                        return Err(Error::Sqlite(format!("no such table: {name}")));
                    };
                    Ok(reader.query_table(t, &[])?.map(|q| (q.rows, q.ordered)))
                })
                .collect())
        })
    }

    fn load(pager: &mut Pager) -> Result<Database> {
        // sqlite3InitOne: the scan of sqlite_schema feeds sqlite3InitCallback row by row; a
        // malformed-schema message of an earlier row wins over a later read error.
        let scanned = scan::schema_scan(pager);
        let schema = schema::load(&scanned.rows, pager.n_pages, pager.encoding)?;
        if let Some(e) = scanned.error {
            return Err(e);
        }
        let master = scanned.rows;
        let n_pages = pager.n_pages;
        let vtabs = {
            let reader = PagerRows {
                pager: std::cell::RefCell::new(pager),
                schema: &schema,
                vtabs: std::cell::RefCell::new(HashMap::new()),
                busy: std::cell::RefCell::new(Vec::new()),
                pragma_modules: std::cell::RefCell::new(Vec::new()),
                computing: std::cell::RefCell::new(Vec::new()),
            };
            for t in &schema.tables {
                if matches!(t.kind, TabKind::Virtual { .. }) {
                    let _ = reader.connect(t);
                }
            }
            reader.vtabs.into_inner()
        };
        let header = if n_pages > 0 {
            pager
                .page(1)?
                .get(..100)
                .map(<[u8]>::to_vec)
                .unwrap_or_default()
        } else {
            vec![0; 100]
        };
        Ok(Database {
            master,
            schema,
            vtabs,
            views: std::sync::Mutex::new(resolve::ViewCache::new(true)),
            header,
            n_pages,
            file: String::new(),
            modules: Vec::new(),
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
    /// columns carry one answers `Error::Internal` (the exact model of SQLite the differential
    /// tests against SQLite use, where an error or an outer query hides the suffix).
    pub fn set_deterministic_suffixes(&self, on: bool) {
        if let Ok(mut v) = self.views.lock()
            && v.deterministic_suffixes != on
        {
            // Views computed under the other rule are computed again.
            *v = resolve::ViewCache::new(on);
        }
    }

    /// Whether the database is an auto-vacuum database (the header's largest root page is not
    /// 0, `pBt->autoVacuum`), as the reader sees page 1 (after the WAL or a hot journal).
    pub fn is_auto_vacuum(&self) -> bool {
        self.header
            .get(52..56)
            .is_some_and(|b| b.iter().any(|&c| c != 0))
    }

    /// The database size in pages (0: an empty database).
    pub fn page_count(&self) -> u32 {
        self.n_pages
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
                        // `for(k=1; k<=nCol && aiColumn[k-1]!=i; k++)`: past the key, k
                        // ends at nCol+1.
                        match pos {
                            Some(p) => i64::try_from(p + 1).unwrap_or(0),
                            None => i64::try_from(t.cols.len() + 1).unwrap_or(0),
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
                        // Every virtual table of the schema is connected when it loads.
                        Err(Error::Internal(format!("{} not connected", t.name)))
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
                // The cache is only ever locked by this crate's own calls (a poisoned lock
                // still holds a consistent cache: each statement replaces it whole).
                let mut cache = self.views.lock().unwrap_or_else(|e| e.into_inner());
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
        // Ties (two columns at nCol+1, see `xinfo_cols`) keep table order: SQLite's sorter
        // is stable for equal keys of one batch.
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

    /// `sqlite3Pragma` for the pragmas the driver sends and the read-only ones a `pragma_*`
    /// table-valued function runs (an unknown one is a no-op).
    fn pragma(&self, schema: Option<&str>, name: &str, arg: Option<&str>) -> Result<Rows> {
        let mut temp = false;
        if let Some(db) = schema {
            // sqlite3TwoPartName / sqlite3FindDb.
            let d = token::dequote(db);
            temp = d.eq_ignore_ascii_case("temp");
            if !temp && !d.eq_ignore_ascii_case("main") {
                return Err(Error::Sqlite(format!("unknown database {db}")));
            }
        }
        let lower = name.to_ascii_lowercase();
        if !matches!(
            lower.as_str(),
            "table_xinfo" | "table_info" | "foreign_key_list" | "index_list" | "index_info"
        ) && vtab::is_pragma(&lower)
        {
            return self.other_pragma(temp, &lower, arg);
        }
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
            // pragmaLocate found nothing: the statement does nothing.
            _ => return Ok(Rows::new(&[], Vec::new())),
        };
        let Some(arg) = arg else {
            // The result columns are declared, but without an argument there is no row.
            return Ok(Rows::new(cols, Vec::new()));
        };
        if temp {
            // The temp schema holds only its schema table (sqlite_temp_master) until something
            // is created in it.
            let l = arg.to_ascii_lowercase();
            let schema_table = matches!(
                l.as_str(),
                "sqlite_master" | "sqlite_schema" | "sqlite_temp_master" | "sqlite_temp_schema"
            );
            if schema_table && matches!(lower.as_str(), "table_xinfo" | "table_info") {
                return self.table_info_rows(arg, lower == "table_xinfo");
            }
            return Ok(Rows::new(cols, Vec::new()));
        }
        match lower.as_str() {
            "table_xinfo" => self.table_xinfo(arg),
            "table_info" => self.table_info(arg),
            "foreign_key_list" => self.foreign_key_list(arg),
            "index_list" => self.index_list(arg),
            _ => self.index_info(arg),
        }
    }

    /// A pragma other than the five the driver sends, reached through a name spliced into
    /// the driver's PRAGMA (its rows matter when it is the last statement: column count and
    /// values). The read-only queries are answered from the header and the schema; setters,
    /// pragmas that write or read every row (integrity checks, foreign key checks) are not.
    fn other_pragma(&self, temp: bool, name: &str, arg: Option<&str>) -> Result<Rows> {
        // Setters cannot be reached: the driver escapes the names it puts in its PRAGMAs
        // (ADR-029 point 1) and the pragma table-valued functions only pass the arguments
        // handled here.
        let not_here = || {
            Err(Error::Internal(format!(
                "PRAGMA {name}{}",
                if arg.is_some() {
                    " with an argument"
                } else {
                    ""
                }
            )))
        };
        let h32 = |at: usize| -> i64 {
            self.header
                .get(at..at + 4)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map(|b| i64::from(u32::from_be_bytes(b)))
                .unwrap_or(0)
        };
        let one = |col: &str, v: Value| Ok(Rows::new(&[col], vec![vec![v]]));
        let int = |col: &str, i: i64| one(col, Value::Integer(i));
        if name == "index_xinfo" {
            let cols = ["seqno", "cid", "name", "desc", "coll", "key"];
            let Some(arg) = arg else {
                return Ok(Rows::new(&cols, Vec::new()));
            };
            if temp {
                return Ok(Rows::new(&cols, Vec::new()));
            }
            let mut rows = Vec::new();
            if let Some((t, ix)) = self.schema.find_index(arg) {
                for (k, &c) in ix.cols.iter().enumerate() {
                    let cname = usize::try_from(c)
                        .ok()
                        .and_then(|c| t.cols.get(c))
                        .map(|c| Value::Text(c.name.clone()))
                        .unwrap_or(Value::Null);
                    rows.push(vec![
                        Value::Integer(i64::try_from(k).unwrap_or(0)),
                        Value::Integer(i64::from(c)),
                        cname,
                        Value::Integer(i64::from(ix.descs.get(k).copied().unwrap_or(false))),
                        Value::Text(ix.colls.get(k).cloned().unwrap_or_else(|| "BINARY".into())),
                        Value::Integer(1),
                    ]);
                }
                if !t.without_rowid {
                    rows.push(vec![
                        Value::Integer(i64::try_from(ix.cols.len()).unwrap_or(0)),
                        Value::Integer(-1),
                        Value::Null,
                        Value::Integer(0),
                        Value::Text("BINARY".into()),
                        Value::Integer(0),
                    ]);
                } else {
                    // A WITHOUT ROWID table's indexes carry the rest of the row: its PRIMARY
                    // KEY index every other column (convertToWithoutRowidTable), any other
                    // index the PRIMARY KEY columns it lacks (sqlite3CreateIndex).
                    let is_pk = ix.idx_type == IDX_PK;
                    let extra: Vec<(usize, String, bool)> = if is_pk {
                        t.cols
                            .iter()
                            .enumerate()
                            .filter(|(i, c)| {
                                c.generated != 2
                                    && !ix.cols.iter().any(|&k| usize::try_from(k).ok() == Some(*i))
                            })
                            .map(|(i, c)| {
                                (i, c.coll.clone().unwrap_or_else(|| "BINARY".into()), false)
                            })
                            .collect()
                    } else {
                        match t.pk_index() {
                            Some(pk) => pk
                                .cols
                                .iter()
                                .enumerate()
                                .filter_map(|(k, &c)| {
                                    let c = usize::try_from(c).ok()?;
                                    if ix.cols.iter().any(|&x| usize::try_from(x).ok() == Some(c)) {
                                        return None;
                                    }
                                    Some((
                                        c,
                                        pk.colls.get(k).cloned().unwrap_or_else(|| "BINARY".into()),
                                        pk.descs.get(k).copied().unwrap_or(false),
                                    ))
                                })
                                .collect(),
                            None => Vec::new(),
                        }
                    };
                    for (n, (c, coll, desc)) in extra.into_iter().enumerate() {
                        rows.push(vec![
                            Value::Integer(i64::try_from(ix.cols.len() + n).unwrap_or(0)),
                            Value::Integer(i64::try_from(c).unwrap_or(0)),
                            t.cols
                                .get(c)
                                .map(|x| Value::Text(x.name.clone()))
                                .unwrap_or(Value::Null),
                            Value::Integer(i64::from(desc)),
                            Value::Text(coll),
                            Value::Integer(0),
                        ]);
                    }
                }
            }
            return Ok(Rows::new(&cols, rows));
        }
        // The pragma table-valued functions that take an argument (PragFlg_Result1) and the
        // temp schema (a connection's temp database is empty until something is created in
        // it).
        if let Some(a) = arg {
            return match name {
                "table_list" => {
                    let all = self.other_pragma(false, name, None)?;
                    let rows = all
                        .rows
                        .into_iter()
                        .filter(|r| {
                            matches!(r.get(1), Some(Value::Text(n)) if n.eq_ignore_ascii_case(a))
                                && (!temp
                                    || matches!(r.first(), Some(Value::Text(d)) if d == "temp"))
                        })
                        .collect();
                    Ok(Rows::new(
                        &all.columns.iter().map(String::as_str).collect::<Vec<_>>(),
                        rows,
                    ))
                }
                "integrity_check" | "quick_check" => {
                    if !temp && self.locate(a).is_none_table() {
                        return Err(Error::Sqlite(format!("no such table: {a}")));
                    }
                    one(name, Value::Text("ok".into()))
                }
                "foreign_key_check" => {
                    if temp || self.schema.find_table(a).is_none() {
                        return Err(Error::Sqlite(format!("no such table: {a}")));
                    }
                    Ok(Rows::new(&["table", "rowid", "parent", "fkid"], Vec::new()))
                }
                // PRAGMA optimize runs ANALYZE, which cannot write while the statement that
                // runs it is reading (go-sqlite3: the statement fails).
                "optimize" => Err(Error::Sqlite("database table is locked".into())),
                _ => not_here(),
            };
        }
        if temp {
            return match name {
                "page_count" | "cache_size" | "synchronous" | "auto_vacuum" => int(name, 0),
                "page_size" => int(name, 4096),
                "cache_spill" => int(name, 2_048_000 / (4096 + PCACHE_EXTRA)),
                "locking_mode" => one(name, Value::Text("exclusive".into())),
                "journal_mode" => one(name, Value::Text("delete".into())),
                "journal_size_limit" => int(name, -1),
                "max_page_count" => int(name, 4_294_967_294),
                _ => not_here(),
            };
        }
        let enc = match h32(56) {
            2 => "UTF-16le",
            3 => "UTF-16be",
            _ => "UTF-8",
        };
        let wal = self.header.get(18) == Some(&2);
        match name {
            "application_id" => int(name, h32(68)),
            "user_version" => int(name, h32(60)),
            "schema_version" => int(name, h32(40)),
            "freelist_count" => int(name, h32(36)),
            "page_count" => int(name, i64::from(self.n_pages)),
            "page_size" => {
                let ps = self
                    .header
                    .get(16..18)
                    .and_then(|b| <[u8; 2]>::try_from(b).ok())
                    .map(|[a, b]| (u32::from(a) << 8) | (u32::from(b) << 16))
                    .unwrap_or(0);
                int(name, if ps == 0 { 4096 } else { i64::from(ps) })
            }
            "encoding" => one(name, Value::Text(enc.into())),
            "auto_vacuum" => int(
                name,
                if h32(52) == 0 {
                    0
                } else if h32(64) != 0 {
                    2
                } else {
                    1
                },
            ),
            "journal_mode" => one(
                name,
                Value::Text(if self.file.is_empty() {
                    "memory".into()
                } else if wal {
                    "wal".into()
                } else {
                    "delete".into()
                }),
            ),
            "locking_mode" => one(name, Value::Text("normal".into())),
            "data_version" => int(name, 1),
            "busy_timeout" => int("timeout", 5000),
            "cache_size" => int(name, -2000),
            // go-sqlite3 opens with `PRAGMA synchronous = NORMAL`.
            "synchronous" => int(name, 1),
            // sqlite3BtreeSetSpillSize(.., 0): the cache size in pages (`numberOfCachePages`
            // of the default -2000 KiB).
            "cache_spill" => {
                let ps = self
                    .header
                    .get(16..18)
                    .and_then(|b| <[u8; 2]>::try_from(b).ok())
                    .map(|[a, b]| (i64::from(a) << 8) | (i64::from(b) << 16))
                    .unwrap_or(0);
                let ps = if ps == 0 { 4096 } else { ps };
                int(name, 2_048_000 / (ps + PCACHE_EXTRA))
            }
            "integrity_check" | "quick_check" => one(name, Value::Text("ok".into())),
            // Answered by the reader (it needs the rows); a snapshot without rows has no
            // violations to report.
            "foreign_key_check" => Ok(Rows::new(&["table", "rowid", "parent", "fkid"], Vec::new())),
            "optimize" => Err(Error::Sqlite("database table is locked".into())),
            "temp_store"
            | "secure_delete"
            | "query_only"
            | "read_uncommitted"
            | "recursive_triggers"
            | "reverse_unordered_selects"
            | "defer_foreign_keys"
            | "ignore_check_constraints"
            | "writable_schema"
            | "legacy_alter_table"
            | "foreign_keys"
            | "count_changes"
            | "empty_result_callbacks"
            | "full_column_names"
            | "cell_size_check"
            | "checkpoint_fullfsync"
            | "fullfsync"
            | "hard_heap_limit"
            | "soft_heap_limit"
            | "mmap_size"
            | "analysis_limit"
            | "threads" => int(name, 0),
            "automatic_index" | "short_column_names" | "trusted_schema" => int(name, 1),
            "journal_size_limit" => int(name, -1),
            "wal_autocheckpoint" => int(name, 1000),
            "max_page_count" => int(name, 4_294_967_294),
            "database_list" => Ok(Rows::new(
                &["seq", "name", "file"],
                vec![vec![
                    Value::Integer(0),
                    Value::Text("main".into()),
                    Value::Text(self.file.clone()),
                ]],
            )),
            "collation_list" => Ok(Rows::new(
                &["seq", "name"],
                ["RTRIM", "NOCASE", "BINARY"]
                    .iter()
                    .enumerate()
                    .map(|(i, n)| {
                        vec![
                            Value::Integer(i64::try_from(i).unwrap_or(0)),
                            Value::Text((*n).into()),
                        ]
                    })
                    .collect(),
            )),
            "table_list" => {
                // The schema's table hash in iteration order (sqlite_master is its first
                // entry); a view's column count is 0 until a statement expands it.
                let mut keys = vec!["sqlite_master"];
                keys.extend(self.schema.tables.iter().map(|t| t.name.as_str()));
                let mut rows = Vec::new();
                for k in sqlhash::order(&keys) {
                    if k == "sqlite_master" {
                        rows.push(vec![
                            Value::Text("main".into()),
                            Value::Text("sqlite_schema".into()),
                            Value::Text("table".into()),
                            Value::Integer(5),
                            Value::Integer(0),
                            Value::Integer(0),
                        ]);
                        continue;
                    }
                    let Some(t) = self.schema.find_table(k) else {
                        continue;
                    };
                    let ty = match t.kind {
                        TabKind::Ordinary => "table",
                        TabKind::Virtual { .. } => "virtual",
                        _ => "view",
                    };
                    let ncol = if ty == "view" { 0 } else { t.cols.len() };
                    rows.push(vec![
                        Value::Text("main".into()),
                        Value::Text(t.name.clone()),
                        Value::Text(ty.into()),
                        Value::Integer(i64::try_from(ncol).unwrap_or(0)),
                        Value::Integer(i64::from(t.without_rowid)),
                        Value::Integer(i64::from(t.strict)),
                    ]);
                }
                {
                    let (db, n) = ("temp", "sqlite_temp_schema");
                    rows.push(vec![
                        Value::Text(db.into()),
                        Value::Text(n.into()),
                        Value::Text("table".into()),
                        Value::Integer(5),
                        Value::Integer(0),
                        Value::Integer(0),
                    ]);
                }
                Ok(Rows::new(
                    &["schema", "name", "type", "ncol", "wr", "strict"],
                    rows,
                ))
            }
            "compile_options" | "module_list" | "pragma_list" => {
                let col = match name {
                    "compile_options" => "compile_options",
                    _ => "name",
                };
                let names: Vec<&str> = match name {
                    "pragma_list" => vtab::pragma_names(),
                    // The connection's module hash in iteration order: the built-in modules
                    // in registration order, the pragma modules registered so far and
                    // pragma_module_list itself (observed with the Go build). The JSON
                    // table-valued functions are not modules.
                    "module_list" => {
                        let mut keys: Vec<&str> = vec![
                            "fts4aux",
                            "fts3",
                            "fts4",
                            "fts3tokenize",
                            "fts5",
                            "fts5vocab",
                            "rtree",
                            "rtree_i32",
                        ];
                        keys.extend(self.modules.iter().map(String::as_str));
                        keys.push("pragma_module_list");
                        sqlhash::order(&keys)
                    }
                    _ => COMPILE_OPTIONS.to_vec(),
                };
                Ok(Rows::new(
                    &[col],
                    names
                        .into_iter()
                        .map(|n| vec![Value::Text(n.into())])
                        .collect(),
                ))
            }
            "function_list" => Ok(Rows::new(
                &["name", "builtin", "type", "enc", "narg", "flags"],
                functions::FUNCTIONS
                    .iter()
                    .map(|&(n, narg, agg, flags)| {
                        vec![
                            Value::Text(n.into()),
                            Value::Integer(1),
                            Value::Text(if agg { "w" } else { "s" }.into()),
                            Value::Text("utf8".into()),
                            Value::Integer(i64::from(narg)),
                            Value::Integer(i64::from(flags)),
                        ]
                    })
                    .collect(),
            )),
            _ => not_here(),
        }
    }

    /// Answer one of the driver's statements (see the crate documentation). Any other
    /// statement is an internal error (the driver never sends one).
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
            // The driver binds parameters only to the statements above.
            return Err(Error::Internal(format!("statement with parameters: {sql}")));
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

/// `sqlite3FkLocateIndex`: the parent's rowid (an INTEGER PRIMARY KEY, or no parent columns
/// with a rowid primary key) or a UNIQUE index without WHERE on exactly the parent columns
/// (with the columns' default collations), else `foreign key mismatch`.
fn fk_locate_index<'b>(
    child: &Table,
    parent: &'b Table,
    fk: &schema::FKey,
) -> Result<FkLookup<'b>> {
    use eval::value::Coll;
    let mismatch = || {
        Error::Sqlite(format!(
            "foreign key mismatch - \"{}\" referencing \"{}\"",
            child.name, parent.name
        ))
    };
    let n = fk.cols.len();
    let named: Vec<Option<String>> = fk.cols.iter().map(|(_, c)| c.clone()).collect();
    if n == 1 && parent.ipkey >= 0 {
        let ipk = usize::try_from(parent.ipkey).unwrap_or(0);
        match named.first().cloned().flatten() {
            None => return Ok(FkLookup::Rowid(parent)),
            Some(c)
                if parent
                    .cols
                    .get(ipk)
                    .is_some_and(|pc| schema::stricmp(&pc.name, &c)) =>
            {
                return Ok(FkLookup::Rowid(parent));
            }
            _ => {}
        }
    }
    for ix in &parent.indexes {
        if ix.cols.len() != n || ix.on_error == 0 || ix.partial {
            continue;
        }
        if named.iter().all(Option::is_none) {
            let mut map = Vec::with_capacity(n);
            // No parent columns: the PRIMARY KEY index.
            if ix.idx_type != schema::IDX_PK {
                continue;
            }
            for (k, &c) in ix.cols.iter().enumerate() {
                let c = usize::try_from(c).map_err(|_| mismatch())?;
                let col = parent.cols.get(c).ok_or_else(mismatch)?;
                map.push((
                    c,
                    col.affinity,
                    Coll::from_name(ix.colls.get(k).map(String::as_str)),
                ));
            }
            return Ok(FkLookup::Key(parent, map));
        } else {
            let mut map = Vec::with_capacity(n);
            let mut ok = true;
            for (k, &c) in ix.cols.iter().enumerate() {
                let Ok(c) = usize::try_from(c) else {
                    ok = false;
                    break;
                };
                let Some(col) = parent.cols.get(c) else {
                    ok = false;
                    break;
                };
                let dflt = col.coll.clone().unwrap_or_else(|| "BINARY".into());
                if !ix
                    .colls
                    .get(k)
                    .is_some_and(|x| x.eq_ignore_ascii_case(&dflt))
                {
                    ok = false;
                    break;
                }
                let Some(j) = named.iter().position(|nm| {
                    nm.as_deref()
                        .is_some_and(|nm| schema::stricmp(nm, &col.name))
                }) else {
                    ok = false;
                    break;
                };
                map.push((j, c, col.affinity, Coll::from_name(Some(&dflt))));
            }
            if !ok {
                continue;
            }
            // Child column j compares with parent column c.
            map.sort_by_key(|x| x.0);
            let map = map
                .into_iter()
                .map(|(_, c, a, coll)| (c, a, coll))
                .collect();
            return Ok(FkLookup::Key(parent, map));
        }
    }
    Err(mismatch())
}

enum FkLookup<'b> {
    Rowid(&'b Table),
    Key(&'b Table, Vec<(usize, u8, eval::value::Coll)>),
}

/// `PRAGMA compile_options` of the Go build (go-sqlite3 v1.14.53 as tbls is built).
pub(crate) const COMPILE_OPTIONS: &[&str] = &[
    "ATOMIC_INTRINSICS=1",
    "COMPILER=gcc-13.3.0",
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

/// The page cache's per-page overhead on 64-bit builds (`szExtra` + `sizeof(PgHdr1)` ..., as
/// `numberOfCachePages` divides by it): 1765 pages for 1024-byte pages, 483 for 4096.
const PCACHE_EXTRA: i64 = 136;

enum Lookup {
    Table(std::sync::Arc<Table>),
    /// An eponymous virtual table (its declared columns).
    Eponymous(Vec<Column>),
    /// An eponymous virtual table whose xConnect fails.
    Error(Error),
    None,
}

impl Lookup {
    fn is_none_table(&self) -> bool {
        matches!(self, Lookup::None)
    }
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

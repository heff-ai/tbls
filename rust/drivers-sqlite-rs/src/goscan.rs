//! What `database/sql` + `mattn/go-sqlite3` do between SQLite and the Go driver code:
//! `db.Query` (prepare, bind, and the first `sqlite3_step`, taken eagerly by go-sqlite3
//! v1.14.53), `rows.Next` (later step errors end the loop; the Go driver never checks
//! `rows.Err()` except in `primaryKeyColumns`), and `rows.Scan` (`convertAssign` into
//! `string`, `sql.NullString` and `int`). The answers come from [`sqlite_catalog`].

use schema_rs::{Error, Result};
use sqlite_catalog::{Database, Value};

/// One SQLite value as go-sqlite3 hands it to `database/sql`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum GoValue {
    Null,
    Int(i64),
    Real(f64),
    /// TEXT (bytes that are not UTF-8 escaped, see `schema_rs::gostr`).
    Text(String),
    /// BLOB (only ever scanned into strings here), escaped like TEXT.
    Blob(String),
}

/// The rows of one query, read eagerly, with the column names `Scan` errors print.
#[derive(Debug, Clone)]
pub(crate) struct GoRows {
    pub(crate) columns: Vec<String>,
    pub(crate) rows: Vec<Vec<GoValue>>,
    /// The error that ended the iteration after the first step (`rows.Err()`), if any. The
    /// catalog statements report every error at the first step, so this stays `None`.
    pub(crate) err: Option<Error>,
}

/// Map a catalog error to what go-sqlite3's error gives `err.Error()`: SQLite's message, with
/// an OS error's errno formatted as Go's `syscall.Errno` (`sqlite3_system_errno`).
pub(crate) fn catalog_error(e: sqlite_catalog::Error) -> Error {
    match e {
        sqlite_catalog::Error::Sqlite(m) => Error::Go(m),
        sqlite_catalog::Error::Os {
            prefix,
            code,
            detail,
        } => {
            let text = code
                .and_then(|c| gosys::errno::errno_text(i64::from(c)))
                .unwrap_or(detail);
            Error::Go(format!("{prefix}: {text}"))
        }
        sqlite_catalog::Error::Internal(m) => Error::Go(format!("sqlite: internal error: {m}")),
        sqlite_catalog::Error::Unsupported(m) => Error::Unsupported(format!("sqlite-catalog: {m}")),
    }
}

thread_local! {
    /// A value read since [`reset_go_bytes`] held bytes that are not UTF-8 (escaped).
    static GO_BYTES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Start watching for text that is not UTF-8 (ADR-018).
pub(crate) fn reset_go_bytes() {
    GO_BYTES.with(|g| g.set(false));
}

/// Whether a value read since [`reset_go_bytes`] held bytes that are not UTF-8.
pub(crate) fn saw_go_bytes() -> bool {
    GO_BYTES.with(std::cell::Cell::get)
}

fn note(s: String) -> String {
    if schema_rs::gostr::has_escapes(&s) {
        GO_BYTES.with(|g| g.set(true));
    }
    s
}

fn go_value(v: Value) -> Result<GoValue> {
    Ok(match v {
        Value::Null => GoValue::Null,
        Value::Integer(i) => GoValue::Int(i),
        Value::Real(f) => GoValue::Real(f),
        // TEXT as go-sqlite3 hands it over: the bytes, escaped where they are not UTF-8.
        Value::Text(s) => GoValue::Text(note(s)),
        // A BLOB scanned into a string is its bytes (`string(b)`).
        Value::Blob(b) => GoValue::Blob(note(schema_rs::gostr::from_go_bytes(&b).into_owned())),
    })
}

/// `db.Query(sql, args...)` and the whole `for rows.Next()` loop, read eagerly.
pub(crate) fn query(db: &Database, sql: &str, args: &[&str]) -> Result<GoRows> {
    let rows = db.query(sql, args).map_err(catalog_error)?;
    let mut out = Vec::with_capacity(rows.rows.len());
    for r in rows.rows {
        out.push(r.into_iter().map(go_value).collect::<Result<Vec<_>>>()?);
    }
    Ok(GoRows {
        columns: rows.columns,
        rows: out,
        err: None,
    })
}

/// Go `strconv.Quote` for the ASCII column names SQLite's pragmas and our queries return.
fn quote_column(name: &str) -> Result<String> {
    if name
        .bytes()
        .all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')
    {
        Ok(format!("\"{name}\""))
    } else {
        Err(Error::Unsupported(format!(
            "column name {name:?} needs strconv.Quote escaping"
        )))
    }
}

/// One row being scanned (Go `rows.Scan(&a, &b, ...)`).
pub(crate) struct Scan<'a> {
    columns: &'a [String],
    row: &'a [GoValue],
}

impl<'a> Scan<'a> {
    /// Start a `Scan` with `n` destinations: `database/sql` checks the count first.
    pub(crate) fn new(rows: &'a GoRows, row: &'a [GoValue], n: usize) -> Result<Self> {
        if row.len() != n {
            return Err(Error::Go(format!(
                "sql: expected {} destination arguments in Scan, not {}",
                row.len(),
                n
            )));
        }
        Ok(Scan {
            columns: &rows.columns,
            row,
        })
    }

    fn err(&self, i: usize, msg: &str) -> Result<Error> {
        let name = self.columns.get(i).map(String::as_str).unwrap_or("");
        Ok(Error::Go(format!(
            "sql: Scan error on column index {i}, name {}: {msg}",
            quote_column(name)?
        )))
    }

    fn value(&self, i: usize) -> Result<&GoValue> {
        self.row
            .get(i)
            .ok_or_else(|| Error::Unsupported(format!("scan of missing column {i}")))
    }

    /// Scan into a Go `string`.
    pub(crate) fn string(&self, i: usize) -> Result<String> {
        match self.value(i)? {
            GoValue::Null => Err(self.err(i, "converting NULL to string is unsupported")?),
            v => non_null_string(v),
        }
    }

    /// Scan into a Go `sql.NullString`.
    pub(crate) fn null_string(&self, i: usize) -> Result<Option<String>> {
        match self.value(i)? {
            GoValue::Null => Ok(None),
            v => non_null_string(v).map(Some),
        }
    }

    /// Scan into a Go `int` (64-bit).
    pub(crate) fn int(&self, i: usize) -> Result<i64> {
        match self.value(i)? {
            GoValue::Int(n) => Ok(*n),
            GoValue::Null => Err(self.err(i, "converting NULL to int is unsupported")?),
            other => Err(Error::Unsupported(format!(
                "scan of {other:?} into a Go int"
            ))),
        }
    }
}

fn non_null_string(v: &GoValue) -> Result<String> {
    match v {
        GoValue::Int(n) => Ok(n.to_string()),
        GoValue::Text(s) | GoValue::Blob(s) => Ok(s.clone()),
        GoValue::Real(f) => Err(Error::Unsupported(format!(
            "scan of the float {f} into a Go string (strconv.FormatFloat)"
        ))),
        GoValue::Null => Err(Error::Unsupported("NULL into a string".into())),
    }
}

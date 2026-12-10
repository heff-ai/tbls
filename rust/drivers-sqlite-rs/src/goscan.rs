//! What `database/sql` + `mattn/go-sqlite3` do between SQLite and the Go driver code:
//! `db.Query` (prepare, bind, and the first `sqlite3_step`, taken eagerly by go-sqlite3
//! v1.14.53), `rows.Next` (later step errors end the loop; the Go driver never checks
//! `rows.Err()` except in `primaryKeyColumns`), and `rows.Scan` (`convertAssign` into
//! `string`, `sql.NullString` and `int`).

use rusqlite::types::ValueRef;
use rusqlite::{Connection, ToSql};
use schema_rs::{Error, Result};

/// One SQLite value as go-sqlite3 hands it to `database/sql`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum GoValue {
    Null,
    Int(i64),
    Real(f64),
    /// TEXT, valid UTF-8 (anything else is `Unsupported` when read).
    Text(String),
    /// BLOB, valid UTF-8 (only ever scanned into strings here).
    Blob(String),
}

/// The rows of one query, read eagerly, with the column names `Scan` errors print.
#[derive(Debug, Clone)]
pub(crate) struct GoRows {
    pub(crate) columns: Vec<String>,
    pub(crate) rows: Vec<Vec<GoValue>>,
    /// The error that ended the iteration after the first step (`rows.Err()`), if any.
    pub(crate) err: Option<Error>,
}

/// Map a rusqlite error to what go-sqlite3's `lastError` gives `err.Error()`.
///
/// go-sqlite3 prints `sqlite3_errmsg` and, for `SQLITE_CANTOPEN` and `SQLITE_IOERR`, appends
/// `": " + errno` from `sqlite3_system_errno`, which rusqlite does not expose: those are
/// `Unsupported`. rusqlite-only errors (NUL in a string, ...) are `Unsupported` too.
pub(crate) fn sqlite_error(e: rusqlite::Error) -> Error {
    match e {
        rusqlite::Error::SqliteFailure(code, msg) => {
            if matches!(
                code.code,
                rusqlite::ErrorCode::CannotOpen | rusqlite::ErrorCode::SystemIoFailure
            ) {
                return Error::Unsupported(format!(
                    "SQLite error with a system errno go-sqlite3 would append: {code}"
                ));
            }
            match msg {
                Some(m) => Error::Go(m),
                None => Error::Unsupported(format!("SQLite error without a message: {code}")),
            }
        }
        rusqlite::Error::SqlInputError { msg, error, .. } => {
            if matches!(
                error.code,
                rusqlite::ErrorCode::CannotOpen | rusqlite::ErrorCode::SystemIoFailure
            ) {
                return Error::Unsupported(format!(
                    "SQLite error with a system errno go-sqlite3 would append: {error}"
                ));
            }
            Error::Go(msg)
        }
        other => Error::Unsupported(format!("rusqlite error: {other}")),
    }
}

fn go_value(v: ValueRef<'_>) -> Result<GoValue> {
    Ok(match v {
        ValueRef::Null => GoValue::Null,
        ValueRef::Integer(i) => GoValue::Int(i),
        ValueRef::Real(f) => GoValue::Real(f),
        ValueRef::Text(b) => GoValue::Text(
            String::from_utf8(b.to_vec())
                .map_err(|_| Error::Unsupported("invalid UTF-8 in a SQLite TEXT value".into()))?,
        ),
        ValueRef::Blob(b) => GoValue::Blob(
            String::from_utf8(b.to_vec())
                .map_err(|_| Error::Unsupported("invalid UTF-8 in a SQLite BLOB value".into()))?,
        ),
    })
}

/// `db.Query(sql, args...)` and the whole `for rows.Next()` loop, read eagerly.
///
/// Errors from prepare, bind and the first step are the `Query` error; an error from a later
/// step ends the rows (and is kept in `err`, which only `primaryKeyColumns` looks at).
pub(crate) fn query(conn: &Connection, sql: &str, args: &[&str]) -> Result<GoRows> {
    let mut stmt = conn.prepare(sql).map_err(sqlite_error)?;
    let columns: Vec<String> = stmt.column_names().map(|c| c.to_string()).collect();
    let params: Vec<&dyn ToSql> = args.iter().map(|a| a as &dyn ToSql).collect();
    let mut rows = stmt.query(params.as_slice()).map_err(sqlite_error)?;
    let mut out = Vec::new();
    let mut first = true;
    let mut err = None;
    loop {
        match rows.next() {
            Ok(Some(row)) => {
                let mut vals = Vec::with_capacity(columns.len());
                for i in 0..columns.len() {
                    let v = row.get_ref(i).map_err(sqlite_error)?;
                    vals.push(go_value(v)?);
                }
                out.push(vals);
            }
            Ok(None) => break,
            Err(e) => {
                let e = sqlite_error(e);
                if first {
                    return Err(e);
                }
                err = Some(e);
                break;
            }
        }
        first = false;
    }
    Ok(GoRows {
        columns,
        rows: out,
        err,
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

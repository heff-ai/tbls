//! What `database/sql` does between go-mssqldb and the Go driver code: `rows.Scan`
//! (`convertAssign` into `string`, `int`, `bool`, `sql.NullString`, `sql.NullBool`) and its
//! error texts.

use schema_rs::{Error, Result};

use crate::dsn::quote;
use crate::tds::{Rows, Value};

/// One row being scanned (Go `rows.Scan(&a, &b, ...)`).
pub(crate) struct Scan<'a> {
    columns: &'a [String],
    row: &'a [Value],
}

impl<'a> Scan<'a> {
    /// Start a `Scan` with `n` destinations: `database/sql` checks the count first.
    pub(crate) fn new(rows: &'a Rows, row: &'a [Value], n: usize) -> Result<Self> {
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

    fn value(&self, i: usize) -> Result<&Value> {
        self.row
            .get(i)
            .ok_or_else(|| Error::Unsupported(format!("scan of missing column {i}")))
    }

    fn scan_error(&self, i: usize, msg: &str) -> Result<Error> {
        let name = self.columns.get(i).map(String::as_str).unwrap_or("");
        Ok(Error::Go(format!(
            "sql: Scan error on column index {i}, name {}: {msg}",
            quote(name)?
        )))
    }

    /// Scan into a Go `string`.
    pub(crate) fn string(&self, i: usize) -> Result<String> {
        match self.value(i)? {
            Value::Null => Err(self.scan_error(i, "converting NULL to string is unsupported")?),
            v => non_null_string(v),
        }
    }

    /// Scan into a Go `sql.NullString`.
    pub(crate) fn null_string(&self, i: usize) -> Result<Option<String>> {
        match self.value(i)? {
            Value::Null => Ok(None),
            v => non_null_string(v).map(Some),
        }
    }

    /// Scan into a Go `int` (64-bit).
    pub(crate) fn int(&self, i: usize) -> Result<i64> {
        match self.value(i)? {
            Value::Null => Err(self.scan_error(i, "converting NULL to int is unsupported")?),
            Value::Int(n) => Ok(*n),
            other => Err(Error::Unsupported(format!(
                "scan of {other:?} into a Go int"
            ))),
        }
    }

    /// Scan into a Go `bool`.
    pub(crate) fn bool(&self, i: usize) -> Result<bool> {
        match self.value(i)? {
            Value::Null => Err(self.scan_error(i, "converting NULL to bool is unsupported")?),
            Value::Bool(b) => Ok(*b),
            other => Err(Error::Unsupported(format!(
                "scan of {other:?} into a Go bool"
            ))),
        }
    }

    /// Scan into a Go `sql.NullBool` (`.Bool`, false when NULL).
    pub(crate) fn null_bool(&self, i: usize) -> Result<bool> {
        match self.value(i)? {
            Value::Null => Ok(false),
            Value::Bool(b) => Ok(*b),
            other => Err(Error::Unsupported(format!(
                "scan of {other:?} into a Go sql.NullBool"
            ))),
        }
    }
}

/// `convertAssign` of a non-NULL driver value into a Go string.
fn non_null_string(v: &Value) -> Result<String> {
    match v {
        Value::Str(s) => Ok(s.clone()),
        Value::Int(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Other(what) => Err(Error::Unsupported(format!(
            "scan of a {what} value into a Go string"
        ))),
        Value::Null => Err(Error::Unsupported("NULL into a string".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_into_string() {
        let rows = Rows {
            columns: vec!["name".into(), "definition".into()],
            rows: vec![vec![Value::Str("t".into()), Value::Null]],
            err: None,
        };
        let sc = Scan::new(&rows, &rows.rows[0], 2).unwrap();
        assert_eq!(sc.string(0).unwrap(), "t");
        assert_eq!(
            sc.string(1),
            Err(Error::Go(
                "sql: Scan error on column index 1, name \"definition\": converting NULL to string is unsupported".into()
            ))
        );
        assert_eq!(sc.null_string(1).unwrap(), None);
        assert!(Scan::new(&rows, &rows.rows[0], 3).is_err());
    }

    #[test]
    fn int_into_string() {
        let rows = Rows {
            columns: vec!["object_id".into()],
            rows: vec![vec![Value::Int(-5)]],
            err: None,
        };
        let sc = Scan::new(&rows, &rows.rows[0], 1).unwrap();
        assert_eq!(sc.string(0).unwrap(), "-5");
    }
}

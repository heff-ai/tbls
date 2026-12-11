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
        // `new` checked the row's width against the destinations, and every caller scans
        // an index below it.
        static NULL: Value = Value::Null;
        Ok(self.row.get(i).unwrap_or(&NULL))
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
            v => non_null_string(v).map_err(|m| self.scan_error(i, &m).unwrap_or_else(|e| e)),
        }
    }

    /// Scan into a Go `sql.NullString`.
    pub(crate) fn null_string(&self, i: usize) -> Result<Option<String>> {
        match self.value(i)? {
            Value::Null => Ok(None),
            v => non_null_string(v)
                .map(Some)
                .map_err(|m| self.scan_error(i, &m).unwrap_or_else(|e| e)),
        }
    }

    /// Scan into a Go `int` (64-bit).
    pub(crate) fn int(&self, i: usize) -> Result<i64> {
        match self.value(i)? {
            Value::Null => Err(self.scan_error(i, "converting NULL to int is unsupported")?),
            Value::Int(n) => Ok(*n),
            // convertAssign: asString, then strconv.ParseInt(s, 10, 64).
            Value::Str(s) => match parse_go_int(s) {
                Some(n) => Ok(n),
                None => Err(self.scan_error(
                    i,
                    &format!(
                        "converting driver.Value type string ({}) to a int: invalid syntax",
                        quote(s)?
                    ),
                )?),
            },
            Value::Bool(b) => Err(self.scan_error(
                i,
                &format!("converting driver.Value type bool (\"{b}\") to a int: invalid syntax"),
            )?),
            Value::Other(what) => Err(self.scan_error(
                i,
                &format!("unsupported Scan, storing driver.Value type {what} into type *int"),
            )?),
        }
    }

    /// Scan into a Go `bool`.
    pub(crate) fn bool(&self, i: usize) -> Result<bool> {
        match self.value(i)? {
            Value::Null => Err(self.scan_error(i, "converting NULL to bool is unsupported")?),
            v => bool_value(v).map_err(|m| self.scan_error(i, &m).unwrap_or_else(|e| e)),
        }
    }

    /// Scan into a Go `sql.NullBool` (`.Bool`, false when NULL).
    pub(crate) fn null_bool(&self, i: usize) -> Result<bool> {
        match self.value(i)? {
            Value::Null => Ok(false),
            v => bool_value(v).map_err(|m| self.scan_error(i, &m).unwrap_or_else(|e| e)),
        }
    }
}

/// `convertAssign` of a non-NULL driver value into a Go string (the error: its text).
fn non_null_string(v: &Value) -> std::result::Result<String, String> {
    match v {
        Value::Str(s) => Ok(s.clone()),
        Value::Int(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Other(what) => Err(format!(
            "unsupported Scan, storing driver.Value type {what} into type *string"
        )),
        Value::Null => Err("converting NULL to string is unsupported".into()),
    }
}

/// `driver.Bool.ConvertValue` of a non-NULL value (the error: its text).
fn bool_value(v: &Value) -> std::result::Result<bool, String> {
    match v {
        Value::Bool(b) => Ok(*b),
        Value::Int(0) => Ok(false),
        Value::Int(1) => Ok(true),
        Value::Int(n) => Err(format!("sql/driver: couldn't convert {n} into type bool")),
        Value::Str(s) => match s.as_str() {
            "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
            "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
            _ => Err(format!(
                "sql/driver: couldn't convert {} into type bool",
                quote(s).unwrap_or_default()
            )),
        },
        Value::Other(what) => Err(format!(
            "sql/driver: couldn't convert a {what} value into type bool"
        )),
        Value::Null => Err("sql/driver: couldn't convert <nil> (<nil>) into type bool".into()),
    }
}

/// `strconv.ParseInt(s, 10, 64)`.
fn parse_go_int(s: &str) -> Option<i64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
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

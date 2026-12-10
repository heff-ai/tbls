//! What `database/sql` does between go-sql-driver and the Go driver code: `rows.Scan`
//! (`convertAssign` into `string` and `sql.NullString`) and its error texts.

use schema_rs::{Error, Result};

use crate::proto::{Rows, Value};

/// Go `strconv.Quote` for the column names our queries return (ASCII printable, and
/// alphanumeric non-ASCII characters); anything else is `Unsupported`.
fn quote_column(name: &str) -> Result<String> {
    let mut out = String::with_capacity(name.len() + 2);
    out.push('"');
    for c in name.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            c if !c.is_ascii() && c.is_alphanumeric() => out.push(c),
            _ => {
                return Err(Error::Unsupported(format!(
                    "column name {name:?} needs strconv.Quote escaping"
                )));
            }
        }
    }
    out.push('"');
    Ok(out)
}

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

    /// Scan into a Go `string`.
    pub(crate) fn string(&self, i: usize) -> Result<String> {
        match self.value(i)? {
            Value::Null => {
                let name = self.columns.get(i).map(String::as_str).unwrap_or("");
                Err(Error::Go(format!(
                    "sql: Scan error on column index {i}, name {}: converting NULL to string is unsupported",
                    quote_column(name)?
                )))
            }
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
}

/// `convertAssign` of a non-NULL driver value into a Go string.
fn non_null_string(v: &Value) -> Result<String> {
    match v {
        Value::Bytes(b) => String::from_utf8(b.clone())
            .map_err(|_| Error::Unsupported("value is not valid UTF-8".into())),
        Value::Int(n) => Ok(n.to_string()),
        Value::Uint(n) => Ok(n.to_string()),
        Value::Other(what) => Err(Error::Unsupported(format!(
            "scan of a {what} into a Go string"
        ))),
        Value::Null => Err(Error::Unsupported("NULL into a string".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote() {
        assert_eq!(
            quote_column("key_type").ok().as_deref(),
            Some("\"key_type\"")
        );
        assert_eq!(
            quote_column("GROUP_CONCAT(s.column_name ORDER BY s.seq_in_index SEPARATOR ', ')")
                .ok()
                .as_deref(),
            Some("\"GROUP_CONCAT(s.column_name ORDER BY s.seq_in_index SEPARATOR ', ')\"")
        );
        assert!(quote_column("a\nb").is_err());
    }
}

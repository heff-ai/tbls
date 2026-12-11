//! What `database/sql` does between go-sql-driver and the Go driver code: `rows.Scan`
//! (`convertAssign` into `string` and `sql.NullString`) and its error texts.

use schema_rs::{Error, Result};

use crate::proto::{Rows, Value};

/// Go `%q` of a column name (`strconv.Quote` of Go's bytes).
fn quote_column(name: &str) -> String {
    gojson::quote::quote_bytes_str(&schema_rs::gostr::unescape(name))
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

    /// Column `i` of the row: `i` < the destination count, which [`Scan::new`] checked
    /// against the row width.
    fn value(&self, i: usize) -> Result<&Value> {
        static NULL: Value = Value::Null;
        Ok(self.row.get(i).unwrap_or(&NULL))
    }

    /// Scan into a Go `string`.
    pub(crate) fn string(&self, i: usize) -> Result<String> {
        match self.value(i)? {
            Value::Null => {
                let name = self.columns.get(i).map(String::as_str).unwrap_or("");
                Err(Error::Go(format!(
                    "sql: Scan error on column index {i}, name {}: converting NULL to string is unsupported",
                    quote_column(name)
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

/// `convertAssign` of a non-NULL driver value into a Go string (`[]byte` as Go's bytes,
/// numbers through `asString`, `time.Time` as RFC 3339 with nanoseconds).
fn non_null_string(v: &Value) -> Result<String> {
    Ok(match v {
        Value::Bytes(b) => crate::gobytes::go_value(b),
        Value::Int(n) => n.to_string(),
        Value::Uint(n) => n.to_string(),
        Value::Float32(f) => crate::gobytes::format_float(f64::from(*f), 32),
        Value::Float64(f) => crate::gobytes::format_float(*f, 64),
        Value::Time(t) => {
            crate::gobytes::go_value(&t.format(b"2006-01-02T15:04:05.999999999Z07:00"))
        }
        // `string` and `null_string` handle NULL before.
        Value::Null => String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote() {
        assert_eq!(quote_column("key_type"), "\"key_type\"");
        assert_eq!(
            quote_column("GROUP_CONCAT(s.column_name ORDER BY s.seq_in_index SEPARATOR ', ')"),
            "\"GROUP_CONCAT(s.column_name ORDER BY s.seq_in_index SEPARATOR ', ')\""
        );
        assert_eq!(quote_column("a\nb"), "\"a\\nb\"");
    }
}

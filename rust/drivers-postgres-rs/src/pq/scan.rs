//! Go `database/sql` `Rows.Scan` of the `driver.Value`s lib/pq decoded
//! ([`crate::pq::value`]) into the destination types tbls' driver uses, with database/sql's
//! error texts (`convertAssign`).

use schema_rs::Result;

use crate::pq::array::{scan_null_string_array, scan_string_array};
use crate::pq::conn::Rows;
use crate::pq::value::{self, Value};
use crate::pq::{go, quote};

/// One row of a result, scanned like `rows.Scan(...)`.
pub struct Row<'a> {
    rows: &'a Rows,
    row: &'a [Value],
}

impl<'a> Row<'a> {
    /// `rows.Scan` with `ndest` destinations.
    pub fn new(rows: &'a Rows, row: &'a [Value], ndest: usize) -> Result<Self> {
        if rows.columns.len() != ndest {
            return Err(go(format!(
                "sql: expected {} destination arguments in Scan, not {ndest}",
                rows.columns.len()
            )));
        }
        Ok(Row { rows, row })
    }

    fn name(&self, i: usize) -> &str {
        self.rows
            .columns
            .get(i)
            .map(|c| c.name.as_str())
            .unwrap_or("")
    }

    fn val(&self, i: usize) -> &'a Value {
        static NIL: Value = Value::Nil;
        self.row.get(i).unwrap_or(&NIL)
    }

    fn scan_err(&self, i: usize, msg: &str) -> schema_rs::Error {
        go(format!(
            "sql: Scan error on column index {i}, name {}: {msg}",
            quote(self.name(i)).unwrap_or_default()
        ))
    }

    /// Into a `string`.
    pub fn string(&self, i: usize) -> Result<String> {
        value::to_string(self.val(i))
            .ok_or_else(|| self.scan_err(i, "converting NULL to string is unsupported"))
    }

    /// Into a `sql.NullString` (`None` is not Valid).
    pub fn null_string(&self, i: usize) -> Result<Option<String>> {
        Ok(value::to_string(self.val(i)))
    }

    /// Into a `uint64` (from the text of an `oid`).
    pub fn uint64(&self, i: usize) -> Result<u64> {
        value::to_uint64(self.val(i)).map_err(|e| self.scan_err(i, &e))
    }

    /// Into a `bool` (`driver.Bool.ConvertValue`).
    pub fn bool(&self, i: usize) -> Result<bool> {
        value::to_bool(self.val(i)).map_err(|e| self.scan_err(i, &e))
    }

    /// The `[]byte`/`string` a `pq.Array` scanner parses; `Ok(None)` for NULL.
    fn array_src(&self, i: usize, dest: &str) -> Result<Option<&'a [u8]>> {
        match self.val(i) {
            Value::Nil => Ok(None),
            Value::Bytes(b) | Value::Str(b) => Ok(Some(b)),
            v => Err(self.scan_err(
                i,
                &format!("pq: cannot convert {} to {dest}", v.go_type()),
            )),
        }
    }

    /// Into `pq.Array(&[]sql.NullString)`; `None` is SQL NULL (a nil slice).
    pub fn null_string_array(&self, i: usize) -> Result<Option<Vec<Option<String>>>> {
        let src = self.array_src(i, "[]sql.NullString")?;
        scan_null_string_array(src).map_err(|e| self.wrap(i, e))
    }

    /// Into `pq.Array(&[]string)`; `None` is SQL NULL (a nil slice).
    pub fn string_array(&self, i: usize) -> Result<Option<Vec<String>>> {
        let src = self.array_src(i, "StringArray")?;
        scan_string_array(src).map_err(|e| self.wrap(i, e))
    }

    fn wrap(&self, i: usize, e: schema_rs::Error) -> schema_rs::Error {
        match e {
            schema_rs::Error::Go(m) => self.scan_err(i, &m),
            u => u,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::conn::Column;
    use crate::pq::value::Session;

    fn rows_of(typ: u32, v: Option<&[u8]>) -> Rows {
        let ps = Session::default();
        Rows {
            columns: vec![Column {
                name: "oid".into(),
                oid: typ,
                format: 0,
            }],
            rows: vec![vec![match v {
                None => Value::Nil,
                Some(b) => value::decode(&ps, b, typ, false).unwrap(),
            }]],
            ..Default::default()
        }
    }

    fn scan_oid(typ: u32, v: Option<&[u8]>) -> std::result::Result<u64, String> {
        let rows = rows_of(typ, v);
        match Row::new(&rows, &rows.rows[0], 1).and_then(|r| r.uint64(0)) {
            Ok(n) => Ok(n),
            Err(schema_rs::Error::Go(m)) => Err(m),
            Err(e) => Err(format!("unsupported: {e:?}")),
        }
    }

    #[test]
    fn uint64_scan_errors_like_database_sql() {
        let p = "sql: Scan error on column index 0, name \"oid\": converting driver.Value type";
        assert_eq!(scan_oid(26, Some(b"16384")), Ok(16384));
        assert_eq!(
            scan_oid(26, Some(b"abc")),
            Err(format!("{p} []uint8 (\"abc\") to a uint64: invalid syntax"))
        );
        assert_eq!(
            scan_oid(26, Some(b"+42")),
            Err(format!("{p} []uint8 (\"+42\") to a uint64: invalid syntax"))
        );
        assert_eq!(
            scan_oid(26, Some(b"18446744073709551616")),
            Err(format!(
                "{p} []uint8 (\"18446744073709551616\") to a uint64: value out of range"
            ))
        );
        // lib/pq hands text and varchar over as string.
        assert_eq!(
            scan_oid(25, Some(b"x")),
            Err(format!("{p} string (\"x\") to a uint64: invalid syntax"))
        );
        // int8 (Redshift, Cockroach) is decoded into an int64 first.
        assert_eq!(scan_oid(20, Some(b"42")), Ok(42));
        assert_eq!(
            scan_oid(20, Some(b"-1")),
            Err(format!("{p} int64 (\"-1\") to a uint64: invalid syntax"))
        );
        assert_eq!(
            scan_oid(26, None),
            Err(
                "sql: Scan error on column index 0, name \"oid\": converting NULL to uint64 is unsupported"
                    .into()
            )
        );
    }

    #[test]
    fn decoded_types_into_strings() {
        let s = |typ: u32, v: &[u8]| {
            let r = rows_of(typ, Some(v));
            Row::new(&r, &r.rows[0], 1).and_then(|row| row.string(0))
        };
        assert_eq!(s(16, b"t").unwrap(), "true");
        assert_eq!(s(23, b"7").unwrap(), "7");
        assert_eq!(s(701, b"1.5").unwrap(), "1.5");
        assert_eq!(s(17, b"\\x6869").unwrap(), "hi");
        assert_eq!(
            s(1184, b"2024-05-06 07:08:09+00").unwrap(),
            "2024-05-06T07:08:09Z"
        );
    }

    #[test]
    fn bool_scans_like_database_sql() {
        let b = |typ: u32, v: Option<&[u8]>| {
            let r = rows_of(typ, v);
            Row::new(&r, &r.rows[0], 1).and_then(|row| row.bool(0))
        };
        // lib/pq's textDecode reads `s[0] == 't'`.
        assert_eq!(b(16, Some(b"t")).ok(), Some(true));
        assert_eq!(b(16, Some(b"x")).ok(), Some(false));
        // a text column through strconv.ParseBool
        assert_eq!(b(25, Some(b"true")).ok(), Some(true));
        assert_eq!(
            b(25, Some(b"yes")).err().map(|e| e.to_string()),
            Some("sql: Scan error on column index 0, name \"oid\": sql/driver: couldn't convert \"yes\" into type bool".into())
        );
        assert_eq!(
            b(16, None).err().map(|e| e.to_string()),
            Some("sql: Scan error on column index 0, name \"oid\": sql/driver: couldn't convert <nil> (<nil>) into type bool".into())
        );
    }
}

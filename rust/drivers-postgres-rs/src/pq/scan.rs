//! Go `database/sql` `Rows.Scan` of lib/pq text-format values into the destination types
//! tbls' driver uses, with database/sql's error texts.

use schema_rs::Result;

use crate::pq::array::{scan_null_string_array, scan_string_array};
use crate::pq::conn::Rows;
use crate::pq::strconv::parse_uint;
use crate::pq::{go, quote, unsupported};

/// Types lib/pq's `textDecode` turns into something other than `[]byte`/`string`
/// (bytea, timestamps, dates, times, bool, integers, floats).
const DECODED_OIDS: &[u32] = &[17, 1184, 1114, 1082, 1083, 1266, 16, 20, 23, 21, 700, 701];

/// One row of a result, scanned like `rows.Scan(...)`.
pub struct Row<'a> {
    rows: &'a Rows,
    row: &'a [Option<Vec<u8>>],
}

impl<'a> Row<'a> {
    /// `rows.Scan` with `ndest` destinations.
    pub fn new(rows: &'a Rows, row: &'a [Option<Vec<u8>>], ndest: usize) -> Result<Self> {
        // lib/pq's `rows.Next` decodes every column before `Scan` runs: an empty `bool`
        // value is `s[0]` of an empty slice, and Go panics with a stack trace.
        for (c, v) in rows.columns.iter().zip(row) {
            if c.oid == 16 && v.as_deref().is_some_and(<[u8]>::is_empty) {
                return Err(unsupported(
                    "an empty bool value (lib/pq's textDecode panics)",
                ));
            }
        }
        if rows.columns.len() != ndest {
            return Err(go(format!(
                "sql: expected {} destination arguments in Scan, not {ndest}",
                rows.columns.len()
            )));
        }
        if row.len() != ndest {
            return Err(unsupported("DataRow width differs from RowDescription"));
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

    fn oid(&self, i: usize) -> u32 {
        self.rows.columns.get(i).map(|c| c.oid).unwrap_or(0)
    }

    fn val(&self, i: usize) -> Option<&'a [u8]> {
        self.row.get(i).and_then(|v| v.as_deref())
    }

    fn scan_err(&self, i: usize, msg: &str) -> Result<schema_rs::Error> {
        Ok(go(format!(
            "sql: Scan error on column index {i}, name {}: {msg}",
            quote(self.name(i))?
        )))
    }

    fn text(&self, i: usize) -> Result<Option<String>> {
        if DECODED_OIDS.contains(&self.oid(i)) {
            return Err(unsupported(format!(
                "column {i} has a type lib/pq decodes (oid {})",
                self.oid(i)
            )));
        }
        match self.val(i) {
            None => Ok(None),
            Some(b) => String::from_utf8(b.to_vec())
                .map(Some)
                .map_err(|_| unsupported("value is not UTF-8")),
        }
    }

    /// Into a `string`.
    pub fn string(&self, i: usize) -> Result<String> {
        match self.text(i)? {
            Some(s) => Ok(s),
            None => Err(self.scan_err(i, "converting NULL to string is unsupported")?),
        }
    }

    /// Into a `sql.NullString` (`None` is not Valid).
    pub fn null_string(&self, i: usize) -> Result<Option<String>> {
        self.text(i)
    }

    /// Into a `uint64` (from the text of an `oid`).
    pub fn uint64(&self, i: usize) -> Result<u64> {
        match self.text(i)? {
            Some(s) => {
                // database/sql `convertAssign`: `strconv.ParseUint(s, 10, 64)`, then
                // "converting driver.Value type %T (%q) to a uint64: %v" with `strconvErr`.
                let why = match parse_uint("ParseUint", &s, 64)? {
                    Ok(n) => return Ok(n),
                    Err(e) if e.ends_with(": value out of range") => "value out of range",
                    Err(_) => "invalid syntax",
                };
                // lib/pq returns `string` for char, varchar and text, `[]byte` otherwise.
                let ty = if matches!(self.oid(i), 18 | 25 | 1043) {
                    "string"
                } else {
                    "[]uint8"
                };
                Err(self.scan_err(
                    i,
                    &format!(
                        "converting driver.Value type {ty} ({}) to a uint64: {why}",
                        quote(&s)?
                    ),
                )?)
            }
            None => Err(self.scan_err(i, "converting NULL to uint64 is unsupported")?),
        }
    }

    /// Into a `bool` (lib/pq decodes a `bool` column as `s[0] == 't'`).
    pub fn bool(&self, i: usize) -> Result<bool> {
        if self.oid(i) != 16 {
            return Err(unsupported("bool scan of a non-bool column"));
        }
        match self.val(i) {
            Some(b) => Ok(b.first() == Some(&b't')),
            None => Err(unsupported("bool scan of NULL")),
        }
    }

    /// Into `pq.Array(&[]sql.NullString)`; `None` is SQL NULL (a nil slice).
    pub fn null_string_array(&self, i: usize) -> Result<Option<Vec<Option<String>>>> {
        if DECODED_OIDS.contains(&self.oid(i)) {
            return Err(unsupported("array scan of a decoded type"));
        }
        scan_null_string_array(self.val(i)).map_err(|e| self.wrap(i, e))
    }

    /// Into `pq.Array(&[]string)`; `None` is SQL NULL (a nil slice).
    pub fn string_array(&self, i: usize) -> Result<Option<Vec<String>>> {
        if DECODED_OIDS.contains(&self.oid(i)) {
            return Err(unsupported("array scan of a decoded type"));
        }
        scan_string_array(self.val(i)).map_err(|e| self.wrap(i, e))
    }

    fn wrap(&self, i: usize, e: schema_rs::Error) -> schema_rs::Error {
        match e {
            schema_rs::Error::Go(m) => self.scan_err(i, &m).unwrap_or_else(|e| e),
            u => u,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::conn::Column;

    fn scan_oid(typ: u32, v: Option<&[u8]>) -> std::result::Result<u64, String> {
        let rows = Rows {
            columns: vec![Column {
                name: "oid".into(),
                oid: typ,
            }],
            rows: vec![vec![v.map(<[u8]>::to_vec)]],
            err: None,
        };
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
        // strconv.ParseUint reports the overflow before it reaches the bad byte.
        assert_eq!(
            scan_oid(26, Some(b"99999999999999999999x")),
            Err(format!(
                "{p} []uint8 (\"99999999999999999999x\") to a uint64: value out of range"
            ))
        );
        assert_eq!(
            scan_oid(26, Some(b"")),
            Err(format!("{p} []uint8 (\"\") to a uint64: invalid syntax"))
        );
        // lib/pq hands text and varchar over as string.
        assert_eq!(
            scan_oid(25, Some(b"x")),
            Err(format!("{p} string (\"x\") to a uint64: invalid syntax"))
        );
        assert_eq!(
            scan_oid(26, None),
            Err(
                "sql: Scan error on column index 0, name \"oid\": converting NULL to uint64 is unsupported"
                    .into()
            )
        );
    }

    /// lib/pq's `textDecode` reads `s[0] == 't'` for every bool column in `rows.Next`:
    /// any first byte but `t` is false, and an empty value panics in Go (declined, even
    /// when an earlier column would fail to scan).
    #[test]
    fn bool_decode_like_lib_pq() {
        let rows = |v: &[u8]| Rows {
            columns: vec![
                Column {
                    name: "n".into(),
                    oid: 19,
                },
                Column {
                    name: "b".into(),
                    oid: 16,
                },
            ],
            rows: vec![vec![None, Some(v.to_vec())]],
            err: None,
        };
        for (v, want) in [
            (&b"t"[..], true),
            (b"true", true),
            (b"f", false),
            (b"x", false),
            (b"T", false),
        ] {
            let r = rows(v);
            assert_eq!(
                Row::new(&r, &r.rows[0], 2).and_then(|row| row.bool(1)).ok(),
                Some(want)
            );
        }
        let r = rows(b"");
        assert!(matches!(
            Row::new(&r, &r.rows[0], 2),
            Err(schema_rs::Error::Unsupported(_))
        ));
        // before database/sql's destination count check
        assert!(matches!(
            Row::new(&r, &r.rows[0], 5),
            Err(schema_rs::Error::Unsupported(_))
        ));
    }
}

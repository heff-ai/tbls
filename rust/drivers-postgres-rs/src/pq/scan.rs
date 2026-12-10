//! Go `database/sql` `Rows.Scan` of lib/pq text-format values into the destination types
//! tbls' driver uses, with database/sql's error texts.

use schema_rs::Result;

use crate::pq::array::{scan_null_string_array, scan_string_array};
use crate::pq::conn::Rows;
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
            Some(s) => s
                .parse::<u64>()
                .ok()
                .filter(|_| s.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| unsupported(format!("uint64 scan of {s:?}"))),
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

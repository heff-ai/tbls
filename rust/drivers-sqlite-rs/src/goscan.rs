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

/// Go `strconv.Quote` of a column name (`%q` in database/sql's Scan errors).
fn quote_column(name: &str) -> Result<String> {
    Ok(gojson::quote::quote_str(name))
}

/// Go `strconv.FormatFloat(f, 'g', -1, 64)` (database/sql's `asString` of a float64): the
/// shortest digits that read back as `f`, `%e` form when the exponent is below -4 or at
/// least 6 (`eprec = 6` for the shortest form).
pub(crate) fn go_format_float_g(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f < 0.0 {
            "-Inf".into()
        } else {
            "+Inf".into()
        };
    }
    if f == 0.0 {
        return if f.is_sign_negative() {
            "-0".into()
        } else {
            "0".into()
        };
    }
    let e = format!("{:e}", f.abs());
    let (m, x) = e.split_once('e').unwrap_or((&e, "0"));
    let digits: String = m.chars().filter(char::is_ascii_digit).collect();
    let exp: i32 = x.parse().unwrap_or(0);
    let nd = i32::try_from(digits.len()).unwrap_or(1);
    let mut out = String::new();
    if f < 0.0 {
        out.push('-');
    }
    if !(-4..6).contains(&exp) {
        // %e with the shortest digits.
        let (first, rest) = digits.split_at(1);
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        out.push('e');
        out.push(if exp < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", exp.unsigned_abs()));
        return out;
    }
    let dp = exp + 1;
    if dp <= 0 {
        out.push_str("0.");
        for _ in 0..-dp {
            out.push('0');
        }
        out.push_str(&digits);
    } else if dp >= nd {
        out.push_str(&digits);
        for _ in 0..(dp - nd) {
            out.push('0');
        }
    } else {
        let k = usize::try_from(dp).unwrap_or(0);
        out.push_str(digits.get(..k).unwrap_or_default());
        out.push('.');
        out.push_str(digits.get(k..).unwrap_or_default());
    }
    out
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
        // `Scan::new` checked the destination count against the row.
        self.row.get(i).ok_or_else(|| {
            Error::Go(format!(
                "sqlite: internal error: scan of missing column {i}"
            ))
        })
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
            // convertAssign: strconv.ParseInt of the value's text.
            other => {
                let (ty, text) = match other {
                    GoValue::Text(t) => ("string", t.clone()),
                    GoValue::Blob(b) => ("[]uint8", b.clone()),
                    GoValue::Real(f) => ("float64", go_format_float_g(*f)),
                    GoValue::Int(_) | GoValue::Null => ("int64", String::new()),
                };
                parse_go_int(&text).map_err(|why| {
                    match self.err(
                        i,
                        &format!(
                            "converting driver.Value type {ty} ({}) to a int: {why}",
                            gojson::quote::quote_str(&text)
                        ),
                    ) {
                        Ok(e) | Err(e) => e,
                    }
                })
            }
        }
    }
}

fn non_null_string(v: &GoValue) -> Result<String> {
    match v {
        GoValue::Int(n) => Ok(n.to_string()),
        GoValue::Text(s) | GoValue::Blob(s) => Ok(s.clone()),
        GoValue::Real(f) => Ok(go_format_float_g(*f)),
        // The callers handle NULL before.
        GoValue::Null => Err(Error::Go(
            "sqlite: internal error: NULL scanned as a non-NULL string".into(),
        )),
    }
}

/// `strconv.ParseInt(s, 10, 64)`'s error word (`invalid syntax`, `value out of range`).
fn parse_go_int(s: &str) -> std::result::Result<i64, &'static str> {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'+') => (false, s.get(1..).unwrap_or_default()),
        Some(b'-') => (true, s.get(1..).unwrap_or_default()),
        _ => (false, s),
    };
    if digits.is_empty() {
        return Err("invalid syntax");
    }
    let mut v: u64 = 0;
    for c in digits.bytes() {
        if !c.is_ascii_digit() {
            return Err("invalid syntax");
        }
        v = v
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(c - b'0')))
            .ok_or("value out of range")?;
    }
    if neg {
        if v > 1u64 << 63 {
            return Err("value out of range");
        }
        Ok(0i64.wrapping_sub_unsigned(v))
    } else {
        i64::try_from(v).map_err(|_| "value out of range")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go 1.27 `strconv.FormatFloat(f, 'g', -1, 64)`.
    #[test]
    fn format_float_g() {
        for (f, want) in [
            (1234567.0, "1.234567e+06"),
            (100000.0, "100000"),
            (1e21, "1e+21"),
            (1e20, "1e+20"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.5, "1.5"),
            (-2.25e-7, "-2.25e-07"),
            (123456.7, "123456.7"),
            (1e6, "1e+06"),
        ] {
            assert_eq!(go_format_float_g(f), want);
        }
    }

    #[test]
    fn parse_int_words() {
        assert_eq!(parse_go_int("12"), Ok(12));
        assert_eq!(parse_go_int("-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(
            parse_go_int("9223372036854775808"),
            Err("value out of range")
        );
        assert_eq!(parse_go_int("1.5"), Err("invalid syntax"));
        assert_eq!(parse_go_int(""), Err("invalid syntax"));
    }
}

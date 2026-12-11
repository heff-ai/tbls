//! The parts of Go's `database/sql` (go1.27.3) that the driver relies on: the connection
//! pool (LIFO free list, `maxIdle` 2, a new session whenever every pooled connection is
//! busy, `IsValid` checked when a connection comes back), `Query`/`QueryRow`/`Rows.Next`
//! /`Rows.Close`, and `Scan` into `string`, `sql.NullString` and `int` (`convertAssign`).

use schema_rs::{Error, Result};

use crate::arrow::Value;
use crate::goutil::go_quote;
use crate::sqlgo::{Conn, Connector, Rows};

/// `sql.DB`.
pub struct Db {
    pub connector: Connector,
    free: Vec<Conn>,
    closed: bool,
}

const MAX_IDLE: usize = 2;

/// A scan destination.
pub enum Dest<'a> {
    Str(&'a mut String),
    NullStr(&'a mut Option<String>),
    Int(&'a mut i64),
}

/// `sql.Rows` (holding its connection until closed).
pub struct DbRows {
    conn: Option<Conn>,
    rows: Rows,
    /// `lastcols` length (None until the first Next).
    ncols: Option<usize>,
    columns: Vec<String>,
    last: Option<Vec<Value>>,
    lasterr: Option<Error>,
    closed: bool,
}

impl Db {
    pub fn new(connector: Connector) -> Db {
        Db {
            connector,
            free: Vec::new(),
            closed: false,
        }
    }

    fn conn(&mut self) -> Result<Conn> {
        if let Some(c) = self.free.pop() {
            return Ok(c);
        }
        self.connector.connect()
    }

    /// `putConn` (with `validateConnection`).
    fn put(&mut self, conn: Conn) -> Result<()> {
        if self.closed || !conn.valid() || self.free.len() >= MAX_IDLE {
            let mut c = conn;
            return self.connector.close(&mut c);
        }
        self.free.push(conn);
        Ok(())
    }

    /// `db.Query(query, args...)`.
    ///
    /// `DB.retry`: an error that is `driver.ErrBadConn` (an "Invalid SessionHandle" from the
    /// server) closes that connection and runs the query again, twice with a cached or new
    /// connection, then once with a new one.
    pub fn query(&mut self, q: &str, args: &[&str]) -> Result<DbRows> {
        const MAX_BAD_CONN_RETRIES: usize = 2;
        let mut attempt = 0;
        loop {
            let always_new = attempt == MAX_BAD_CONN_RETRIES;
            let mut conn = if always_new {
                self.connector.connect()?
            } else {
                self.conn()?
            };
            self.connector.take_bad_conn();
            match self.connector.query(&mut conn, q, args) {
                Ok(rows) => {
                    return Ok(DbRows {
                        conn: Some(conn),
                        rows,
                        ncols: None,
                        columns: Vec::new(),
                        last: None,
                        lasterr: None,
                        closed: false,
                    });
                }
                Err(e) => {
                    if e.is_unsupported() {
                        return Err(e);
                    }
                    if self.connector.take_bad_conn() {
                        // putConn(dc, ErrBadConn): the driver connection is closed.
                        self.connector
                            .close(&mut conn)
                            .or_else(|e2| if e2.is_unsupported() { Err(e2) } else { Ok(()) })?;
                        if always_new {
                            return Err(e);
                        }
                        attempt += 1;
                        continue;
                    }
                    self.put(conn)?;
                    return Err(e);
                }
            }
        }
    }

    /// `db.QueryRow(query, args...).Scan(dest...)`.
    pub fn query_row_scan(&mut self, q: &str, args: &[&str], dest: &mut [Dest<'_>]) -> Result<()> {
        let mut rows = self.query(q, args)?;
        let r = (|| {
            if !rows.next(self)? {
                if let Some(e) = rows.err() {
                    return Err(e);
                }
                return Err(Error::Go("sql: no rows in result set".into()));
            }
            rows.scan(dest)?;
            rows.close(self)
        })();
        match r {
            Ok(()) => Ok(()),
            Err(e) => {
                rows.close(self)
                    .map_err(|e2| if e2.is_unsupported() { e2 } else { e.clone() })?;
                Err(e)
            }
        }
    }

    /// `db.Close()`: CloseSession on every pooled connection.
    pub fn close(&mut self) -> Result<()> {
        self.closed = true;
        let free = std::mem::take(&mut self.free);
        let mut res = Ok(());
        for mut c in free {
            if let Err(e) = self.connector.close(&mut c)
                && e.is_unsupported()
            {
                res = Err(e);
            }
        }
        res
    }
}

impl DbRows {
    /// `rows.Next()`. `Err` only for a recorded Go panic; Go errors are kept for
    /// [`DbRows::err`].
    pub fn next(&mut self, db: &mut Db) -> Result<bool> {
        if self.closed {
            return Ok(false);
        }
        let Some(conn) = self.conn.as_mut() else {
            return Ok(false);
        };
        if self.ncols.is_none() {
            // rs.rowsi.Columns(): errors are swallowed (an empty column list).
            match self.rows.columns(&db.connector, conn) {
                Ok(c) => {
                    self.ncols = Some(c.len());
                    self.columns = c;
                }
                Err(e) if e.is_unsupported() => return Err(e),
                Err(_) => self.ncols = Some(0),
            }
        }
        // ScanRow fails on a value error: rows.Next returns false with that error.
        let next = match self.rows.next(&db.connector, conn) {
            Ok(Some(v)) => match v.iter().find_map(|x| match x {
                Value::Error(e) => Some(e.clone()),
                _ => None,
            }) {
                Some(e) => Err(Error::Go(e)),
                None => Ok(Some(v)),
            },
            r => r,
        };
        match next {
            Ok(Some(mut v)) => {
                v.resize(self.ncols.unwrap_or(0), Value::Nil);
                self.last = Some(v);
                Ok(true)
            }
            Ok(None) => {
                self.close(db)
                    .or_else(|e| if e.is_unsupported() { Err(e) } else { Ok(()) })?;
                Ok(false)
            }
            Err(e) if e.is_unsupported() => Err(e),
            Err(e) => {
                self.lasterr = Some(e);
                self.close(db)
                    .or_else(|e| if e.is_unsupported() { Err(e) } else { Ok(()) })?;
                Ok(false)
            }
        }
    }

    /// `rows.Err()`.
    pub fn err(&self) -> Option<Error> {
        self.lasterr.clone()
    }

    /// `rows.Close()`: closes the driver rows (CloseOperation when needed) and returns the
    /// connection to the pool.
    pub fn close(&mut self, db: &mut Db) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let Some(mut conn) = self.conn.take() else {
            return Ok(());
        };
        db.connector.take_bad_conn();
        let r = self.rows.close(&db.connector, &mut conn);
        if let Err(e) = &r
            && e.is_unsupported()
        {
            return r;
        }
        if r.is_err() && db.connector.take_bad_conn() {
            // releaseConn(ErrBadConn): the connection is closed, not pooled.
            db.connector
                .close(&mut conn)
                .or_else(|e2| if e2.is_unsupported() { Err(e2) } else { Ok(()) })?;
            return r;
        }
        db.put(conn)?;
        r
    }

    /// The column names (`rows.Columns()` after the first Next).
    pub fn column_names(&self) -> &[String] {
        &self.columns
    }

    /// Scan one column of the current row into a `sql.NullString`.
    pub fn scan_null_string(&self, i: usize) -> Result<Option<String>> {
        let Some(v) = self.last.as_ref().and_then(|l| l.get(i)) else {
            return Err(Error::Go("sql: Scan called without calling Next".into()));
        };
        let mut out = None;
        convert_assign(&mut Dest::NullStr(&mut out), v)?;
        Ok(out)
    }

    /// `rows.Scan(dest...)`.
    pub fn scan(&mut self, dest: &mut [Dest<'_>]) -> Result<()> {
        if self.closed {
            return Err(self
                .lasterr
                .clone()
                .unwrap_or_else(|| Error::Go("sql: Rows are closed".into())));
        }
        let Some(last) = &self.last else {
            return Err(Error::Go("sql: Scan called without calling Next".into()));
        };
        if dest.len() != last.len() {
            return Err(Error::Go(format!(
                "sql: expected {} destination arguments in Scan, not {}",
                last.len(),
                dest.len()
            )));
        }
        for (i, (d, v)) in dest.iter_mut().zip(last.iter()).enumerate() {
            if let Err(e) = convert_assign(d, v) {
                let name = self.columns.get(i).cloned().unwrap_or_default();
                return Err(match e {
                    Error::Go(m) => Error::Go(format!(
                        "sql: Scan error on column index {i}, name {}: {m}",
                        go_quote(&name)
                    )),
                    u => u,
                });
            }
        }
        Ok(())
    }
}

fn go_type(v: &Value) -> &'static str {
    match v {
        Value::Nil => "<nil>",
        Value::Str(_) => "string",
        Value::Bytes(_) => "[]uint8",
        Value::Int(_) => "int64",
        Value::Bool(_) => "bool",
        Value::Float64(_) => "float64",
        Value::Float32(_) => "float32",
        Value::Time(_) => "time.Time",
        Value::Error(_) => "<nil>",
    }
}

/// `convertAssign` for the destinations used.
fn convert_assign(d: &mut Dest<'_>, v: &Value) -> Result<()> {
    if let Value::Error(m) = v {
        return Err(Error::Go(m.clone()));
    }
    let as_string = |v: &Value| -> Result<String> {
        Ok(match v {
            Value::Str(s) => s.clone(),
            Value::Bytes(b) => crate::arrow::go_string(b),
            Value::Int(i) => i.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Float64(f) => crate::govalue::format_float_g(*f, false),
            Value::Float32(f) => crate::govalue::format_float_g(f64::from(*f), true),
            // A time.Time into a string: RFC3339Nano (asString's %v is used only for
            // other destinations, rejected below).
            Value::Time(t) => t.rfc3339_nano(),
            _ => String::new(),
        })
    };
    match d {
        Dest::Str(s) => {
            if *v == Value::Nil {
                return Err(Error::Go("converting NULL to string is unsupported".into()));
            }
            **s = as_string(v)?;
        }
        Dest::NullStr(s) => {
            if *v == Value::Nil {
                **s = None;
            } else {
                **s = Some(as_string(v)?);
            }
        }
        Dest::Int(i) => {
            if *v == Value::Nil {
                return Err(Error::Go("converting NULL to int is unsupported".into()));
            }
            // asString: a time.Time is formatted with %v (t.String()).
            let s = match v {
                Value::Time(t) => t.string(),
                _ => as_string(v)?,
            };
            match crate::goutil::atoi(&s) {
                Ok(x) => **i = x,
                Err(e) => {
                    let reason = if e.ends_with("value out of range") {
                        "value out of range"
                    } else {
                        "invalid syntax"
                    };
                    return Err(Error::Go(format!(
                        "converting driver.Value type {} ({}) to a int: {reason}",
                        go_type(v),
                        go_quote(&s)
                    )));
                }
            }
        }
    }
    Ok(())
}

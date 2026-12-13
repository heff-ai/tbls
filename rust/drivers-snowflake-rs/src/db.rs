//! The parts of Go's `database/sql` tbls goes through with gosnowflake: `sql.Open` (the
//! connector parses the DSN), the connection pool (LIFO reuse of idle connections, at most
//! two kept idle, a new login whenever every connection is busy), `Ping`, `Query`,
//! `QueryRow`, `Rows.Scan` conversions to `string` / `sql.NullString`, and `DB.Close`.

use crate::Options;
use crate::config::{self, Config};
use crate::conn::{Arg, Conn, Rows};
use crate::errors::{Result, go};

/// `sql.DB` over gosnowflake.
pub struct Db {
    cfg: Config,
    opts: Options,
    free: Vec<Conn>,
}

/// A checked-out connection whose rows are still being read (`*sql.Rows` keeps it busy).
pub struct Held {
    conn: Conn,
}

const MAX_IDLE: usize = 2;

impl Db {
    /// `sql.Open("snowflake", dsn)`: `OpenConnector` parses the DSN.
    pub fn open(dsn: &str, opts: Options) -> Result<Db> {
        // gosnowflake's package init (credential cache directory, ADR-019): only when a
        // Snowflake DSN is used. Its warning for an unusable `SF_TEMPORARY_CREDENTIAL_CACHE_DIR`
        // is written now, before anything the connection logs (Go writes it at start-up).
        if let Some(w) = crate::credcache::package_init() {
            gostdio::print(gostdio::Stream::Stderr, &schema_rs::gostr::unescape(&w));
        }
        let cfg = config::parse_dsn(dsn)?;
        Ok(Db {
            cfg,
            opts,
            free: Vec::new(),
        })
    }

    /// `db.conn(ctx, cachedOrNewConn)`.
    fn conn(&mut self) -> Result<Conn> {
        if let Some(c) = self.free.pop() {
            return Ok(c);
        }
        // Connector.Connect: FillMissingConfigParameters on a copy, then OpenWithConfig.
        let mut cfg = self.cfg.clone();
        config::fill_missing_config_parameters_logged(&mut cfg, &self.opts.logger)?;
        Conn::open(cfg, &self.opts)
    }

    /// `putConn`: back to the idle list, or closed when two are idle already.
    fn put(&mut self, c: Conn) {
        if self.free.len() < MAX_IDLE {
            self.free.push(c);
        } else {
            c.close();
        }
    }

    /// `db.Ping()`.
    pub fn ping(&mut self) -> Result<()> {
        let mut c = self.conn()?;
        let r = c.ping();
        self.put(c);
        r
    }

    /// `db.Query(sql, args...)` whose rows are read to the end at once.
    pub fn query(&mut self, sql: &str, args: &[Arg]) -> Result<Rows> {
        let mut c = self.conn()?;
        let r = c.query(sql, args);
        self.put(c);
        r
    }

    /// `db.Query(sql, args...)` whose rows stay open while other queries run: the
    /// connection stays busy until [`Db::release`].
    pub fn query_held(&mut self, sql: &str, args: &[Arg]) -> Result<(Rows, Held)> {
        let mut c = self.conn()?;
        match c.query(sql, args) {
            Ok(r) => Ok((r, Held { conn: c })),
            Err(e) => {
                self.put(c);
                Err(e)
            }
        }
    }

    /// The rows of a [`Db::query_held`] are done (`Rows.Next` returned false or
    /// `Rows.Close`).
    pub fn release(&mut self, h: Held) {
        self.put(h.conn);
    }

    /// `db.Close()`: closes the idle connections in pool order.
    pub fn close(mut self) {
        for c in std::mem::take(&mut self.free) {
            c.close();
        }
    }
}

/// `Rows.Scan` destination kinds tbls uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dest {
    /// `*string`
    Str,
    /// `*sql.NullString`
    NullStr,
}

/// `Rows.Scan(dest...)` of one row.
pub fn scan(rows: &Rows, row: usize, dests: &[Dest]) -> Result<Vec<Option<String>>> {
    if dests.len() != rows.columns.len() {
        return Err(go(format!(
            "sql: expected {} destination arguments in Scan, not {}",
            rows.columns.len(),
            dests.len()
        )));
    }
    // Callers scan only rows they iterated to.
    let r = rows
        .rows
        .get(row)
        .ok_or_else(|| crate::errors::internal("scan past the last row"))?;
    let mut out = Vec::with_capacity(dests.len());
    for (i, d) in dests.iter().enumerate() {
        let v = r.get(i).cloned().flatten();
        if v.is_none() && *d == Dest::Str {
            let name = rows.columns.get(i).map(|c| c.name.as_str()).unwrap_or("");
            rows.columns_again();
            let q = gojsonc::quote::quote_str(name);
            return Err(go(format!(
                "sql: Scan error on column index {i}, name {q}: converting NULL to string is unsupported"
            )));
        }
        out.push(v);
    }
    Ok(out)
}

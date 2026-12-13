//! Port of `drivers/clickhouse/clickhouse.go`.

use std::collections::BTreeMap;
use std::sync::Mutex;

use schema_rs::{Column, Constraint, Dict, Driver, DriverMeta, Error, Function, Index, Result};
use schema_rs::{Schema, Table};

use crate::dsn::{self, OpenStrategy, Options, Protocol};
use crate::http::HttpConn;
use crate::native::{Conn, ConnError, QueryResult, Row};
use crate::slog::{Logger, Val};

/// A `stdConnect`: native or HTTP.
#[derive(Debug)]
pub enum Transport {
    Native(Box<Conn>),
    Http(Box<HttpConn>),
}

impl Transport {
    fn query(&mut self, q: &str, args: &[&str]) -> std::result::Result<QueryResult, ConnError> {
        match self {
            Transport::Native(c) => c.query_conn(q, args),
            Transport::Http(c) => c.query_conn(q, args),
        }
    }

    fn ping(&mut self) -> Result<()> {
        match self {
            Transport::Native(c) => c.ping_conn().map_err(|e| e.err),
            Transport::Http(c) => c.ping(),
        }
    }

    /// `stdConnect.healthCheck`: why the connection cannot be used (`None`: healthy).
    fn health_check(&mut self) -> Option<String> {
        match self {
            Transport::Native(c) => c.health_check(),
            // httpConnect: healthy while it has a client.
            Transport::Http(_) => None,
        }
    }
}

/// `stdConnOpener.Connect` for connection `conn_id` (`globalConnID`): try the addresses in
/// the strategy's order; the last error is returned. Returns the transport and the std
/// driver's logger for it (`conn_num`, `addr`).
fn connect_logged(opt: &Options, conn_id: usize, std_log: &Logger) -> Result<(Transport, Logger)> {
    let n = opt.addrs.len();
    let base = Logger::new(opt.debug);
    let mut last = Error::Go("clickhouse: no valid address supplied".into());
    for i in 0..n {
        let num = match opt.open_strategy {
            OpenStrategy::InOrder => i,
            OpenStrategy::RoundRobin => (conn_id + i) % n,
            // Go draws a random address for each attempt (`rand.Int()`); the port tries
            // them in order, which is one of Go's draws (ADR-026).
            OpenStrategy::Random => i,
        };
        let addr = &opt.addrs[num];
        let r = match opt.protocol {
            Protocol::Native => Conn::open_logged(opt, addr, conn_id as u64, &base)
                .map(|c| Transport::Native(Box::new(c))),
            Protocol::Http => HttpConn::open_logged(opt, addr, conn_id as u64, &base)
                .map(|c| Transport::Http(Box::new(c))),
        };
        match r {
            Ok(t) => {
                let l = std_log.with(&[("conn_num", Val::from(num)), ("addr", Val::from(addr))]);
                return Ok((t, l));
            }
            Err(Error::Go(e)) => {
                std_log.error(
                    "connection error",
                    &[
                        ("addr", Val::from(addr)),
                        ("conn_id", Val::from(conn_id)),
                        ("error", Val::from(&e)),
                    ],
                );
                last = Error::Go(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// `stdConnOpener.Connect` for tbls' first connection (`connID` 1).
pub fn connect(opt: &Options) -> Result<Transport> {
    let std_log = Logger::new(opt.debug).with(&[("component", Val::from("std-driver"))]);
    connect_logged(opt, 1, &std_log).map(|(t, _)| t)
}

/// `database/sql`'s pool as tbls uses it: one connection at a time, reused while healthy;
/// `driver.ErrBadConn` (a failed health check, a broken connection) retries on a cached or
/// new connection twice, then once on a new one (`DB.retry`), else `driver: bad connection`.
#[derive(Debug)]
struct Pool {
    /// `None`: a transport given to [`ClickHouse::new`] (no new connections).
    opt: Option<Options>,
    std_log: Logger,
    free: Option<(Transport, Logger)>,
    /// `driverConn.needReset`: the free connection was used (`ResetSession` before reuse).
    need_reset: bool,
    /// `globalConnID`.
    conn_ids: usize,
}

/// `driver.ErrBadConn` or another error.
enum Fail {
    BadConn,
    Err(Error),
}

const BAD_CONN: &str = "driver: bad connection";

/// The health check's reason when bytes are waiting on the socket (`connCheck`).
const UNEXPECTED_READ: &str = "clickhouse: connection check failed: unexpected read from socket";

impl Pool {
    /// `DB.conn(ctx, strategy)`.
    fn conn(&mut self, always_new: bool) -> std::result::Result<(Transport, Logger), Fail> {
        if !always_new && let Some((mut t, log)) = self.free.take() {
            if self.need_reset
                && let Some(reason) = t.health_check()
            {
                log.debug(
                    "resetting session because connection is bad",
                    &[("reason", Val::from(reason))],
                );
                return Err(Fail::BadConn);
            }
            return Ok((t, log));
        }
        self.free = None;
        let Some(opt) = &self.opt else {
            return Err(Fail::BadConn);
        };
        self.conn_ids += 1;
        connect_logged(opt, self.conn_ids, &self.std_log).map_err(Fail::Err)
    }

    fn put(&mut self, t: Transport, log: Logger) {
        self.free = Some((t, log));
        self.need_reset = true;
    }

    /// `DB.retry`.
    fn retry<T>(
        &mut self,
        mut f: impl FnMut(&mut Transport, &Logger) -> std::result::Result<T, Fail>,
    ) -> Result<T> {
        for attempt in 0..3 {
            let (mut t, log) = match self.conn(attempt == 2) {
                Ok(c) => c,
                Err(Fail::BadConn) => continue,
                Err(Fail::Err(e)) => return Err(e),
            };
            match f(&mut t, &log) {
                Ok(v) => {
                    self.put(t, log);
                    return Ok(v);
                }
                Err(Fail::BadConn) => {}
                Err(Fail::Err(e)) => {
                    self.put(t, log);
                    return Err(e);
                }
            }
        }
        Err(Error::Go(BAD_CONN.into()))
    }

    /// `DB.Ping` (`stdDriver.Ping`).
    fn ping(&mut self) -> Result<()> {
        self.retry(|t, log| {
            // The ping is the first use of a connection just opened. A server that sends
            // something right after the handshake (ClickHouse 24 sends the exception for a
            // database that does not exist) races with Go's health check: Go prints the
            // exception the ping reads or, when the bytes arrive before the check,
            // `driver: bad connection`. The port always takes the first outcome (ADR-026):
            // waiting bytes are left for the ping to read.
            if let Some(reason) = t.health_check().filter(|r| r != UNEXPECTED_READ) {
                log.debug("ping: connection is bad", &[("reason", Val::from(reason))]);
                return Err(Fail::BadConn);
            }
            t.ping().map_err(Fail::Err)
        })
    }

    /// `DB.Query` (`stdDriver.QueryContext`) read to the end.
    fn query(&mut self, q: &str, args: &[&str]) -> Result<QueryResult> {
        self.retry(|t, log| {
            if let Some(reason) = t.health_check() {
                log.debug(
                    "query context: connection is bad",
                    &[("reason", Val::from(reason))],
                );
                return Err(Fail::BadConn);
            }
            match t.query(q, args) {
                Ok(r) => Ok(r),
                Err(e) if e.broken => {
                    log.error(
                        "query context got a fatal error, resetting connection",
                        &[("error", Val::from(e.err.to_string()))],
                    );
                    Err(Fail::BadConn)
                }
                Err(e) => {
                    log.error(
                        "query context error",
                        &[("error", Val::from(e.err.to_string()))],
                    );
                    Err(Fail::Err(e.err))
                }
            }
        })
    }
}

/// `shadowTableRe` (`^\.inner_id\.`): the inner tables of materialized views.
fn is_shadow_table(name: &str) -> bool {
    name.starts_with(".inner_id.")
}

const TABLES_QUERY: &str = "
SELECT
    uuid,
    name,
    engine,
    partition_key,
    sorting_key,
    sampling_key,
    primary_key,
    create_table_query,
    comment,
    dependencies_database,
    dependencies_table
FROM system.tables
WHERE database = ?
";

const COLUMNS_QUERY: &str = "
SELECT
    table,
    name,
    type,
    default_kind,
    default_expression,
    is_in_partition_key,
    is_in_sorting_key,
    is_in_primary_key,
    is_in_sampling_key,
    comment
FROM system.columns
WHERE database = ?
ORDER BY table, position
";

const INDEXES_QUERY: &str = "
SELECT
    table,
    name,
    type_full,
    expr
FROM system.data_skipping_indices
WHERE database = ?
ORDER BY table
";

const FUNCTIONS_QUERY: &str = "
SELECT
    name,
    create_query,
    arguments,
    returned_value
FROM system.functions
WHERE origin = 'SQLUserDefined'
";

/// Go `clickhouse.ClickHouse` over its `*sql.DB`.
#[derive(Debug)]
pub struct ClickHouse {
    db: Mutex<Pool>,
}

/// `rows.Scan(...)`: the column count must match.
fn scan_row<'a>(
    res: &'a QueryResult,
    row: (&'a crate::native::Block, usize),
    n: usize,
) -> Result<Row<'a>> {
    let r = Row {
        block: row.0,
        i: row.1,
    };
    if r.width() != n {
        return Err(Error::Go(format!(
            "sql: expected {} destination arguments in Scan, not {n}",
            res.header.len()
        )));
    }
    Ok(r)
}

impl ClickHouse {
    /// Go `New(db)` over one connection (no new connections are made).
    pub fn new(db: Transport) -> Self {
        let log = Logger::new(false);
        ClickHouse {
            db: Mutex::new(Pool {
                opt: None,
                std_log: log.clone(),
                free: Some((db, log)),
                need_reset: false,
                conn_ids: 1,
            }),
        }
    }

    /// What `datasource.Analyze` does for a `clickhouse://` URL before `New`:
    /// `dburl.Open` (= `sql.Open("clickhouse", driver_dsn)`) and `db.Ping()`, i.e.
    /// clickhouse-go's DSN parsing, dial, hello, addendum and ping (with `debug=true`, its
    /// log on stdout).
    pub fn open(driver_dsn: &str) -> Result<Self> {
        let opt = dsn::parse(driver_dsn)?;
        let std_log = Logger::new(opt.debug).with(&[("component", Val::from("std-driver"))]);
        let mut pool = Pool {
            opt: Some(opt),
            std_log,
            free: None,
            need_reset: false,
            conn_ids: 0,
        };
        pool.ping()?;
        Ok(ClickHouse {
            db: Mutex::new(pool),
        })
    }

    /// [`ClickHouse::open`] for what `datasource_rs::analyze` returned (dispatch has chosen
    /// this driver for a ClickHouse URL).
    pub fn open_target(t: &datasource_rs::SqlTarget) -> Result<Self> {
        Self::open(&t.driver_dsn)
    }

    fn query(&self, q: &str, args: &[&str]) -> Result<QueryResult> {
        // A poisoned lock means an earlier analysis on this value panicked; the pool is
        // still consistent (each step replaces the free connection whole).
        let mut g = match self.db.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.query(q, args)
    }

    /// Go `Analyze`; text that is not UTF-8 is carried as Go's bytes (ADR-018).
    pub fn analyze(&self, s: &mut Schema) -> Result<()> {
        crate::native::take_go_bytes();
        let r = self.analyze_inner(s);
        if crate::native::take_go_bytes() {
            s.set_holds_go_bytes(true);
        }
        r
    }

    fn analyze_inner(&self, s: &mut Schema) -> Result<()> {
        let d = self.info()?;
        s.driver = Some(d);

        // tables
        let mut str_table_dependencies: Vec<(String, Vec<String>)> = Vec::new();
        let mut table_partition_keys: BTreeMap<String, Constraint> = BTreeMap::new();
        let mut table_sorting_keys: BTreeMap<String, Constraint> = BTreeMap::new();
        let mut table_primary_keys: BTreeMap<String, Constraint> = BTreeMap::new();
        let mut table_sampling_keys: BTreeMap<String, Constraint> = BTreeMap::new();
        let mut filtered: Vec<String> = Vec::new();

        let name = s.name.clone();
        let table_rows = self.query(TABLES_QUERY, &[&name])?;
        for row in table_rows.rows() {
            let sc = scan_row(&table_rows, row, 11)?;
            let _table_uuid = sc.string(0)?;
            let table_name = sc.string(1)?;
            let table_type = sc.string(2)?;
            let table_partition_key = sc.string(3)?;
            let table_sorting_key = sc.string(4)?;
            let table_sampling_key = sc.string(5)?;
            let table_primary_key = sc.string(6)?;
            let table_def = sc.string(7)?;
            let table_comment = sc.string(8)?;
            let _table_dependencies_database = sc.strings(9)?;
            let table_dependencies_table = sc.strings(10)?;

            if is_shadow_table(&table_name) {
                filtered.push(table_name);
                continue;
            }

            s.push_table(Table {
                name: table_name.clone(),
                r#type: table_type,
                def: table_def,
                comment: table_comment,
                ..Default::default()
            });

            let key = |name: &str, def: String, ty: &str| Constraint {
                name: name.to_string(),
                table: Some(table_name.clone()),
                def,
                r#type: ty.to_string(),
                ..Default::default()
            };
            if !table_partition_key.is_empty() {
                table_partition_keys.insert(
                    table_name.clone(),
                    key(
                        "partition key",
                        format!("PARTITION BY ({table_partition_key})"),
                        "PARTITION KEY",
                    ),
                );
            }
            if !table_sorting_key.is_empty() {
                table_sorting_keys.insert(
                    table_name.clone(),
                    key(
                        "sorting key",
                        format!("ORDER BY ({table_sorting_key})"),
                        "SORTING KEY",
                    ),
                );
            }
            if !table_primary_key.is_empty() {
                table_primary_keys.insert(
                    table_name.clone(),
                    key(
                        "primary key",
                        format!("PRIMARY KEY ({table_primary_key})"),
                        "PRIMARY KEY",
                    ),
                );
            }
            if !table_sampling_key.is_empty() {
                table_sampling_keys.insert(
                    table_name.clone(),
                    key(
                        "sampling key",
                        format!("SAMPLE BY ({table_sampling_key})"),
                        "SAMPLING KEY",
                    ),
                );
            }

            // A Go map: a second row with the same name replaces the first.
            match str_table_dependencies
                .iter_mut()
                .find(|(n, _)| *n == table_name)
            {
                Some(e) => e.1 = table_dependencies_table,
                None => str_table_dependencies.push((table_name, table_dependencies_table)),
            }
        }

        // referenced tables (from materialized views)
        referenced_tables(s, &str_table_dependencies)?;

        // columns
        let column_rows = self.query(COLUMNS_QUERY, &[&name])?;
        for row in column_rows.rows() {
            let sc = scan_row(&column_rows, row, 10)?;
            let col_table = sc.string(0)?;
            let col_name = sc.string(1)?;
            let col_type = sc.string(2)?;
            let col_default_kind = sc.string(3)?;
            let col_default_expression = sc.string(4)?;
            let col_is_in_partition_key = sc.bool(5)?;
            let col_is_in_sorting_key = sc.bool(6)?;
            let col_is_in_primary_key = sc.bool(7)?;
            let col_is_in_sampling_key = sc.bool(8)?;
            let col_comment = sc.string(9)?;

            let column_default =
                if !col_default_kind.is_empty() && !col_default_expression.is_empty() {
                    Some(format!("{col_default_kind} {col_default_expression}"))
                } else {
                    None
                };

            if filtered.contains(&col_table) {
                continue;
            }

            let table = s.find_table_by_name(&col_table)?;
            s.push_column(
                table,
                Column {
                    name: col_name.clone(),
                    r#type: col_type,
                    comment: col_comment,
                    default: column_default,
                    nullable: false,
                    ..Default::default()
                },
            );

            for (flag, keys) in [
                (col_is_in_partition_key, &mut table_partition_keys),
                (col_is_in_sorting_key, &mut table_sorting_keys),
                (col_is_in_primary_key, &mut table_primary_keys),
                (col_is_in_sampling_key, &mut table_sampling_keys),
            ] {
                if flag && let Some(c) = keys.get_mut(&col_table) {
                    c.columns.push(col_name.clone());
                }
            }
        }

        // special constraints (partition, sorting, primary, sampling keys)
        // Go ranges over maps (random order), but each table gets at most one constraint
        // from each map and the four loops run in this order.
        for keys in [
            table_partition_keys,
            table_sorting_keys,
            table_primary_keys,
            table_sampling_keys,
        ] {
            for (table_name, constraint) in keys {
                let table = s.find_table_by_name(&table_name)?;
                s.table_mut(table).constraints.push(constraint);
            }
        }

        // indices
        let index_rows = self.query(INDEXES_QUERY, &[&name])?;
        for row in index_rows.rows() {
            let sc = scan_row(&index_rows, row, 4)?;
            let idx_table = sc.string(0)?;
            let idx_name = sc.string(1)?;
            let idx_type = sc.string(2)?;
            let idx_expression = sc.string(3)?;

            if filtered.contains(&idx_table) {
                continue;
            }

            let table = s.find_table_by_name(&idx_table)?;
            s.table_mut(table).indexes.push(Index {
                name: idx_name,
                def: idx_type,
                table: Some(idx_table),
                columns: Some(vec![idx_expression]),
                ..Default::default()
            });
        }

        // functions
        let function_rows = self.query(FUNCTIONS_QUERY, &[])?;
        for row in function_rows.rows() {
            let sc = scan_row(&function_rows, row, 4)?;
            let func_name = sc.string(0)?;
            let _func_def = sc.string(1)?;
            let func_arguments = sc.string(2)?;
            let func_returned_value = sc.string(3)?;
            s.functions.push(Function {
                name: func_name,
                arguments: func_arguments,
                return_type: func_returned_value,
                ..Default::default()
            });
        }

        Ok(())
    }

    /// Go `Info`.
    pub fn info(&self) -> Result<Driver> {
        let rows = self.query("SELECT version();", &[])?;
        // `QueryRow(...).Scan`: no row is `sql.ErrNoRows`.
        let row = rows
            .rows()
            .next()
            .ok_or_else(|| Error::Go("sql: no rows in result set".into()))?;
        let v = scan_row(&rows, row, 1)?.string(0)?;

        let mut dct = Dict::new();
        dct.merge([("Functions", "Stored procedures and functions")]);
        Ok(Driver {
            name: "clickhouse".to_string(),
            database_version: v,
            meta: Some(DriverMeta {
                dict: Some(dct),
                ..Default::default()
            }),
        })
    }
}

/// The "referenced tables" loop: Go ranges over `strTableDependencies`, a map, so the order
/// of its entries differs between runs (the order of the names inside one entry is the
/// server's). For each table T and each name D in T's `dependencies_table` (the views fed by
/// T), the table named D (looked up in this database only) gets T appended to its referenced
/// tables; the first D not found is Go's error.
///
/// The port ranges over the entries in insertion order (the server's row order, `deps`), one
/// of Go's possible orders (D8, ADR-026): a Go map of up to 8 entries iterates a rotation of
/// its insertion order, and this is the rotation that starts at the first entry.
fn referenced_tables(s: &mut Schema, deps: &[(String, Vec<String>)]) -> Result<()> {
    for (table_name, dependencies) in deps {
        let target = s.find_table_by_name(table_name)?;
        for dependency in dependencies {
            let t = s.find_table_by_name(dependency)?;
            s.table_mut(t).referenced_tables.push(target);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema(names: &[&str]) -> Schema {
        let mut s = Schema::new();
        s.driver = Some(Driver {
            name: "clickhouse".into(),
            ..Default::default()
        });
        for n in names {
            s.push_table(Table {
                name: n.to_string(),
                ..Default::default()
            });
        }
        s
    }

    fn deps(v: &[(&str, &[&str])]) -> Vec<(String, Vec<String>)> {
        v.iter()
            .map(|(t, d)| (t.to_string(), d.iter().map(|x| x.to_string()).collect()))
            .collect()
    }

    fn refs(s: &Schema, name: &str) -> Vec<String> {
        let t = s
            .find_table_by_name(name)
            .unwrap_or_else(|_| panic!("{name}"));
        s.table(t)
            .referenced_tables
            .iter()
            .map(|&r| s.table(r).name.clone())
            .collect()
    }

    #[test]
    fn references_follow_dependencies() {
        // mv2 gets src and other in insertion order (D8).
        let mut s = schema(&["src", "mv1", "mv2", "other"]);
        let d = deps(&[("src", &["mv1", "mv2"]), ("mv1", &[]), ("other", &["mv2"])]);
        assert_eq!(referenced_tables(&mut s, &d), Ok(()));
        assert_eq!(refs(&s, "mv2"), vec!["src", "other"]);
        let mut s = schema(&["src", "mv1", "mv2"]);
        let d = deps(&[("src", &["mv1", "mv2", "mv1"]), ("mv1", &["mv2"])]);
        assert_eq!(referenced_tables(&mut s, &d), Ok(()));
        assert_eq!(refs(&s, "mv2"), vec!["src", "mv1"]);
        let mut s = schema(&["src", "mv1", "mv2"]);
        let d = deps(&[("src", &["mv1", "mv2", "mv1"]), ("mv2", &[])]);
        assert_eq!(referenced_tables(&mut s, &d), Ok(()));
        assert_eq!(refs(&s, "mv1"), vec!["src", "src"]);
        assert_eq!(refs(&s, "mv2"), vec!["src"]);
        assert!(refs(&s, "src").is_empty());
    }

    #[test]
    fn missing_dependencies() {
        // Within one entry the server's order decides: the first missing name.
        let mut s = schema(&["src", "a"]);
        let d = deps(&[("src", &["a", "gone1", "gone2"])]);
        assert_eq!(
            referenced_tables(&mut s, &d),
            Err(Error::Go("not found table 'gone1'".into()))
        );
        // Two entries failing on different names: the first entry's (D8).
        let mut s = schema(&["s1", "s2"]);
        let d = deps(&[("s1", &["gone1"]), ("s2", &["gone2"])]);
        assert_eq!(
            referenced_tables(&mut s, &d),
            Err(Error::Go("not found table 'gone1'".into()))
        );
        // A failure wins over the reference lists.
        let mut s = schema(&["s1", "s2", "x"]);
        let d = deps(&[("s1", &["x"]), ("s2", &["x", "gone"])]);
        assert_eq!(
            referenced_tables(&mut s, &d),
            Err(Error::Go("not found table 'gone'".into()))
        );
    }

    #[test]
    fn shadow_tables() {
        assert!(is_shadow_table(".inner_id.0f0e"));
        assert!(!is_shadow_table(".inner.mv"));
        assert!(!is_shadow_table("x.inner_id.y"));
    }

    /// A server that sends an exception right after the handshake (ClickHouse 24 for a
    /// database that does not exist) before the ping: Go's health check may see the bytes
    /// first (`driver: bad connection`) or the ping reads the exception; the port always
    /// prints the exception (ADR-026), here with the bytes certainly waiting.
    #[test]
    fn exception_waiting_before_the_ping_is_printed() {
        use std::io::{Read, Write};
        fn uv(mut n: u64, out: &mut Vec<u8>) {
            while n >= 0x80 {
                out.push((n as u8 & 0x7f) | 0x80);
                n >>= 7;
            }
            out.push(n as u8);
        }
        fn st(x: &str, out: &mut Vec<u8>) {
            uv(x.len() as u64, out);
            out.extend_from_slice(x.as_bytes());
        }
        fn drain(c: &mut std::net::TcpStream) {
            let mut buf = [0u8; 4096];
            let _ = c.set_read_timeout(Some(std::time::Duration::from_millis(150)));
            while let Ok(n) = c.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let _ = c.set_read_timeout(Some(std::time::Duration::from_millis(30)));
            }
        }
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = l.local_addr().expect("addr").port();
        let (sent_tx, sent_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let Ok((mut c, _)) = l.accept() else { return };
            drain(&mut c);
            let mut hello = vec![0u8];
            st("ClickHouse", &mut hello);
            for v in [24, 4, 54460] {
                uv(v, &mut hello);
            }
            st("UTC", &mut hello);
            st("fake", &mut hello);
            uv(4, &mut hello);
            let _ = c.write_all(&hello);
            drain(&mut c);
            let mut e = vec![2u8];
            e.extend(81i32.to_le_bytes());
            st("DB::Exception", &mut e);
            st("DB::Exception: Database nosuchdb does not exist", &mut e);
            st("stack", &mut e);
            e.push(0);
            let _ = c.write_all(&e);
            let _ = sent_tx.send(());
            drain(&mut c);
        });
        let opt = dsn::parse(&format!("clickhouse://default@127.0.0.1:{port}/nosuchdb"))
            .expect("dsn");
        let std_log = Logger::new(false).with(&[("component", Val::from("std-driver"))]);
        let (t, log) = connect_logged(&opt, 1, &std_log).expect("handshake");
        sent_rx.recv().expect("exception sent");
        std::thread::sleep(std::time::Duration::from_millis(100));
        let mut pool = Pool {
            opt: None,
            std_log,
            free: Some((t, log)),
            need_reset: false,
            conn_ids: 1,
        };
        assert_eq!(
            pool.ping(),
            Err(Error::Go(
                "code: 81, message: Database nosuchdb does not exist".into()
            ))
        );
    }
}

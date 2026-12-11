//! Port of `drivers/clickhouse/clickhouse.go`.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use schema_rs::{Column, Constraint, Dict, Driver, DriverMeta, Error, Function, Index, Result};
use schema_rs::{Schema, Table, TableId};

use crate::dsn::{self, OpenStrategy, Options, Protocol};
use crate::http::HttpConn;
use crate::native::{Conn, QueryResult, Row};

/// A `stdConnect`: native or HTTP.
#[derive(Debug)]
pub enum Transport {
    Native(Box<Conn>),
    Http(Box<HttpConn>),
}

impl Transport {
    fn query(&mut self, q: &str, args: &[&str]) -> Result<QueryResult> {
        match self {
            Transport::Native(c) => c.query(q, args),
            Transport::Http(c) => c.query(q, args),
        }
    }

    fn ping(&mut self) -> Result<()> {
        match self {
            Transport::Native(c) => c.ping(),
            Transport::Http(c) => c.ping(),
        }
    }
}

/// `stdConnOpener.Connect` for tbls' first connection (`connID` 1): try the addresses in
/// the strategy's order; the last error is returned.
pub fn connect(opt: &Options) -> Result<Transport> {
    const CONN_ID: usize = 1;
    let n = opt.addrs.len();
    if opt.debug {
        // stdDriver.Open builds the slog stdout logger before dialing: every failed
        // address is logged (`level=ERROR msg="connection error" ...`), then each packet.
        return Err(unsupported(
            "debug=true: clickhouse-go's debug log on stdout is not ported",
        ));
    }
    if opt.open_strategy == OpenStrategy::Random && n > 1 {
        return Err(unsupported(
            "connection_open_strategy=random with several hosts",
        ));
    }
    let mut last = Error::Go("clickhouse: no valid address supplied".into());
    for i in 0..n {
        let num = match opt.open_strategy {
            OpenStrategy::InOrder | OpenStrategy::Random => i,
            OpenStrategy::RoundRobin => (CONN_ID + i) % n,
        };
        let addr = &opt.addrs[num];
        let r = match opt.protocol {
            Protocol::Native => {
                Conn::open(opt, addr, CONN_ID as u64).map(|c| Transport::Native(Box::new(c)))
            }
            Protocol::Http => HttpConn::open(opt, addr).map(|c| Transport::Http(Box::new(c))),
        };
        match r {
            Ok(t) => return Ok(t),
            Err(Error::Go(e)) => last = Error::Go(e),
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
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

/// Go `clickhouse.ClickHouse`.
#[derive(Debug)]
pub struct ClickHouse {
    db: Mutex<Transport>,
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
    /// Go `New(db)`.
    pub fn new(db: Transport) -> Self {
        ClickHouse { db: Mutex::new(db) }
    }

    /// What `datasource.Analyze` does for a `clickhouse://` URL before `New`:
    /// `dburl.Open` (= `sql.Open("clickhouse", driver_dsn)`) and `db.Ping()`, i.e.
    /// clickhouse-go's DSN parsing, dial, hello, addendum and ping.
    ///
    /// `Unsupported`: what [`dsn::parse`], [`connect`] and the transports decline, and
    /// connection errors whose Go text cannot be reproduced (see [`crate::native`]).
    pub fn open(driver_dsn: &str) -> Result<Self> {
        let opt = dsn::parse(driver_dsn)?;
        let mut conn = connect(&opt)?;
        // The native connection's healthCheck (stdDriver.Ping and every query) fails once
        // the connection is older than ConnMaxLifetime, and database/sql then retries on new
        // connections; the HTTP transport has no such check (only the idle-connection
        // timeout, which changes nothing that is printed).
        if matches!(conn, Transport::Native(_)) && opt.conn_max_lifetime_ns < 1_000_000_000 {
            return Err(unsupported(
                "conn_max_lifetime under a second: Go's health checks at Ping and each query race with it",
            ));
        }
        conn.ping()?;
        Ok(Self::new(conn))
    }

    /// [`ClickHouse::open`] for what `datasource_rs::analyze` returned.
    pub fn open_target(t: &datasource_rs::SqlTarget) -> Result<Self> {
        if t.kind != datasource_rs::DriverKind::Clickhouse || t.sql_driver != "clickhouse" {
            return Err(unsupported(format!(
                "{:?} / database/sql driver {:?} is not clickhouse",
                t.kind, t.sql_driver
            )));
        }
        Self::open(&t.driver_dsn)
    }

    fn conn(&self) -> Result<MutexGuard<'_, Transport>> {
        self.db
            .lock()
            .map_err(|_| unsupported("connection lock poisoned"))
    }

    fn query(&self, q: &str, args: &[&str]) -> Result<QueryResult> {
        self.conn()?.query(q, args)
    }

    /// Go `Analyze`.
    pub fn analyze(&self, s: &mut Schema) -> Result<()> {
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
/// of its entries is random (the order of the names inside one entry is the server's). For
/// each table T and each name D in T's `dependencies_table` (the views fed by T), the table
/// named D (looked up in this database only) gets T appended to its referenced tables; the
/// first D not found is Go's error.
///
/// What is determined is reproduced: the error when every entry that fails fails first on
/// the same name, and the referenced tables when no table receives two different tables.
/// Anything else depends on Go's map order and is `Unsupported`.
fn referenced_tables(s: &mut Schema, deps: &[(String, Vec<String>)]) -> Result<()> {
    let mut appends: Vec<(TableId, TableId)> = Vec::new();
    // The first missing name of each entry that has one.
    let mut first_missing: Vec<&str> = Vec::new();
    for (table_name, dependencies) in deps {
        let target = s.find_table_by_name(table_name)?;
        for dependency in dependencies {
            match s.find_table_by_name(dependency) {
                Ok(t) => appends.push((t, target)),
                Err(Error::Go(_)) => {
                    if !first_missing.contains(&dependency.as_str()) {
                        first_missing.push(dependency);
                    }
                    break;
                }
                Err(e) => return Err(e),
            }
        }
    }
    match first_missing.as_slice() {
        [] => {}
        [one] => return Err(Error::Go(format!("not found table '{one}'"))),
        _ => {
            return Err(unsupported(format!(
                "dependencies {} are not tables of the schema; Go reports one of them depending on its map order",
                first_missing.join(", ")
            )));
        }
    }
    for &(t, target) in &appends {
        if appends
            .iter()
            .any(|&(t2, other)| t2 == t && other != target)
        {
            return Err(unsupported(format!(
                "table {} is referenced from several tables; Go orders them at random",
                s.table(t).name
            )));
        }
    }
    for (t, target) in appends {
        s.table_mut(t).referenced_tables.push(target);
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
        let mut s = schema(&["src", "mv1", "mv2", "other"]);
        let d = deps(&[("src", &["mv1", "mv2"]), ("mv1", &[]), ("other", &["mv2"])]);
        // mv2 would get src and other in map order.
        assert!(matches!(
            referenced_tables(&mut s, &d),
            Err(Error::Unsupported(_))
        ));
        let mut s = schema(&["src", "mv1", "mv2"]);
        let d = deps(&[("src", &["mv1", "mv2", "mv1"]), ("mv1", &["mv2"])]);
        assert!(matches!(
            referenced_tables(&mut s, &d),
            Err(Error::Unsupported(_))
        ));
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
        // Two entries failing on the same name: the same error whichever comes first.
        let mut s = schema(&["s1", "s2"]);
        let d = deps(&[("s1", &["gone"]), ("s2", &["gone", "other"])]);
        assert_eq!(
            referenced_tables(&mut s, &d),
            Err(Error::Go("not found table 'gone'".into()))
        );
        // Two entries failing on different names: map order.
        let mut s = schema(&["s1", "s2"]);
        let d = deps(&[("s1", &["gone1"]), ("s2", &["gone2"])]);
        assert!(matches!(
            referenced_tables(&mut s, &d),
            Err(Error::Unsupported(_))
        ));
        // A failure wins over a map-order reference list.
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
}

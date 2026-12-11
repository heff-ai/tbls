//! The port of `drivers/mssql/mssql.go`.

use std::sync::{LazyLock, Mutex, MutexGuard};

use regex::Regex;
use schema_rs::{
    Column, Constraint, Dict, Driver, DriverMeta, Error, Function, Index, Relation, Result, Schema,
    Table, TableId, Trigger,
};

use crate::dsn;
use crate::goscan::Scan;
use crate::queries::{
    CHECK_CONSTRAINTS, COLUMNS, FOREIGN_KEYS, FUNCTIONS, INDEXES, KEY_CONSTRAINTS, LIST_TABLES,
    OBJECT_EXISTS, TRIGGERS, VERSION, VIEW_DEF,
};
use crate::tds::{Conn, Rows};

const DEFAULT_SCHEMA_NAME: &str = "dbo";
const TYPE_FK: &str = "FOREIGN KEY";
const TYPE_CHECK: &str = "CHECK";

static RE_SYSTEM_NAMED: LazyLock<std::result::Result<Regex, regex::Error>> =
    LazyLock::new(|| Regex::new(r"_[^_]+$"));

/// The tbls `mssql` driver (Go `*mssql.Mssql`).
#[derive(Debug)]
pub struct Mssql {
    db: Mutex<Conn>,
}

/// Go `relationLink`.
struct RelationLink {
    table: String,
    columns: Vec<String>,
    parent_table: String,
    parent_columns: Vec<String>,
}

/// Go `listedTable`.
struct ListedTable {
    schema: String,
    name: String,
    oid: String,
    typ: String,
    comment: Option<String>,
}

impl Mssql {
    /// Go `mssql.New(db)`.
    pub fn new(db: Conn) -> Self {
        Mssql { db: Mutex::new(db) }
    }

    /// What `datasource.Analyze` does for the `sqlserver` dburl driver: `dburl.Open` (go-mssqldb
    /// `msdsn.Parse` of the driver DSN, e.g.
    /// `sqlserver://SA:pass@localhost:11433/testdb?database=testdb`) and `db.Ping()`, then
    /// `mssql.New`.
    pub fn open(driver_dsn: &str) -> Result<Self> {
        let cfg = dsn::parse(driver_dsn)?;
        Ok(Self::new(Conn::connect(&cfg)?))
    }

    /// [`Mssql::open`] for a `datasource_rs::SqlTarget`'s `sql_driver` / `driver_dsn`, with
    /// the process environment.
    pub fn open_sql(sql_driver: &str, driver_dsn: &str) -> Result<Self> {
        Self::open_sql_env(
            sql_driver,
            driver_dsn,
            Box::new(|k: &str| std::env::var(k).ok()),
        )
    }

    /// [`Mssql::open_sql`] with Go's view of the environment (`os.Getenv` after the
    /// `os.Setenv` calls of earlier DSNs). The `azuresql` driver (a `fedauth` parameter, or
    /// `azuresql://`) is go-mssqldb's `azuread` connector: `msdsn.Parse`, `validateParameters`,
    /// then the Azure AD token from `crates/azidentity` when the server asks for it.
    pub fn open_sql_env(sql_driver: &str, driver_dsn: &str, env: crate::GoEnv) -> Result<Self> {
        match sql_driver {
            "sqlserver" => Self::open(driver_dsn),
            "azuresql" => {
                let cfg = dsn::parse(driver_dsn)?;
                match crate::azuread::validate(&cfg.params, &*env)? {
                    None => Ok(Self::new(Conn::connect(&cfg)?)),
                    Some(az) => {
                        let mut fa = az.fedauth(env);
                        Ok(Self::new(Conn::connect_with(&cfg, Some(&mut fa))?))
                    }
                }
            }
            // sql.Open of a driver name go-mssqldb does not register (datasource-rs only
            // hands out these two).
            other => Err(Error::Go(format!(
                "sql: unknown driver {} (forgotten import?)",
                azidentity::gostr::quote(other)
            ))),
        }
    }

    /// `datasource.AnalyzeAzureSQL` (`azuresql://`) after `prepareAzureSQLURL`: `url` is the
    /// rewritten `sqlserver://` URL, opened with the `azuresql` driver.
    pub fn open_azuresql(url: &str) -> Result<Self> {
        Self::open_sql("azuresql", url)
    }

    /// [`Mssql::open_azuresql`] with Go's view of the environment.
    pub fn open_azuresql_env(url: &str, env: crate::GoEnv) -> Result<Self> {
        Self::open_sql_env("azuresql", url, env)
    }

    /// The connection (Go `m.db`), e.g. to run setup statements in tests.
    pub fn connection(&self) -> Result<MutexGuard<'_, Conn>> {
        // A poisoned lock only means an earlier use panicked; the connection is still Go's
        // pooled connection.
        Ok(match self.db.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        })
    }

    /// Go `Info`.
    pub fn info(&self) -> Result<Driver> {
        let mut db = self.connection()?;
        info(&mut db)
    }

    /// Go `Analyze`.
    pub fn analyze(&self, s: &mut Schema) -> Result<()> {
        crate::cp::take_go_bytes();
        let r = self.analyze_inner(s);
        if crate::cp::take_go_bytes() {
            s.set_holds_go_bytes(true);
        }
        r
    }

    fn analyze_inner(&self, s: &mut Schema) -> Result<()> {
        let mut db = self.connection()?;
        let d = info(&mut db)?;
        s.driver = Some(d);

        let listed = list_tables(&mut db)?;
        let (tables, links) = analyze_tables(&mut db, s, listed)?;

        let functions = get_functions(&mut db)?;
        drop(db);
        s.functions = functions;

        s.tables = tables;

        // relations
        let mut relations = Vec::new();
        for l in links {
            let table = s.find_table_by_name(&l.table)?;
            let mut columns = Vec::new();
            for c in &l.columns {
                columns.push(s.find_column_by_name(table, c)?);
            }
            let parent_table = s.find_table_by_name(&l.parent_table)?;
            let mut parent_columns = Vec::new();
            for c in &l.parent_columns {
                parent_columns.push(s.find_column_by_name(parent_table, c)?);
            }
            let mut r = Relation::new(table, parent_table);
            r.columns = columns.clone();
            r.parent_columns = parent_columns.clone();
            let id = s.alloc_relation(r);
            for c in columns {
                s.column_mut(c).parent_relations.push(id);
            }
            for c in parent_columns {
                s.column_mut(c).child_relations.push(id);
            }
            relations.push(id);
        }
        s.relations = relations;

        // referenced tables of view
        let views: Vec<TableId> = s
            .tables
            .iter()
            .copied()
            .filter(|&t| s.table(t).r#type == "VIEW")
            .collect();
        for t in views {
            let names =
                crate::ddl::parse_referenced_tables(s.table(t).def.clone()).map_err(Error::Go)?;
            for rts in names {
                let rt = match s.find_table_by_name(&rts) {
                    Ok(rt) => rt,
                    Err(_) => s.alloc_table(Table {
                        name: rts,
                        external: true,
                        ..Default::default()
                    }),
                };
                s.table_mut(t).referenced_tables.push(rt);
            }
        }

        Ok(())
    }
}

/// Go `rows.Err()` after the loop.
fn rows_err(rows: &Rows) -> Result<()> {
    match &rows.err {
        Some(e) => Err(e.clone()),
        None => Ok(()),
    }
}

/// Go `listTables`.
fn list_tables(db: &mut Conn) -> Result<Vec<ListedTable>> {
    let rows = db.query(LIST_TABLES, &[])?;
    let mut listed = Vec::new();
    for row in &rows.rows {
        let sc = Scan::new(&rows, row, 5)?;
        listed.push(ListedTable {
            schema: sc.string(0)?,
            name: sc.string(1)?,
            oid: sc.string(2)?,
            typ: sc.string(3)?,
            comment: sc.null_string(4)?,
        });
    }
    rows_err(&rows)?;
    Ok(listed)
}

/// Go `analyzeTables`.
fn analyze_tables(
    db: &mut Conn,
    s: &mut Schema,
    listed: Vec<ListedTable>,
) -> Result<(Vec<TableId>, Vec<RelationLink>)> {
    let mut tables = Vec::new();
    let mut links = Vec::new();
    for t in listed {
        let Some((table, table_links)) = analyze_table(db, s, &t)? else {
            // The table was dropped after it was listed.
            continue;
        };
        links.extend(table_links);
        tables.push(table);
    }
    Ok((tables, links))
}

/// Go `analyzeTable`.
fn analyze_table(
    db: &mut Conn,
    s: &mut Schema,
    t: &ListedTable,
) -> Result<Option<(TableId, Vec<RelationLink>)>> {
    let mut links = Vec::new();
    let table_type = convert_table_type(&t.typ);
    let name = if t.schema != DEFAULT_SCHEMA_NAME {
        format!("{}.{}", t.schema, t.name)
    } else {
        t.name.clone()
    };
    let mut table = Table {
        name: name.clone(),
        r#type: table_type.clone(),
        comment: t.comment.clone().unwrap_or_default(),
        ..Default::default()
    };
    let oid = t.oid.as_str();

    // view definition
    if table_type == "VIEW" {
        let rows = db.query(VIEW_DEF, &[oid])?;
        for row in &rows.rows {
            let sc = Scan::new(&rows, row, 1)?;
            let def = sc.null_string(0)?;
            table.def = normalize_view_definition(&def.unwrap_or_default());
        }
        rows_err(&rows)?;
    }

    // columns and comments
    let rows = db.query(COLUMNS, &[oid])?;
    let mut columns = Vec::new();
    for row in &rows.rows {
        let sc = Scan::new(&rows, row, 10)?;
        let column_name = sc.string(0)?;
        let data_type = sc.string(1)?;
        let alias_type = sc.null_string(2)?;
        let max_length = sc.int(3)?;
        let precision = sc.int(4)?;
        let scale = sc.int(5)?;
        let is_nullable = sc.bool(6)?;
        let _is_identity = sc.bool(7)?;
        let column_default = sc.null_string(8)?;
        let column_comment = sc.null_string(9)?;
        let mut column_type = convert_column_type(&data_type, max_length, precision, scale);
        if let Some(alias) = alias_type {
            column_type = format!("{alias} ({column_type})");
        }
        columns.push(Column {
            name: column_name,
            r#type: column_type,
            nullable: is_nullable,
            default: column_default,
            comment: column_comment.unwrap_or_default(),
            ..Default::default()
        });
    }
    rows_err(&rows)?;
    let no_columns = columns.is_empty();
    if no_columns && !object_exists(db, oid)? {
        return Ok(None);
    }

    // constraints
    let mut constraints = Vec::new();
    // key constraints
    let rows = db.query(KEY_CONSTRAINTS, &[oid])?;
    for row in &rows.rows {
        let sc = Scan::new(&rows, row, 7)?;
        let index_name = sc.string(0)?;
        let index_cluster_type = sc.string(1)?;
        let index_is_unique = sc.bool(2)?;
        let index_is_primary_key = sc.bool(3)?;
        let index_is_unique_constraint = sc.bool(4)?;
        let index_column_name = sc.null_string(5)?.unwrap_or_default();
        let index_is_system_named = sc.bool(6)?;
        let mut index_type = "-";
        let mut index_def = vec![index_cluster_type];
        if index_is_unique {
            index_def.push("unique".to_string());
        }
        if index_is_primary_key {
            index_type = "PRIMARY KEY";
            index_def.push("part of a PRIMARY KEY constraint".to_string());
        }
        if index_is_unique_constraint {
            index_type = "UNIQUE";
            index_def.push("part of a UNIQUE constraint".to_string());
        }
        index_def.push(format!("[ {index_column_name} ]"));
        constraints.push(Constraint {
            name: convert_system_named(&index_name, index_is_system_named)?,
            r#type: index_type.to_string(),
            def: index_def.join(", "),
            table: Some(name.clone()),
            columns: split(&index_column_name),
            ..Default::default()
        });
    }
    rows_err(&rows)?;

    // foreign_keys
    let rows = db.query(FOREIGN_KEYS, &[oid])?;
    for row in &rows.rows {
        let sc = Scan::new(&rows, row, 9)?;
        let fk_name = sc.string(0)?;
        let _fk_table_name = sc.string(1)?;
        let mut fk_parent_table_name = sc.string(2)?;
        let fk_parent_schema_name = sc.string(3)?;
        let fk_column_names = sc.string(4)?;
        let fk_parent_column_names = sc.string(5)?;
        let fk_update_action = sc.string(6)?;
        let fk_delete_action = sc.string(7)?;
        let fk_is_system_named = sc.bool(8)?;
        if fk_parent_schema_name != DEFAULT_SCHEMA_NAME {
            fk_parent_table_name = format!("{fk_parent_schema_name}.{fk_parent_table_name}");
        }
        let fk_def = format!(
            "FOREIGN KEY({fk_column_names}) REFERENCES {fk_parent_table_name}({fk_parent_column_names}) ON UPDATE {fk_update_action} ON DELETE {fk_delete_action}"
        );
        constraints.push(Constraint {
            name: convert_system_named(&fk_name, fk_is_system_named)?,
            r#type: TYPE_FK.to_string(),
            def: fk_def,
            table: Some(name.clone()),
            columns: split(&fk_column_names),
            referenced_table: Some(fk_parent_table_name.clone()),
            referenced_columns: split(&fk_parent_column_names),
            ..Default::default()
        });
        links.push(RelationLink {
            table: name.clone(),
            columns: split(&fk_column_names),
            parent_table: fk_parent_table_name,
            parent_columns: split(&fk_parent_column_names),
        });
    }
    rows_err(&rows)?;

    // check_constraints
    let rows = db.query(CHECK_CONSTRAINTS, &[oid])?;
    for row in &rows.rows {
        let sc = Scan::new(&rows, row, 3)?;
        let check_name = sc.string(0)?;
        let check_def = sc.string(1)?;
        let check_is_system_named = sc.bool(2)?;
        constraints.push(Constraint {
            name: convert_system_named(&check_name, check_is_system_named)?,
            r#type: TYPE_CHECK.to_string(),
            def: format!("CHECK{check_def}"),
            table: Some(name.clone()),
            ..Default::default()
        });
    }
    rows_err(&rows)?;
    table.constraints = constraints;

    // triggers
    let rows = db.query(TRIGGERS, &[oid])?;
    let mut triggers = Vec::new();
    for row in &rows.rows {
        let sc = Scan::new(&rows, row, 2)?;
        let trigger_name = sc.string(0)?;
        let trigger_def = sc.string(1)?;
        triggers.push(Trigger {
            name: trigger_name,
            def: trigger_def,
            ..Default::default()
        });
    }
    rows_err(&rows)?;
    table.triggers = triggers;

    // indexes
    let rows = db.query(INDEXES, &[oid])?;
    let mut indexes = Vec::new();
    for row in &rows.rows {
        let sc = Scan::new(&rows, row, 7)?;
        let index_name = sc.string(0)?;
        let index_type = sc.string(1)?;
        let index_is_unique = sc.bool(2)?;
        let index_is_primary_key = sc.bool(3)?;
        let index_is_unique_constraint = sc.bool(4)?;
        let index_column_name = sc.null_string(5)?.unwrap_or_default();
        let index_is_system_named = sc.null_bool(6)?;
        let mut index_def = vec![index_type];
        if index_is_unique {
            index_def.push("unique".to_string());
        }
        if index_is_primary_key {
            index_def.push("part of a PRIMARY KEY constraint".to_string());
        }
        if index_is_unique_constraint {
            index_def.push("part of a UNIQUE constraint".to_string());
        }
        index_def.push(format!("[ {index_column_name} ]"));
        indexes.push(Index {
            name: convert_system_named(&index_name, index_is_system_named)?,
            def: index_def.join(", "),
            table: Some(name.clone()),
            columns: Some(split(&index_column_name)),
            ..Default::default()
        });
    }
    rows_err(&rows)?;
    table.indexes = indexes;

    let tid = s.alloc_table(table);
    for c in columns {
        s.push_column(tid, c);
    }
    Ok(Some((tid, links)))
}

/// Go `objectExists`.
fn object_exists(db: &mut Conn, oid: &str) -> Result<bool> {
    let rows = db.query(OBJECT_EXISTS, &[oid])?;
    let count = query_row(&rows, |sc| sc.int(0))?;
    Ok(count > 0)
}

/// Go `db.QueryRow(...).Scan(...)` of one value.
fn query_row<T>(rows: &Rows, f: impl FnOnce(&Scan<'_>) -> Result<T>) -> Result<T> {
    let Some(row) = rows.rows.first() else {
        if let Some(e) = &rows.err {
            return Err(e.clone());
        }
        return Err(Error::Go("sql: no rows in result set".into()));
    };
    let sc = Scan::new(rows, row, 1)?;
    f(&sc)
}

/// Go `getFunctions`.
fn get_functions(db: &mut Conn) -> Result<Vec<Function>> {
    let rows = db.query(FUNCTIONS, &[])?;
    let mut functions = Vec::new();
    for row in &rows.rows {
        let sc = Scan::new(&rows, row, 5)?;
        let schema_name = sc.string(0)?;
        let name = sc.string(1)?;
        let type_value = sc.string(2)?;
        let return_type = sc.null_string(3)?;
        let arguments = sc.null_string(4)?;
        functions.push(Function {
            name: full_table_name(&schema_name, &name),
            r#type: type_value,
            return_type: return_type.unwrap_or_default(),
            arguments: arguments.unwrap_or_default(),
        });
    }
    rows_err(&rows)?;
    Ok(functions)
}

fn full_table_name(owner: &str, table_name: &str) -> String {
    format!("{owner}.{table_name}")
}

/// Go `Info`.
fn info(db: &mut Conn) -> Result<Driver> {
    let rows = db.query(VERSION, &[])?;
    let v = query_row(&rows, |sc| sc.string(0))?;
    let mut dct = Dict::new();
    dct.merge([("Functions", "Stored procedures and functions")]);
    Ok(Driver {
        name: "sqlserver".to_string(),
        database_version: v,
        meta: Some(DriverMeta {
            dict: Some(dct),
            ..Default::default()
        }),
    })
}

/// Go `strings.Split(s, ", ")`.
fn split(s: &str) -> Vec<String> {
    s.split(", ").map(str::to_string).collect()
}

/// Go `normalizeViewDefinition`.
pub(crate) fn normalize_view_definition(def: &str) -> String {
    let def = def.trim_end_matches([' ', '\t', '\n', '\r']);
    if def.is_empty() || def.ends_with(';') {
        return def.to_string();
    }
    format!("{def};")
}

/// Go `convertTableType`.
pub(crate) fn convert_table_type(t: &str) -> String {
    match t.trim_matches(' ') {
        "U" => "BASIC TABLE".to_string(),
        "V" => "VIEW".to_string(),
        _ => t.to_string(),
    }
}

/// Go `convertColumnType`.
pub(crate) fn convert_column_type(t: &str, max_length: i64, precision: i64, scale: i64) -> String {
    match t {
        "varchar" => {
            let length = if max_length == -1 {
                "MAX".to_string()
            } else {
                max_length.to_string()
            };
            format!("varchar({length})")
        }
        "char" | "binary" => format!("{t}({max_length})"),
        "nchar" => format!("nchar({})", max_length / 2),
        "decimal" | "numeric" => format!("{t}({precision},{scale})"),
        "datetime2" | "time" | "datetimeoffset" => format!("{t}({scale})"),
        "nvarchar" => {
            let length = if max_length == -1 {
                "MAX".to_string()
            } else {
                (max_length / 2).to_string()
            };
            format!("nvarchar({length})")
        }
        "varbinary" => {
            let mlen = if max_length == -1 {
                "MAX".to_string()
            } else {
                max_length.to_string()
            };
            format!("varbinary({mlen})")
        }
        _ => t.to_string(),
    }
}

/// Go `convertSystemNamed`.
pub(crate) fn convert_system_named(name: &str, is_system_named: bool) -> Result<String> {
    if is_system_named {
        // A constant pattern: it compiles.
        let re = RE_SYSTEM_NAMED
            .as_ref()
            .map_err(|e| Error::Go(format!("regexp: {e}")))?;
        return Ok(re.replace_all(name, regex::NoExpand("*")).into_owned());
    }
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_view_definition_like_go() {
        // drivers/mssql/normalize_test.go
        let cases = [
            (
                "CREATE VIEW v AS (\n  SELECT 1 AS a\n)",
                "CREATE VIEW v AS (\n  SELECT 1 AS a\n);",
            ),
            (
                "CREATE VIEW v AS (\n  SELECT 1 AS a\n);",
                "CREATE VIEW v AS (\n  SELECT 1 AS a\n);",
            ),
            (
                "CREATE VIEW v AS (SELECT 1 AS a)  \n\t\r\n",
                "CREATE VIEW v AS (SELECT 1 AS a);",
            ),
            (
                "CREATE VIEW v AS (SELECT 1 AS a); \n",
                "CREATE VIEW v AS (SELECT 1 AS a);",
            ),
            ("", ""),
            (" \n\t", ""),
            (
                "CREATE VIEW v AS (SELECT 1 AS a); -- note\nSELECT 2",
                "CREATE VIEW v AS (SELECT 1 AS a); -- note\nSELECT 2;",
            ),
            // Go's TrimRight set has no \v or \f.
            ("v\u{b}", "v\u{b};"),
        ];
        for (def, want) in cases {
            assert_eq!(normalize_view_definition(def), want, "{def:?}");
        }
    }

    #[test]
    fn convert_column_type_like_go() {
        // drivers/mssql/convert_test.go
        let cases = [
            ("varchar", 255, 0, 0, "varchar(255)"),
            ("varchar", -1, 0, 0, "varchar(MAX)"),
            ("char", 5, 0, 0, "char(5)"),
            ("binary", 16, 0, 0, "binary(16)"),
            ("nchar", 10, 0, 0, "nchar(5)"),
            ("nvarchar", 40, 0, 0, "nvarchar(20)"),
            ("nvarchar", -1, 0, 0, "nvarchar(MAX)"),
            ("varbinary", 64, 0, 0, "varbinary(64)"),
            ("varbinary", -1, 0, 0, "varbinary(MAX)"),
            ("decimal", 5, 9, 2, "decimal(9,2)"),
            ("numeric", 9, 18, 4, "numeric(18,4)"),
            ("datetime2", 7, 23, 3, "datetime2(3)"),
            ("datetime2", 8, 27, 7, "datetime2(7)"),
            ("time", 3, 8, 0, "time(0)"),
            ("datetimeoffset", 8, 29, 2, "datetimeoffset(2)"),
            ("datetime", 8, 23, 3, "datetime"),
            ("int", 4, 10, 0, "int"),
        ];
        for (t, m, p, s, want) in cases {
            assert_eq!(convert_column_type(t, m, p, s), want);
        }
    }

    #[test]
    fn table_types_and_system_names() {
        assert_eq!(convert_table_type("U "), "BASIC TABLE");
        assert_eq!(convert_table_type("V "), "VIEW");
        assert_eq!(convert_table_type("X "), "X ");
        assert_eq!(
            convert_system_named("PK__users__3213E83F1A2B3C4D", true).unwrap(),
            "PK__users_*"
        );
        assert_eq!(
            convert_system_named("CK__users__userna__2C3393D0", true).unwrap(),
            "CK__users__userna_*"
        );
        assert_eq!(convert_system_named("PK_x_y", false).unwrap(), "PK_x_y");
        assert_eq!(
            convert_system_named("nounderscore", true).unwrap(),
            "nounderscore"
        );
        assert_eq!(convert_system_named("a_b\nc", true).unwrap(), "a*");
        assert_eq!(convert_system_named("a_", true).unwrap(), "a_");
    }
}

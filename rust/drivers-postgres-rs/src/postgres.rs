//! Port of `drivers/postgres/postgres.go` and `drivers/redshift/redshift.go`.

use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use regex::Regex;
use schema_rs::{
    Column, Constraint, Dict, Driver, DriverMeta, Enum, Error, Function, Index, Relation, Result,
    Schema, TYPE_FK, Table, TableId, Trigger,
};

use crate::goversion;
use crate::pq::conn::{Conn, Db, Rows};
use crate::pq::scan::Row;
use crate::pq::{go, internal};

/// `reFK`. Go's `\s` is ASCII (`[\t\n\f\r ]`); Rust's is Unicode, so it is spelled out.
static RE_FK: LazyLock<std::result::Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(r"FOREIGN KEY \((.+)\) REFERENCES ([^\t\n\x0C\r \)]+)[\t\n\x0C\r ]?\(([^\)]+)\)")
});

fn re_fk() -> Result<&'static Regex> {
    RE_FK
        .as_ref()
        .map_err(|e| internal(format!("regex: {e}")))
}

const QUERY_TABLES: &str = "
SELECT
    cls.oid AS oid,
    cls.relname AS table_name,
    CASE
        WHEN cls.relkind IN ('r', 'p') THEN 'BASE TABLE'
        WHEN cls.relkind = 'v' THEN 'VIEW'
        WHEN cls.relkind = 'm' THEN 'MATERIALIZED VIEW'
        WHEN cls.relkind = 'f' THEN 'FOREIGN TABLE'
    END AS table_type,
    ns.nspname AS table_schema,
    descr.description AS table_comment
FROM pg_class AS cls
INNER JOIN pg_namespace AS ns ON cls.relnamespace = ns.oid
LEFT JOIN pg_description AS descr ON cls.oid = descr.objoid AND descr.objsubid = 0
WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
AND cls.relkind IN ('r', 'p', 'v', 'f', 'm')
ORDER BY oid";

const QUERY_TRIGGERS: &str = "
SELECT tgname, pg_get_triggerdef(trig.oid), descr.description AS comment
FROM pg_trigger AS trig
LEFT JOIN pg_description AS descr ON trig.oid = descr.objoid
WHERE tgisinternal = false
AND tgrelid = $1::oid
ORDER BY trig.oid
";

const QUERY_FUNCTIONS_95: &str = "SELECT
  n.nspname AS schema_name,
  p.proname AS specific_name,
  TEXT 'FUNCTION',
  t.typname AS return_type,
  pg_get_function_arguments(p.oid) AS arguments
FROM pg_proc AS p
LEFT JOIN pg_namespace AS n ON p.pronamespace = n.oid
LEFT JOIN pg_type AS t ON t.oid = p.prorettype
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
ORDER BY p.oid;";

const QUERY_FUNCTIONS: &str = "SELECT
  n.nspname AS schema_name,
  p.proname AS specific_name,
  CASE WHEN p.prokind = 'p' THEN TEXT 'PROCEDURE' ELSE CASE WHEN p.prokind = 'f' THEN TEXT 'FUNCTION' ELSE CAST(p.prokind AS TEXT) END END,
  t.typname AS return_type,
  pg_get_function_arguments(p.oid) AS arguments
FROM pg_proc AS p
LEFT JOIN pg_namespace AS n ON p.pronamespace = n.oid
LEFT JOIN pg_type AS t ON t.oid = p.prorettype
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
ORDER BY p.oid;";

const QUERY_STORED_PROCEDURE_SUPPORTED: &str = "SELECT column_name
FROM information_schema.columns
WHERE table_name='pg_proc' and column_name='prokind';";

const QUERY_ENUMS: &str = "SELECT n.nspname, t.typname AS enum_name, ARRAY_AGG(e.enumlabel ORDER BY e.enumsortorder) AS enum_values
\t\t\t\t\t\t\t\t\t\t\tFROM pg_type t, pg_enum e, pg_catalog.pg_namespace n
\t\t\t\t\t\t\t\t\t\t\tWHERE t.typcategory = 'E'
\t\t\t\t\t\t\t\t\t\t\t  AND t.oid = e.enumtypid
\t\t\t\t\t\t\t\t\t\t\t  AND n.oid = t.typnamespace
\t\t\t\t\t\t\t\t\t\t\tGROUP BY n.nspname, t.typname, t.oid
\t\t\t\t\t\t\t\t\t\t\tORDER BY t.oid";

const QUERY_COLUMNS_PRE_12: &str = "
SELECT
    attr.attname AS column_name,
    pg_get_expr(def.adbin, def.adrelid) AS column_default,
    '' as dummy,
    NOT (attr.attnotnull OR tp.typtype = 'd' AND tp.typnotnull) AS is_nullable,
    CASE
        WHEN 'character varying'::regtype = ANY(ARRAY[attr.atttypid, tp.typelem]) THEN
            REPLACE(format_type(attr.atttypid, attr.atttypmod), 'character varying', 'varchar')
        ELSE format_type(attr.atttypid, attr.atttypmod)
    END AS data_type,
    descr.description AS comment
FROM pg_attribute AS attr
INNER JOIN pg_type AS tp ON attr.atttypid = tp.oid
LEFT JOIN pg_attrdef AS def ON attr.attrelid = def.adrelid AND attr.attnum = def.adnum AND attr.atthasdef
LEFT JOIN pg_description AS descr ON attr.attrelid = descr.objoid AND attr.attnum = descr.objsubid
WHERE
    attr.attnum > 0
AND NOT attr.attisdropped
AND attr.attrelid = $1::oid
ORDER BY attr.attnum;
";

const QUERY_COLUMNS: &str = "
SELECT
    attr.attname AS column_name,
    pg_get_expr(def.adbin, def.adrelid) AS column_default,
    attr.attgenerated,
    NOT (attr.attnotnull OR tp.typtype = 'd' AND tp.typnotnull) AS is_nullable,
    CASE
        WHEN 'character varying'::regtype = ANY(ARRAY[attr.atttypid, tp.typelem]) THEN
            REPLACE(format_type(attr.atttypid, attr.atttypmod), 'character varying', 'varchar')
        ELSE format_type(attr.atttypid, attr.atttypmod)
    END AS data_type,
    descr.description AS comment
FROM pg_attribute AS attr
INNER JOIN pg_type AS tp ON attr.atttypid = tp.oid
LEFT JOIN pg_attrdef AS def ON attr.attrelid = def.adrelid AND attr.attnum = def.adnum AND attr.atthasdef
LEFT JOIN pg_description AS descr ON attr.attrelid = descr.objoid AND attr.attnum = descr.objsubid
WHERE
    attr.attnum > 0
AND NOT attr.attisdropped
AND attr.attrelid = $1::oid
ORDER BY attr.attnum;
";

const QUERY_CONSTRAINTS_RS: &str = "
SELECT
  conname, pg_get_constraintdef(oid), contype, NULL, NULL, NULL, NULL
FROM pg_constraint
WHERE conrelid = $1::oid
ORDER BY conname";

const QUERY_CONSTRAINTS: &str = "
SELECT
  cons.conname AS name,
  CASE WHEN cons.contype = 't' THEN pg_get_triggerdef(trig.oid)
  ELSE pg_get_constraintdef(cons.oid)
  END AS def,
  cons.contype AS type,
  fns.nspname || '.' || fcls.relname,
  (SELECT ARRAY_AGG(attr.attname ORDER BY ARRAY_POSITION(cons.conkey, attr.attnum)) FROM pg_attribute AS attr WHERE attr.attrelid = cons.conrelid AND attr.attnum = ANY(cons.conkey)),
  (SELECT ARRAY_AGG(fattr.attname ORDER BY ARRAY_POSITION(cons.confkey, fattr.attnum)) FROM pg_attribute AS fattr WHERE fattr.attrelid = cons.confrelid AND fattr.attnum = ANY(cons.confkey)),
  descr.description AS comment
FROM pg_constraint AS cons
LEFT JOIN pg_trigger AS trig ON trig.tgconstraint = cons.oid AND NOT trig.tgisinternal
LEFT JOIN pg_class AS fcls ON cons.confrelid = fcls.oid
LEFT JOIN pg_namespace AS fns ON fcls.relnamespace = fns.oid
LEFT JOIN pg_description AS descr ON cons.oid = descr.objoid
WHERE
cons.conrelid = $1::oid
GROUP BY cons.conindid, cons.conname, cons.contype, cons.oid, trig.oid, fns.nspname, fcls.relname, descr.description, cons.conkey, cons.confkey, cons.conrelid, cons.confrelid
ORDER BY cons.conindid, cons.conname";

const QUERY_INDEXES_RS: &str = "
SELECT
  cls.relname AS indexname,
  pg_get_indexdef(idx.indexrelid) AS indexdef,
  NULL,
  NULL
FROM pg_index AS idx
INNER JOIN pg_class AS cls ON idx.indexrelid = cls.oid
WHERE idx.indrelid = $1::oid
ORDER BY idx.indexrelid";

const QUERY_INDEXES: &str = "
SELECT
  cls.relname AS indexname,
  pg_get_indexdef(idx.indexrelid) AS indexdef,
  ARRAY_AGG(attr.attname ORDER BY attr.attnum ASC),
  descr.description AS comment
FROM pg_index AS idx
INNER JOIN pg_class AS cls ON idx.indexrelid = cls.oid
INNER JOIN pg_attribute AS attr ON idx.indexrelid = attr.attrelid
LEFT JOIN pg_description AS descr ON idx.indexrelid = descr.objoid
WHERE idx.indrelid = $1::oid
GROUP BY cls.relname, idx.indexrelid, descr.description
ORDER BY idx.indexrelid";

/// Go `postgres.Postgres`.
#[derive(Debug)]
pub struct Postgres {
    /// database/sql's pool (the pinged connection first).
    db: Mutex<Db>,
    rs_mode: bool,
}

/// Go `redshift.New(db)`: a [`Postgres`] in Redshift mode (`EnableRsMode`).
pub fn new_redshift(db: Conn) -> Postgres {
    let mut p = Postgres::new(db);
    p.enable_rs_mode();
    p
}

impl Postgres {
    /// Go `New(db)`.
    pub fn new(db: Conn) -> Self {
        Postgres {
            db: Mutex::new(Db::from_conn(db)),
            rs_mode: false,
        }
    }

    /// What `sql.Open("postgres", dsn)` + `db.Ping()` do with lib/pq, then `New`.
    pub fn open(driver_dsn: &str) -> Result<Self> {
        Ok(Self::new(Conn::open(driver_dsn)?))
    }

    /// Open the database `datasource.Analyze` would (its `dburl.Open` + `Ping`) and build
    /// the driver it would (`postgres.New` or `redshift.New`).
    pub fn open_target(t: &datasource_rs::SqlTarget) -> Result<Self> {
        // datasource.Analyze dispatches pg://, postgres://, rs://, redshift:// here only;
        // dburl names lib/pq's "postgres" driver for all of them.
        if t.sql_driver != "postgres" {
            return Err(internal(format!(
                "database/sql driver {:?} is not lib/pq",
                t.sql_driver
            )));
        }
        let conn = Conn::open(&t.driver_dsn);
        crate::pq::go_bytes_gate(false, conn.as_ref().err())?;
        let conn = conn?;
        match t.kind {
            datasource_rs::DriverKind::Postgres => Ok(Self::new(conn)),
            datasource_rs::DriverKind::Redshift => Ok(new_redshift(conn)),
            other => Err(internal(format!("{other:?} is not a postgres driver"))),
        }
    }

    /// Go `EnableRsMode`.
    pub fn enable_rs_mode(&mut self) {
        self.rs_mode = true;
    }

    /// Whether Redshift mode is on.
    pub fn rs_mode(&self) -> bool {
        self.rs_mode
    }

    fn db(&self) -> MutexGuard<'_, Db> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn query(&self, q: &str, args: &[&str]) -> Result<Rows> {
        self.db().query(q, args)
    }

    /// Go `Analyze`. Text that is not UTF-8 in the catalog is carried as Go's bytes
    /// (ADR-018).
    pub fn analyze(&self, s: &mut Schema) -> Result<()> {
        crate::pq::take_go_bytes();
        let r = self.analyze_inner(s);
        let saw = crate::pq::take_go_bytes();
        if crate::pq::go_bytes_gate(saw, r.as_ref().err())? {
            s.set_holds_go_bytes(true);
        }
        r
    }

    fn analyze_inner(&self, s: &mut Schema) -> Result<()> {
        let d = self.info()?;
        s.driver = Some(d);

        // current schema
        let mut current_schema: Option<String> = None;
        let schema_rows = self.query("SELECT current_schema()", &[])?;
        for row in &schema_rows.rows {
            current_schema = Row::new(&schema_rows, row, 1)?.null_string(0)?;
        }
        schema_rows.end()?;
        if let Some(cs) = current_schema {
            meta(s).current_schema = cs;
        }

        // search_path
        let mut search_paths = String::new();
        let path_rows = self.query("SHOW search_path", &[])?;
        for row in &path_rows.rows {
            search_paths = Row::new(&path_rows, row, 1)?.string(0)?;
        }
        path_rows.end()?;
        let mut split_paths: Vec<String> = search_paths.split(", ").map(str::to_string).collect();
        // Replace "$user" with the current username
        for path in split_paths.iter_mut() {
            if path == "\"$user\"" {
                let mut user_name = String::new();
                let user_rows = self.query("SELECT current_user", &[])?;
                for row in &user_rows.rows {
                    user_name = Row::new(&user_rows, row, 1)?.string(0)?;
                }
                user_rows.end()?;
                *path = user_name;
            }
        }
        meta(s).search_paths = split_paths.clone();

        let mut full_table_names: Vec<String> = Vec::new();
        let mut relations: Vec<(TableId, String)> = Vec::new();
        let mut tables: Vec<TableId> = Vec::new();

        // Go queries each table while the table list is still open: its connection stays
        // busy and the per-table queries take another pooled connection (database/sql
        // opens it at the first of them; with several hosts it may reach another server).
        let (table_rows, table_conn) = self.db().query_held(QUERY_TABLES, &[])?;
        for row in &table_rows.rows {
            let sc = Row::new(&table_rows, row, 5)?;
            let table_oid = sc.uint64(0)?;
            let table_name = sc.string(1)?;
            let table_type = sc.string(2)?;
            let table_schema = sc.string(3)?;
            let table_comment = sc.null_string(4)?;
            let oid = table_oid.to_string();

            let name = format!("{table_schema}.{table_name}");
            full_table_names.push(name.clone());

            let mut table = Table {
                name: name.clone(),
                r#type: table_type.clone(),
                comment: table_comment.unwrap_or_default(),
                ..Default::default()
            };

            // (materialized) view definition
            if table_type == "VIEW" || table_type == "MATERIALIZED VIEW" {
                let rows = self.query("SELECT pg_get_viewdef($1::oid);", &[&oid])?;
                for row in &rows.rows {
                    let table_def = Row::new(&rows, row, 1)?.null_string(0)?;
                    table.def = format!(
                        "CREATE {table_type} {table_name} AS (\n{}\n)",
                        table_def.unwrap_or_default().trim_end_matches(';')
                    );
                }
                rows.end()?;
            }

            // constraints
            let query = if self.rs_mode {
                QUERY_CONSTRAINTS_RS
            } else {
                QUERY_CONSTRAINTS
            };
            let constraint_rows = self.query(query, &[&oid])?;
            let mut constraints = Vec::new();
            let mut fk_defs = Vec::new();
            for row in &constraint_rows.rows {
                let sc = Row::new(&constraint_rows, row, 7)?;
                let constraint_name = sc.string(0)?;
                let constraint_def = sc.string(1)?;
                let constraint_type = sc.string(2)?;
                let constraint_referenced_table = sc.null_string(3)?;
                let column_names = sc.null_string_array(4)?;
                let referenced_column_names = sc.null_string_array(5)?;
                let constraint_comment = sc.null_string(6)?;
                constraints.push(Constraint {
                    name: constraint_name,
                    r#type: convert_constraint_type(&constraint_type),
                    def: constraint_def.clone(),
                    table: Some(name.clone()),
                    referenced_table: Some(constraint_referenced_table.unwrap_or_default()),
                    columns: array_remove_null(column_names),
                    referenced_columns: array_remove_null(referenced_column_names),
                    comment: constraint_comment.unwrap_or_default(),
                });
                if constraint_type == "f" {
                    fk_defs.push(constraint_def);
                }
            }
            constraint_rows.end()?;
            table.constraints = constraints;

            // triggers
            if !self.rs_mode {
                let trigger_rows = self.query(QUERY_TRIGGERS, &[&oid])?;
                let mut triggers = Vec::new();
                for row in &trigger_rows.rows {
                    let sc = Row::new(&trigger_rows, row, 3)?;
                    triggers.push(Trigger {
                        name: sc.string(0)?,
                        def: sc.string(1)?,
                        comment: sc.null_string(2)?.unwrap_or_default(),
                    });
                }
                trigger_rows.end()?;
                table.triggers = triggers;
            }

            // columns
            let database_version = s
                .driver
                .as_ref()
                .map(|d| d.database_version.clone())
                .unwrap_or_default();
            let column_stmt = query_for_columns(&database_version)?;
            let column_rows = self.query(column_stmt, &[&oid])?;
            let mut columns = Vec::new();
            for row in &column_rows.rows {
                let sc = Row::new(&column_rows, row, 6)?;
                let column_name = sc.string(0)?;
                let column_default_or_generated = sc.null_string(1)?;
                let attrgenerated = sc.null_string(2)?;
                let is_nullable = sc.bool(3)?;
                let data_type = sc.string(4)?;
                let column_comment = sc.null_string(5)?;
                let mut column = Column {
                    name: column_name,
                    r#type: data_type,
                    nullable: is_nullable,
                    comment: column_comment.unwrap_or_default(),
                    ..Default::default()
                };
                match attrgenerated.as_deref().unwrap_or("") {
                    "" => column.default = column_default_or_generated,
                    "s" => {
                        column.extra_def = format!(
                            "GENERATED ALWAYS AS {} STORED",
                            column_default_or_generated.unwrap_or_default()
                        );
                    }
                    other => {
                        return Err(go(format!(
                            "unsupported pg_attribute.attrgenerated '{other}'"
                        )));
                    }
                }
                columns.push(column);
            }
            column_rows.end()?;

            // indexes
            let query = if self.rs_mode {
                QUERY_INDEXES_RS
            } else {
                QUERY_INDEXES
            };
            let index_rows = self.query(query, &[&oid])?;
            let mut indexes = Vec::new();
            for row in &index_rows.rows {
                let sc = Row::new(&index_rows, row, 4)?;
                let index_name = sc.string(0)?;
                let index_def = sc.string(1)?;
                let index_column_names = sc.null_string_array(2)?;
                let index_comment = sc.null_string(3)?;
                indexes.push(Index {
                    name: index_name,
                    def: index_def,
                    table: Some(name.clone()),
                    columns: Some(array_remove_null(index_column_names)),
                    comment: index_comment.unwrap_or_default(),
                });
            }
            index_rows.end()?;
            table.indexes = indexes;

            let t = s.alloc_table(table);
            for c in columns {
                s.push_column(t, c);
            }
            for def in fk_defs {
                relations.push((t, def));
            }
            tables.push(t);
        }
        table_rows.end()?;
        self.db().release(table_conn);

        let functions = self.get_functions()?;
        s.functions = functions;

        // Enums
        let enums = self.get_enums()?;
        s.enums = enums;

        s.tables = tables;

        // Relations
        let search_paths = split_paths;
        let mut relation_ids = Vec::with_capacity(relations.len());
        for (table, def) in relations {
            let (str_columns, str_parent_table, str_parent_columns) = parse_fk(&def)?;
            let r = s.alloc_relation(Relation::new(table, table));
            s.relation_mut(r).def = def;
            for c in &str_columns {
                let column = s.find_column_by_name(table, c)?;
                s.relation_mut(r).columns.push(column);
                s.column_mut(column).parent_relations.push(r);
            }
            let dn = detect_full_table_name(&str_parent_table, &search_paths, &full_table_names)?;
            let parent_table = s.find_table_by_name(&dn)?;
            s.relation_mut(r).parent_table = parent_table;
            for c in &str_parent_columns {
                let column = s.find_column_by_name(parent_table, c)?;
                s.relation_mut(r).parent_columns.push(column);
                s.column_mut(column).child_relations.push(r);
            }
            relation_ids.push(r);
        }
        s.relations = relation_ids;

        // referenced tables of view
        let views: Vec<TableId> = s
            .tables
            .iter()
            .copied()
            .filter(|&t| {
                let ty = &s.table(t).r#type;
                ty == "VIEW" || ty == "MATERIALIZED VIEW"
            })
            .collect();
        for t in views {
            let names = crate::ddl::parse_referenced_tables(s.table(t).def.clone())
                .map_err(|e| internal(format!("ddl.ParseReferencedTables: {e}")))?;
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

    /// Go `isProceduresSupported`.
    fn is_procedures_supported(&self) -> Result<bool> {
        let rows = self.query(QUERY_STORED_PROCEDURE_SUPPORTED, &[])?;
        if let Some(row) = rows.rows.first() {
            Row::new(&rows, row, 1)?.null_string(0)?;
            return Ok(true);
        }
        rows.end()?;
        Ok(false)
    }

    /// Go `getFunctions`.
    fn get_functions(&self) -> Result<Vec<Function>> {
        let stored_procedure_supported = self.is_procedures_supported()?;
        if self.rs_mode {
            // Amazon RedShift does not support pg_get_function_arguments
            return Ok(Vec::new());
        }
        if stored_procedure_supported {
            self.get_functions_by_query(QUERY_FUNCTIONS)
        } else {
            self.get_functions_by_query(QUERY_FUNCTIONS_95)
        }
    }

    /// Go `getFunctionsByQuery`.
    fn get_functions_by_query(&self, query: &str) -> Result<Vec<Function>> {
        let rows = self.query(query, &[])?;
        let mut functions = Vec::new();
        for row in &rows.rows {
            let sc = Row::new(&rows, row, 5)?;
            let schema_name = sc.string(0)?;
            let name = sc.string(1)?;
            let type_value = sc.string(2)?;
            let return_type = sc.string(3)?;
            let arguments = sc.null_string(4)?;
            functions.push(Function {
                name: format!("{schema_name}.{name}"),
                r#type: type_value,
                return_type,
                arguments: arguments.unwrap_or_default(),
            });
        }
        rows.end()?;
        Ok(functions)
    }

    /// Go `getEnums`.
    fn get_enums(&self) -> Result<Vec<Enum>> {
        // Amazon RedShift does not support enum
        if self.rs_mode {
            return Ok(Vec::new());
        }
        let rows = self.query(QUERY_ENUMS, &[])?;
        let mut enums = Vec::new();
        for row in &rows.rows {
            let sc = Row::new(&rows, row, 3)?;
            let schema_name = sc.string(0)?;
            let enum_name = sc.string(1)?;
            let enum_values = sc.string_array(2)?;
            enums.push(Enum {
                name: format!("{schema_name}.{enum_name}"),
                values: enum_values,
            });
        }
        rows.end()?;
        Ok(enums)
    }

    /// Go `Info`.
    pub fn info(&self) -> Result<Driver> {
        let rows = self.query("SELECT version();", &[])?;
        // `QueryRow(...).Scan(&v)`: no row is ErrNoRows (or the rows' error); after the scan
        // `Rows.Close` reports an error that ended the rows.
        let Some(row) = rows.rows.first() else {
            rows.end()?;
            return Err(rows
                .err
                .clone()
                .unwrap_or_else(|| go("sql: no rows in result set")));
        };
        let v = Row::new(&rows, row, 1)?.string(0)?;
        if let Some(e) = rows.err.clone() {
            return Err(e);
        }
        let name = if self.rs_mode { "redshift" } else { "postgres" };
        let mut dct = Dict::new();
        dct.merge([("Functions", "Stored procedures and functions")]);
        Ok(Driver {
            name: name.to_string(),
            database_version: v,
            meta: Some(DriverMeta {
                dict: Some(dct),
                ..Default::default()
            }),
        })
    }
}

/// `s.Driver.Meta` (set by `Info` before it is used).
fn meta(s: &mut Schema) -> &mut DriverMeta {
    let d = s.driver.get_or_insert_with(Driver::default);
    d.meta.get_or_insert_with(DriverMeta::default)
}

/// Go `queryForColumns`.
fn query_for_columns(v: &str) -> Result<&'static str> {
    if goversion::less_than_12(v)? {
        Ok(QUERY_COLUMNS_PRE_12)
    } else {
        Ok(QUERY_COLUMNS)
    }
}

/// Go `arrayRemoveNull`.
fn array_remove_null(input: Option<Vec<Option<String>>>) -> Vec<String> {
    input.unwrap_or_default().into_iter().flatten().collect()
}

/// Go `detectFullTableName`.
pub(crate) fn detect_full_table_name(
    name: &str,
    search_paths: &[String],
    full_table_names: &[String],
) -> Result<String> {
    if name.contains('.') {
        return Ok(name.to_string());
    }
    let mut fns: Vec<&String> = Vec::new();
    for n in full_table_names {
        if n.ends_with(name) {
            for p in search_paths {
                if *n == format!("{p}.{name}") {
                    fns.push(n);
                }
            }
        }
    }
    match fns.as_slice() {
        [one] => Ok((*one).clone()),
        _ => Err(go(format!("can not detect table name: {name}"))),
    }
}

/// Go `convertConstraintType`.
pub(crate) fn convert_constraint_type(t: &str) -> String {
    match t {
        "p" => "PRIMARY KEY".into(),
        "u" => "UNIQUE".into(),
        "f" => TYPE_FK.into(),
        "c" => "CHECK".into(),
        "t" => "TRIGGER".into(),
        other => other.into(),
    }
}

/// Go `parseFK`.
pub(crate) fn parse_fk(def: &str) -> Result<(Vec<String>, String, Vec<String>)> {
    let caps = re_fk()?
        .captures(def)
        .ok_or_else(|| Error::Go(format!("can not parse foreign key: {def}")))?;
    let g = |i: usize| caps.get(i).map(|m| m.as_str()).unwrap_or("");
    let clean = |c: &str| c.strip_prefix("PERIOD ").unwrap_or(c).replace('"', "");
    let str_columns = g(1).split(", ").map(clean).collect();
    let str_parent_table = g(2).replace('"', "");
    let str_parent_columns = g(3).split(", ").map(clean).collect();
    Ok((str_columns, str_parent_table, str_parent_columns))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fk_like_go() {
        let (c, p, pc) = parse_fk(
            "FOREIGN KEY (user_id, \"Post Id\") REFERENCES \"s\".\"u\"(id, \"X\") ON DELETE CASCADE",
        )
        .unwrap_or_default();
        assert_eq!(c, ["user_id", "Post Id"]);
        assert_eq!(p, "s.u");
        assert_eq!(pc, ["id", "X"]);
        let (c, p, pc) =
            parse_fk("FOREIGN KEY (id, PERIOD valid_at) REFERENCES products(id, PERIOD valid_at)")
                .unwrap_or_default();
        assert_eq!(c, ["id", "valid_at"]);
        assert_eq!(p, "products");
        assert_eq!(pc, ["id", "valid_at"]);
        // Go's \s is ASCII: a no-break space stays part of the table name.
        let (_, p, _) = parse_fk("FOREIGN KEY (a) REFERENCES p\u{a0}(x)").unwrap_or_default();
        assert_eq!(p, "p\u{a0}");
        assert_eq!(
            parse_fk("CHECK (a > 0)").err().map(|e| e.to_string()),
            Some("can not parse foreign key: CHECK (a > 0)".into())
        );
    }

    #[test]
    fn detect_full_table_name_like_go() {
        let names = [
            "public.users".to_string(),
            "other.users".to_string(),
            "public.xusers".to_string(),
        ];
        let sp = ["public".to_string()];
        assert_eq!(
            detect_full_table_name("users", &sp, &names).unwrap_or_default(),
            "public.users"
        );
        assert_eq!(
            detect_full_table_name("a.b", &sp, &names).unwrap_or_default(),
            "a.b"
        );
        assert_eq!(
            detect_full_table_name("users", &["public".into(), "public".into()], &names)
                .err()
                .map(|e| e.to_string()),
            Some("can not detect table name: users".into())
        );
        assert!(detect_full_table_name("nope", &sp, &names).is_err());
    }

    /// Every query is byte for byte a raw string literal of the Go source (lib/pq error
    /// positions and the server's behavior depend on the exact text).
    #[test]
    fn queries_are_the_go_source_literals() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../drivers/postgres/postgres.go"
        );
        let Ok(src) = std::fs::read_to_string(path) else {
            eprintln!("skipped: {path} not found");
            return;
        };
        let literals: Vec<&str> = src.split('`').skip(1).step_by(2).collect();
        for q in [
            QUERY_TABLES,
            QUERY_TRIGGERS,
            QUERY_FUNCTIONS_95,
            QUERY_FUNCTIONS,
            QUERY_STORED_PROCEDURE_SUPPORTED,
            QUERY_ENUMS,
            QUERY_COLUMNS_PRE_12,
            QUERY_COLUMNS,
            QUERY_CONSTRAINTS_RS,
            QUERY_CONSTRAINTS,
            QUERY_INDEXES_RS,
            QUERY_INDEXES,
            "SELECT current_schema()",
            "SHOW search_path",
            "SELECT current_user",
            "SELECT pg_get_viewdef($1::oid);",
            "SELECT version();",
        ] {
            assert!(literals.contains(&q), "not a Go literal: {q:?}");
        }
    }

    #[test]
    fn constraint_types() {
        assert_eq!(convert_constraint_type("f"), TYPE_FK);
        assert_eq!(convert_constraint_type("n"), "n");
        assert_eq!(convert_constraint_type("x"), "x");
    }
}

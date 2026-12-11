//! Port of `drivers/mysql/mysql.go` and `drivers/mariadb/mariadb.go`.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard};

use regex::Regex;
use schema_rs::{
    Column, Constraint, Dict, Driver, DriverMeta, Error, Function, Index, Relation, Result, Schema,
    TYPE_FK, Table, TableId, Trigger,
};

use crate::dsn::parse_dsn;
use crate::goscan::Scan;
use crate::goversion;
use crate::proto::Conn;
use crate::queries::*;

/// Go's `\s` (RE2, ASCII only): `[\t\n\f\r ]`.
const GO_SPACE: &str = r"[\t\n\x0C\r ]";

/// `reFK`.
static RE_FK: LazyLock<std::result::Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"FOREIGN KEY \((.+)\) REFERENCES ([^\t\n\x0C\r \)]+){GO_SPACE}?\(([^\)]+)\)"
    ))
});

/// `reAI` (Go's `\d` is ASCII).
static RE_AI: LazyLock<std::result::Result<Regex, regex::Error>> =
    LazyLock::new(|| Regex::new(r" AUTO_INCREMENT=[0-9]+"));

fn re(r: &'static LazyLock<std::result::Result<Regex, regex::Error>>) -> Result<&'static Regex> {
    r.as_ref()
        .map_err(|e| Error::Unsupported(format!("regex: {e}")))
}

/// Go's package-level `supportGeneratedColumn` and `supportCheckConstraint`. They start
/// `true`, `Analyze` only ever sets them to `false`, and nothing resets them: once a server
/// older than MySQL 5.7.6 / 8.0.16 (MariaDB 10.2 / 10.2.1) is analyzed, every later
/// `Analyze` in the same process skips generated columns / CHECK constraints (a Go bug,
/// kept; see [`Mysql::analyze`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Support {
    pub generated_column: bool,
    pub check_constraint: bool,
}

impl Default for Support {
    fn default() -> Self {
        Support {
            generated_column: true,
            check_constraint: true,
        }
    }
}

static SUPPORT: Mutex<Support> = Mutex::new(Support {
    generated_column: true,
    check_constraint: true,
});

/// A snapshot of the process-wide flags [`Mysql::analyze`] uses.
pub fn support() -> Result<Support> {
    SUPPORT
        .lock()
        .map(|g| *g)
        .map_err(|_| Error::Unsupported("support flags lock poisoned".into()))
}

/// The `drivers.Option`s of the MySQL driver.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    /// `mysql.ShowAutoIcrrement()` (`?show_auto_increment` in the DSN).
    pub show_auto_increment: bool,
    /// `mysql.HideAutoIcrrement()` (`?hide_auto_increment` in the DSN).
    pub hide_auto_increment: bool,
}

/// Go `mysql.Mysql` (and `mariadb.Mariadb`, which is a `Mysql` in maria mode).
#[derive(Debug)]
pub struct Mysql {
    db: Mutex<Conn>,
    /// The pool's second connection (see [`Mysql::analyze_with_support`]).
    nested: Mutex<Option<Conn>>,
    maria_mode: bool,
    show_auto_increment: bool,
    hide_auto_increment: bool,
}

impl Mysql {
    /// Go `mysql.New(db, opts...)`.
    pub fn new(db: Conn, opts: Options) -> Self {
        Mysql {
            db: Mutex::new(db),
            nested: Mutex::new(None),
            maria_mode: false,
            show_auto_increment: opts.show_auto_increment,
            hide_auto_increment: opts.hide_auto_increment,
        }
    }

    /// Go `mariadb.New(db, opts...)`: `mysql.New` + `EnableMariaMode`.
    pub fn new_mariadb(db: Conn, opts: Options) -> Self {
        let mut m = Self::new(db, opts);
        m.enable_maria_mode();
        m
    }

    /// What `datasource.Analyze` does for a `mysql` dburl driver: `dburl.Open` (go-sql-driver
    /// `ParseDSN` of the driver DSN dburl generated, e.g. `root:pass@tcp(host:3306)/db`) and
    /// `db.Ping()`, then `mysql.New`. See [`crate::dsn`] for the DSNs that are `Unsupported`.
    pub fn open(driver_dsn: &str, opts: Options) -> Result<Self> {
        Ok(Self::new(connect(driver_dsn)?, opts))
    }

    /// [`Mysql::open`] for `maria://` / `mariadb://` (`mariadb.New`).
    pub fn open_mariadb(driver_dsn: &str, opts: Options) -> Result<Self> {
        Ok(Self::new_mariadb(connect(driver_dsn)?, opts))
    }

    /// Go `EnableMariaMode`.
    pub fn enable_maria_mode(&mut self) {
        self.maria_mode = true;
    }

    /// The connection (Go `m.db`), e.g. to run setup statements in tests.
    pub fn connection(&self) -> Result<MutexGuard<'_, Conn>> {
        self.db
            .lock()
            .map_err(|_| Error::Unsupported("connection lock poisoned".into()))
    }

    /// Go `Analyze`, with Go's process-wide `supportGeneratedColumn` /
    /// `supportCheckConstraint` flags (see [`Support`]).
    pub fn analyze(&self, s: &mut Schema) -> Result<()> {
        let mut guard = SUPPORT
            .lock()
            .map_err(|_| Error::Unsupported("support flags lock poisoned".into()))?;
        self.analyze_with_support(s, &mut guard)
    }

    /// Go `Analyze` with explicit flags in place of the package-level variables (they are
    /// only ever cleared, exactly like the Go variables).
    ///
    /// `database/sql` keeps the tables query's rows open on the first connection while the
    /// loop runs `SHOW CREATE TABLE` / the view definition query, so Go's pool opens a
    /// second connection (a full go-sql-driver connect) at the first such query and reuses
    /// it afterwards: its errors (e.g. `max_user_connections`) and log lines happen there.
    /// The same second connection is opened at the same point and serves those queries.
    pub fn analyze_with_support(&self, s: &mut Schema, support: &mut Support) -> Result<()> {
        let mut db = self.connection()?;
        let mut nested = self
            .nested
            .lock()
            .map_err(|_| Error::Unsupported("connection lock poisoned".into()))?;
        let d = info(&mut db, self.maria_mode)?;
        let database_version = d.database_version.clone();
        s.driver = Some(d);

        let (ver_generated_column, ver_check, v) = if self.maria_mode {
            let splitted = database_version.split('-').next().unwrap_or_default();
            (
                goversion::parse("10.2")?,
                goversion::parse("10.2.1")?,
                goversion::parse(splitted)?,
            )
        } else {
            (
                goversion::parse("5.7.6")?,
                goversion::parse("8.0.16")?,
                goversion::parse(&database_version)?,
            )
        };
        if v.less_than(&ver_generated_column)? {
            support.generated_column = false;
        }
        if v.less_than(&ver_check)? {
            support.check_constraint = false;
        }

        // bulk get indexes
        let index_rows = db.query_args(QUERY_INDEXES, &[&s.name])?;
        let mut table_indexes: HashMap<String, Vec<Index>> = HashMap::new();
        for row in &index_rows.rows {
            let sc = Scan::new(&index_rows, row, 5)?;
            let table_name = sc.string(0)?;
            let index_key_type = sc.string(1)?;
            let index_name = sc.string(2)?;
            let index_column_name = sc.string(3)?;
            let index_type = sc.string(4)?;
            let index_def = if index_key_type == "PRIMARY KEY" {
                format!("{index_key_type} ({index_column_name}) USING {index_type}")
            } else {
                format!("{index_key_type} {index_name} ({index_column_name}) USING {index_type}")
            };
            let index = Index {
                name: index_name,
                def: index_def,
                table: Some(table_name.clone()),
                columns: Some(split(&index_column_name)),
                comment: String::new(),
            };
            table_indexes.entry(table_name).or_default().push(index);
        }

        // bulk get triggers
        let trigger_rows = db.query_args(QUERY_TRIGGERS, &[&s.name])?;
        let mut table_triggers: HashMap<String, Vec<Trigger>> = HashMap::new();
        for row in &trigger_rows.rows {
            let sc = Scan::new(&trigger_rows, row, 7)?;
            let table_name = sc.string(0)?;
            let trigger_name = sc.string(1)?;
            let action_timing = sc.string(2)?;
            let event_manipulation = sc.string(3)?;
            let event_object_table = sc.string(4)?;
            let action_orientation = sc.string(5)?;
            let action_statement = sc.string(6)?;
            let trigger_def = format!(
                "CREATE TRIGGER {trigger_name} {action_timing} {event_manipulation} ON {event_object_table}\nFOR EACH {action_orientation}\n{action_statement}"
            );
            table_triggers.entry(table_name).or_default().push(Trigger {
                name: trigger_name,
                def: trigger_def,
                comment: String::new(),
            });
        }

        // bulk get columns and comments
        let column_stmt = if support.generated_column {
            QUERY_COLUMNS
        } else {
            QUERY_COLUMNS_WITHOUT_GENERATED
        };
        let column_rows = db.query_args(column_stmt, &[&s.name])?;
        let mut table_columns: HashMap<String, Vec<Column>> = HashMap::new();
        for row in &column_rows.rows {
            let n = if support.generated_column { 8 } else { 7 };
            let sc = Scan::new(&column_rows, row, n)?;
            let table_name = sc.string(0)?;
            let column_name = sc.string(1)?;
            let column_default = sc.null_string(2)?;
            let is_nullable = sc.string(3)?;
            let column_type = sc.string(4)?;
            let column_comment = sc.null_string(5)?;
            let extra = sc.null_string(6)?;
            let generation_expr = if support.generated_column {
                sc.null_string(7)?
            } else {
                None
            };
            let mut extra_def = extra.unwrap_or_default();
            let generation_expr = generation_expr.unwrap_or_default();
            if !generation_expr.is_empty() {
                extra_def = match extra_def.as_str() {
                    "VIRTUAL GENERATED" => {
                        format!("GENERATED ALWAYS AS {generation_expr} VIRTUAL")
                    }
                    "STORED GENERATED" => format!("GENERATED ALWAYS AS {generation_expr} STORED"),
                    _ => format!("{extra_def}:{generation_expr}"),
                };
            }
            table_columns.entry(table_name).or_default().push(Column {
                name: column_name,
                r#type: column_type,
                nullable: convert_column_nullable(&is_nullable),
                default: column_default,
                comment: column_comment.unwrap_or_default(),
                extra_def,
                ..Default::default()
            });
        }

        // tables and comments
        let table_query = if self.maria_mode {
            QUERY_TABLES_MARIADB
        } else {
            QUERY_TABLES
        };
        let table_rows = db.query_args(table_query, &[&s.name])?;

        // (child table, def) of every relation, in order (Go `relations`).
        let mut relations: Vec<(TableId, String)> = Vec::new();
        let mut table_map: HashMap<String, TableId> = HashMap::new();
        let mut table_order_map: HashMap<String, usize> = HashMap::new();
        let mut tables: Vec<TableId> = Vec::new();
        for row in &table_rows.rows {
            let sc = Scan::new(&table_rows, row, 3)?;
            let table_name = sc.string(0)?;
            let table_type = sc.string(1)?;
            let table_comment = sc.string(2)?;
            let mut def = String::new();

            // table definition
            if table_type == "BASE TABLE" {
                let db2 = second_connection(&db, &mut nested)?;
                let table_def_rows = db2.query(&format!("SHOW CREATE TABLE `{table_name}`"))?;
                for row in &table_def_rows.rows {
                    let sc = Scan::new(&table_def_rows, row, 2)?;
                    let _table_name = sc.string(0)?;
                    let table_def = sc.string(1)?;
                    def = if self.show_auto_increment {
                        table_def
                    } else if self.hide_auto_increment {
                        re(&RE_AI)?.replace_all(&table_def, "").into_owned()
                    } else {
                        re(&RE_AI)?
                            .replace_all(&table_def, " AUTO_INCREMENT=[Redacted by tbls]")
                            .into_owned()
                    };
                }
            }

            // view definition
            if table_type == "VIEW" {
                let db2 = second_connection(&db, &mut nested)?;
                let view_def_rows =
                    db2.query_args(QUERY_VIEW_DEFINITION, &[&s.name, &table_name])?;
                for row in &view_def_rows.rows {
                    let sc = Scan::new(&view_def_rows, row, 1)?;
                    let table_def = sc.string(0)?;
                    def = format!("CREATE VIEW {table_name} AS ({table_def})");
                }
            }

            let indexes = table_indexes.get(&table_name).cloned().unwrap_or_default();
            let triggers = table_triggers.get(&table_name).cloned().unwrap_or_default();
            let columns = table_columns.get(&table_name).cloned().unwrap_or_default();
            let t = s.alloc_table(Table {
                name: table_name.clone(),
                r#type: table_type,
                comment: table_comment,
                def,
                indexes,
                triggers,
                ..Default::default()
            });
            for c in columns {
                s.push_column(t, c);
            }
            tables.push(t);
            table_map.insert(table_name.clone(), t);
            table_order_map.insert(table_name, tables.len() - 1);
        }

        // bulk get constraints (PRIMARY KEY, UNIQUE, FOREIGN KEY)
        let constraint_rows = db.query_args(QUERY_CONSTRAINTS, &[&s.name])?;
        for row in &constraint_rows.rows {
            let sc = Scan::new(&constraint_rows, row, 9)?;
            let table_name = sc.string(0)?;
            let constraint_name = sc.string(1)?;
            let mut constraint_type = sc.string(2)?;
            let constraint_column_name = sc.string(3)?;
            let constraint_ref_table_schema = sc.null_string(4)?;
            let constraint_ref_table_name = sc.null_string(5)?;
            let constraint_ref_column_name = sc.null_string(6)?.unwrap_or_default();
            let update_rule = sc.null_string(7)?;
            let delete_rule = sc.null_string(8)?;

            let mut constraint_ref_table = constraint_ref_table_name.unwrap_or_default();
            let ref_schema = constraint_ref_table_schema.unwrap_or_default();
            if !constraint_ref_table.is_empty() && ref_schema != s.name {
                constraint_ref_table = format!("{ref_schema}.{constraint_ref_table}");
            }

            let t = table_map.get(&table_name).copied().ok_or_else(|| {
                Error::Unsupported(format!(
                    "constraint of table {table_name:?} not listed in information_schema.tables (Go panics)"
                ))
            })?;

            let mut constraint_def = String::new();
            match constraint_type.as_str() {
                "PRIMARY KEY" => {
                    constraint_def = format!("PRIMARY KEY ({constraint_column_name})");
                }
                "UNIQUE" => {
                    constraint_def =
                        format!("UNIQUE KEY {constraint_name} ({constraint_column_name})");
                }
                "FOREIGN KEY" => {
                    constraint_type = TYPE_FK.to_string();
                    constraint_def = format!(
                        "FOREIGN KEY ({constraint_column_name}) REFERENCES {constraint_ref_table} ({constraint_ref_column_name})"
                    );
                    relations.push((t, constraint_def.clone()));
                    if let Some(r) = &update_rule
                        && r != "RESTRICT"
                        && r != "NO ACTION"
                    {
                        constraint_def.push_str(" ON UPDATE ");
                        constraint_def.push_str(r);
                    }
                    if let Some(r) = &delete_rule
                        && r != "RESTRICT"
                        && r != "NO ACTION"
                    {
                        constraint_def.push_str(" ON DELETE ");
                        constraint_def.push_str(r);
                    }
                }
                "UNKNOWN" => {
                    constraint_def = format!(
                        "UNKNOWN CONSTRAINT ({constraint_column_name}) ({constraint_ref_table}) ({constraint_ref_column_name})"
                    );
                }
                _ => {}
            }

            let mut constraint = Constraint {
                name: constraint_name,
                r#type: constraint_type,
                def: constraint_def,
                table: Some(table_name),
                columns: split(&constraint_column_name),
                ..Default::default()
            };
            if !constraint_ref_table.is_empty() {
                constraint.referenced_table = Some(constraint_ref_table);
                constraint.referenced_columns = split(&constraint_ref_column_name);
            }
            s.table_mut(t).constraints.push(constraint);
        }

        // bulk get constraints (CHECK)
        if support.check_constraint {
            let constraint_rows = db.query_args(QUERY_CHECK_CONSTRAINTS, &[&s.name])?;
            for row in &constraint_rows.rows {
                let sc = Scan::new(&constraint_rows, row, 3)?;
                let table_name = sc.string(0)?;
                let constraint_name = sc.string(1)?;
                let check_clause = sc.string(2)?;
                let t = table_map.get(&table_name).copied().ok_or_else(|| {
                    Error::Unsupported(format!(
                        "CHECK constraint of table {table_name:?} not listed in information_schema.tables (Go panics)"
                    ))
                })?;
                s.table_mut(t).constraints.push(Constraint {
                    name: constraint_name,
                    r#type: "CHECK".to_string(),
                    def: format!("CHECK ({check_clause})"),
                    table: Some(table_name),
                    ..Default::default()
                });
            }
        }

        let functions = get_functions(&mut db)?;
        drop(db);
        s.functions = functions;

        s.tables = tables;

        // Relations
        relations
            .sort_by_key(|(t, _)| table_order_map.get(&s.table(*t).name).copied().unwrap_or(0));
        let mut relation_ids = Vec::new();
        for (table, def) in relations {
            let (str_columns, str_parent_table, str_parent_columns) = parse_fk(&def)?;
            let mut columns = Vec::new();
            for c in &str_columns {
                columns.push(s.find_column_by_name(table, c)?);
            }
            let (parent_table, parent_columns) = match s.find_table_by_name(&str_parent_table) {
                Err(_) => {
                    // A foreign key can reference a table in another database: an external
                    // table with placeholder columns.
                    let pt = s.alloc_table(Table {
                        name: str_parent_table.clone(),
                        external: true,
                        ..Default::default()
                    });
                    let pcs = str_parent_columns
                        .iter()
                        .map(|c| {
                            s.alloc_column(Column {
                                name: c.clone(),
                                ..Default::default()
                            })
                        })
                        .collect::<Vec<_>>();
                    (pt, pcs)
                }
                Ok(pt) => {
                    let mut pcs = Vec::new();
                    for c in &str_parent_columns {
                        pcs.push(s.find_column_by_name(pt, c)?);
                    }
                    (pt, pcs)
                }
            };
            let mut r = Relation::new(table, parent_table);
            r.def = def;
            r.columns = columns.clone();
            r.parent_columns = parent_columns.clone();
            let id = s.alloc_relation(r);
            for c in columns {
                s.column_mut(c).parent_relations.push(id);
            }
            if !s.table(parent_table).external {
                for c in parent_columns {
                    s.column_mut(c).child_relations.push(id);
                }
            }
            relation_ids.push(id);
        }
        s.relations = relation_ids;

        // referenced tables of view
        let views: Vec<TableId> = s
            .tables
            .iter()
            .copied()
            .filter(|&t| s.table(t).r#type == "VIEW")
            .collect();
        let prefix = format!("{}.", s.name);
        for t in views {
            let names = crate::ddl::parse_referenced_tables(s.table(t).def.clone())
                .map_err(|e| Error::Unsupported(format!("ddl.ParseReferencedTables: {e}")))?;
            for rts in names {
                let trimmed = rts.strip_prefix(&prefix).unwrap_or(&rts);
                let rt = match s.find_table_by_name(trimmed) {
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

    /// Go `Info`.
    pub fn info(&self) -> Result<Driver> {
        let mut db = self.connection()?;
        info(&mut db, self.maria_mode)
    }
}

/// `dburl.Open(url)` (go-sql-driver `ParseDSN`) + `db.Ping()`.
fn connect(driver_dsn: &str) -> Result<Conn> {
    let cfg = parse_dsn(driver_dsn)?;
    let mut conn = Conn::connect(&cfg)?;
    conn.ping()?;
    Ok(conn)
}

/// The pool's second connection: opened (go-sql-driver `connector.Connect`, no ping) the
/// first time a query runs while the first connection is busy.
fn second_connection<'a>(db: &Conn, nested: &'a mut Option<Conn>) -> Result<&'a mut Conn> {
    if nested.is_none() {
        *nested = Some(Conn::connect(db.config())?);
    }
    nested
        .as_mut()
        .ok_or_else(|| Error::Unsupported("second connection".into()))
}

/// Go `Info`.
fn info(db: &mut Conn, maria_mode: bool) -> Result<Driver> {
    let rows = db.query(QUERY_VERSION)?;
    let Some(row) = rows.rows.first() else {
        return Err(match rows.err {
            Some(e) => e,
            None => Error::Go("sql: no rows in result set".into()),
        });
    };
    let v = Scan::new(&rows, row, 1)?.string(0)?;
    let name = if maria_mode { "mariadb" } else { "mysql" };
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

/// Go `getFunctions`.
fn get_functions(db: &mut Conn) -> Result<Vec<Function>> {
    let rows = db.query(QUERY_FUNCTIONS)?;
    let mut functions = Vec::new();
    for row in &rows.rows {
        let sc = Scan::new(&rows, row, 5)?;
        let _database_name = sc.string(0)?;
        let name = sc.string(1)?;
        let type_value = sc.string(2)?;
        let return_type = sc.string(3)?;
        let arguments = sc.null_string(4)?;
        functions.push(Function {
            name,
            return_type,
            arguments: arguments.unwrap_or_default(),
            r#type: type_value,
        });
    }
    Ok(functions)
}

/// Go `strings.Split(s, ", ")`.
fn split(s: &str) -> Vec<String> {
    s.split(", ").map(str::to_string).collect()
}

/// Go `convertColumnNullable`.
fn convert_column_nullable(s: &str) -> bool {
    s != "NO"
}

/// Go `parseFK`.
fn parse_fk(def: &str) -> Result<(Vec<String>, String, Vec<String>)> {
    let caps = re(&RE_FK)?
        .captures(def)
        .ok_or_else(|| Error::Go(format!("can not parse foreign key: {def}")))?;
    let g = |i: usize| caps.get(i).map(|m| m.as_str()).unwrap_or("");
    let str_columns = split(g(1));
    let str_parent_table = g(2).trim_matches('"').to_string();
    let str_parent_columns = split(g(3));
    Ok((str_columns, str_parent_table, str_parent_columns))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fk_regex_like_go() {
        let (c, p, pc) =
            parse_fk("FOREIGN KEY (a, b) REFERENCES other.p (x, y)").unwrap_or_default();
        assert_eq!(c, ["a", "b"]);
        assert_eq!(p, "other.p");
        assert_eq!(pc, ["x", "y"]);
        // Go's \s is ASCII: a no-break space is part of the table name.
        let (_, p, _) = parse_fk("FOREIGN KEY (a) REFERENCES p\u{a0}(x)").unwrap_or_default();
        assert_eq!(p, "p\u{a0}");
        assert_eq!(
            parse_fk("FOREIGN KEY (a) REFERENCES user list (id)"),
            Err(Error::Go(
                "can not parse foreign key: FOREIGN KEY (a) REFERENCES user list (id)".into()
            ))
        );
    }

    #[test]
    fn auto_increment_regex_is_ascii() {
        let r = re(&RE_AI).ok();
        let rep = |s: &str| r.map(|r| r.replace_all(s, "").into_owned());
        assert_eq!(rep(" AUTO_INCREMENT=12 X").as_deref(), Some(" X"));
        assert_eq!(
            rep(" AUTO_INCREMENT=\u{0663}").as_deref(),
            Some(" AUTO_INCREMENT=\u{0663}")
        );
    }

    #[test]
    fn queries_are_go_s() {
        let go = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../drivers/mysql/mysql.go"
        ))
        .unwrap_or_default();
        assert!(!go.is_empty(), "drivers/mysql/mysql.go not found");
        for q in ALL {
            assert!(
                go.contains(&format!("`{q}`")),
                "query not in mysql.go:\n{q}"
            );
        }
    }
}

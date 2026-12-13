//! Port of `drivers/sqlite/sqlite.go`.

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};

use regex::Regex;
use schema_rs::{
    Column, Constraint, Driver, Error, Index, Relation, Result, Schema, TYPE_FK, Table, TableId,
    Trigger,
};

use crate::goscan::{GoRows, Scan, catalog_error, query};
use crate::open::{NestedWrites, Target, Wait};
use sqlite_catalog::{Database, OpenOptions};
use std::path::PathBuf;

/// Go's `\s` (RE2, ASCII only): `[\t\n\f\r ]`. Rust's `\s` is Unicode-aware and its ASCII
/// variant adds `\v`, so the class is spelled out.
const GO_SPACE: &str = r"[\t\n\x0C\r ]";

/// `reFK`.
static RE_FK: LazyLock<std::result::Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"FOREIGN KEY \((.+)\) REFERENCES ([^\t\n\x0C\r \)]+){GO_SPACE}?\(([^\)]+)\)"
    ))
});

/// `reFTS`: `(?i)` folds like Go's (Unicode simple folding: `ſ` matches `s`).
static RE_FTS: LazyLock<std::result::Result<Regex, regex::Error>> =
    LazyLock::new(|| Regex::new(&format!(r"(?i)USING{GO_SPACE}+fts([345])")));

/// `regexp.MustCompile(`\s+`)` in `parseCheckConstraints`.
static RE_SPACES: LazyLock<std::result::Result<Regex, regex::Error>> =
    LazyLock::new(|| Regex::new(&format!("{GO_SPACE}+")));

fn re(r: &'static LazyLock<std::result::Result<Regex, regex::Error>>) -> Result<&'static Regex> {
    // The patterns are constants that compile (unit-tested); a failure is internal.
    r.as_ref()
        .map_err(|e| Error::Go(format!("sqlite: internal error: regex: {e}")))
}

/// Go's package-level `var shadowTables []string`: it is never reset, so shadow-table names
/// found by one `Analyze` hide tables of the same name in every later `Analyze` of the same
/// process (a known bug, kept).
static SHADOW_TABLES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// A snapshot of the process-wide shadow-table list ([`Sqlite::analyze`] appends to it).
pub fn shadow_tables() -> Result<Vec<String>> {
    // A poisoned list still holds every name appended before the panic (Go keeps them too).
    Ok(SHADOW_TABLES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone())
}

/// Go `sqlite.Sqlite`: an opened database (the file is read when it is analyzed).
#[derive(Debug, Clone)]
pub struct Sqlite {
    /// The database file; `None` for an in-memory or temporary database (`:memory:` or an
    /// empty DSN), which is always empty when it is first analyzed.
    path: Option<PathBuf>,
    /// How the connection reads the file (read-only, `immutable`).
    opts: OpenOptions,
    /// What tbls' second connection runs into (see `open::Wait`).
    wait: Wait,
    /// What tbls' later connections write when database/sql opens them (ADR-029 point 3).
    nested: NestedWrites,
}

/// Go `fk`.
#[derive(Debug, Clone, Default)]
struct Fk {
    id: String,
    foreign_table_name: String,
    column_names: Vec<String>,
    foreign_column_names: Vec<String>,
    on_update: String,
    on_delete: String,
    r#match: String,
}

impl Sqlite {
    /// Open a database the way `sql.Open("sqlite3", dsn)` + `db.Ping()` does with
    /// go-sqlite3 (see `open.rs`): the DSN parameters and their errors, `file:` URIs
    /// (`mode`, `cache`, `vfs`, `immutable`, `nolock`), the open errors with their OS
    /// error texts, and a missing file created (0 bytes, mode 0644 before the umask), which
    /// then analyzes as an empty schema; `_auto_vacuum` / `_journal_mode` writes are made as
    /// go-sqlite3 makes them (ADR-029 point 3, `write.rs`).
    pub fn open(dsn: &str) -> Result<Self> {
        let o = crate::open::open(dsn)?;
        Ok(Sqlite {
            path: match o.target {
                Target::File(p) => Some(p),
                Target::Memory => None,
            },
            opts: o.opts,
            wait: o.wait,
            nested: o.nested,
        })
    }

    /// database/sql opens connection number `n` (go-sqlite3 runs its open-time pragmas on
    /// it): on a WAL auto-vacuum database its `PRAGMA auto_vacuum` commits again.
    fn open_connection(&self, opened: &mut u32, n: u32) -> Result<()> {
        if *opened >= n {
            return Ok(());
        }
        *opened = n;
        if let (Some(e), Some(p)) = (self.nested.wal_auto_vacuum, &self.path) {
            crate::write::wal_txn(
                p,
                self.nested.busy_timeout,
                self.nested.no_locks,
                crate::write::Change::AutoVacuum(e),
            )?;
        }
        Ok(())
    }

    /// The second connection waits `ms` for the first one's lock, then fails; its own
    /// auto-vacuum write is rolled back, which deletes the `-journal`.
    fn nested_failure(&self, ms: i64) -> Error {
        let e = match crate::open::busy_wait(ms, || Ok(true)) {
            Err(e) => e,
            Ok(()) => Error::Go("database is locked".into()),
        };
        if self.nested.failure_deletes_journal
            && let Some(p) = &self.path
        {
            let mut j = p.as_os_str().to_os_string();
            j.push("-journal");
            let _ = std::fs::remove_file(PathBuf::from(j));
        }
        e
    }

    /// Read the database's schema (a snapshot, like one connection's view of it).
    fn load(&self) -> Result<Database> {
        match &self.path {
            Some(p) => Database::open_with(p, self.opts).map_err(catalog_error),
            None => Database::from_bytes(&[], None).map_err(catalog_error),
        }
        .inspect(|db| {
            // ADR-017 (approved 2026-12-11): the sixth and later view columns of one name are
            // `name:5`, `name:6`, ... (collision-free), not SQLite's random `name:<u32>`.
            db.set_deterministic_suffixes(true);
        })
    }

    /// Go `Analyze`, with Go's process-wide shadow-table list (see [`shadow_tables`]).
    pub fn analyze(&self, s: &mut Schema) -> Result<()> {
        let mut guard = SHADOW_TABLES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.analyze_with_shadow_tables(s, &mut guard)
    }

    /// Go `Analyze` with an explicit shadow-table list in place of the package-level
    /// `shadowTables` (it is appended to, never reset, exactly like the Go variable).
    pub fn analyze_with_shadow_tables(
        &self,
        s: &mut Schema,
        shadow_tables: &mut Vec<String>,
    ) -> Result<()> {
        // ADR-018: text that is not UTF-8 is carried as escapes (`schema_rs::gostr`); every
        // command prints them as Go's bytes (cmd-rs calls `allow_go_bytes` in all six).
        crate::goscan::reset_go_bytes();
        let r = {
            // The driver's strings carry Go's bytes as escapes (`go_count` counts runes).
            let _go_bytes = schema_rs::gostr::Scope::new(true);
            self.analyze_inner(s, shadow_tables)
        };
        let saw = crate::goscan::saw_go_bytes()
            || matches!(&r, Err(Error::Go(m)) if schema_rs::gostr::has_escapes(m));
        if saw {
            s.set_holds_go_bytes(true);
        }
        r
    }

    fn analyze_inner(&self, s: &mut Schema, shadow_tables: &mut Vec<String>) -> Result<()> {
        let db = self.load()?;
        // database/sql connections opened so far (Ping's first one).
        let mut conns: u32 = 1;
        let d = info(&db)?;
        s.driver = Some(d);

        // tables
        let table_rows = query(
            &db,
            "\nSELECT name, type, sql\nFROM sqlite_master\nWHERE name != 'sqlite_sequence' AND (type = 'table' OR type = 'view');",
            &[],
        )?;

        // (child table, def) of every relation, in order (Go `relations`).
        let mut relations: Vec<(TableId, String)> = Vec::new();
        let mut tables: Vec<TableId> = Vec::new();

        for row in &table_rows.rows {
            let sc = Scan::new(&table_rows, row, 3)?;
            let table_name = sc.string(0)?;
            let mut table_type = sc.string(1)?;
            let table_def = sc.string(2)?;

            if let Some(m) = re(&RE_FTS)?.captures(&table_def) {
                table_type = "virtual table".to_string();
                match m.get(1).map(|g| g.as_str()) {
                    Some("3") => {
                        for suffix in ["content", "segdir", "segments"] {
                            shadow_tables.push(format!("{table_name}_{suffix}"));
                        }
                    }
                    Some("4") => {
                        for suffix in ["content", "segdir", "segments", "stat", "docsize"] {
                            shadow_tables.push(format!("{table_name}_{suffix}"));
                        }
                    }
                    Some("5") => {
                        for suffix in ["data", "idx", "docsize", "config", "content"] {
                            shadow_tables.push(format!("{table_name}_{suffix}"));
                        }
                    }
                    _ => {}
                }
            }

            let table = s.alloc_table(Table {
                name: table_name.clone(),
                r#type: table_type,
                def: table_def.clone(),
                ..Default::default()
            });

            // constraints
            let mut constraints: Vec<Constraint> = Vec::new();

            // The nested query runs on database/sql's second connection.
            if let Wait::Nested(ms) = self.wait {
                return Err(self.nested_failure(ms));
            }
            self.open_connection(&mut conns, 2)?;

            // columns
            let column_rows = query(
                &db,
                &format!("PRAGMA table_xinfo(`{}`)", ident(&table_name)?),
                &[],
            )?;
            let mut columns: Vec<Column> = Vec::new();
            let mut pk_columns: Vec<String> = Vec::new();
            for row in &column_rows.rows {
                let sc = Scan::new(&column_rows, row, 7)?;
                let _column_id = sc.string(0)?;
                let column_name = sc.string(1)?;
                let data_type = sc.string(2)?;
                let column_not_null = sc.string(3)?;
                let column_default = sc.null_string(4)?;
                let column_pk = sc.string(5)?;
                let column_hidden = sc.int(6)?;
                // 1 is a hidden column of a virtual table; 2 and 3 are generated columns.
                if column_hidden == 1 {
                    continue;
                }
                if column_pk != "0" {
                    pk_columns.push(column_name.clone());
                }
                columns.push(Column {
                    name: column_name,
                    r#type: data_type,
                    nullable: convert_column_nullable(&column_not_null),
                    default: column_default,
                    ..Default::default()
                });
            }

            // foreign keys
            let mut fk_map: BTreeMap<String, Fk> = BTreeMap::new();
            let foreign_key_rows = query(
                &db,
                &format!("PRAGMA foreign_key_list(`{}`)", ident(&table_name)?),
                &[],
            )?;
            for row in &foreign_key_rows.rows {
                let sc = Scan::new(&foreign_key_rows, row, 8)?;
                let foreign_key_id = sc.string(0)?;
                let _foreign_key_seq = sc.string(1)?;
                let foreign_key_foreign_table_name = sc.string(2)?;
                let foreign_key_column_name = sc.string(3)?;
                let foreign_key_foreign_column_name = sc.null_string(4)?;
                let foreign_key_on_update = sc.string(5)?;
                let foreign_key_on_delete = sc.string(6)?;
                let foreign_key_match = sc.string(7)?;

                let f = fk_map.entry(foreign_key_id.clone()).or_insert_with(|| Fk {
                    id: foreign_key_id,
                    foreign_table_name: foreign_key_foreign_table_name,
                    on_update: foreign_key_on_update,
                    on_delete: foreign_key_on_delete,
                    r#match: foreign_key_match,
                    ..Default::default()
                });
                f.column_names.push(foreign_key_column_name);
                // The parent column is NULL for `REFERENCES parent` without a column list.
                if let Some(c) = foreign_key_foreign_column_name {
                    f.foreign_column_names.push(c);
                }
            }
            // Go collects the map values in random order and stable-sorts them by the ID
            // string; IDs are the map keys, so byte order of the keys is that order.
            for (_, mut f) in fk_map {
                if f.foreign_column_names.is_empty() {
                    // A foreign key without parent columns refers to the primary key of the
                    // parent table.
                    let parent_pk_columns = primary_key_columns(&db, &f.foreign_table_name)?;
                    if parent_pk_columns.len() != f.column_names.len() {
                        return Err(Error::Go(format!(
                            "can not resolve the parent key of foreign key ({}) on {}: the primary key of {} has {} columns",
                            f.column_names.join(", "),
                            table_name,
                            f.foreign_table_name,
                            parent_pk_columns.len()
                        )));
                    }
                    f.foreign_column_names = parent_pk_columns;
                }
                let foreign_key_def = format!(
                    "FOREIGN KEY ({}) REFERENCES {} ({}) ON UPDATE {} ON DELETE {} MATCH {}",
                    f.column_names.join(", "),
                    f.foreign_table_name,
                    f.foreign_column_names.join(", "),
                    f.on_update,
                    f.on_delete,
                    f.r#match
                );
                constraints.push(Constraint {
                    name: format!("- (Foreign key ID: {})", f.id),
                    r#type: TYPE_FK.to_string(),
                    def: foreign_key_def.clone(),
                    table: Some(table_name.clone()),
                    referenced_table: Some(f.foreign_table_name),
                    columns: f.column_names,
                    referenced_columns: f.foreign_column_names,
                    comment: String::new(),
                });
                relations.push((table, foreign_key_def));
            }

            let mut has_pk_index = false;
            // indexes and constraints(UNIQUE, PRIMARY KEY)
            let index_rows = query(
                &db,
                &format!("PRAGMA index_list(`{}`)", ident(&table_name)?),
                &[],
            )?;
            let mut indexes: Vec<Index> = Vec::new();
            for row in &index_rows.rows {
                let sc = Scan::new(&index_rows, row, 5)?;
                let _index_id = sc.string(0)?;
                let index_name = sc.string(1)?;
                let _index_is_unique = sc.string(2)?;
                let index_created_by = sc.string(3)?;
                let _index_partial = sc.string(4)?;
                let mut index_def = String::new();

                // Go `var cols []string`: nil until a column is appended.
                let mut cols: Option<Vec<String>> = None;
                // A third connection (the table list and the index list hold two).
                self.open_connection(&mut conns, 3)?;
                let info_rows = query(
                    &db,
                    &format!("PRAGMA index_info(`{}`)", ident(&index_name)?),
                    &[],
                )?;
                for row in &info_rows.rows {
                    let sc = Scan::new(&info_rows, row, 3)?;
                    let _col_rank = sc.string(0)?;
                    let _col_rank_within_table = sc.string(1)?;
                    if let Some(c) = sc.null_string(2)? {
                        cols.get_or_insert_with(Vec::new).push(c);
                    }
                }
                let cols_joined = cols.as_deref().unwrap_or_default().join(", ");

                match index_created_by.as_str() {
                    "c" => {
                        let def_rows = query(
                            &db,
                            "SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND name = ?;\n",
                            &[&table_name, &index_name],
                        )?;
                        for row in &def_rows.rows {
                            let sc = Scan::new(&def_rows, row, 1)?;
                            index_def = sc.string(0)?;
                        }
                    }
                    "u" => {
                        index_def = format!("UNIQUE ({cols_joined})");
                        constraints.push(Constraint {
                            name: index_name.clone(),
                            r#type: "UNIQUE".to_string(),
                            def: index_def.clone(),
                            table: Some(table_name.clone()),
                            columns: cols.clone().unwrap_or_default(),
                            ..Default::default()
                        });
                    }
                    "pk" => {
                        has_pk_index = true;
                        index_def = format!("PRIMARY KEY ({cols_joined})");
                        constraints.push(Constraint {
                            name: index_name.clone(),
                            r#type: "PRIMARY KEY".to_string(),
                            def: index_def.clone(),
                            table: Some(table_name.clone()),
                            columns: cols.clone().unwrap_or_default(),
                            ..Default::default()
                        });
                    }
                    _ => {}
                }

                indexes.push(Index {
                    name: index_name,
                    def: index_def,
                    table: Some(table_name.clone()),
                    columns: cols,
                    comment: String::new(),
                });
            }

            if !has_pk_index && !pk_columns.is_empty() {
                constraints.insert(
                    0,
                    Constraint {
                        name: pk_columns.join(", "),
                        r#type: "PRIMARY KEY".to_string(),
                        def: format!("PRIMARY KEY ({})", pk_columns.join(", ")),
                        table: Some(table_name.clone()),
                        columns: pk_columns,
                        ..Default::default()
                    },
                );
            }

            // triggers
            let trigger_rows = query(
                &db,
                "\nSELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ? ORDER BY rowid;\n",
                &[&table_name],
            )?;
            let mut triggers: Vec<Trigger> = Vec::new();
            for row in &trigger_rows.rows {
                let sc = Scan::new(&trigger_rows, row, 2)?;
                let trigger_name = sc.string(0)?;
                let trigger_def = sc.string(1)?;
                triggers.push(Trigger {
                    name: trigger_name,
                    def: trigger_def,
                    comment: String::new(),
                });
            }

            for c in columns {
                s.push_column(table, c);
            }
            let column_names: Vec<String> = s
                .table_columns(table)
                .map(|(_, c)| c.name.clone())
                .collect();

            // constraints(CHECK)
            constraints.extend(parse_check_constraints(
                &table_name,
                &column_names,
                &table_def,
            )?);

            let t = s.table_mut(table);
            t.indexes = indexes;
            t.constraints = constraints;
            t.triggers = triggers;

            tables.push(table);
        }

        s.tables = tables
            .into_iter()
            .filter(|&t| !shadow_tables.contains(&s.table(t).name))
            .collect();

        // Relations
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
            let parent_table = s.find_table_by_name(&str_parent_table)?;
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
            .filter(|&t| s.table(t).r#type == "view")
            .collect();
        for t in views {
            let names = crate::ddl::parse_referenced_tables(s.table(t).def.clone())
                // ddl.ParseReferencedTables never fails (the port returns no error either).
                .map_err(|e| Error::Go(format!("ddl.ParseReferencedTables: {e}")))?;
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

    /// Go `Info`.
    pub fn info(&self) -> Result<Driver> {
        info(&self.load()?)
    }
}

/// Go `Info` on a loaded database (`SELECT sqlite_version()` reads the schema first, so a
/// file SQLite cannot read fails here as it does in Go).
fn info(db: &Database) -> Result<Driver> {
    let rows = query(db, "SELECT sqlite_version();", &[])?;
    // `QueryRow(...).Scan`: no row is `sql.ErrNoRows` (cannot happen for this query).
    let row = rows
        .rows
        .first()
        .ok_or_else(|| Error::Go("sql: no rows in result set".into()))?;
    let v = Scan::new(&rows, row, 1)?.string(0)?;
    Ok(Driver {
        name: "sqlite".to_string(),
        database_version: v,
        meta: None,
    })
}

/// Go `primaryKeyColumns`: the primary key columns of the table in key order.
fn primary_key_columns(db: &Database, table_name: &str) -> Result<Vec<String>> {
    let rows: GoRows = query(
        db,
        "SELECT name FROM pragma_table_info(?) WHERE pk > 0 ORDER BY pk;",
        &[table_name],
    )?;
    let mut columns = Vec::new();
    for row in &rows.rows {
        columns.push(Scan::new(&rows, row, 1)?.string(0)?);
    }
    if let Some(e) = rows.err {
        return Err(e);
    }
    Ok(columns)
}

/// A name in ``PRAGMA ...(`name`)``, escaped (ADR-029 point 1, approved security fix): Go's
/// `fmt.Sprintf` splices it unescaped, so a backtick in a crafted name makes go-sqlite3 run the
/// SQL it carries (writes included); here a backtick is doubled and every name reads its own
/// object. A NUL still ends the C string SQLite sees, as in Go.
fn ident(name: &str) -> Result<std::borrow::Cow<'_, str>> {
    if name.contains('`') {
        return Ok(std::borrow::Cow::Owned(name.replace('`', "``")));
    }
    Ok(std::borrow::Cow::Borrowed(name))
}

/// Go `convertColumnNullable`.
fn convert_column_nullable(s: &str) -> bool {
    s != "1"
}

/// Go `strings.Count`: an empty separator counts rune boundaries (`RuneCount + 1`).
fn go_count(s: &str, sep: &str) -> usize {
    if sep.is_empty() {
        return schema_rs::gostr::go_rune_count(s) + 1;
    }
    s.matches(sep).count()
}

/// Go `parseCheckConstraints`.
fn parse_check_constraints(
    table_name: &str,
    column_names: &[String],
    sql: &str,
) -> Result<Vec<Constraint>> {
    // tokenize
    let separator = "__SEP__";
    let space = "__SP__";
    let collapsed = re(&RE_SPACES)?.replace_all(sql, " ");
    // r2: " " -> SEP SP SEP
    let r2 = collapsed.replace(' ', &format!("{separator}{space}{separator}"));
    // r1: "(", ")", "," -> SEP x SEP (one pass, byte by byte)
    let mut r1 = String::with_capacity(r2.len());
    for ch in r2.chars() {
        match ch {
            '(' | ')' | ',' => {
                r1.push_str(separator);
                r1.push(ch);
                r1.push_str(separator);
            }
            _ => r1.push(ch),
        }
    }
    let tokens = r1.split(separator);

    let mut constraints = Vec::new();
    let mut def = String::new();
    let mut counter: i64 = 0;
    for v in tokens {
        if counter == 0 && (v == "CHECK" || v == "check") {
            def = v.to_string();
            continue;
        }
        if !def.is_empty() && v == space {
            def.push_str(v);
            continue;
        }
        if !def.is_empty() && v == "(" {
            def.push_str(v);
            counter += 1;
            continue;
        }
        if !def.is_empty() && v == ")" {
            def.push_str(v);
            counter -= 1;
            if counter == 0 {
                let replaced = def.replace(space, " ");
                let mut columns = Vec::new();
                for c in column_names {
                    // to distinguish between 'length' and 'length('
                    if go_count(&replaced, c) > go_count(&replaced, &format!("{c}(")) {
                        columns.push(c.clone());
                    }
                }
                constraints.push(Constraint {
                    name: "-".to_string(),
                    r#type: "CHECK".to_string(),
                    def: replaced,
                    table: Some(table_name.to_string()),
                    columns,
                    ..Default::default()
                });
                def = String::new();
            }
            continue;
        }
        if !def.is_empty() && counter > 0 {
            def.push_str(v);
        }
    }
    Ok(constraints)
}

/// Go `parseFK`.
fn parse_fk(def: &str) -> Result<(Vec<String>, String, Vec<String>)> {
    let caps = re(&RE_FK)?
        .captures(def)
        .ok_or_else(|| Error::Go(format!("can not parse foreign key: {def}")))?;
    let g = |i: usize| caps.get(i).map(|m| m.as_str()).unwrap_or("");
    let str_columns = g(1).split(", ").map(str::to_string).collect();
    let str_parent_table = g(2).trim_matches('"').to_string();
    let str_parent_columns = g(3).split(", ").map(str::to_string).collect();
    Ok((str_columns, str_parent_table, str_parent_columns))
}

/// dburl appends `?_loc=auto` to every sqlite3 DSN. go-sqlite3 (v1.14.53, `sqlite3.go:1410-1438`,
/// `1762`) reads `_loc` and, for a DSN that does not start with `file:`, opens the path without
/// the query. `_loc` only changes values scanned into `time.Time`, from result columns declared
/// `timestamp`, `datetime` or `date` (`sqlite3.go:3112-3170`); the driver reads only
/// `sqlite_master`, `sqlite_version()` and pragmas, none declared that way, so the parameter
/// changes nothing it reads. The other parameters are go-sqlite3's (see `open.rs`).
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_like_go() {
        assert_eq!(go_count("abc", ""), 4);
        assert_eq!(go_count("日本", ""), 3);
        assert_eq!(go_count("aaaa", "aa"), 2);
    }

    #[test]
    fn check_constraints_tokenizer() {
        let cs = parse_check_constraints(
            "t",
            &["length".to_string(), "x".to_string()],
            "CREATE TABLE t (length INT CHECK(length > 0 AND length(x) < length), x TEXT check (x\n\t!= 'y'))",
        )
        .unwrap_or_default();
        let defs: Vec<_> = cs.iter().map(|c| c.def.as_str()).collect();
        assert_eq!(
            defs,
            [
                "CHECK(length > 0 AND length(x) < length)",
                "check (x != 'y')"
            ]
        );
        assert_eq!(cs[0].columns, ["length", "x"]);
        assert_eq!(cs[1].columns, ["x"]);
    }

    #[test]
    fn fk_regex_like_go() {
        let (c, p, pc) = parse_fk(
            "FOREIGN KEY (a, b) REFERENCES \"p\" (x, y) ON UPDATE NO ACTION ON DELETE NO ACTION MATCH NONE",
        )
        .unwrap_or_default();
        assert_eq!(c, ["a", "b"]);
        assert_eq!(p, "p");
        assert_eq!(pc, ["x", "y"]);
        // Go's \s is ASCII: a no-break space is part of the table name.
        let (_, p, _) = parse_fk("FOREIGN KEY (a) REFERENCES p\u{a0}(x)").unwrap_or_default();
        assert_eq!(p, "p\u{a0}");
        assert!(parse_fk("FOREIGN KEY (a) REFERENCES user list (id)").is_err());
    }

    #[test]
    fn fts_regex_folds_like_go() {
        let r = re(&RE_FTS).ok();
        let m = |s: &str| r.is_some_and(|r| r.is_match(s));
        assert!(m("using FTS5(x)"));
        assert!(m("uſing ftſ4(x)"));
        assert!(m("USING\n\t fts3(x)"));
        assert!(!m("USING\u{a0}fts5(x)"));
        assert!(!m("USING\u{b}fts5(x)"));
        assert!(!m("USING fts6(x)"));
    }
}

//! Port of `drivers/spanner/spanner.go` (`Spanner.Analyze`, `Info`).

use std::collections::HashMap;

use schema_rs::{Column, ColumnId, Constraint, Driver, Index, Relation, Schema, Table, TableId};

use crate::Result;
use crate::client::Client;
use crate::rows::{Dst, Val};

pub const TABLE_QUERY: &str = "
SELECT
  TABLE_NAME, PARENT_TABLE_NAME, ON_DELETE_ACTION
FROM
  INFORMATION_SCHEMA.TABLES
WHERE
  TABLE_CATALOG = '' AND TABLE_SCHEMA = '';
";

pub const COLUMN_QUERY: &str = "
SELECT
  TABLE_NAME, COLUMN_NAME, IS_NULLABLE, SPANNER_TYPE
FROM
  INFORMATION_SCHEMA.COLUMNS
WHERE
  TABLE_CATALOG = '' AND TABLE_SCHEMA = ''
ORDER BY TABLE_NAME, ORDINAL_POSITION ASC;
";

pub const OPTION_QUERY: &str = "
SELECT
  TABLE_NAME, COLUMN_NAME, OPTION_NAME, OPTION_VALUE
FROM
  INFORMATION_SCHEMA.COLUMN_OPTIONS
WHERE
  TABLE_CATALOG = '' AND TABLE_SCHEMA = ''
ORDER BY TABLE_NAME, COLUMN_NAME, OPTION_NAME ASC;
";

pub const INDEX_QUERY: &str = r#"
SELECT
  c.TABLE_NAME, c.INDEX_NAME, c.INDEX_TYPE, ARRAY_TO_STRING(ARRAY(
   SELECT COLUMN_NAME
   FROM INFORMATION_SCHEMA.INDEX_COLUMNS
   WHERE TABLE_NAME = c.TABLE_NAME AND INDEX_NAME = c.INDEX_NAME AND INDEX_TYPE = c.INDEX_TYPE AND ORDINAL_POSITION IS NOT NULL
   ORDER BY ORDINAL_POSITION ASC
 ), ", ") AS columns,
 ARRAY_TO_STRING(ARRAY(
   SELECT COLUMN_NAME
   FROM INFORMATION_SCHEMA.INDEX_COLUMNS
   WHERE TABLE_NAME = c.TABLE_NAME AND INDEX_NAME = c.INDEX_NAME AND INDEX_TYPE = c.INDEX_TYPE AND ORDINAL_POSITION IS NULL
   ORDER BY INDEX_NAME ASC
 ), ", ") AS storing_columns,
  i.PARENT_TABLE_NAME, i.IS_UNIQUE, i.IS_NULL_FILTERED, i.INDEX_STATE
FROM
  INFORMATION_SCHEMA.INDEX_COLUMNS AS c
INNER JOIN INFORMATION_SCHEMA.INDEXES AS i ON i.TABLE_NAME = c.TABLE_NAME AND i.INDEX_NAME = c.INDEX_NAME
WHERE
  c.TABLE_CATALOG = '' AND c.TABLE_SCHEMA = ''
GROUP BY c.TABLE_CATALOG, c.TABLE_SCHEMA, c.TABLE_NAME, c.INDEX_NAME, c.INDEX_TYPE, i.PARENT_TABLE_NAME, i.IS_UNIQUE, i.IS_NULL_FILTERED, i.INDEX_STATE
ORDER BY c.TABLE_NAME, c.INDEX_NAME ASC;
"#;

pub const FK_QUERY: &str = "
SELECT
  kcu.TABLE_NAME,
  rc.CONSTRAINT_NAME,
  STRING_AGG(kcu.COLUMN_NAME, ', ' ORDER BY kcu.ORDINAL_POSITION) AS columns,
  ccu.TABLE_NAME as REFERENCED_TABLE_NAME,
  STRING_AGG(ccu.COLUMN_NAME, ', ' ORDER BY kcu.ORDINAL_POSITION) AS referenced_columns,
  rc.DELETE_RULE
FROM
  INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS AS rc
INNER JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE AS kcu
  ON rc.CONSTRAINT_NAME = kcu.CONSTRAINT_NAME
INNER JOIN INFORMATION_SCHEMA.CONSTRAINT_COLUMN_USAGE AS ccu
  ON rc.UNIQUE_CONSTRAINT_NAME = ccu.CONSTRAINT_NAME
WHERE
  kcu.TABLE_CATALOG = '' AND kcu.TABLE_SCHEMA = ''
  AND ccu.TABLE_CATALOG = '' AND ccu.TABLE_SCHEMA = ''
GROUP BY kcu.TABLE_NAME, rc.CONSTRAINT_NAME, ccu.TABLE_NAME, rc.DELETE_RULE;
";

/// `Spanner.Info()`.
pub fn info() -> Driver {
    Driver {
        name: "spanner".to_string(),
        database_version: String::new(),
        meta: None,
    }
}

fn convert_column_nullable(s: &str) -> bool {
    s != "NO"
}

/// Go `strings.Split(s, ", ")`.
fn split(s: &str) -> Vec<String> {
    s.split(", ").map(str::to_string).collect()
}

struct Interleave {
    table_name: String,
    parent_table_name: String,
    on_delete_action: String,
}

fn get(v: &[Val], i: usize) -> Val {
    v.get(i).cloned().unwrap_or(Val::Str(String::new()))
}

/// `Spanner.Analyze(s)`.
pub fn analyze(client: &mut Client<'_>, s: &mut Schema) -> Result<()> {
    s.driver = Some(info());

    // tables
    let mut tables: Vec<TableId> = Vec::new();
    let mut table_map: HashMap<String, TableId> = HashMap::new();
    let mut interleaves: Vec<Interleave> = Vec::new();
    client.query(TABLE_QUERY, |row| {
        let v = row.columns(&[Dst::NullStr, Dst::NullStr, Dst::NullStr])?;
        let (name, parent, on_delete) = (
            get(&v, 0).string(),
            get(&v, 1).string(),
            get(&v, 2).string(),
        );
        let t = s.alloc_table(Table {
            name: name.clone(),
            r#type: "BASIC TABLE".to_string(),
            ..Default::default()
        });
        if !parent.is_empty() {
            interleaves.push(Interleave {
                table_name: name.clone(),
                parent_table_name: parent,
                on_delete_action: on_delete,
            });
        }
        tables.push(t);
        table_map.insert(name, t);
        Ok(())
    })?;

    // columns
    let mut column_map: HashMap<String, HashMap<String, ColumnId>> = HashMap::new();
    client.query(COLUMN_QUERY, |row| {
        let v = row.columns(&[Dst::Str, Dst::Str, Dst::Str, Dst::Str])?;
        let (table_name, column_name) = (get(&v, 0).string(), get(&v, 1).string());
        let Some(&t) = table_map.get(&table_name) else {
            return Ok(());
        };
        let c = s.push_column(
            t,
            Column {
                name: column_name.clone(),
                r#type: get(&v, 3).string(),
                nullable: convert_column_nullable(&get(&v, 2).string()),
                ..Default::default()
            },
        );
        column_map
            .entry(table_name)
            .or_default()
            .insert(column_name, c);
        Ok(())
    })?;

    // column options
    client.query(OPTION_QUERY, |row| {
        let v = row.columns(&[Dst::Str, Dst::Str, Dst::Str, Dst::Str])?;
        let Some(cols) = column_map.get(&get(&v, 0).string()) else {
            return Ok(());
        };
        let Some(&c) = cols.get(&get(&v, 1).string()) else {
            return Ok(());
        };
        let col = s.column_mut(c);
        col.r#type = format!(
            "{} ({}={})",
            col.r#type,
            get(&v, 2).string(),
            get(&v, 3).string()
        );
        Ok(())
    })?;

    // indexes / primary keys
    client.query(INDEX_QUERY, |row| {
        let v = row.columns(&[
            Dst::Str,
            Dst::Str,
            Dst::Str,
            Dst::Str,
            Dst::Str,
            Dst::NullStr,
            Dst::Bool,
            Dst::Bool,
            Dst::NullStr,
        ])?;
        let Some(&t) = table_map.get(&get(&v, 0).string()) else {
            return Ok(());
        };
        let index_name = get(&v, 1).string();
        let columns = get(&v, 3).string();
        let storing_columns = get(&v, 4).string();
        let parent_table_name = get(&v, 5).string();
        let table_name = s.table(t).name.clone();
        match get(&v, 2).string().as_str() {
            "INDEX" => {
                let str_unique = if get(&v, 6).boolean() { "UNIQUE " } else { "" };
                let str_null_filtered = if get(&v, 7).boolean() {
                    "NULL_FILTERED "
                } else {
                    ""
                };
                let str_storing = if storing_columns.is_empty() {
                    String::new()
                } else {
                    format!(" STORING ({storing_columns})")
                };
                let str_interleave = if parent_table_name.is_empty() {
                    String::new()
                } else {
                    format!(", INTERLEAVE IN {parent_table_name}")
                };
                let def = format!(
                    "CREATE {str_unique}{str_null_filtered}INDEX {index_name} ON {table_name} ({columns}){str_storing}{str_interleave}"
                );
                s.table_mut(t).indexes.push(Index {
                    name: index_name,
                    def,
                    table: Some(table_name),
                    columns: Some(split(&columns)),
                    ..Default::default()
                });
            }
            "PRIMARY_KEY" => {
                s.table_mut(t).constraints.push(Constraint {
                    name: "PRIMARY_KEY".to_string(),
                    r#type: "PRIMARY_KEY".to_string(),
                    def: format!("PRIMARY KEY({columns})"),
                    table: Some(table_name),
                    columns: split(&columns),
                    referenced_table: None,
                    referenced_columns: Vec::new(),
                    ..Default::default()
                });
            }
            _ => {}
        }
        Ok(())
    })?;

    s.tables = tables;

    // foreign keys
    let mut relations = Vec::new();
    client.query(FK_QUERY, |row| {
        let v = row.columns(&[Dst::Str, Dst::Str, Dst::Str, Dst::Str, Dst::Str, Dst::Str])?;
        let (table_name, constraint_name, columns) = (
            get(&v, 0).string(),
            get(&v, 1).string(),
            get(&v, 2).string(),
        );
        let (referenced_table_name, referenced_columns, delete_rule) = (
            get(&v, 3).string(),
            get(&v, 4).string(),
            get(&v, 5).string(),
        );
        let Some(&t) = table_map.get(&table_name) else {
            return Ok(());
        };
        let Some(&rt) = table_map.get(&referenced_table_name) else {
            return Ok(());
        };
        let column_list = split(&columns);
        let referenced_column_list = split(&referenced_columns);
        let mut def = format!(
            "FOREIGN KEY ({columns}) REFERENCES {referenced_table_name} ({referenced_columns})"
        );
        if !delete_rule.is_empty() && delete_rule != "NO ACTION" {
            def = format!("{def} ON DELETE {delete_rule}");
        }
        let (t_name, rt_name) = (s.table(t).name.clone(), s.table(rt).name.clone());
        s.table_mut(t).constraints.push(Constraint {
            name: constraint_name,
            r#type: "FOREIGN KEY".to_string(),
            def: def.clone(),
            table: Some(t_name),
            columns: column_list.clone(),
            referenced_table: Some(rt_name),
            referenced_columns: referenced_column_list.clone(),
            ..Default::default()
        });
        let mut rel = Relation::new(t, rt);
        rel.def = def;
        let id = s.alloc_relation(rel);
        for name in &column_list {
            let c = s.find_column_by_name(t, name)?;
            s.column_mut(c).parent_relations.push(id);
            s.relation_mut(id).columns.push(c);
        }
        for name in &referenced_column_list {
            let c = s.find_column_by_name(rt, name)?;
            s.column_mut(c).child_relations.push(id);
            s.relation_mut(id).parent_columns.push(c);
        }
        relations.push(id);
        Ok(())
    })?;

    // interleaves
    for i in &interleaves {
        let t = s.find_table_by_name(&i.table_name)?;
        let pt = s.find_table_by_name(&i.parent_table_name)?;
        let def = format!(
            "INTERLEAVE IN PARENT {} ON DELETE {}",
            i.parent_table_name, i.on_delete_action
        );
        let mut constraint = Constraint {
            name: "INTERLEAVE".to_string(),
            r#type: "INTERLEAVE".to_string(),
            def: def.clone(),
            table: Some(s.table(t).name.clone()),
            columns: Vec::new(),
            referenced_table: Some(s.table(pt).name.clone()),
            referenced_columns: Vec::new(),
            ..Default::default()
        };
        let mut rel = Relation::new(t, pt);
        rel.def = def;
        let id = s.alloc_relation(rel);
        let pk_columns = |s: &Schema, tid: TableId| -> Vec<Vec<String>> {
            s.table(tid)
                .constraints
                .iter()
                .filter(|c| c.r#type == "PRIMARY_KEY")
                .map(|c| c.columns.clone())
                .collect()
        };
        for cols in pk_columns(s, t) {
            constraint.columns = cols.clone();
            for name in &cols {
                let c = s.find_column_by_name(t, name)?;
                s.column_mut(c).parent_relations.push(id);
                s.relation_mut(id).columns.push(c);
            }
        }
        for cols in pk_columns(s, pt) {
            constraint.referenced_columns = cols.clone();
            for name in &cols {
                let c = s.find_column_by_name(pt, name)?;
                s.column_mut(c).child_relations.push(id);
                s.relation_mut(id).parent_columns.push(c);
            }
        }
        s.table_mut(t).constraints.push(constraint);
        relations.push(id);
    }

    s.relations = relations;
    Ok(())
}

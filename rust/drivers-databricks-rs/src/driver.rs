//! Port of tbls `drivers/databricks/databricks.go`.

use std::collections::HashMap;

use schema_rs::{Column, Constraint, Driver, DriverMeta, Relation, Result, Schema, Table, TableId};

use crate::gojson::{self, JValue};
use crate::queries::*;
use crate::sdk::TableInfo;
use crate::sqldb::{Db, Dest};

/// Go `TablesAPIClient`.
pub trait TablesApi {
    /// `GetTable(ctx, catalog, schema, tableName)`.
    fn get_table(&mut self, catalog: &str, schema: &str, table: &str) -> Result<TableInfo>;
}

/// Go `strings.ToUpper` (a rune whose upper case is several runes stays as it is).
pub fn go_to_upper(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_uppercase();
    }
    s.chars()
        .map(|c| {
            let mut u = c.to_uppercase();
            match (u.next(), u.next()) {
                (Some(x), None) => x,
                _ => c,
            }
        })
        .collect()
}

/// Go `Databricks`.
pub struct Databricks<'a> {
    pub db: Db,
    pub api: &'a mut dyn TablesApi,
    pub explicit_schema: bool,
}

impl Databricks<'_> {
    /// `Info()`.
    pub fn info(&mut self) -> Result<Driver> {
        let mut v = String::new();
        self.db
            .query_row_scan("SELECT VERSION()", &[], &mut [Dest::Str(&mut v)])?;
        Ok(Driver {
            name: "databricks".into(),
            database_version: v,
            meta: Some(DriverMeta::default()),
        })
    }

    /// `Analyze(s)`.
    pub fn analyze(&mut self, s: &mut Schema) -> Result<()> {
        let mut d = self.info()?;
        let (catalog, current_schema) = self.current_context()?;
        let target: Option<String> = if self.explicit_schema {
            s.name = format!("{catalog}.{current_schema}");
            if let Some(m) = d.meta.as_mut() {
                m.current_schema = current_schema.clone();
            }
            Some(current_schema.clone())
        } else {
            s.name = catalog.clone();
            None
        };
        s.driver = Some(d);
        let tables = self.get_tables(s, &catalog, target.as_deref())?;
        let columns = self.get_all_columns(&catalog, target.as_deref())?;
        let constraints = self.get_all_constraints(&catalog, target.as_deref())?;
        // columnsByTable holds one slice of column pointers per table name.
        let mut column_ids: std::collections::BTreeMap<String, Vec<schema_rs::ColumnId>> =
            std::collections::BTreeMap::new();
        for (name, cols) in columns {
            let ids = cols.into_iter().map(|c| s.alloc_column(c)).collect();
            column_ids.insert(name, ids);
        }
        for &t in &tables {
            let name = s.table(t).name.clone();
            if let Some(ids) = column_ids.get(&name) {
                s.table_mut(t).columns = ids.clone();
            }
            if let Some(cons) = constraints.get(&name) {
                s.table_mut(t).constraints = cons.clone();
            }
            let complex = s.table_columns(t).any(|(_, c)| {
                let u = go_to_upper(&c.r#type);
                u.starts_with("STRUCT") || u.starts_with("ARRAY") || u.starts_with("MAP")
            });
            if complex {
                self.enrich_struct_columns(s, &catalog, &current_schema, t)?;
            }
        }
        s.tables = tables.clone();
        self.get_relations(s, &catalog, target.as_deref(), &tables)?;
        Ok(())
    }

    fn current_context(&mut self) -> Result<(String, String)> {
        let mut c = String::new();
        self.db
            .query_row_scan("SELECT current_catalog()", &[], &mut [Dest::Str(&mut c)])?;
        let mut sc = String::new();
        self.db
            .query_row_scan("SELECT current_schema()", &[], &mut [Dest::Str(&mut sc)])?;
        Ok((c, sc))
    }

    fn get_tables(
        &mut self,
        s: &mut Schema,
        catalog: &str,
        schema: Option<&str>,
    ) -> Result<Vec<TableId>> {
        let mut rows = match schema {
            Some(sc) => self.db.query(QUERY_TABLES_SCHEMA, &[catalog, sc])?,
            None => self.db.query(QUERY_TABLES_CATALOG, &[catalog])?,
        };
        let mut tables = Vec::new();
        let r = (|| -> Result<()> {
            while rows.next(&mut self.db)? {
                let (mut ts, mut tn, mut tt, mut tc) =
                    (String::new(), String::new(), String::new(), String::new());
                rows.scan(&mut [
                    Dest::Str(&mut ts),
                    Dest::Str(&mut tn),
                    Dest::Str(&mut tt),
                    Dest::Str(&mut tc),
                ])?;
                let full = if schema.is_some() {
                    tn.clone()
                } else {
                    format!("{ts}.{tn}")
                };
                let upper = go_to_upper(&tt);
                let mut table = Table {
                    name: full,
                    r#type: upper.clone(),
                    comment: tc,
                    ..Table::default()
                };
                if upper == "VIEW" {
                    let q = format!("SHOW CREATE TABLE `{catalog}`.`{ts}`.`{tn}`");
                    let mut def = String::new();
                    self.db
                        .query_row_scan(&q, &[], &mut [Dest::Str(&mut def)])?;
                    table.def = def;
                }
                tables.push(s.alloc_table(table));
            }
            Ok(())
        })();
        let c = rows.close(&mut self.db);
        r?;
        if let Err(e) = c
            && e.is_unsupported()
        {
            return Err(e);
        }
        Ok(tables)
    }

    fn get_all_columns(
        &mut self,
        catalog: &str,
        schema: Option<&str>,
    ) -> Result<HashMap<String, Vec<Column>>> {
        let mut rows = match schema {
            Some(sc) => self.db.query(QUERY_COLUMNS_SCHEMA, &[catalog, sc])?,
            None => self.db.query(QUERY_COLUMNS_CATALOG, &[catalog])?,
        };
        let mut out: HashMap<String, Vec<Column>> = HashMap::new();
        let r = (|| -> Result<()> {
            while rows.next(&mut self.db)? {
                let (mut tn, mut cn, mut dt, mut nul) =
                    (String::new(), String::new(), String::new(), String::new());
                let (mut def, mut com): (Option<String>, Option<String>) = (None, None);
                let mut ts = String::new();
                if schema.is_some() {
                    rows.scan(&mut [
                        Dest::Str(&mut tn),
                        Dest::Str(&mut cn),
                        Dest::Str(&mut dt),
                        Dest::Str(&mut nul),
                        Dest::NullStr(&mut def),
                        Dest::NullStr(&mut com),
                    ])?;
                } else {
                    rows.scan(&mut [
                        Dest::Str(&mut ts),
                        Dest::Str(&mut tn),
                        Dest::Str(&mut cn),
                        Dest::Str(&mut dt),
                        Dest::Str(&mut nul),
                        Dest::NullStr(&mut def),
                        Dest::NullStr(&mut com),
                    ])?;
                    tn = format!("{ts}.{tn}");
                }
                let col = Column {
                    name: cn,
                    r#type: dt,
                    nullable: go_to_upper(&nul) == "YES",
                    default: def,
                    comment: com.unwrap_or_default(),
                    ..Column::default()
                };
                out.entry(tn).or_default().push(col);
            }
            Ok(())
        })();
        let c = rows.close(&mut self.db);
        r?;
        if let Err(e) = c
            && e.is_unsupported()
        {
            return Err(e);
        }
        Ok(out)
    }

    fn get_all_constraints(
        &mut self,
        catalog: &str,
        schema: Option<&str>,
    ) -> Result<HashMap<String, Vec<Constraint>>> {
        let mut rows = match schema {
            Some(sc) => self.db.query(QUERY_CONSTRAINTS_SCHEMA, &[catalog, sc])?,
            None => self.db.query(QUERY_CONSTRAINTS_CATALOG, &[catalog])?,
        };
        let mut out: HashMap<String, Vec<Constraint>> = HashMap::new();
        let r = (|| -> Result<()> {
            while rows.next(&mut self.db)? {
                let mut v: [String; 8] = Default::default();
                let (tn, cn, ct, ccols, rtn, rcols);
                if schema.is_some() {
                    let [a, b, c, d, e, f, _, _] = &mut v;
                    rows.scan(&mut [
                        Dest::Str(a),
                        Dest::Str(b),
                        Dest::Str(c),
                        Dest::Str(d),
                        Dest::Str(e),
                        Dest::Str(f),
                    ])?;
                    (tn, cn, ct, ccols, rtn, rcols) = (
                        v[0].clone(),
                        v[1].clone(),
                        v[2].clone(),
                        v[3].clone(),
                        v[4].clone(),
                        v[5].clone(),
                    );
                } else {
                    let [a, b, c, d, e, f, g, h] = &mut v;
                    rows.scan(&mut [
                        Dest::Str(a),
                        Dest::Str(b),
                        Dest::Str(c),
                        Dest::Str(d),
                        Dest::Str(e),
                        Dest::Str(f),
                        Dest::Str(g),
                        Dest::Str(h),
                    ])?;
                    tn = format!("{}.{}", v[0], v[1]);
                    cn = v[2].clone();
                    ct = v[3].clone();
                    ccols = v[4].clone();
                    rtn = if v[6].is_empty() {
                        String::new()
                    } else {
                        format!("{}.{}", v[5], v[6])
                    };
                    rcols = v[7].clone();
                }
                let cols = parse_array_string(&ccols);
                let refcols = parse_array_string(&rcols);
                let def = build_constraint_definition(&ct, &cols, &rtn, &refcols);
                let upper = go_to_upper(&ct);
                let mut c = Constraint {
                    name: cn,
                    r#type: upper.clone(),
                    def,
                    table: Some(tn.clone()),
                    columns: cols,
                    ..Constraint::default()
                };
                if upper == "FOREIGN KEY" && !rtn.is_empty() {
                    c.referenced_table = Some(rtn);
                    c.referenced_columns = refcols;
                }
                out.entry(tn).or_default().push(c);
            }
            Ok(())
        })();
        let c = rows.close(&mut self.db);
        r?;
        if let Err(e) = c
            && e.is_unsupported()
        {
            return Err(e);
        }
        Ok(out)
    }

    fn get_relations(
        &mut self,
        s: &mut Schema,
        catalog: &str,
        schema: Option<&str>,
        tables: &[TableId],
    ) -> Result<()> {
        let mut rows = match schema {
            Some(sc) => self.db.query(QUERY_RELATIONS_SCHEMA, &[catalog, sc])?,
            None => self.db.query(QUERY_RELATIONS_CATALOG, &[catalog])?,
        };
        // tableMap: the last table of a name wins.
        let mut table_map: HashMap<String, TableId> = HashMap::new();
        for &t in tables {
            table_map.insert(s.table(t).name.clone(), t);
        }
        struct Rel {
            table: Option<TableId>,
            parent: Option<TableId>,
            id: Option<schema_rs::RelationId>,
            ncols: usize,
            npcols: usize,
        }
        let mut order: Vec<String> = Vec::new();
        let mut map: HashMap<String, Rel> = HashMap::new();
        let r = (|| -> Result<()> {
            while rows.next(&mut self.db)? {
                let mut v: [String; 10] = Default::default();
                let mut ord = 0i64;
                let scanned = if schema.is_some() {
                    let [a, b, c, d, e, f, g, h, _, _] = &mut v;
                    rows.scan(&mut [
                        Dest::Str(a),
                        Dest::Str(b),
                        Dest::Str(c),
                        Dest::Str(d),
                        Dest::Str(e),
                        Dest::Str(f),
                        Dest::Str(g),
                        Dest::Str(h),
                        Dest::Int(&mut ord),
                    ])
                } else {
                    let [a, b, c, d, e, f, g, h, i, j] = &mut v;
                    rows.scan(&mut [
                        Dest::Str(a),
                        Dest::Str(b),
                        Dest::Str(c),
                        Dest::Str(d),
                        Dest::Str(e),
                        Dest::Str(f),
                        Dest::Str(g),
                        Dest::Str(h),
                        Dest::Str(i),
                        Dest::Str(j),
                        Dest::Int(&mut ord),
                    ])
                };
                match scanned {
                    Ok(()) => {}
                    Err(e) if e.is_unsupported() => return Err(e),
                    Err(_) => continue,
                }
                let (cname, tname, colname, rtname, rcolname) = if schema.is_some() {
                    (
                        v[0].clone(),
                        v[1].clone(),
                        v[2].clone(),
                        v[6].clone(),
                        v[7].clone(),
                    )
                } else {
                    (
                        v[0].clone(),
                        format!("{}.{}", v[1], v[2]),
                        v[3].clone(),
                        format!("{}.{}", v[7], v[8]),
                        v[9].clone(),
                    )
                };
                if !map.contains_key(&cname) {
                    let table = table_map.get(&tname).copied();
                    let parent = table_map.get(&rtname).copied();
                    // A relation with one table not analyzed: Go keeps it with a nil Table or
                    // ParentTable on the other table's columns (never in the schema's
                    // relations). Here the missing side is a placeholder (the other table),
                    // recorded as Go's nil pointer (`NilElements::relation_tables`): outputs
                    // that dereference it crash as Go does (ADR-024); the relation is
                    // allocated but not listed, as in Go.
                    let id = table.or(parent).map(|t| {
                        let mut rel = Relation::new(t, parent.unwrap_or(t));
                        if let Some(own) = table {
                            rel.table = own;
                        }
                        rel.def = format!("FOREIGN KEY REFERENCES {rtname}");
                        let id = s.alloc_relation(rel);
                        let nils = s.nil_elements_mut();
                        if table.is_none() {
                            nils.relation_tables.insert(id);
                        }
                        if parent.is_none() {
                            nils.relation_parent_tables.insert(id);
                        }
                        id
                    });
                    order.push(cname.clone());
                    map.insert(
                        cname.clone(),
                        Rel {
                            table,
                            parent,
                            id,
                            ncols: 0,
                            npcols: 0,
                        },
                    );
                }
                let Some(rel) = map.get_mut(&cname) else {
                    continue;
                };
                if let Some(t) = rel.table
                    && let Ok(col) = s.find_column_by_name(t, &colname)
                {
                    let Some(id) = rel.id else {
                        continue;
                    };
                    s.relation_mut(id).columns.push(col);
                    s.column_mut(col).parent_relations.push(id);
                    rel.ncols += 1;
                }
                if let Some(p) = rel.parent
                    && let Ok(col) = s.find_column_by_name(p, &rcolname)
                {
                    let Some(id) = rel.id else {
                        continue;
                    };
                    s.relation_mut(id).parent_columns.push(col);
                    s.column_mut(col).child_relations.push(id);
                    rel.npcols += 1;
                }
            }
            Ok(())
        })();
        let c = rows.close(&mut self.db);
        r?;
        if let Err(e) = c
            && e.is_unsupported()
        {
            return Err(e);
        }
        // Go ranges over the relation map (random order) and sort.Slice()s by table name:
        // the order among relations of the same table is random in Go. The order of the
        // query (constraint name) is used, which is one of Go's possible orders.
        let mut kept: Vec<schema_rs::RelationId> = Vec::new();
        for name in &order {
            if let Some(rel) = map.get(name)
                && let Some(id) = rel.id
                && rel.table.is_some()
                && rel.parent.is_some()
                && rel.ncols > 0
                && rel.npcols > 0
            {
                kept.push(id);
            }
        }
        kept.sort_by(|a, b| {
            let ta = &s.table(s.relation(*a).table).name;
            let tb = &s.table(s.relation(*b).table).name;
            ta.cmp(tb)
        });
        s.relations = kept;
        Ok(())
    }

    /// `enrichStructColumns`.
    fn enrich_struct_columns(
        &mut self,
        s: &mut Schema,
        catalog: &str,
        schema_name: &str,
        t: TableId,
    ) -> Result<()> {
        let full = s.table(t).name.clone();
        let (tschema, tname) = match full.split_once('.') {
            Some((a, b)) => (a.to_string(), b.to_string()),
            None => (schema_name.to_string(), full.clone()),
        };
        let info = self.api.get_table(catalog, &tschema, &tname)?;
        let mut by_name: HashMap<&str, &crate::sdk::ColumnInfo> = HashMap::new();
        for c in &info.columns {
            by_name.insert(c.name.as_str(), c);
        }
        let cols = s.table(t).columns.clone();
        let mut expanded = Vec::new();
        for cid in cols {
            expanded.push(cid);
            let name = s.column(cid).name.clone();
            let Some(ci) = by_name.get(name.as_str()) else {
                continue;
            };
            if ci.type_json.is_empty() {
                continue;
            }
            let u = go_to_upper(&ci.type_name);
            if !(u.starts_with("STRUCT") || u.starts_with("ARRAY") || u.starts_with("MAP")) {
                continue;
            }
            let td = match gojson::parse(ci.type_json.as_bytes()) {
                Some(JValue::Null) => JValue::Obj(Vec::new()),
                Some(v @ JValue::Obj(_)) => v,
                _ => continue,
            };
            s.column_mut(cid).r#type = format_type(&td);
            for c in extract_nested_columns(&td, &name) {
                expanded.push(s.alloc_column(c));
            }
        }
        s.table_mut(t).columns = expanded;
        Ok(())
    }
}

/// `parseArrayString`.
pub fn parse_array_string(a: &str) -> Vec<String> {
    let a = a.trim();
    if a.is_empty() || a == "[]" {
        return Vec::new();
    }
    let a = a.strip_prefix('[').unwrap_or(a);
    let a = a.strip_suffix(']').unwrap_or(a);
    if a.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for part in a.split(',') {
        let mut p = part.trim();
        if p.len() >= 2 && p.starts_with('"') && p.ends_with('"') {
            p = &p[1..p.len() - 1];
        }
        if !p.is_empty() {
            out.push(p.to_string());
        }
    }
    out
}

/// `buildConstraintDefinition`.
pub fn build_constraint_definition(
    ctype: &str,
    columns: &[String],
    referenced_table: &str,
    referenced_columns: &[String],
) -> String {
    if columns.is_empty() {
        return String::new();
    }
    let cols = columns.join(", ");
    let upper = go_to_upper(ctype);
    if upper == "FOREIGN KEY" {
        if !referenced_table.is_empty() && !referenced_columns.is_empty() {
            return format!(
                "FOREIGN KEY ({cols}) REFERENCES {referenced_table}({})",
                referenced_columns.join(", ")
            );
        }
        return format!("FOREIGN KEY ({cols})");
    }
    format!("{upper} ({cols})")
}

fn str_of(v: Option<&JValue>) -> Option<&str> {
    v.and_then(JValue::as_str)
}

/// `extractTypeInfo`: (type name, attributes object).
fn extract_type_info(td: &JValue) -> (String, &JValue) {
    match td.get("type") {
        None => (String::new(), td),
        Some(JValue::Str(t)) => (t.clone(), td),
        Some(m @ JValue::Obj(_)) => match str_of(m.get("type")) {
            Some(n) => (n.to_string(), m),
            None => (String::new(), m),
        },
        Some(_) => (String::new(), td),
    }
}

fn extract_type_string(src: &JValue, key: &str) -> String {
    match src.get(key) {
        Some(JValue::Str(s)) => go_to_upper(s),
        Some(m @ JValue::Obj(_)) => str_of(m.get("type")).map(go_to_upper).unwrap_or_default(),
        _ => String::new(),
    }
}

/// `formatType`.
pub fn format_type(td: &JValue) -> String {
    let (name, attrs) = extract_type_info(td);
    match name.as_str() {
        "struct" => "STRUCT".into(),
        "array" => match attrs.get("elementType") {
            Some(JValue::Str(e)) => format!("ARRAY({})", go_to_upper(e)),
            Some(m @ JValue::Obj(_)) => match str_of(m.get("type")) {
                None => "ARRAY".into(),
                Some("struct") => "ARRAY(STRUCT)".into(),
                Some(n) => format!("ARRAY({})", go_to_upper(n)),
            },
            _ => "ARRAY".into(),
        },
        "map" => {
            let k = extract_type_string(attrs, "keyType");
            let v = extract_type_string(attrs, "valueType");
            if !k.is_empty() && !v.is_empty() {
                format!("MAP({k}, {v})")
            } else {
                "MAP".into()
            }
        }
        "" => "UNKNOWN".into(),
        other => go_to_upper(other),
    }
}

/// `extractNestedColumns`.
fn extract_nested_columns(td: &JValue, prefix: &str) -> Vec<Column> {
    let Some(tobj) = td.get("type") else {
        return Vec::new();
    };
    let nullable = match td.get("nullable") {
        Some(JValue::Bool(b)) => *b,
        _ => true,
    };
    let (tstr, src) = match tobj {
        JValue::Str(t) => (t.as_str(), td),
        m @ JValue::Obj(_) => (str_of(m.get("type")).unwrap_or(""), m),
        _ => return Vec::new(),
    };
    match tstr {
        "struct" => process_struct_fields(src, prefix),
        "array" => match src.get("elementType") {
            Some(e @ JValue::Obj(_)) => {
                let wrapper = JValue::Obj(vec![
                    ("type".into(), e.clone()),
                    ("nullable".into(), JValue::Bool(nullable)),
                ]);
                extract_nested_columns(&wrapper, prefix)
            }
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

fn process_struct_fields(src: &JValue, prefix: &str) -> Vec<Column> {
    let Some(JValue::Arr(fields)) = src.get("fields") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for f in fields {
        if !matches!(f, JValue::Obj(_)) {
            continue;
        }
        let name = str_of(f.get("name")).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let full = format!("{prefix}.{name}");
        let comment = match f.get("metadata") {
            Some(m @ JValue::Obj(_)) => str_of(m.get("comment")).unwrap_or("").to_string(),
            _ => String::new(),
        };
        let nullable = match f.get("nullable") {
            Some(JValue::Bool(b)) => *b,
            _ => true,
        };
        out.push(Column {
            name: full.clone(),
            r#type: format_type(f),
            nullable,
            comment,
            ..Column::default()
        });
        out.extend(extract_nested_columns(f, &full));
    }
    out
}

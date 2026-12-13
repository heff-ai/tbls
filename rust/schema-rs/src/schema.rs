//! Port of the methods in `schema/schema.go`.

use crate::error::{Error, Result};
use crate::filter::FilterOption;
use crate::model::*;
use crate::wildcard::go_wildcard_match;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

/// Go `strconv.Atoi` (base 10, optional sign, no underscores).
fn go_atoi(s: &str) -> Option<i64> {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'+') => (false, &s[1..]),
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v: i64 = 0;
    for b in digits.bytes() {
        let d = i64::from(b - b'0');
        v = v.checked_mul(10)?;
        v = if neg {
            v.checked_sub(d)?
        } else {
            v.checked_add(d)?
        };
    }
    Some(v)
}

impl Schema {
    /// Go `FindViewpoint`: by id first, then by index when the locator is a number.
    pub fn find_viewpoint(&self, locator: &str) -> Result<(&Viewpoint, usize)> {
        for (i, v) in self.viewpoints.iter().enumerate() {
            if !v.id.is_empty() && v.id == locator {
                return Ok((v, i));
            }
        }
        if let Some(index) = go_atoi(locator)
            && index >= 0
            && (index as u64) < self.viewpoints.len() as u64
        {
            let i = index as usize;
            return Ok((&self.viewpoints[i], i));
        }
        Err(Error::go(format!("viewpoint not found: {locator}")))
    }

    /// Go `NormalizeTableName`.
    pub fn normalize_table_name(&self, name: &str) -> String {
        if let Some(d) = &self.driver
            && let Some(m) = &d.meta
            && !m.current_schema.is_empty()
            && (d.name == "postgres" || d.name == "redshift")
            && !name.contains('.')
        {
            return format!("{}.{}", m.current_schema, name);
        }
        name.to_string()
    }

    /// Go `NormalizeTableNames`: normalizes in place (callers rely on the aliasing).
    pub fn normalize_table_names(&self, names: &mut [String]) {
        for n in names.iter_mut() {
            *n = self.normalize_table_name(n);
        }
    }

    /// Go `FindTableByName`.
    pub fn find_table_by_name(&self, name: &str) -> Result<TableId> {
        let want = self.normalize_table_name(name);
        for &t in &self.tables {
            if self.normalize_table_name(&self.table(t).name) == want {
                return Ok(t);
            }
        }
        Err(Error::go(format!("not found table '{name}'")))
    }

    /// Go `MatchTablesByName`.
    pub fn match_tables_by_name(&self, name: &str) -> Result<Vec<TableId>> {
        let _go_bytes = crate::gostr::Scope::new(self.go_bytes || crate::gostr::active());
        let pattern = self.normalize_table_name(name);
        let tables: Vec<TableId> = self
            .tables
            .iter()
            .copied()
            .filter(|&t| {
                go_wildcard_match(&pattern, &self.normalize_table_name(&self.table(t).name))
            })
            .collect();
        if tables.is_empty() {
            return Err(Error::go(format!("not found table '{name}'")));
        }
        Ok(tables)
    }

    /// Go `FindRelation`: the first relation whose columns are all in `cs` and whose parent
    /// columns are all in `pcs` (by identity), with the same lengths.
    ///
    /// Go's error text prints pointer addresses (`not found relation '[0xc...], [...]'`),
    /// which cannot be reproduced; every caller only checks `err == nil`, so this returns
    /// `None` instead.
    pub fn find_relation(&self, cs: &[ColumnId], pcs: &[ColumnId]) -> Option<RelationId> {
        self.relations.iter().copied().find(|&rid| {
            let r = self.relation(rid);
            r.columns.len() == cs.len()
                && r.parent_columns.len() == pcs.len()
                && r.columns.iter().all(|c| cs.contains(c))
                && r.parent_columns.iter().all(|c| pcs.contains(c))
        })
    }

    /// Go `HasTableWithLabels`.
    pub fn has_table_with_labels(&self) -> bool {
        self.tables
            .iter()
            .any(|&t| !self.table(t).labels.is_empty())
    }

    /// Go `Sort`: tables, columns, indexes, constraints, triggers, relations (also each
    /// column's parent/child relations), functions, viewpoints and enums. Stable, byte order.
    pub fn sort(&mut self) -> Result<()> {
        // Go compares bytes: text that is not UTF-8 by its bytes ([`crate::gostr::go_cmp`]).
        let _go_bytes = crate::gostr::Scope::new(self.go_bytes || crate::gostr::active());
        use crate::gostr::go_cmp;
        for ti in 0..self.tables.len() {
            let t = self.tables[ti];
            let cols = self.table(t).columns.clone();
            for c in cols {
                let mut parents = std::mem::take(&mut self.column_mut(c).parent_relations);
                parents.sort_by(|&a, &b| {
                    go_cmp(
                        &self.table(self.relation(a).parent_table).name,
                        &self.table(self.relation(b).parent_table).name,
                    )
                });
                let mut children = std::mem::take(&mut self.column_mut(c).child_relations);
                children.sort_by(|&a, &b| {
                    go_cmp(
                        &self.table(self.relation(a).table).name,
                        &self.table(self.relation(b).table).name,
                    )
                });
                let col = self.column_mut(c);
                col.parent_relations = parents;
                col.child_relations = children;
            }
            let mut cols = std::mem::take(&mut self.table_mut(t).columns);
            cols.sort_by(|&a, &b| go_cmp(&self.column(a).name, &self.column(b).name));
            let table = self.table_mut(t);
            table.columns = cols;
            table.indexes.sort_by(|a, b| go_cmp(&a.name, &b.name));
            table.constraints.sort_by(|a, b| go_cmp(&a.name, &b.name));
            table.triggers.sort_by(|a, b| go_cmp(&a.name, &b.name));
        }
        let mut tables = std::mem::take(&mut self.tables);
        tables.sort_by(|&a, &b| go_cmp(&self.table(a).name, &self.table(b).name));
        self.tables = tables;
        let mut relations = std::mem::take(&mut self.relations);
        relations.sort_by(|&a, &b| self.compare_relations(a, b));
        self.relations = relations;
        self.functions.sort_by(|a, b| {
            if a.name != b.name {
                return go_cmp(&a.name, &b.name);
            }
            go_cmp(&a.arguments, &b.arguments)
        });
        self.viewpoints.sort_by(|a, b| go_cmp(&a.name, &b.name));
        // Enum.Values is left as is: the order of the values is part of the definition.
        self.enums.sort_by(|a, b| go_cmp(&a.name, &b.name));
        Ok(())
    }

    fn column_names(&self, cs: &[ColumnId]) -> Vec<&str> {
        cs.iter().map(|&c| self.column(c).name.as_str()).collect()
    }

    /// Go `compareRelations`: child table, parent table, child columns, parent columns.
    fn compare_relations(&self, a: RelationId, b: RelationId) -> Ordering {
        use crate::gostr::go_cmp;
        let names = |x: &[&str], y: &[&str]| -> Ordering {
            for (p, q) in x.iter().zip(y) {
                let o = go_cmp(p, q);
                if o != Ordering::Equal {
                    return o;
                }
            }
            x.len().cmp(&y.len())
        };
        let (ra, rb) = (self.relation(a), self.relation(b));
        go_cmp(&self.table(ra.table).name, &self.table(rb.table).name)
            .then_with(|| {
                go_cmp(
                    &self.table(ra.parent_table).name,
                    &self.table(rb.parent_table).name,
                )
            })
            .then_with(|| {
                names(
                    &self.column_names(&ra.columns),
                    &self.column_names(&rb.columns),
                )
            })
            .then_with(|| {
                names(
                    &self.column_names(&ra.parent_columns),
                    &self.column_names(&rb.parent_columns),
                )
            })
    }

    /// Go `Repair`: resolve relations and referenced tables by name, then build each
    /// viewpoint's filtered schema. Viewpoint `tables` are normalized in place, as in Go
    /// (`Filter` normalizes `opt.Include`, which aliases `v.Tables`).
    pub fn repair(&mut self) -> Result<()> {
        self.repair_without_viewpoints()?;
        for i in 0..self.viewpoints.len() {
            let mut cs = self
                .clone_without_viewpoints()
                .map_err(|e| e.wrap("failed to repair viewpoint"))?;
            let v = &mut self.viewpoints[i];
            let mut opt = FilterOption {
                include: std::mem::take(&mut v.tables),
                exclude: Vec::new(),
                include_labels: v.labels.clone(),
                distance: v.distance,
            };
            let res = cs.filter(&mut opt);
            v.tables = opt.include;
            res.map_err(|e| e.wrap("failed to repair viewpoint"))?;
            v.schema = Some(Box::new(cs));
        }
        Ok(())
    }

    /// Go `Clone`: a JSON round trip (`json.Marshal`, `json.Unmarshal`, `Repair`). Fields
    /// that are not part of the JSON (PK, FK, HideForER, Occurrences, Percents, table
    /// viewpoints, ...) are dropped, as in Go.
    pub fn clone_schema(&self) -> Result<Schema> {
        let b = self.marshal_json();
        let mut c = Schema::unmarshal_json(&b)?;
        c.non_nil = self.cloned_non_nil();
        c.repair()?;
        Ok(c)
    }

    /// Go `CloneWithoutViewpoints`: like [`Schema::clone_schema`] but viewpoint schemas
    /// are not built (the viewpoints themselves are kept).
    pub fn clone_without_viewpoints(&self) -> Result<Schema> {
        let b = self.marshal_json();
        let mut c = Schema::unmarshal_json(&b)?;
        c.non_nil = self.cloned_non_nil();
        c.repair_without_viewpoints()?;
        Ok(c)
    }

    /// The [`crate::NonNilSlices`] of a Go `Clone` of `self`: `json.Marshal` writes `Tables`
    /// (`json:"tables"`) as `[]` or `null`, so its nil-ness survives the round trip;
    /// `Relations` (`omitempty`) and the columns' relations (`json:"-"`, rebuilt by
    /// `Repair` with `append`) come back nil when empty.
    fn cloned_non_nil(&self) -> crate::NonNilSlices {
        crate::NonNilSlices {
            tables: self.non_nil.tables,
            relations: false,
            column_relations: false,
        }
    }

    fn repair_without_viewpoints(&mut self) -> Result<()> {
        // Go also turns empty Columns/Indexes/Constraints/Triggers/Functions into nil here;
        // those are all marshaled the same either way, so there is nothing to do.
        for ti in 0..self.tables.len() {
            let t = self.tables[ti];
            for i in 0..self.table(t).referenced_tables.len() {
                let rt = self.table(t).referenced_tables[i];
                let name = self.table(rt).name.clone();
                match self.find_table_by_name(&name) {
                    Ok(tt) => self.table_mut(t).referenced_tables[i] = tt,
                    Err(_) => self.table_mut(rt).external = true,
                }
            }
        }
        for ri in 0..self.relations.len() {
            let r = self.relations[ri];
            let wrap = |e: Error| e.wrap("failed to repair relation");
            let tname = self.table(self.relation(r).table).name.clone();
            let t = self.find_table_by_name(&tname).map_err(wrap)?;
            for i in 0..self.relation(r).columns.len() {
                let rc = self.relation(r).columns[i];
                let cname = self.column(rc).name.clone();
                let c = self.find_column_by_name(t, &cname).map_err(wrap)?;
                self.column_mut(c).parent_relations.push(r);
                self.relation_mut(r).columns[i] = c;
            }
            self.relation_mut(r).table = t;
            let ptname = self.table(self.relation(r).parent_table).name.clone();
            let pt = self.find_table_by_name(&ptname).map_err(wrap)?;
            for i in 0..self.relation(r).parent_columns.len() {
                let rc = self.relation(r).parent_columns[i];
                let cname = self.column(rc).name.clone();
                let pc = self.find_column_by_name(pt, &cname).map_err(wrap)?;
                self.column_mut(pc).child_relations.push(r);
                self.relation_mut(r).parent_columns[i] = pc;
            }
            self.relation_mut(r).parent_table = pt;
        }
        Ok(())
    }

    /// Go `Table.FindColumnByName`.
    pub fn find_column_by_name(&self, t: TableId, name: &str) -> Result<ColumnId> {
        let table = self.table(t);
        table
            .columns
            .iter()
            .copied()
            .find(|&c| self.column(c).name == name)
            .ok_or_else(|| {
                Error::go(format!(
                    "not found column '{name}' on table '{}'",
                    table.name
                ))
            })
    }

    /// Go `Table.FindIndexByName`: position in `table.indexes`.
    pub fn find_index_by_name(&self, t: TableId, name: &str) -> Result<usize> {
        let table = self.table(t);
        table
            .indexes
            .iter()
            .position(|i| i.name == name)
            .ok_or_else(|| {
                Error::go(format!(
                    "not found index '{name}' on table '{}'",
                    table.name
                ))
            })
    }

    /// Go `Table.FindConstraintByName`: position in `table.constraints`.
    pub fn find_constraint_by_name(&self, t: TableId, name: &str) -> Result<usize> {
        let table = self.table(t);
        table
            .constraints
            .iter()
            .position(|c| c.name == name)
            .ok_or_else(|| {
                Error::go(format!(
                    "not found constraint '{name}' on table '{}'",
                    table.name
                ))
            })
    }

    /// Go `Table.FindTriggerByName`: position in `table.triggers`.
    pub fn find_trigger_by_name(&self, t: TableId, name: &str) -> Result<usize> {
        let table = self.table(t);
        table
            .triggers
            .iter()
            .position(|c| c.name == name)
            .ok_or_else(|| {
                Error::go(format!(
                    "not found trigger '{name}' on table '{}'",
                    table.name
                ))
            })
    }

    /// Go `Table.FindConstrainsByColumnName` (sic): positions in `table.constraints`, one
    /// entry per matching column (a constraint listing the column twice appears twice).
    pub fn find_constrains_by_column_name(&self, t: TableId, name: &str) -> Vec<usize> {
        let mut cts = Vec::new();
        for (i, ct) in self.table(t).constraints.iter().enumerate() {
            for ctc in &ct.columns {
                if ctc == name {
                    cts.push(i);
                }
            }
        }
        cts
    }

    /// Go `Table.hasColumnWithValues`.
    pub fn has_column_with_values(&self, t: TableId, name: &str) -> bool {
        self.table_columns(t).any(|(_, c)| match name {
            COLUMN_EXTRA_DEF => !c.extra_def.is_empty(),
            COLUMN_OCCURRENCES => c.occurrences.is_some(),
            COLUMN_PERCENTS => c.percents.is_some(),
            COLUMN_CHILDREN => !c.child_relations.is_empty(),
            COLUMN_PARENTS => !c.parent_relations.is_empty(),
            COLUMN_COMMENT => !c.comment.is_empty(),
            COLUMN_LABELS => !c.labels.is_empty(),
            _ => false,
        })
    }

    /// Go `Table.ShowColumn`.
    pub fn show_column<S: AsRef<str>>(&self, t: TableId, name: &str, hide_columns: &[S]) -> bool {
        let hidden =
            DEFAULT_HIDE_COLUMNS.contains(&name) || hide_columns.iter().any(|h| h.as_ref() == name);
        if hidden {
            return self.has_column_with_values(t, name);
        }
        true
    }

    /// Go `Table.CollectTablesAndRelations`. With `root`, tables are deduplicated by name
    /// and relations by identity, keeping only relations whose both ends were collected.
    ///
    /// Go recurses; this walks the same pre-order with an explicit stack, so any distance Go
    /// completes is completed here (no depth limit). A negative distance never reaches 0, so
    /// Go follows every path from the table: it completes when no cycle of relations can be
    /// reached (a relation linked one way only, e.g. without parent columns, ends a path) and
    /// recurses until its goroutine stack overflows (fatal error, exit 2) when one can: that
    /// is reported as the same crash (D7).
    pub fn collect_tables_and_relations(
        &self,
        t: TableId,
        distance: i64,
        root: bool,
    ) -> Result<(Vec<TableId>, Vec<RelationId>)> {
        let mut tables = vec![t];
        let mut relations = Vec::new();
        if distance == 0 {
            return Ok((tables, relations));
        }
        if distance < 0 && self.reaches_cycle(t) {
            return Err(Error::unsupported(godiag::crash::stack_overflow()));
        }
        // Frames: the edges (relation, next table) of a visited table, the next edge to
        // follow, and the distance its children are visited with.
        let mut stack = vec![(self.collect_edges(t), 0usize, distance.wrapping_sub(1))];
        while let Some(frame) = stack.last_mut() {
            let Some(&(r, next)) = frame.0.get(frame.1) else {
                stack.pop();
                continue;
            };
            frame.1 += 1;
            let d = frame.2;
            relations.push(r);
            tables.push(next);
            // A nil `ParentTable` / `Table` (`NilElements::relation_tables`): Go calls
            // `CollectTablesAndRelations` on the nil pointer, which reads `t.Columns` when
            // the distance left is not 0, and the root call reads `t.Name` of every table
            // it collected (ADR-024).
            if (d != 0 || root) && self.edge_to_nil_table(r, next) {
                return Err(Error::unsupported(godiag::crash::nil_dereference()));
            }
            if d != 0 {
                stack.push((self.collect_edges(next), 0, d.wrapping_sub(1)));
            }
        }
        if !root {
            return Ok((tables, relations));
        }
        let mut u_tables = Vec::new();
        let mut encountered_t: HashSet<&str> = HashSet::new();
        for &t in &tables {
            if encountered_t.insert(self.table(t).name.as_str()) {
                u_tables.push(t);
            }
        }
        let mut u_relations = Vec::new();
        let mut encountered_r: HashSet<RelationId> = HashSet::new();
        for &r in &relations {
            if encountered_r.insert(r) {
                let rel = self.relation(r);
                if !encountered_t.contains(self.table(rel.parent_table).name.as_str())
                    || !encountered_t.contains(self.table(rel.table).name.as_str())
                {
                    continue;
                }
                u_relations.push(r);
            }
        }
        Ok((u_tables, u_relations))
    }

    /// Whether following [`Self::collect_edges`] from `t` can reach a cycle (where Go's
    /// recursion with a negative distance never ends). Iterative depth-first search.
    fn reaches_cycle(&self, t: TableId) -> bool {
        // 1: on the current path, 2: finished (no cycle reachable from it).
        let mut state: HashMap<TableId, u8> = HashMap::new();
        let mut stack = vec![(t, self.collect_edges(t), 0usize)];
        state.insert(t, 1);
        while let Some(frame) = stack.last_mut() {
            let Some(&(_, next)) = frame.1.get(frame.2) else {
                state.insert(frame.0, 2);
                stack.pop();
                continue;
            };
            frame.2 += 1;
            match state.get(&next) {
                Some(1) => return true,
                Some(_) => {}
                None => {
                    state.insert(next, 1);
                    stack.push((next, self.collect_edges(next), 0));
                }
            }
        }
        false
    }

    /// The relations `CollectTablesAndRelations` follows from `t`, in Go's order (per column:
    /// parent relations, then child relations) with the table at the other end.
    /// Whether edge `(r, next)` of [`Schema::collect_edges`] leads to a nil table pointer:
    /// `next` is `r`'s parent side when `r` is a parent relation of a column of the table
    /// the edge left from (`ParentRelations` are followed to `ParentTable`).
    fn edge_to_nil_table(&self, r: RelationId, next: TableId) -> bool {
        let n = &self.nils;
        if n.relation_tables.is_empty() && n.relation_parent_tables.is_empty() {
            return false;
        }
        let rel = self.relation(r);
        (n.relation_side_nil(r, true) && rel.parent_table == next)
            || (n.relation_side_nil(r, false) && rel.table == next)
    }

    fn collect_edges(&self, t: TableId) -> Vec<(RelationId, TableId)> {
        let mut out = Vec::new();
        for (_, c) in self.table_columns(t) {
            for &r in &c.parent_relations {
                out.push((r, self.relation(r).parent_table));
            }
            for &r in &c.child_relations {
                out.push((r, self.relation(r).table));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cardinality::Cardinality;

    fn pg(current: &str) -> Option<Driver> {
        Some(Driver {
            name: "postgres".into(),
            database_version: String::new(),
            meta: Some(DriverMeta {
                current_schema: current.into(),
                ..Default::default()
            }),
        })
    }

    // Port of TestNormalizeTableName.
    #[test]
    fn test_normalize_table_name() {
        let mut mysql = Schema::new();
        mysql.driver = Some(Driver {
            name: "mysql".into(),
            database_version: String::new(),
            meta: Some(DriverMeta {
                current_schema: "public".into(),
                ..Default::default()
            }),
        });
        let mut pg_public = Schema::new();
        pg_public.driver = pg("public");
        let mut pg_empty = Schema::new();
        pg_empty.driver = pg("");
        let empty = Schema::new();
        let cases: Vec<(&Schema, &str, &str)> = vec![
            (&empty, "testtable", "testtable"),
            (&pg_public, "testtable", "public.testtable"),
            (&mysql, "testtable", "testtable"),
            (&pg_empty, "testtable", "testtable"),
            (&pg_public, "other.testtable", "other.testtable"),
        ];
        for (s, name, want) in cases {
            assert_eq!(s.normalize_table_name(name), want);
        }
    }

    // Port of TestSchema_FindTableByName.
    #[test]
    fn test_find_table_by_name() {
        let mut s = Schema::new();
        s.name = "testschema".into();
        for (n, c) in [("a", "table a"), ("b", "table b")] {
            s.push_table(Table {
                name: n.into(),
                comment: c.into(),
                ..Default::default()
            });
        }
        let t = s.find_table_by_name("b").unwrap();
        assert_eq!(s.table(t).comment, "table b");
        assert_eq!(
            s.find_table_by_name("x"),
            Err(Error::Go("not found table 'x'".into()))
        );
    }

    fn table_ab() -> (Schema, TableId) {
        let mut s = Schema::new();
        let t = s.push_table(Table {
            name: "testtable".into(),
            ..Default::default()
        });
        for (n, c) in [("a", "column a"), ("b", "column b")] {
            s.push_column(
                t,
                Column {
                    name: n.into(),
                    comment: c.into(),
                    ..Default::default()
                },
            );
        }
        (s, t)
    }

    // Port of TestTable_FindColumnByName.
    #[test]
    fn test_find_column_by_name() {
        let (s, t) = table_ab();
        let c = s.find_column_by_name(t, "b").unwrap();
        assert_eq!(s.column(c).comment, "column b");
        assert_eq!(
            s.find_column_by_name(t, "z"),
            Err(Error::Go(
                "not found column 'z' on table 'testtable'".into()
            ))
        );
    }

    // Port of TestTable_FindConstrainsByColumnName.
    #[test]
    fn test_find_constrains_by_column_name() {
        let (mut s, t) = table_ab();
        s.table_mut(t).constraints = vec![
            Constraint {
                name: "PRIMARY".into(),
                r#type: "PRIMARY KEY".into(),
                def: "PRIMARY KEY(a)".into(),
                table: Some("testtable".into()),
                columns: vec!["a".into()],
                ..Default::default()
            },
            Constraint {
                name: "UNIQUE".into(),
                r#type: "UNIQUE".into(),
                def: "UNIQUE KEY a (b)".into(),
                table: Some("testtable".into()),
                columns: vec!["b".into()],
                ..Default::default()
            },
        ];
        let got = s.find_constrains_by_column_name(t, "a");
        assert_eq!(got.len(), 1);
        assert_eq!(s.table(t).constraints[got[0]].name, "PRIMARY");
    }

    // Port of TestTable_hasColumnWithValues.
    #[test]
    fn test_has_column_with_values() {
        type Mk = fn(&mut Schema, TableId) -> Column;
        let plain: Mk = |_, _| Column {
            name: "b".into(),
            ..Default::default()
        };
        let cases: Vec<(&str, Mk, bool)> = vec![
            (COLUMN_EXTRA_DEF, plain, false),
            (
                COLUMN_EXTRA_DEF,
                |_, _| Column {
                    name: "b".into(),
                    extra_def: "ExtraDef".into(),
                    ..Default::default()
                },
                true,
            ),
            (COLUMN_OCCURRENCES, plain, false),
            (
                COLUMN_OCCURRENCES,
                |_, _| Column {
                    name: "b".into(),
                    occurrences: Some(0),
                    ..Default::default()
                },
                true,
            ),
            (COLUMN_PERCENTS, plain, false),
            (
                COLUMN_PERCENTS,
                |_, _| Column {
                    name: "b".into(),
                    percents: Some(0.0),
                    ..Default::default()
                },
                true,
            ),
            (COLUMN_CHILDREN, plain, false),
            (
                COLUMN_CHILDREN,
                |s, t| Column {
                    name: "b".into(),
                    child_relations: vec![s.alloc_relation(Relation::new(t, t))],
                    ..Default::default()
                },
                true,
            ),
            (COLUMN_PARENTS, plain, false),
            (
                COLUMN_PARENTS,
                |s, t| Column {
                    name: "b".into(),
                    parent_relations: vec![s.alloc_relation(Relation::new(t, t))],
                    ..Default::default()
                },
                true,
            ),
            (COLUMN_COMMENT, plain, false),
            (
                COLUMN_COMMENT,
                |_, _| Column {
                    name: "b".into(),
                    comment: "comment".into(),
                    ..Default::default()
                },
                true,
            ),
            (COLUMN_LABELS, plain, false),
            (
                COLUMN_LABELS,
                |_, _| Column {
                    name: "b".into(),
                    labels: Labels(vec![Label {
                        name: "TestLabel".into(),
                        is_virtual: false,
                    }]),
                    ..Default::default()
                },
                true,
            ),
        ];
        for (name, mk, want) in cases {
            let mut s = Schema::new();
            let t = s.push_table(Table {
                name: "testTable".into(),
                ..Default::default()
            });
            s.push_column(
                t,
                Column {
                    name: "a".into(),
                    ..Default::default()
                },
            );
            let c = mk(&mut s, t);
            s.push_column(t, c);
            assert_eq!(s.has_column_with_values(t, name), want, "{name}");
        }
    }

    // Port of TestTable_ShowColumn.
    #[test]
    fn test_show_column() {
        let mut s = Schema::new();
        let t = s.push_table(Table {
            name: "testTable".into(),
            ..Default::default()
        });
        let empty: [&str; 0] = [];
        assert!(s.show_column(t, COLUMN_COMMENT, &empty));
        assert!(!s.show_column(t, COLUMN_COMMENT, &[COLUMN_COMMENT]));
        s.push_column(
            t,
            Column {
                name: "testColumn".into(),
                comment: "comment".into(),
                ..Default::default()
            },
        );
        assert!(s.show_column(t, COLUMN_COMMENT, &[COLUMN_COMMENT]));
    }

    // Port of TestSchema_Sort.
    #[test]
    fn test_sort() {
        let mut s = Schema::new();
        s.name = "testschema".into();
        s.push_table(Table {
            name: "b".into(),
            comment: "table b".into(),
            ..Default::default()
        });
        let a = s.push_table(Table {
            name: "a".into(),
            comment: "table a".into(),
            ..Default::default()
        });
        for n in ["b", "a"] {
            s.push_column(
                a,
                Column {
                    name: n.into(),
                    ..Default::default()
                },
            );
        }
        s.functions = vec![
            Function {
                name: "b".into(),
                arguments: "arg b".into(),
                ..Default::default()
            },
            Function {
                name: "b".into(),
                arguments: "arg a".into(),
                ..Default::default()
            },
        ];
        s.sort().unwrap();
        assert_eq!(s.table(s.tables[0]).name, "a");
        assert_eq!(s.column(s.table(s.tables[0]).columns[0]).name, "a");
        assert_eq!(s.functions[0].arguments, "arg a");
    }

    // Port of TestSchema_SortParentRelationsByParentTable.
    #[test]
    fn test_sort_parent_relations_by_parent_table() {
        let mut s = Schema::new();
        let child = s.push_table(Table {
            name: "child".into(),
            ..Default::default()
        });
        let parent_b = s.push_table(Table {
            name: "b".into(),
            ..Default::default()
        });
        let parent_a = s.push_table(Table {
            name: "a".into(),
            ..Default::default()
        });
        let col = s.push_column(
            child,
            Column {
                name: "fk".into(),
                ..Default::default()
            },
        );
        let mut rb = Relation::new(child, parent_b);
        rb.columns = vec![col];
        let mut ra = Relation::new(child, parent_a);
        ra.columns = vec![col];
        let rel_b = s.push_relation(rb);
        let rel_a = s.push_relation(ra);
        s.column_mut(col).parent_relations = vec![rel_b, rel_a];
        s.sort().unwrap();
        let got: Vec<&str> = s
            .column(col)
            .parent_relations
            .iter()
            .map(|&r| s.table(s.relation(r).parent_table).name.as_str())
            .collect();
        assert_eq!(got, ["a", "b"]);
    }

    // Port of TestSchema_SortRelationsOfSameChildTable.
    #[test]
    fn test_sort_relations_of_same_child_table() {
        for order in [[0usize, 1, 2, 3], [2, 0, 3, 1]] {
            let mut s = Schema::new();
            let child = s.push_table(Table {
                name: "child".into(),
                ..Default::default()
            });
            let pa = s.push_table(Table {
                name: "a".into(),
                ..Default::default()
            });
            let pb = s.push_table(Table {
                name: "b".into(),
                ..Default::default()
            });
            let mk = |s: &mut Schema, n: &str| {
                s.alloc_column(Column {
                    name: n.into(),
                    ..Default::default()
                })
            };
            let (x, y, id, code) = (
                mk(&mut s, "x"),
                mk(&mut s, "y"),
                mk(&mut s, "id"),
                mk(&mut s, "code"),
            );
            s.table_mut(child).columns = vec![x, y];
            s.table_mut(pa).columns = vec![id, code];
            s.table_mut(pb).columns = vec![id];
            let rel = |s: &mut Schema, c, p, pc| {
                let mut r = Relation::new(child, p);
                r.columns = vec![c];
                r.parent_columns = vec![pc];
                s.alloc_relation(r)
            };
            let to_b = rel(&mut s, x, pb, id);
            let y_to_a = rel(&mut s, y, pa, id);
            let x_to_a_id = rel(&mut s, x, pa, id);
            let x_to_a_code = rel(&mut s, x, pa, code);
            let all = [to_b, y_to_a, x_to_a_id, x_to_a_code];
            s.relations = order.iter().map(|&i| all[i]).collect();
            s.sort().unwrap();
            assert_eq!(s.relations, vec![x_to_a_code, x_to_a_id, y_to_a, to_b]);
        }
    }

    // Port of TestSchema_SortEnums.
    #[test]
    fn test_sort_enums() {
        let mut s = Schema::new();
        s.enums = vec![
            Enum {
                name: "public.status".into(),
                values: Some(vec!["pending".into(), "paid".into(), "shipped".into()]),
            },
            Enum {
                name: "public.kind".into(),
                values: Some(vec!["b".into(), "a".into()]),
            },
        ];
        s.sort().unwrap();
        assert_eq!(s.enums[0].name, "public.kind");
        assert_eq!(s.enums[0].values, Some(vec!["b".into(), "a".into()]));
        assert_eq!(s.enums[1].name, "public.status");
    }

    // Port of TestViewpointsMerge.
    #[test]
    fn test_viewpoints_merge() {
        let vp = |name: &str, tables: &[&str], desc: &str| Viewpoint {
            name: name.into(),
            tables: tables.iter().map(|s| s.to_string()).collect(),
            desc: desc.into(),
            ..Default::default()
        };
        let vs = Viewpoints::default()
            .merge(vp("Viewpoint 1", &["table_a", "table_b"], ""))
            .merge(vp("Viewpoint 2", &["table_a", "table_b"], ""));
        assert_eq!(vs.len(), 2);
        assert_eq!(vs[0].name, "Viewpoint 1");
        assert_eq!(vs[1].name, "Viewpoint 2");
        let vs = Viewpoints::default()
            .merge(vp("Same Name", &["table_a"], "First description"))
            .merge(vp("Same Name", &["table_b"], "Updated description"));
        assert_eq!(vs.len(), 1);
        assert_eq!(vs[0].desc, "Updated description");
    }

    // Port of TestViewpointName.
    #[test]
    fn test_viewpoint_name() {
        for (id, index, want) in [
            ("", 0, "viewpoint-0"),
            ("", 3, "viewpoint-3"),
            ("overview", 0, "viewpoint-overview"),
            ("概要", 1, "viewpoint-概要"),
            ("../../pwned", 2, "viewpoint-2"),
            ("a\\b", 4, "viewpoint-4"),
        ] {
            assert_eq!(viewpoint_name(id, index), want);
        }
    }

    // Port of TestFindViewpoint.
    #[test]
    fn test_find_viewpoint() {
        let mut s = Schema::new();
        s.viewpoints = Viewpoints(vec![
            Viewpoint {
                id: "overview".into(),
                name: "Overview".into(),
                ..Default::default()
            },
            Viewpoint {
                name: "No ID".into(),
                ..Default::default()
            },
        ]);
        for (loc, want) in [
            ("overview", Some(("Overview", 0))),
            ("0", Some(("Overview", 0))),
            ("1", Some(("No ID", 1))),
            ("+1", Some(("No ID", 1))),
            ("unknown", None),
            ("2", None),
            ("-1", None),
            ("99999999999999999999", None),
        ] {
            match (s.find_viewpoint(loc), want) {
                (Ok((v, i)), Some((n, wi))) => {
                    assert_eq!(v.name, n);
                    assert_eq!(i, wi);
                }
                (Err(e), None) => assert_eq!(e.to_string(), format!("viewpoint not found: {loc}")),
                (got, want) => panic!("{loc}: got {got:?} want {want:?}"),
            }
        }
    }

    // Go recurses until its stack overflows (fatal error, exit 2) on a negative distance when
    // the table has relations; the port raises the same crash (D7) through godiag. A long
    // chain with a large positive distance completes, as in Go (no depth limit).
    #[test]
    fn negative_distance_with_relations_is_go_stack_overflow() {
        let input = br#"{"tables":[{"name":"a","columns":[{"name":"id"}]},{"name":"b","columns":[{"name":"a_id"}]}],
            "relations":[{"table":"b","columns":["a_id"],"parent_table":"a","parent_columns":["id"]}]}"#;
        let s = Schema::load_json(input).unwrap();
        let a = s.find_table_by_name("a").unwrap();
        assert!(matches!(
            s.collect_tables_and_relations(a, -1, true),
            Err(Error::Unsupported(_))
        ));
        let with_vp = br#"{"tables":[{"name":"a","columns":[{"name":"id"}]},{"name":"b","columns":[{"name":"a_id"}]}],
            "relations":[{"table":"b","columns":["a_id"],"parent_table":"a","parent_columns":["id"]}],
            "viewpoints":[{"name":"v","desc":"","tables":["a"],"distance":-2}]}"#;
        assert!(matches!(
            Schema::load_json(with_vp),
            Err(Error::Unsupported(_))
        ));
        // The reason names Go's fatal error (the process-wide slot keeps the first crash of
        // the test process, which may be another test's).
        match s.collect_tables_and_relations(a, -1, true) {
            Err(Error::Unsupported(r)) => assert!(r.contains("stack exceeds"), "{r}"),
            other => panic!("{other:?}"),
        }
    }

    // With a negative distance Go follows every path; when no cycle of relations can be
    // reached (a relation without parent columns is linked from the child only) the
    // recursion ends and Go completes (`./tbls doc` with `er.distance: -1` writes the
    // mermaid ER `"a" }o--|| "b"` for this schema).
    #[test]
    fn negative_distance_without_a_reachable_cycle_completes_as_go() {
        let input = br#"{"tables":[{"name":"a","columns":[{"name":"id"},{"name":"b_id"}]},{"name":"b","columns":[{"name":"id"}]}],
            "relations":[{"table":"a","columns":["b_id"],"parent_table":"b","parent_columns":[]}]}"#;
        let s = Schema::load_json(input).unwrap();
        let a = s.find_table_by_name("a").unwrap();
        let b = s.find_table_by_name("b").unwrap();
        let (tables, relations) = s.collect_tables_and_relations(a, -1, true).unwrap();
        assert_eq!(tables, vec![a, b]);
        assert_eq!(relations.len(), 1);
        let (tables, relations) = s.collect_tables_and_relations(b, -1, true).unwrap();
        assert_eq!(tables, vec![b]);
        assert!(relations.is_empty());
    }

    /// A key given twice shortens a slice; decoding into its struct again reuses Go's backing
    /// array past the length (`k2` merges into the stale `g2`). Go 1.27.3 probe:
    /// `json.Unmarshal` into `schema.Schema` then `json.Marshal`.
    #[test]
    fn duplicate_keys_merge_into_the_backing_array_tail() {
        let input = br#"{"name":"s","viewpoints":[{"name":"v","desc":"x","groups":[{"name":"g1","desc":"d1","tables":["a"]},{"name":"g2","desc":"d2","tables":["b"]}]}],"viewpoints":[{"name":"v","desc":"x","groups":[{"name":"h"}]}],"viewpoints":[{"name":"v","desc":"x","groups":[{"name":"k1"},{"name":"k2"}]}]}"#;
        let s = Schema::unmarshal_json(input).unwrap();
        assert_eq!(
            String::from_utf8(s.marshal_json()).unwrap(),
            r#"{"name":"s","tables":null,"viewpoints":[{"name":"v","desc":"x","groups":[{"name":"k1","desc":"d1","tables":["a"]},{"name":"k2","desc":"d2","tables":["b"]}]}]}"#
        );
    }

    /// `null` in enums, labels, triggers and viewpoint groups: Go keeps the nil pointers and
    /// `tbls out -t json` prints them as `null` (fixtures: Go's output for the same input).
    #[test]
    fn kept_nil_elements_print_as_null() {
        for c in ["enums", "labels", "triggers", "groups"] {
            let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/nil_elements");
            let input = std::fs::read(format!("{dir}/{c}.json")).unwrap();
            let want = std::fs::read_to_string(format!("{dir}/{c}.go.json")).unwrap();
            let s = Schema::load_json(&input).unwrap();
            assert!(s.holds_nil_elements(), "{c}");
            assert_eq!(
                String::from_utf8(s.to_json_output(false)).unwrap(),
                want,
                "{c}"
            );
        }
    }

    // A `null` element in a slice Repair walks: Go decodes it as a nil pointer and Repair
    // dereferences it (panic, exit 2) unless decoding failed first.
    #[test]
    fn null_elements_crash_like_go() {
        for input in [
            &br#"{"tables":[null]}"#[..],
            br#"{"tables":[{"name":"t","columns":[null]}]}"#,
            br#"{"tables":[{"name":"t","indexes":[null]}]}"#,
            br#"{"tables":[{"name":"t","constraints":[null]}]}"#,
            br#"{"relations":[null]}"#,
            br#"{"functions":[null]}"#,
            br#"{"viewpoints":[null]}"#,
        ] {
            match Schema::load_json(input) {
                Err(Error::Unsupported(r)) => assert!(
                    r.contains("nil pointer dereference"),
                    "{}: {r}",
                    String::from_utf8_lossy(input)
                ),
                other => panic!("{}: {other:?}", String::from_utf8_lossy(input)),
            }
        }
        // Decoding fails first: Go reports the type error, no crash.
        assert!(matches!(
            Schema::load_json(br#"{"tables":[null],"name":1}"#),
            Err(Error::Go(_))
        ));
        // A key given twice replaces the nil element: no crash.
        assert!(Schema::load_json(br#"{"tables":[null],"tables":[{"name":"t"}]}"#).is_ok());
    }

    #[test]
    fn long_positive_distance_completes() {
        // a <- b: each table has one edge, so Go's recursion is linear in the distance and a
        // distance of 100000 completes (5 levels past the 256 the port stopped at before).
        let input = br#"{"tables":[{"name":"a","columns":[{"name":"id"}]},{"name":"b","columns":[{"name":"a_id"}]}],
            "relations":[{"table":"b","columns":["a_id"],"parent_table":"a","parent_columns":["id"]}]}"#;
        let s = Schema::load_json(input).unwrap();
        let a = s.find_table_by_name("a").unwrap();
        let (ts, rs) = s.collect_tables_and_relations(a, 100_000, false).unwrap();
        assert_eq!(ts.len(), 100_001);
        assert_eq!(rs.len(), 100_000);
        let (ts, rs) = s.collect_tables_and_relations(a, 100_000, true).unwrap();
        assert_eq!(ts.len(), 2);
        assert_eq!(rs.len(), 1);
    }

    // Port of TestRepair / TestClone (against testdata/test_repair.golden).
    #[test]
    fn test_repair_and_clone() {
        let golden = include_bytes!("../tests/fixtures/go-tests/test_repair.golden");
        let mut s = Schema::decode_json(golden).unwrap();
        s.repair().unwrap();
        let ta = s.tables[0];
        let tb = s.tables[1];
        assert_eq!(s.table(ta).name, "a");
        assert_eq!(s.relations.len(), 1);
        let r = s.relation(s.relations[0]);
        assert_eq!(r.table, ta);
        assert_eq!(r.parent_table, tb);
        let ca = s.table(ta).columns[0];
        let cb = s.table(tb).columns[0];
        assert_eq!(r.columns, vec![ca]);
        assert_eq!(r.parent_columns, vec![cb]);
        assert_eq!(s.column(ca).parent_relations, vec![s.relations[0]]);
        assert_eq!(s.column(cb).child_relations, vec![s.relations[0]]);
        assert_eq!(r.cardinality, Cardinality::Unknown);
        assert_eq!(
            s.column(s.table(ta).columns[1]).default.as_deref(),
            Some("CURRENT_TIMESTAMP")
        );
        let c = s.clone_schema().unwrap();
        assert_eq!(c.marshal_json(), s.marshal_json());
        assert_eq!(c, s);
    }

    /// Integration pass: `json.Unmarshal` keeps `"tables": []` / `"relations": []` non-nil
    /// and a missing key nil; `Clone` keeps the nil-ness of `Tables` only; `Filter`'s
    /// `excludeTableFromSchema` makes every slice non-nil.
    #[test]
    fn non_nil_slices_like_go() {
        let s = Schema::unmarshal_json(br#"{"name":"a","tables":[],"relations":[]}"#).unwrap();
        assert_eq!(
            s.non_nil_slices(),
            crate::NonNilSlices {
                tables: true,
                relations: true,
                column_relations: false
            }
        );
        let s = Schema::unmarshal_json(br#"{"name":"a","tables":null}"#).unwrap();
        assert_eq!(s.non_nil_slices(), crate::NonNilSlices::default());
        let mut s = Schema::unmarshal_json(br#"{"name":"a","tables":[],"relations":[]}"#).unwrap();
        let c = s.clone_without_viewpoints().unwrap();
        assert_eq!(
            c.non_nil_slices(),
            crate::NonNilSlices {
                tables: true,
                relations: false,
                column_relations: false
            }
        );
        s.push_table(Table {
            name: "x".into(),
            ..Default::default()
        });
        s.exclude_table_from_schema("x").unwrap();
        assert!(s.tables.is_empty());
        assert_eq!(
            s.non_nil_slices(),
            crate::NonNilSlices {
                tables: true,
                relations: true,
                column_relations: true
            }
        );
    }

    /// Integration pass: a relation whose `ParentTable` / `Table` is a nil pointer (a
    /// Databricks foreign key to or from a table that was not analyzed) makes
    /// `CollectTablesAndRelations` dereference nil (Go's panic, ADR-024); distance 0 does not
    /// follow it.
    #[test]
    fn collect_tables_and_relations_with_a_nil_table() {
        for parent_nil in [true, false] {
            let mut s = Schema::new();
            let a = s.push_table(Table {
                name: "a".into(),
                ..Default::default()
            });
            let c = s.push_column(
                a,
                Column {
                    name: "id".into(),
                    ..Default::default()
                },
            );
            let r = s.alloc_relation(Relation::new(a, a));
            if parent_nil {
                s.column_mut(c).parent_relations.push(r);
                s.nil_elements_mut().relation_parent_tables.insert(r);
            } else {
                s.column_mut(c).child_relations.push(r);
                s.nil_elements_mut().relation_tables.insert(r);
            }
            assert!(s.collect_tables_and_relations(a, 0, true).is_ok());
            match s.collect_tables_and_relations(a, 1, true) {
                Err(Error::Unsupported(m)) => assert!(m.contains("nil pointer"), "{m}"),
                other => panic!("{other:?}"),
            }
            let _ = godiag::crash::take();
        }
    }

    /// `excludeTableFromSchema` reads `r.Table.Name` then `r.ParentTable.Name` of every
    /// column relation: a nil `Table` always crashes; a nil `ParentTable` crashes unless the
    /// relation's `Table` is the excluded table (`&&` short-circuits).
    #[test]
    fn exclude_table_with_a_nil_relation_table() {
        for (parent_nil, excluded, crash) in [
            (false, "a", true),
            (false, "b", true),
            (true, "b", true),
            (true, "a", false),
        ] {
            let mut s = Schema::new();
            let a = s.push_table(Table {
                name: "a".into(),
                ..Default::default()
            });
            s.push_table(Table {
                name: "b".into(),
                ..Default::default()
            });
            let c = s.push_column(
                a,
                Column {
                    name: "id".into(),
                    ..Default::default()
                },
            );
            let r = s.alloc_relation(Relation::new(a, a));
            if parent_nil {
                s.column_mut(c).parent_relations.push(r);
                s.nil_elements_mut().relation_parent_tables.insert(r);
            } else {
                s.column_mut(c).child_relations.push(r);
                s.nil_elements_mut().relation_tables.insert(r);
            }
            let res = s.exclude_table_from_schema(excluded);
            assert_eq!(
                matches!(&res, Err(Error::Unsupported(m)) if m.contains("nil pointer")),
                crash,
                "{parent_nil} {excluded} {res:?}"
            );
            assert_eq!(res.is_ok(), !crash);
            let _ = godiag::crash::take();
        }
    }
}

//! Port of `schema/filter.go`.

use crate::error::{Error, Result};
use crate::model::*;
use crate::wildcard::go_wildcard_match;

/// Go `schema.FilterOption`.
///
/// `include` and `exclude` are rewritten in place by the filter functions (each name is
/// normalized with `NormalizeTableName`), because Go's
/// `append(opt.Include, s.NormalizeTableNames(opt.Include)...)` normalizes the caller's
/// slice. Callers that pass a viewpoint's or config's list see it normalized afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FilterOption {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub include_labels: Vec<String>,
    /// Go `int`.
    pub distance: i64,
}

/// Go `matchLength`: specificity of the first matching pattern (bytes without `*`).
fn match_length(patterns: &[String], e: &str) -> (usize, bool) {
    for v in patterns {
        if go_wildcard_match(v, e) {
            return (v.bytes().filter(|&b| b != b'*').count(), true);
        }
    }
    (0, false)
}

/// Go `matchLabels`. `nils`: the positions of `l` that are nil pointers in Go
/// ([`crate::NilElements`]): reading `ll.Name` of one is Go's nil-pointer crash (D7).
fn match_labels(
    il: &[String],
    l: &Labels,
    nils: Option<&std::collections::BTreeSet<usize>>,
) -> Result<bool> {
    for (i, ll) in l.iter().enumerate() {
        for ill in il {
            if nils.is_some_and(|n| n.contains(&i)) {
                return Err(crate::Error::unsupported(godiag::crash::nil_dereference()));
            }
            if go_wildcard_match(ill, &ll.name) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

impl Schema {
    /// Go `append(names, s.NormalizeTableNames(names)...)`: normalizes `names` in place and
    /// returns the normalized list twice.
    fn normalized_twice(&self, names: &mut [String]) -> Vec<String> {
        self.normalize_table_names(names);
        let mut v = names.to_vec();
        v.extend_from_slice(names);
        v
    }

    /// Go `matchTableOrColumnLabels`.
    fn match_table_or_column_labels(&self, il: &[String], t: TableId) -> Result<bool> {
        if match_labels(il, &self.table(t).labels, self.nils.table_labels.get(&t))? {
            return Ok(true);
        }
        for (cid, c) in self.table_columns(t) {
            if match_labels(il, &c.labels, self.nils.column_labels.get(&cid))? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Go `Filter`: drop the tables (and their relations) and the functions the option
    /// excludes.
    pub fn filter(&mut self, opt: &mut FilterOption) -> Result<()> {
        let _go_bytes = crate::gostr::Scope::new(self.go_bytes || crate::gostr::active());
        let (_, excludes) = self.separate_tables_that_are_included_or_not(opt)?;
        for t in excludes {
            let name = self.table(t).name.clone();
            self.exclude_table_from_schema(&name)?;
        }
        let (_, excluded_funcs) = self.separate_functions_that_are_included_or_not(opt)?;
        let names: Vec<String> = excluded_funcs
            .iter()
            .map(|&i| self.functions[i].name.clone())
            .collect();
        for name in names {
            self.functions.retain(|f| f.name != name);
        }
        Ok(())
    }

    /// Go `SeparateTablesThatAreIncludedOrNot`: (included, excluded) tables. Included
    /// tables bring the tables within `distance` of them.
    pub fn separate_tables_that_are_included_or_not(
        &self,
        opt: &mut FilterOption,
    ) -> Result<(Vec<TableId>, Vec<TableId>)> {
        let _go_bytes = crate::gostr::Scope::new(self.go_bytes || crate::gostr::active());
        let i = self.normalized_twice(&mut opt.include);
        let e = self.normalized_twice(&mut opt.exclude);

        let mut includes: Vec<TableId> = Vec::new();
        let mut excludes: Vec<TableId> = Vec::new();
        for &t in &self.tables {
            let name = &self.table(t).name;
            let (li, mi) = match_length(&i, name);
            let (le, me) = match_length(&e, name);
            let ml = self.match_table_or_column_labels(&opt.include_labels, t)?;
            if mi {
                if me && li < le {
                    excludes.push(t);
                    continue;
                }
                includes.push(t);
            } else if ml || (opt.include.is_empty() && opt.include_labels.is_empty()) {
                if me {
                    excludes.push(t);
                    continue;
                }
                includes.push(t);
            } else {
                excludes.push(t);
            }
        }

        let mut includes2: Vec<TableId> = Vec::new();
        for &t in &includes {
            includes2.push(t);
            let (ts, _) = self.collect_tables_and_relations(t, opt.distance, true)?;
            for tt in ts {
                let n = &self.table(tt).name;
                if !includes.iter().any(|&x| &self.table(x).name == n)
                    && !includes2.iter().any(|&x| &self.table(x).name == n)
                {
                    includes2.push(tt);
                }
            }
        }

        let excludes2: Vec<TableId> = excludes
            .into_iter()
            .filter(|&t| {
                !includes2
                    .iter()
                    .any(|&x| self.table(x).name == self.table(t).name)
            })
            .collect();

        if self.tables.len() != includes2.len() + excludes2.len() {
            return Err(Error::go(format!(
                "failed to separate tables. expected: {}, actual: {}",
                self.tables.len(),
                includes2.len() + excludes2.len()
            )));
        }
        Ok((includes2, excludes2))
    }

    /// Go `excludeTableFromSchema`.
    pub(crate) fn exclude_table_from_schema(&mut self, name: &str) -> Result<()> {
        let keep = |s: &Schema, r: RelationId| {
            let rel = s.relation(r);
            s.table(rel.table).name != name && s.table(rel.parent_table).name != name
        };
        // `r.Table.Name != name && r.ParentTable.Name != name` on a column relation whose
        // `Table` / `ParentTable` is a nil pointer (`NilElements::relation_tables`, a
        // Databricks foreign key to or from a table that was not analyzed): Go's nil-pointer
        // crash (D7), in Go's evaluation order (`&&` short-circuits).
        let crashes = |s: &Schema, r: RelationId| {
            let n = s.nil_elements();
            if n.relation_side_nil(r, false) {
                return true;
            }
            s.table(s.relation(r).table).name != name && n.relation_side_nil(r, true)
        };
        let all = self.tables.clone();
        for &t in &all {
            for ci in 0..self.table(t).columns.len() {
                let c = self.table(t).columns[ci];
                let col = self.column(c);
                if col
                    .child_relations
                    .iter()
                    .chain(col.parent_relations.iter())
                    .any(|&r| crashes(self, r))
                {
                    return Err(crate::Error::unsupported(godiag::crash::nil_dereference()));
                }
                let children: Vec<RelationId> = self
                    .column(c)
                    .child_relations
                    .iter()
                    .copied()
                    .filter(|&r| keep(self, r))
                    .collect();
                let parents: Vec<RelationId> = self
                    .column(c)
                    .parent_relations
                    .iter()
                    .copied()
                    .filter(|&r| keep(self, r))
                    .collect();
                let col = self.column_mut(c);
                col.child_relations = children;
                col.parent_relations = parents;
            }
        }
        let tables: Vec<TableId> = all
            .into_iter()
            .filter(|&t| self.table(t).name != name)
            .collect();
        self.tables = tables;
        let relations: Vec<RelationId> = self
            .relations
            .iter()
            .copied()
            .filter(|&r| keep(self, r))
            .collect();
        self.relations = relations;
        // Every slice above is rebuilt as `[]*T{}` + `append`: non-nil even when empty.
        self.non_nil = crate::NonNilSlices {
            tables: self.tables.is_empty(),
            relations: self.relations.is_empty(),
            column_relations: true,
        };
        Ok(())
    }

    /// Go `SeparateFunctionsThatAreIncludedOrNot`: positions in `self.functions`.
    pub fn separate_functions_that_are_included_or_not(
        &self,
        opt: &mut FilterOption,
    ) -> Result<(Vec<usize>, Vec<usize>)> {
        let _go_bytes = crate::gostr::Scope::new(self.go_bytes || crate::gostr::active());
        let i = self.normalized_twice(&mut opt.include);
        let e = self.normalized_twice(&mut opt.exclude);
        let mut includes = Vec::new();
        let mut excludes = Vec::new();
        for (idx, f) in self.functions.iter().enumerate() {
            let (li, mi) = match_length(&i, &f.name);
            let (le, me) = match_length(&e, &f.name);
            if mi {
                if me && li < le {
                    excludes.push(idx);
                    continue;
                }
                includes.push(idx);
            } else if opt.include.is_empty() {
                if me {
                    excludes.push(idx);
                    continue;
                }
                includes.push(idx);
            } else {
                excludes.push(idx);
            }
        }
        Ok((includes, excludes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(s: &Schema, idx: &[usize]) -> Vec<String> {
        idx.iter().map(|&i| s.functions[i].name.clone()).collect()
    }

    // Port of schema/filter_test.go TestSchema_SeparateFunctionsThatAreIncludedOrNot.
    #[test]
    fn test_separate_functions() {
        type Case<'a> = (
            &'a [&'a str],
            &'a [&'a str],
            &'a [&'a str],
            &'a [&'a str],
            &'a [&'a str],
        );
        let cases: Vec<Case> = vec![
            (
                &["func1", "func2", "other_func"],
                &["func*"],
                &[],
                &["func1", "func2"],
                &["other_func"],
            ),
            (
                &["func1", "func2", "other_func"],
                &[],
                &["other_*"],
                &["func1", "func2"],
                &["other_func"],
            ),
            (
                &["public.func1", "public.func2", "private.func1"],
                &["public.func1"],
                &["public.*"],
                &["public.func1"],
                &["public.func2", "private.func1"],
            ),
            (&["func1", "func2"], &[], &[], &["func1", "func2"], &[]),
            (
                &["public.func1", "public.func2", "private.func1"],
                &["public.*"],
                &[],
                &["public.func1", "public.func2"],
                &["private.func1"],
            ),
        ];
        for (funcs, inc, exc, want_in, want_ex) in cases {
            let mut s = Schema::new();
            s.functions = funcs
                .iter()
                .map(|n| Function {
                    name: n.to_string(),
                    ..Default::default()
                })
                .collect();
            let mut opt = FilterOption {
                include: inc.iter().map(|s| s.to_string()).collect(),
                exclude: exc.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            };
            let (i, e) = s
                .separate_functions_that_are_included_or_not(&mut opt)
                .unwrap();
            assert_eq!(names(&s, &i), want_in.to_vec());
            assert_eq!(names(&s, &e), want_ex.to_vec());
        }
    }

    #[test]
    fn include_is_normalized_in_place() {
        let mut s = Schema::new();
        s.driver = Some(Driver {
            name: "postgres".into(),
            database_version: String::new(),
            meta: Some(DriverMeta {
                current_schema: "public".into(),
                ..Default::default()
            }),
        });
        let mut opt = FilterOption {
            include: vec!["users".into(), "*_log".into(), "x.y".into()],
            ..Default::default()
        };
        s.separate_tables_that_are_included_or_not(&mut opt)
            .unwrap();
        assert_eq!(opt.include, ["public.users", "public.*_log", "x.y"]);
    }
}

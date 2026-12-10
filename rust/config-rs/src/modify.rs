//! Port of `Config.ModifySchema` and its helpers (`config/config.go`).

use crate::config::{AdditionalComment, AdditionalRelation, Config};
use crate::error::{Result, Wrap, go_err, unsupported};
use crate::naming::{NamingStrategy, select_naming_strategy};
use regex::Regex;
use schema_rs::{
    Cardinality, ColumnId, FilterOption, Relation, RelationId, Schema, TableId, TableViewpoint,
    to_cardinality,
};
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// Go `matchFullTokens`: `"(?:""|[^"])*"|(?i:\bMATCH\s+FULL\b)` with Go's ASCII `\b`/`\s`.
static MATCH_FULL_TOKENS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#""(?:""|[^"])*"|(?i:(?-u:\b)MATCH[\t\n\x0C\r ]+FULL(?-u:\b))"#).ok()
});

impl Config {
    /// Go `ModifySchema`. Like Go it also changes the config: `merged_dict` gets the
    /// driver's dictionary, and `include`/`exclude` and the viewpoints' (and groups')
    /// `tables` are normalized in place by the filters.
    pub fn modify_schema(&mut self, s: &mut Schema) -> Result<()> {
        if !self.name.is_empty() {
            s.name = self.name.clone();
        }
        if !self.desc.is_empty() {
            s.desc = self.desc.clone();
        }
        for l in &self.labels {
            s.labels = std::mem::take(&mut s.labels).merge(l);
        }
        detect_pk_fk(s)?;
        self.merge_additional_data(s)?;
        self.filter_tables(s)?;
        if self.format.sort {
            s.sort()?;
        }
        if self.detect_virtual_relations.enabled {
            let strategy = select_naming_strategy(&self.detect_virtual_relations.strategy)?;
            merge_detected_relations(s, strategy)?;
        }
        self.merge_dict_from_schema(s);
        detect_cardinality(s)?;
        self.detect_show_columns_for_er(s)?;

        // set Viewpoints
        for vi in 0..self.viewpoints.len() {
            let mut cs = s.clone_without_viewpoints()?;
            let mut opt = FilterOption {
                include: self.viewpoints[vi].tables.clone(),
                exclude: Vec::new(),
                include_labels: self.viewpoints[vi].labels.clone(),
                distance: self.viewpoints[vi].distance,
            };
            let res = cs.filter(&mut opt);
            self.viewpoints[vi].tables = opt.include;
            res?;
            self.detect_show_columns_for_er(&mut cs)?;
            let mut groups = Vec::new();
            let mut tables: Vec<String> = cs.iter_tables().map(|(_, t)| t.name.clone()).collect();
            for gi in 0..self.viewpoints[vi].groups.len() {
                let mut gopt = FilterOption {
                    include: self.viewpoints[vi].groups[gi].tables.clone(),
                    exclude: Vec::new(),
                    include_labels: self.viewpoints[vi].groups[gi].labels.clone(),
                    distance: 0,
                };
                let res = cs.separate_tables_that_are_included_or_not(&mut gopt);
                self.viewpoints[vi].groups[gi].tables = gopt.include;
                let (gt, _) = res?;
                let g = &self.viewpoints[vi].groups[gi];
                groups.push(schema_rs::ViewpointGroup {
                    name: g.name.clone(),
                    desc: g.desc.clone(),
                    labels: g.labels.clone(),
                    tables: g.tables.clone(),
                    color: g.color.clone(),
                });
                let gt_names: Vec<String> = gt.iter().map(|&t| cs.table(t).name.clone()).collect();
                let (left, right) = lo_difference(&tables, &gt_names);
                if !right.is_empty() {
                    return Err(go_err(format!(
                        "viewpoint group '{}' has duplicate tables [{}]",
                        g.name,
                        right.join(" ")
                    )));
                }
                tables = left;
            }
            let v = &self.viewpoints[vi];
            s.viewpoints = std::mem::take(&mut s.viewpoints).merge(schema_rs::Viewpoint {
                id: v.id.clone(),
                name: v.name.clone(),
                desc: v.desc.clone(),
                labels: v.labels.clone(),
                tables: v.tables.clone(),
                distance: v.distance,
                groups,
                schema: Some(Box::new(cs)),
            });
        }
        for v in s.viewpoints.iter() {
            'labels: for l in &v.labels {
                for (tid, t) in s.iter_tables() {
                    if t.labels.contains(l) {
                        continue 'labels;
                    }
                    if s.table_columns(tid).any(|(_, c)| c.labels.contains(l)) {
                        continue 'labels;
                    }
                }
                return Err(go_err(format!(
                    "viewpoint '{}' has unknown label '{}'",
                    v.name, l
                )));
            }
        }
        for vi in 0..s.viewpoints.len() {
            let v = &s.viewpoints[vi];
            let tv = TableViewpoint {
                index: vi as i64,
                id: v.id.clone(),
                name: v.name.clone(),
                desc: v.desc.clone(),
            };
            let names = v.tables.clone();
            for t in &names {
                let ts = s.match_tables_by_name(t)?;
                for tt in ts {
                    s.table_mut(tt).viewpoints.push(tv.clone());
                }
            }
        }
        Ok(())
    }

    /// Go `MergeAdditionalData`: merge `relations:` and `comments:` into the schema.
    pub fn merge_additional_data(&self, s: &mut Schema) -> Result<()> {
        merge_additional_relations(s, &self.relations)?;
        merge_additional_comments(s, &self.comments)?;
        Ok(())
    }

    /// Go `FilterTables`: filter tables with `include:`, `exclude:`, the include labels
    /// and `distance:`. `include`/`exclude` are normalized in place, as in Go.
    pub fn filter_tables(&mut self, s: &mut Schema) -> Result<()> {
        let mut opt = FilterOption {
            include: std::mem::take(&mut self.include),
            exclude: std::mem::take(&mut self.exclude),
            include_labels: self.include_labels.clone(),
            distance: self.distance,
        };
        let res = s.filter(&mut opt);
        self.include = opt.include;
        self.exclude = opt.exclude;
        res
    }

    fn merge_dict_from_schema(&mut self, s: &Schema) {
        if let Some(d) = &s.driver
            && let Some(m) = &d.meta
            && let Some(dict) = &m.dict
        {
            self.merged_dict.merge(dict.dump());
        }
    }

    /// Go `detectShowColumnsForER`.
    fn detect_show_columns_for_er(&self, s: &mut Schema) -> Result<()> {
        let Some(sct) = &self.er.show_column_types else {
            return Ok(());
        };
        if !sct.related && !sct.primary {
            return Err(go_err("er.showColumnTypes: must be true at least one"));
        }
        let columns: Vec<ColumnId> = s
            .tables
            .clone()
            .into_iter()
            .flat_map(|t| s.table(t).columns.clone())
            .collect();
        for cc in columns {
            let c = s.column(cc);
            let related = !c.child_relations.is_empty() || !c.parent_relations.is_empty();
            // Go: `if related {..} else if primary {..}` with the same body.
            if (sct.related && related) || (sct.primary && c.pk) {
                s.column_mut(cc).hide_for_er = false;
            } else {
                let rels: Vec<RelationId> = c
                    .child_relations
                    .iter()
                    .chain(c.parent_relations.iter())
                    .copied()
                    .collect();
                s.column_mut(cc).hide_for_er = true;
                for r in rels {
                    s.relation_mut(r).hide_for_er = true;
                }
            }
        }
        Ok(())
    }
}

/// `lo.Difference(list1, list2)`.
fn lo_difference(list1: &[String], list2: &[String]) -> (Vec<String>, Vec<String>) {
    let left = list1
        .iter()
        .filter(|x| !list2.contains(x))
        .cloned()
        .collect();
    let right = list2
        .iter()
        .filter(|x| !list1.contains(x))
        .cloned()
        .collect();
    (left, right)
}

fn merge_additional_relations(s: &mut Schema, relations: &[AdditionalRelation]) -> Result<()> {
    let wrap = |e: crate::error::Error| e.wrap_prefix("failed to add relation");
    for r in relations {
        if r.columns.is_empty() || r.parent_columns.is_empty() {
            return Err(go_err(format!(
                "failed to add relation: columns and parentColumns are required (table: {}, parentTable: {})",
                go_quote_ascii(&r.table)?,
                go_quote_ascii(&r.parent_table)?
            )));
        }
        let c = to_cardinality(&r.cardinality).map_err(wrap)?;
        let pc = to_cardinality(&r.parent_cardinality).map_err(wrap)?;
        let table = s.find_table_by_name(&r.table).map_err(wrap)?;
        let mut rel = Relation::new(table, table);
        rel.cardinality = c;
        rel.parent_cardinality = pc;
        rel.is_virtual = true;
        rel.def = if r.def.is_empty() {
            "Additional Relation".to_string()
        } else {
            r.def.clone()
        };
        // Go attaches the relation to the columns before deciding whether it is kept:
        // with `override` and an existing relation, it stays attached but unlisted.
        // Until the parent table is found, Go's relation has a nil `ParentTable`, which the
        // arena cannot represent: an error at that point (with the relation already
        // attached to a column) leaves a state this port does not reproduce.
        let nil_parent = || {
            unsupported(
                "failed to add relation after attaching it to a column: Go leaves a relation with a nil ParentTable behind",
            )
        };
        let rid = s.alloc_relation(rel);
        for cname in &r.columns {
            let column = match s.find_column_by_name(table, cname) {
                Ok(c) => c,
                Err(e) if s.relation(rid).columns.is_empty() => return Err(wrap(e)),
                Err(_) => return Err(nil_parent()),
            };
            s.relation_mut(rid).columns.push(column);
            s.column_mut(column).parent_relations.push(rid);
        }
        let parent_table = s
            .find_table_by_name(&r.parent_table)
            .map_err(|e| if e.is_unsupported() { e } else { nil_parent() })?;
        s.relation_mut(rid).parent_table = parent_table;
        for cname in &r.parent_columns {
            let column = s.find_column_by_name(parent_table, cname).map_err(wrap)?;
            s.relation_mut(rid).parent_columns.push(column);
            s.column_mut(column).child_relations.push(rid);
        }
        if r.r#override {
            let cols = s.relation(rid).columns.clone();
            let pcols = s.relation(rid).parent_columns.clone();
            match s.find_relation(&cols, &pcols) {
                None => s.relations.push(rid),
                Some(cr) => {
                    let cr = s.relation_mut(cr);
                    cr.is_virtual = true;
                    cr.def = r.def.clone();
                    cr.cardinality = c;
                    cr.parent_cardinality = pc;
                }
            }
        } else {
            s.relations.push(rid);
        }
    }
    Ok(())
}

/// Go `%q` for the strings this module quotes: ASCII printable text only.
fn go_quote_ascii(s: &str) -> Result<String> {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            ' '..='~' => out.push(c),
            c if (c as u32) < 0x80 => out.push_str(&format!("\\x{:02x}", c as u32)),
            _ => {
                return Err(unsupported(
                    "%q of non-ASCII text (strconv.Quote needs unicode.IsPrint)",
                ));
            }
        }
    }
    out.push('"');
    Ok(out)
}

/// Go iterates a `map[string]...` in random order, applying each key, and stops at the
/// first key that is not found. Only a one-key map gives a deterministic result then.
fn check_map_keys<V>(
    m: &BTreeMap<String, V>,
    mut find: impl FnMut(&str) -> Result<()>,
    prefix: &str,
) -> Result<()> {
    let mut first_err = None;
    for k in m.keys() {
        if let Err(e) = find(k) {
            if e.is_unsupported() {
                return Err(e);
            }
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    match first_err {
        None => Ok(()),
        Some(e) if m.len() == 1 => Err(e.wrap_prefix(prefix)),
        Some(_) => Err(unsupported(format!(
            "{prefix}: a key is not found among {} keys; Go's random map order decides which \
             keys were applied before the error (and which missing key is reported)",
            m.len()
        ))),
    }
}

fn merge_additional_comments(s: &mut Schema, comments: &[AdditionalComment]) -> Result<()> {
    for c in comments {
        let table = s
            .find_table_by_name(&c.table)
            .map_err(|e| e.wrap_prefix("failed to add table comment"))?;
        if !c.table_comment.is_empty() {
            s.table_mut(table).comment = c.table_comment.clone();
        }
        for l in &c.labels {
            let t = s.table_mut(table);
            t.labels = std::mem::take(&mut t.labels).merge(l);
        }

        check_map_keys(
            &c.column_comments,
            |k| s.find_column_by_name(table, k).map(|_| ()),
            "failed to add column comment",
        )?;
        for (k, comment) in &c.column_comments {
            let col = s.find_column_by_name(table, k)?;
            s.column_mut(col).comment = comment.clone();
        }

        check_map_keys(
            &c.column_labels,
            |k| s.find_column_by_name(table, k).map(|_| ()),
            "failed to add column comment",
        )?;
        for (k, labels) in &c.column_labels {
            let col = s.find_column_by_name(table, k)?;
            for l in labels {
                let column = s.column_mut(col);
                column.labels = std::mem::take(&mut column.labels).merge(l);
            }
        }

        check_map_keys(
            &c.index_comments,
            |k| s.find_index_by_name(table, k).map(|_| ()),
            "failed to add index comment",
        )?;
        for (k, comment) in &c.index_comments {
            let i = s.find_index_by_name(table, k)?;
            s.table_mut(table).indexes[i].comment = comment.clone();
        }

        check_map_keys(
            &c.constraint_comments,
            |k| s.find_constraint_by_name(table, k).map(|_| ()),
            "failed to add constraint comment",
        )?;
        for (k, comment) in &c.constraint_comments {
            let i = s.find_constraint_by_name(table, k)?;
            s.table_mut(table).constraints[i].comment = comment.clone();
        }

        check_map_keys(
            &c.trigger_comments,
            |k| s.find_trigger_by_name(table, k).map(|_| ()),
            "failed to add trigger comment",
        )?;
        for (k, comment) in &c.trigger_comments {
            let i = s.find_trigger_by_name(table, k)?;
            s.table_mut(table).triggers[i].comment = comment.clone();
        }
    }
    Ok(())
}

/// Go `mergeDetectedRelations`: add a virtual "Detected Relation" for every column whose
/// strategy-derived parent table and column exist (and are not already related).
pub fn merge_detected_relations(s: &mut Schema, strategy: NamingStrategy) -> Result<()> {
    let tables: Vec<TableId> = s.tables.clone();
    for t in tables {
        let columns: Vec<ColumnId> = s.table(t).columns.clone();
        for c in columns {
            let cname = s.column(c).name.clone();
            let Ok(parent_table) = s.find_table_by_name(&strategy.parent_table_name(&cname)?)
            else {
                continue;
            };
            if parent_table == t {
                continue;
            }
            let Ok(parent_column) =
                s.find_column_by_name(parent_table, &strategy.parent_column_name(&cname))
            else {
                continue;
            };
            if s.find_relation(&[c], &[parent_column]).is_some() {
                continue;
            }
            let mut rel = Relation::new(t, parent_table);
            rel.is_virtual = true;
            rel.def = "Detected Relation".to_string();
            rel.columns.push(c);
            rel.parent_columns.push(parent_column);
            let rid = s.push_relation(rel);
            s.column_mut(c).parent_relations.push(rid);
            s.column_mut(parent_column).child_relations.push(rid);
        }
    }
    Ok(())
}

/// `strings.Contains(strings.ToUpper(s), sub)` for an ASCII `sub`: only ASCII letters and
/// the two non-ASCII letters whose upper case is ASCII (ı, ſ) can take part in a match.
fn upper_contains(s: &str, sub: &str) -> bool {
    let up: String = s
        .chars()
        .map(|c| match c {
            '\u{131}' => 'I',
            '\u{17F}' => 'S',
            c if c.is_ascii() => c.to_ascii_uppercase(),
            _ => '\u{FFFD}',
        })
        .collect();
    up.contains(sub)
}

/// Go `detectCardinality`.
fn detect_cardinality(s: &mut Schema) -> Result<()> {
    let re = MATCH_FULL_TOKENS
        .as_ref()
        .ok_or_else(|| unsupported("internal: matchFullTokens regex failed to compile"))?;
    for rid in s.relations.clone() {
        let r = s.relation(rid);
        if r.cardinality == Cardinality::Unknown {
            let columns: Vec<String> = r
                .columns
                .iter()
                .map(|&c| s.column(c).name.clone())
                .collect();
            let mut unique = false;
            for c in &s.table(r.table).constraints {
                if columns.len() != c.columns.len() {
                    continue;
                }
                if !c.columns.iter().all(|cc| columns.contains(cc)) {
                    continue;
                }
                if upper_contains(&c.def, "UNIQUE") || upper_contains(&c.def, "PRIMARY KEY") {
                    unique = true;
                }
            }
            s.relation_mut(rid).cardinality = if unique {
                Cardinality::ZeroOrOne
            } else {
                Cardinality::ZeroOrMore
            };
        }
        let r = s.relation(rid);
        if r.parent_cardinality == Cardinality::Unknown {
            let mut any_nullable = false;
            let mut all_nullable = true;
            for &c in &r.columns {
                let n = s.column(c).nullable;
                any_nullable = any_nullable || n;
                all_nullable = all_nullable && n;
            }
            let mut nullable = any_nullable;
            if uses_match_full(re, &r.def) {
                nullable = all_nullable;
            }
            s.relation_mut(rid).parent_cardinality = if nullable {
                Cardinality::ZeroOrOne
            } else {
                Cardinality::ExactlyOne
            };
        }
    }
    Ok(())
}

/// Go `usesMatchFull`: a `MATCH FULL` outside double-quoted identifiers.
fn uses_match_full(re: &Regex, def: &str) -> bool {
    re.find_iter(def).any(|m| !m.as_str().starts_with('"'))
}

/// Go `detectPKFK`.
fn detect_pk_fk(s: &mut Schema) -> Result<()> {
    for t in s.tables.clone() {
        let indexes = s.table(t).indexes.clone();
        for i in &indexes {
            if !i.def.contains("PRIMARY") {
                continue;
            }
            for c in i.columns.iter().flatten() {
                let column = s.find_column_by_name(t, c)?;
                s.column_mut(column).pk = true;
            }
        }
        for c in s.table(t).columns.clone() {
            let col = s.column(c);
            if !col.parent_relations.is_empty() && !col.pk {
                s.column_mut(c).fk = true;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_full() {
        let Some(re) = MATCH_FULL_TOKENS.as_ref() else {
            panic!("regex")
        };
        assert!(uses_match_full(
            re,
            "FOREIGN KEY (a) REFERENCES b (c) MATCH FULL"
        ));
        assert!(uses_match_full(re, "x match\n full"));
        assert!(!uses_match_full(
            re,
            r#"FOREIGN KEY ("MATCH FULL") REFERENCES b (c)"#
        ));
        assert!(!uses_match_full(re, "MATCH FULLY"));
    }

    #[test]
    fn upper() {
        assert!(upper_contains("unıque", "UNIQUE"));
        assert!(upper_contains("primary key", "PRIMARY KEY"));
        assert!(!upper_contains("uniqué", "UNIQUE"));
    }
}

//! Go `config/lint.go`: the lint settings of a config, every rule's `Check`, and the
//! report `cmd/lint.go` prints ([`lint_report`]).

use crate::config::Config;
use crate::error::Result;
use schema_rs::{Schema, TYPE_FK, go_wildcard_match};
use std::collections::HashMap;

/// Go `config.Lint` (`yaml:"lint"`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lint {
    pub require_table_comment: RequireTableComment,
    pub require_column_comment: RequireColumnComment,
    pub require_index_comment: RequireIndexComment,
    pub require_constraint_comment: RequireConstraintComment,
    pub require_trigger_comment: RequireTriggerComment,
    pub require_table_labels: RequireTableLabels,
    pub unrelated_table: UnrelatedTable,
    pub column_count: ColumnCount,
    pub require_columns: RequireColumns,
    pub duplicate_relations: DuplicateRelations,
    pub require_foreign_key_index: RequireForeignKeyIndex,
    pub label_style_big_query: LabelStyleBigQuery,
    pub require_viewpoints: RequireViewpoints,
}

/// Go `config.RequireTableComment`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireTableComment {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
}

/// Go `config.RequireColumnComment`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireColumnComment {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
    pub exclude_tables: Vec<String>,
}

/// Go `config.RequireIndexComment`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireIndexComment {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
    pub exclude_tables: Vec<String>,
}

/// Go `config.RequireConstraintComment`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireConstraintComment {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
    pub exclude_tables: Vec<String>,
}

/// Go `config.RequireTriggerComment`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireTriggerComment {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
    pub exclude_tables: Vec<String>,
}

/// Go `config.RequireTableLabels`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireTableLabels {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
}

/// Go `config.UnrelatedTable`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnrelatedTable {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
}

/// Go `config.ColumnCount`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColumnCount {
    pub enabled: bool,
    /// Go `int`.
    pub max: i64,
    pub exclude: Vec<String>,
}

/// Go `config.RequireColumns`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireColumns {
    pub enabled: bool,
    pub columns: Vec<RequireColumnsColumn>,
}

/// Go `config.RequireColumnsColumn`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireColumnsColumn {
    pub name: String,
    pub exclude: Vec<String>,
}

/// Go `config.DuplicateRelations`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DuplicateRelations {
    pub enabled: bool,
}

/// Go `config.RequireForeignKeyIndex`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireForeignKeyIndex {
    pub enabled: bool,
    pub exclude: Vec<String>,
}

/// Go `config.LabelStyleBigQuery`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabelStyleBigQuery {
    pub enabled: bool,
    pub exclude: Vec<String>,
}

/// Go `config.RequireViewpoints`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireViewpoints {
    pub enabled: bool,
    pub exclude: Vec<String>,
}

// ---------------------------------------------------------------------------------------
// The rule checks (`Check` methods of `config/lint.go`) and the report of `cmd/lint.go`.
// ---------------------------------------------------------------------------------------

/// Go `config.RuleWarn`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleWarn {
    pub target: String,
    pub message: String,
}

impl RuleWarn {
    fn new(target: impl Into<String>, message: impl Into<String>) -> RuleWarn {
        RuleWarn {
            target: target.into(),
            message: message.into(),
        }
    }
}

/// Go `match` (`config.go`): any wildcard pattern of `s` matches `e`.
fn matches(s: &[String], e: &str) -> bool {
    s.iter().any(|v| go_wildcard_match(v, e))
}

/// Go `s.NormalizeTableNames(names)`. Go normalizes the config's slice in place; the
/// normalization is idempotent and the rules never read the slice un-normalized after it,
/// so working on a copy is not observable.
fn normalized(s: &Schema, names: &[String]) -> Vec<String> {
    let mut v = names.to_vec();
    s.normalize_table_names(&mut v);
    v
}

/// Go `fmt.Sprintf("%v", []string)` / `fmt.Sprintf("%s", []string)`.
fn go_string_slice(v: &[String]) -> String {
    format!("[{}]", v.join(" "))
}

/// The comment rules over table children (columns, indexes, constraints, triggers): the
/// shared shape of `RequireColumnComment`/`RequireIndexComment`/... `Check`.
fn check_child_comments<'a, F>(
    s: &'a Schema,
    exclude: &[String],
    rule_exclude: &[String],
    exclude_tables: &[String],
    all_or_nothing: bool,
    msg: &str,
    children: F,
) -> Vec<RuleWarn>
where
    F: Fn(&'a Schema, schema_rs::TableId) -> Vec<(&'a str, &'a str)>,
{
    let mut warns = Vec::new();
    let nt = normalized(s, exclude_tables);
    let mut commented = false;
    for &tid in &s.tables {
        let t = s.table(tid);
        if matches(exclude, &t.name) || matches(&nt, &t.name) {
            continue;
        }
        for (name, comment) in children(s, tid) {
            let target = format!("{}.{}", t.name, name);
            if matches(rule_exclude, name) || matches(rule_exclude, &target) {
                continue;
            }
            if comment.is_empty() {
                warns.push(RuleWarn::new(target, msg));
                continue;
            }
            commented = true;
        }
    }
    if all_or_nothing && !commented {
        return Vec::new();
    }
    warns
}

impl RequireTableComment {
    /// Go `RequireTableComment.Check`.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Vec<RuleWarn> {
        if !self.enabled {
            return Vec::new();
        }
        let msg = "table comment required.";
        let nt = normalized(s, &self.exclude);
        let mut warns = Vec::new();
        let mut commented = false;
        for &tid in &s.tables {
            let t = s.table(tid);
            if matches(exclude, &t.name) || matches(&nt, &t.name) {
                continue;
            }
            if t.comment.is_empty() {
                warns.push(RuleWarn::new(t.name.clone(), msg));
                continue;
            }
            commented = true;
        }
        if self.all_or_nothing && !commented {
            return Vec::new();
        }
        warns
    }
}

impl RequireColumnComment {
    /// Go `RequireColumnComment.Check`.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Vec<RuleWarn> {
        if !self.enabled {
            return Vec::new();
        }
        check_child_comments(
            s,
            exclude,
            &self.exclude,
            &self.exclude_tables,
            self.all_or_nothing,
            "column comment required.",
            |s, tid| {
                s.table_columns(tid)
                    .map(|(_, c)| (c.name.as_str(), c.comment.as_str()))
                    .collect()
            },
        )
    }
}

impl RequireIndexComment {
    /// Go `RequireIndexComment.Check`.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Vec<RuleWarn> {
        if !self.enabled {
            return Vec::new();
        }
        check_child_comments(
            s,
            exclude,
            &self.exclude,
            &self.exclude_tables,
            self.all_or_nothing,
            "index comment required.",
            |s, tid| {
                s.table(tid)
                    .indexes
                    .iter()
                    .map(|i| (i.name.as_str(), i.comment.as_str()))
                    .collect()
            },
        )
    }
}

impl RequireConstraintComment {
    /// Go `RequireConstraintComment.Check`.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Vec<RuleWarn> {
        if !self.enabled {
            return Vec::new();
        }
        check_child_comments(
            s,
            exclude,
            &self.exclude,
            &self.exclude_tables,
            self.all_or_nothing,
            "constraint comment required.",
            |s, tid| {
                s.table(tid)
                    .constraints
                    .iter()
                    .map(|c| (c.name.as_str(), c.comment.as_str()))
                    .collect()
            },
        )
    }
}

impl RequireTriggerComment {
    /// Go `RequireTriggerComment.Check`.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Vec<RuleWarn> {
        if !self.enabled {
            return Vec::new();
        }
        check_child_comments(
            s,
            exclude,
            &self.exclude,
            &self.exclude_tables,
            self.all_or_nothing,
            "trigger comment required.",
            |s, tid| {
                s.table(tid)
                    .triggers
                    .iter()
                    .map(|t| (t.name.as_str(), t.comment.as_str()))
                    .collect()
            },
        )
    }
}

impl RequireTableLabels {
    /// Go `RequireTableLabels.Check`.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Vec<RuleWarn> {
        if !self.enabled {
            return Vec::new();
        }
        let msg = "table labels required.";
        let mut labeled = false;
        let nt = normalized(s, &self.exclude);
        let mut warns = Vec::new();
        for &tid in &s.tables {
            let t = s.table(tid);
            if matches(exclude, &t.name) || matches(&nt, &t.name) {
                continue;
            }
            if t.labels.0.is_empty() {
                warns.push(RuleWarn::new(t.name.clone(), msg));
                continue;
            }
            labeled = true;
        }
        if self.all_or_nothing && !labeled {
            return Vec::new();
        }
        warns
    }
}

impl UnrelatedTable {
    /// Go `UnrelatedTable.Check`.
    ///
    /// Go lists the unrelated tables by ranging over a map, so with two or more of them
    /// the order in the message differs between runs. The port lists them in schema table
    /// order (D8, ADR-026): for up to 8 tables Go's swiss map iterates its single group from
    /// a random slot, so Go prints a rotation of the insertion (table) order, and the port's
    /// order is the rotation that starts at the first slot.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Result<Vec<RuleWarn>> {
        if !self.enabled {
            return Ok(Vec::new());
        }
        let nt = normalized(s, &self.exclude);
        // Go `ut := map[string]*schema.Table{}`: keyed by name (a later table with the same
        // name replaces the earlier one; only names are read afterwards).
        // Insertion order is kept: a repeated name keeps its first slot, as a Go map keeps a
        // key's slot when the key is assigned again.
        let mut ut: Vec<&str> = Vec::new();
        for &tid in &s.tables {
            let t = s.table(tid);
            if matches(exclude, &t.name) || matches(&nt, &t.name) {
                continue;
            }
            if !ut.contains(&t.name.as_str()) {
                ut.push(t.name.as_str());
            }
        }
        let before = ut.len();
        for &rid in &s.relations {
            let rl = s.relation(rid);
            let (child, parent) = (s.table(rl.table), s.table(rl.parent_table));
            ut.retain(|n| *n != child.name && *n != parent.name);
        }
        let related = before != ut.len();
        if self.all_or_nothing && !related {
            return Ok(Vec::new());
        }
        let mut warns = Vec::new();
        if !ut.is_empty() {
            let us: Vec<String> = ut.iter().map(|n| n.to_string()).collect();
            warns.push(RuleWarn::new(
                s.name.clone(),
                format!(
                    "unrelated (isolated) table exists. {}",
                    go_string_slice(&us)
                ),
            ));
        }
        Ok(warns)
    }
}

impl ColumnCount {
    /// Go `ColumnCount.Check`.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Vec<RuleWarn> {
        let mut warns = Vec::new();
        if !self.enabled {
            return warns;
        }
        let nt = normalized(s, &self.exclude);
        for &tid in &s.tables {
            let t = s.table(tid);
            if matches(exclude, &t.name) || matches(&nt, &t.name) {
                continue;
            }
            let n = t.columns.len();
            if i128::try_from(n).unwrap_or(i128::MAX) > i128::from(self.max) {
                warns.push(RuleWarn::new(
                    t.name.clone(),
                    format!("too many columns. [{}/{}]", n, self.max),
                ));
            }
        }
        warns
    }
}

impl RequireColumns {
    /// Go `RequireColumns.Check`.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Vec<RuleWarn> {
        let mut warns = Vec::new();
        if !self.enabled {
            return warns;
        }
        for &tid in &s.tables {
            let t = s.table(tid);
            if matches(exclude, &t.name) {
                continue;
            }
            for cc in &self.columns {
                if matches(&cc.exclude, &t.name) {
                    continue;
                }
                let exists = s.table_columns(tid).any(|(_, c)| c.name == cc.name);
                if !exists {
                    warns.push(RuleWarn::new(
                        t.name.clone(),
                        format!("column '{}' required.", cc.name),
                    ));
                }
            }
        }
        warns
    }
}

impl DuplicateRelations {
    /// Go `DuplicateRelations.Check`.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Vec<RuleWarn> {
        let mut warns = Vec::new();
        if !self.enabled {
            return warns;
        }
        let mut relations: HashMap<[String; 4], bool> = HashMap::new();
        for &rid in &s.relations {
            let r = s.relation(rid);
            let tname = &s.table(r.table).name;
            let pname = &s.table(r.parent_table).name;
            if matches(exclude, tname) || matches(exclude, pname) {
                continue;
            }
            let mut columns: Vec<String> = r
                .columns
                .iter()
                .map(|&c| s.column(c).name.clone())
                .collect();
            columns.sort();
            let mut parent_columns: Vec<String> = r
                .parent_columns
                .iter()
                .map(|&c| s.column(c).name.clone())
                .collect();
            parent_columns.sort();
            let key = [
                tname.clone(),
                pname.clone(),
                go_string_slice(&columns),
                go_string_slice(&parent_columns),
            ];
            if relations.contains_key(&key) {
                warns.push(RuleWarn::new(
                    tname.clone(),
                    format!("duplicate relations. [{tname} -> {pname}]"),
                ));
            }
            relations.insert(key, true);
        }
        warns
    }
}

impl RequireForeignKeyIndex {
    /// Go `RequireForeignKeyIndex.Check`.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Vec<RuleWarn> {
        let mut warns = Vec::new();
        if !self.enabled {
            return warns;
        }
        for &tid in &s.tables {
            let t = s.table(tid);
            if matches(exclude, &t.name) {
                continue;
            }
            for c in &t.constraints {
                if c.r#type != TYPE_FK {
                    continue;
                }
                for c1 in &c.columns {
                    let target = format!("{}.{}", t.name, c1);
                    if matches(&self.exclude, c1) || matches(&self.exclude, &target) {
                        continue;
                    }
                    let exist = t
                        .indexes
                        .iter()
                        .any(|i| i.columns.iter().flatten().any(|c2| c1 == c2));
                    if !exist {
                        warns.push(RuleWarn::new(
                            target,
                            format!("foreign key columns do not have an index. [{}]", t.name),
                        ));
                    }
                }
            }
        }
        warns
    }
}

impl LabelStyleBigQuery {
    /// Go `LabelStyleBigQuery.Check`.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Vec<RuleWarn> {
        let mut warns = Vec::new();
        if !self.enabled {
            return warns;
        }
        for l in &s.labels.0 {
            if !check_label_style_big_query(&l.name) {
                warns.push(RuleWarn::new(
                    format!("{}.Labels.{}", s.name, l.name),
                    format!(
                        "required to be in BigQuery `key:value` style. [label `{}` in database `{}`]",
                        l.name, s.name
                    ),
                ));
            }
        }
        let nt = normalized(s, &self.exclude);
        for &tid in &s.tables {
            let t = s.table(tid);
            if matches(exclude, &t.name) || matches(&nt, &t.name) {
                continue;
            }
            for l in &t.labels.0 {
                if !check_label_style_big_query(&l.name) {
                    warns.push(RuleWarn::new(
                        format!("{}.Labels.{}", t.name, l.name),
                        format!(
                            "required to be in BigQuery `key:value` style. [label `{}` in table `{}`]",
                            l.name, t.name
                        ),
                    ));
                }
            }
        }
        warns
    }
}

/// The characters Go's `labelStyleBigQueryValueRe` class `[^A-Z !"#$%&'()*+,./:;<=>?@\[\\\]^\{|}~`]` excludes.
fn bq_forbidden(c: char) -> bool {
    c.is_ascii_uppercase() || " !\"#$%&'()*+,./:;<=>?@[\\]^{|}~`".contains(c)
}

/// The first character class of `labelStyleBigQueryKeyRe`: the value class plus digits,
/// `-` and `_`.
fn bq_forbidden_first(c: char) -> bool {
    bq_forbidden(c) || c.is_ascii_digit() || c == '-' || c == '_'
}

/// Go `checkLabelStyleBigQuery`.
pub fn check_label_style_big_query(label: &str) -> bool {
    if label.matches(':').count() != 1 {
        return false;
    }
    let Some((k, v)) = label.split_once(':') else {
        return false;
    };
    // `len` counts Go's bytes; the regexps read each invalid byte as U+FFFD (allowed).
    if k.is_empty() || schema_rs::gostr::go_bytes(k).len() > 63 {
        return false;
    }
    if schema_rs::gostr::go_bytes(v).len() > 63 {
        return false;
    }
    let (k, v) = (schema_rs::gostr::go_lossy(k), schema_rs::gostr::go_lossy(v));
    let mut kc = k.chars();
    match kc.next() {
        Some(c) if !bq_forbidden_first(c) => {}
        _ => return false,
    }
    if kc.any(bq_forbidden) {
        return false;
    }
    !v.chars().any(bq_forbidden)
}

impl RequireViewpoints {
    /// Go `RequireViewpoints.Check`.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Vec<RuleWarn> {
        let mut warns = Vec::new();
        if !self.enabled {
            return warns;
        }
        for &tid in &s.tables {
            let t = s.table(tid);
            if matches(exclude, &t.name) || matches(&self.exclude, &t.name) {
                continue;
            }
            let included = s.viewpoints.0.iter().any(|v| v.tables.contains(&t.name));
            if included {
                continue;
            }
            warns.push(RuleWarn::new(
                t.name.clone(),
                format!("table `{}` is not included in any viewpoints.", t.name),
            ));
        }
        warns
    }
}

impl Lint {
    /// Every rule's `Check`, in the field order of Go `config.Lint` (the order `cmd/lint.go`
    /// walks them with reflection), with `exclude` the normalized `lintExclude`.
    pub fn check(&self, s: &Schema, exclude: &[String]) -> Result<Vec<RuleWarn>> {
        let mut w = Vec::new();
        w.extend(self.require_table_comment.check(s, exclude));
        w.extend(self.require_column_comment.check(s, exclude));
        w.extend(self.require_index_comment.check(s, exclude));
        w.extend(self.require_constraint_comment.check(s, exclude));
        w.extend(self.require_trigger_comment.check(s, exclude));
        w.extend(self.require_table_labels.check(s, exclude));
        w.extend(self.unrelated_table.check(s, exclude)?);
        w.extend(self.column_count.check(s, exclude));
        w.extend(self.require_columns.check(s, exclude));
        w.extend(self.duplicate_relations.check(s, exclude));
        w.extend(self.require_foreign_key_index.check(s, exclude));
        w.extend(self.label_style_big_query.check(s, exclude));
        w.extend(self.require_viewpoints.check(s, exclude));
        Ok(w)
    }
}

/// What `tbls lint` prints on stdout and its exit status, after the schema was analyzed and
/// modified (`c.ModifySchema(s)`). Nothing goes to stderr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintReport {
    pub stdout: String,
    /// `1` when any rule warned (`os.Exit(1)`), else `0`.
    pub exit_code: i32,
    pub warns: Vec<RuleWarn>,
}

/// labstack/gommon `color.Cyan(msg)` (enabled).
fn cyan(msg: &str) -> String {
    format!("\x1b[36m{msg}\x1b[0m")
}

/// labstack/gommon `color.White(msg, color.B)` (enabled).
fn white_bold(msg: &str) -> String {
    format!("\x1b[37;1m{msg}\x1b[0m")
}

/// Formats the warnings as `cmd/lint.go` prints them. `color` is gommon's global color
/// state: enabled iff stdout is a terminal (`isatty.IsTerminal(os.Stdout.Fd())`).
pub fn format_lint_report(warns: &[RuleWarn], color: bool) -> String {
    let mut out = String::new();
    if warns.is_empty() {
        return out;
    }
    for w in warns {
        let msg = format!(": {}", w.message);
        if color {
            out.push_str(&cyan(&w.target));
            out.push_str(&white_bold(&msg));
        } else {
            out.push_str(&w.target);
            out.push_str(&msg);
        }
        out.push('\n');
    }
    let detected = format!("\n{} detected", warns.len());
    if color {
        out.push_str(&white_bold(&detected));
    } else {
        out.push_str(&detected);
    }
    out.push('\n');
    out
}

/// The lint part of `tbls lint` (`cmd/lint.go` after `c.ModifySchema(s)`): runs every rule
/// on the modified schema and returns the stdout text and exit status.
///
/// Returns [`Error::Unsupported`](crate::Error) where Go's output is not deterministic.
pub fn lint_report(c: &Config, s: &Schema, color: bool) -> Result<LintReport> {
    let exclude = normalized(s, &c.lint_exclude);
    let warns = c.lint.check(s, &exclude)?;
    let stdout = format_lint_report(&warns, color);
    let exit_code = if warns.is_empty() { 0 } else { 1 };
    Ok(LintReport {
        stdout,
        exit_code,
        warns,
    })
}

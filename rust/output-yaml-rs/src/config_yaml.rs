//! Port of `output/config` (`tbls out -t config`): fill in "comment required" comments,
//! then encode the `*config.Config` with goccy/go-yaml (including `DSN.MarshalYAML` and
//! `Format.MarshalYAML` from `config/yaml.go`).

use crate::error::Result;
use crate::goyaml::{GoValue, marshal, token::Arena};
use config_rs::{Config, Lint};
use schema_rs::{Schema, go_wildcard_match};
use std::collections::BTreeMap;

/// Go `output/config.NoTableComment`.
pub const NO_TABLE_COMMENT: &str = "table comment required.";
/// Go `output/config.NoColumnComment`.
pub const NO_COLUMN_COMMENT: &str = "column comment required.";

fn s(v: &str) -> GoValue {
    GoValue::Str(v.to_string())
}

fn strs(v: &[String]) -> GoValue {
    GoValue::Seq(v.iter().map(|x| s(x)).collect())
}

fn opt_str(f: &mut Vec<(String, GoValue)>, name: &str, v: &str) {
    if !v.is_empty() {
        f.push((name.into(), s(v)));
    }
}

fn opt_strs(f: &mut Vec<(String, GoValue)>, name: &str, v: &[String]) {
    if !v.is_empty() {
        f.push((name.into(), strs(v)));
    }
}

fn opt_bool(f: &mut Vec<(String, GoValue)>, name: &str, v: bool) {
    if v {
        f.push((name.into(), GoValue::Bool(true)));
    }
}

fn opt_map(f: &mut Vec<(String, GoValue)>, name: &str, m: &BTreeMap<String, String>) {
    if !m.is_empty() {
        f.push((
            name.into(),
            GoValue::Map(m.iter().map(|(k, v)| (k.clone(), s(v))).collect()),
        ));
    }
}

/// Go `config.match` (wildcard `matchLength`).
fn wildcard_match(patterns: &[String], e: &str) -> bool {
    patterns.iter().any(|p| go_wildcard_match(p, e))
}

struct Warn {
    target: String,
}

/// `RequireTableComment.Check(s, []string{})`, including its in-place normalization of
/// `Exclude` (`s.NormalizeTableNames(r.Exclude)` aliases the config's slice).
fn check_table_comment(cfg: &mut Config, s: &Schema) -> Vec<Warn> {
    let r = &mut cfg.lint.require_table_comment;
    if !r.enabled {
        return Vec::new();
    }
    s.normalize_table_names(&mut r.exclude);
    let nt = r.exclude.clone();
    let mut warns = Vec::new();
    let mut commented = false;
    for (_, t) in s.iter_tables() {
        if wildcard_match(&nt, &t.name) {
            continue;
        }
        if t.comment.is_empty() {
            warns.push(Warn {
                target: t.name.clone(),
            });
            continue;
        }
        commented = true;
    }
    if r.all_or_nothing && !commented {
        return Vec::new();
    }
    warns
}

/// `RequireColumnComment.Check(s, []string{})` (normalizes `ExcludeTables` in place).
fn check_column_comment(cfg: &mut Config, s: &Schema) -> Vec<Warn> {
    let r = &mut cfg.lint.require_column_comment;
    if !r.enabled {
        return Vec::new();
    }
    s.normalize_table_names(&mut r.exclude_tables);
    let nt = r.exclude_tables.clone();
    let mut warns = Vec::new();
    let mut commented = false;
    for (tid, t) in s.iter_tables() {
        if wildcard_match(&nt, &t.name) {
            continue;
        }
        for (_, c) in s.table_columns(tid) {
            let target = format!("{}.{}", t.name, c.name);
            if wildcard_match(&r.exclude, &c.name) || wildcard_match(&r.exclude, &target) {
                continue;
            }
            if c.comment.is_empty() {
                warns.push(Warn { target });
                continue;
            }
            commented = true;
        }
    }
    if r.all_or_nothing && !commented {
        return Vec::new();
    }
    warns
}

/// The config changes `(*Config).OutputSchema` makes before encoding (on a copy).
pub fn fill_comments(config: &Config, s: &Schema) -> Config {
    let mut c = config.clone();
    let table_warns = check_table_comment(&mut c, s);
    let column_warns = check_column_comment(&mut c, s);
    let table_enabled = c.lint.require_table_comment.enabled;
    let column_enabled = c.lint.require_column_comment.enabled;
    for (tid, table) in s.iter_tables() {
        let mut table_exist = false;
        for i in 0..c.comments.len() {
            if s.normalize_table_name(&table.name) != s.normalize_table_name(&c.comments[i].table) {
                continue;
            }
            table_exist = true;
            for (_, column) in s.table_columns(tid) {
                if c.comments[i].column_comments.contains_key(&column.name) {
                    continue;
                }
                if column_enabled {
                    let target = format!("{}.{}", table.name, column.name);
                    for w in &column_warns {
                        if target == w.target {
                            c.comments[i]
                                .column_comments
                                .insert(column.name.clone(), NO_COLUMN_COMMENT.into());
                        }
                    }
                } else {
                    c.comments[i]
                        .column_comments
                        .insert(column.name.clone(), NO_COLUMN_COMMENT.into());
                }
            }
        }
        if !table_exist {
            let mut a = config_rs::AdditionalComment {
                table: table.name.clone(),
                ..Default::default()
            };
            if table_enabled {
                for w in &table_warns {
                    if table.name == w.target {
                        a.table_comment = NO_TABLE_COMMENT.into();
                    }
                }
            } else {
                a.table_comment = NO_COLUMN_COMMENT.into();
            }
            for (_, column) in s.table_columns(tid) {
                if column_enabled {
                    let target = format!("{}.{}", table.name, column.name);
                    for w in &column_warns {
                        if target == w.target {
                            a.column_comments
                                .insert(column.name.clone(), NO_COLUMN_COMMENT.into());
                        }
                    }
                } else {
                    a.column_comments
                        .insert(column.name.clone(), NO_COLUMN_COMMENT.into());
                }
            }
            c.comments.push(a);
        }
    }
    c
}

fn lint_is_zero(l: &Lint) -> bool {
    let r = l;
    !r.require_table_comment.enabled
        && !r.require_table_comment.all_or_nothing
        && r.require_table_comment.exclude.is_empty()
        && !r.require_column_comment.enabled
        && !r.require_column_comment.all_or_nothing
        && r.require_column_comment.exclude.is_empty()
        && r.require_column_comment.exclude_tables.is_empty()
        && !r.require_index_comment.enabled
        && !r.require_index_comment.all_or_nothing
        && r.require_index_comment.exclude.is_empty()
        && r.require_index_comment.exclude_tables.is_empty()
        && !r.require_constraint_comment.enabled
        && !r.require_constraint_comment.all_or_nothing
        && r.require_constraint_comment.exclude.is_empty()
        && r.require_constraint_comment.exclude_tables.is_empty()
        && !r.require_trigger_comment.enabled
        && !r.require_trigger_comment.all_or_nothing
        && r.require_trigger_comment.exclude.is_empty()
        && r.require_trigger_comment.exclude_tables.is_empty()
        && !r.require_table_labels.enabled
        && !r.require_table_labels.all_or_nothing
        && r.require_table_labels.exclude.is_empty()
        && !r.unrelated_table.enabled
        && !r.unrelated_table.all_or_nothing
        && r.unrelated_table.exclude.is_empty()
        && !r.column_count.enabled
        && r.column_count.max == 0
        && r.column_count.exclude.is_empty()
        && !r.require_columns.enabled
        && r.require_columns.columns.is_empty()
        && !r.duplicate_relations.enabled
        && !r.require_foreign_key_index.enabled
        && r.require_foreign_key_index.exclude.is_empty()
        && !r.label_style_big_query.enabled
        && r.label_style_big_query.exclude.is_empty()
        && !r.require_viewpoints.enabled
        && r.require_viewpoints.exclude.is_empty()
}

fn b(v: bool) -> GoValue {
    GoValue::Bool(v)
}

fn st(fields: Vec<(&str, GoValue)>) -> GoValue {
    GoValue::Struct(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

fn lint_value(l: &Lint) -> GoValue {
    st(vec![
        (
            "requireTableComment",
            st(vec![
                ("enabled", b(l.require_table_comment.enabled)),
                ("allOrNothing", b(l.require_table_comment.all_or_nothing)),
                ("exclude", strs(&l.require_table_comment.exclude)),
            ]),
        ),
        (
            "requireColumnComment",
            st(vec![
                ("enabled", b(l.require_column_comment.enabled)),
                ("allOrNothing", b(l.require_column_comment.all_or_nothing)),
                ("exclude", strs(&l.require_column_comment.exclude)),
                (
                    "excludeTables",
                    strs(&l.require_column_comment.exclude_tables),
                ),
            ]),
        ),
        (
            "requireIndexComment",
            st(vec![
                ("enabled", b(l.require_index_comment.enabled)),
                ("allOrNothing", b(l.require_index_comment.all_or_nothing)),
                ("exclude", strs(&l.require_index_comment.exclude)),
                (
                    "excludeTables",
                    strs(&l.require_index_comment.exclude_tables),
                ),
            ]),
        ),
        (
            "requireConstraintComment",
            st(vec![
                ("enabled", b(l.require_constraint_comment.enabled)),
                (
                    "allOrNothing",
                    b(l.require_constraint_comment.all_or_nothing),
                ),
                ("exclude", strs(&l.require_constraint_comment.exclude)),
                (
                    "excludeTables",
                    strs(&l.require_constraint_comment.exclude_tables),
                ),
            ]),
        ),
        (
            "requireTriggerComment",
            st(vec![
                ("enabled", b(l.require_trigger_comment.enabled)),
                ("allOrNothing", b(l.require_trigger_comment.all_or_nothing)),
                ("exclude", strs(&l.require_trigger_comment.exclude)),
                (
                    "excludeTables",
                    strs(&l.require_trigger_comment.exclude_tables),
                ),
            ]),
        ),
        (
            "requireTableLabels",
            st(vec![
                ("enabled", b(l.require_table_labels.enabled)),
                ("allOrNothing", b(l.require_table_labels.all_or_nothing)),
                ("exclude", strs(&l.require_table_labels.exclude)),
            ]),
        ),
        (
            "unrelatedTable",
            st(vec![
                ("enabled", b(l.unrelated_table.enabled)),
                ("allOrNothing", b(l.unrelated_table.all_or_nothing)),
                ("exclude", strs(&l.unrelated_table.exclude)),
            ]),
        ),
        (
            "columnCount",
            st(vec![
                ("enabled", b(l.column_count.enabled)),
                ("max", GoValue::Int(l.column_count.max)),
                ("exclude", strs(&l.column_count.exclude)),
            ]),
        ),
        (
            "requireColumns",
            st(vec![
                ("enabled", b(l.require_columns.enabled)),
                (
                    "columns",
                    GoValue::Seq(
                        l.require_columns
                            .columns
                            .iter()
                            .map(|c| st(vec![("name", s(&c.name)), ("exclude", strs(&c.exclude))]))
                            .collect(),
                    ),
                ),
            ]),
        ),
        (
            "duplicateRelations",
            st(vec![("enabled", b(l.duplicate_relations.enabled))]),
        ),
        (
            "requireForeignKeyIndex",
            st(vec![
                ("enabled", b(l.require_foreign_key_index.enabled)),
                ("exclude", strs(&l.require_foreign_key_index.exclude)),
            ]),
        ),
        (
            "labelStyleBigQuery",
            st(vec![
                ("enabled", b(l.label_style_big_query.enabled)),
                ("exclude", strs(&l.label_style_big_query.exclude)),
            ]),
        ),
        (
            "requireViewpoints",
            st(vec![
                ("enabled", b(l.require_viewpoints.enabled)),
                ("exclude", strs(&l.require_viewpoints.exclude)),
            ]),
        ),
    ])
}

/// The Go value of a `*config.Config` as goccy/go-yaml encodes it.
pub fn config_value(c: &Config) -> GoValue {
    let mut f: Vec<(String, GoValue)> = Vec::new();
    f.push(("name".into(), s(&c.name)));
    opt_str(&mut f, "desc", &c.desc);
    opt_strs(&mut f, "labels", &c.labels);
    // DSN.MarshalYAML: yaml.Marshal(d.URL), or yaml.Marshal(d) which calls itself forever.
    let dsn = if c.dsn.headers.is_empty() && c.dsn.tls.is_none() {
        GoValue::Marshal(Box::new(s(&c.dsn.url)))
    } else {
        GoValue::Crash(
            "tbls out -t config with dsn headers/tls: DSN.MarshalYAML recurses until Go's stack overflows (exit 2)"
                .into(),
        )
    };
    f.push(("dsn".into(), dsn));
    f.push(("docPath".into(), s(&c.doc_path)));
    let fm = &c.format;
    let format_zero = !fm.adjust
        && !fm.sort
        && !fm.number
        && !fm.show_only_first_paragraph
        && fm.hide_columns_without_values.is_empty();
    if !format_zero {
        let v = if fm.hide_columns_without_values.is_empty() {
            let mut ff = Vec::new();
            opt_bool(&mut ff, "adjust", fm.adjust);
            opt_bool(&mut ff, "sort", fm.sort);
            opt_bool(&mut ff, "number", fm.number);
            opt_bool(
                &mut ff,
                "showOnlyFirstParagraph",
                fm.show_only_first_paragraph,
            );
            GoValue::Marshal(Box::new(GoValue::Struct(ff)))
        } else {
            GoValue::Crash(
                "tbls out -t config with hideColumnsWithoutValues: Format.MarshalYAML recurses until Go's stack overflows (exit 2)"
                    .into(),
            )
        };
        f.push(("format".into(), v));
    }
    let er = &c.er;
    let er_zero = !er.skip
        && er.format.is_empty()
        && !er.comment
        && !er.hide_def
        && er.show_column_types.is_none()
        && er.distance.is_none()
        && er.font.is_empty();
    if !er_zero {
        let mut ef = Vec::new();
        opt_bool(&mut ef, "skip", er.skip);
        opt_str(&mut ef, "format", &er.format);
        opt_bool(&mut ef, "comment", er.comment);
        opt_bool(&mut ef, "hideDef", er.hide_def);
        if let Some(sct) = &er.show_column_types {
            let mut sf = Vec::new();
            opt_bool(&mut sf, "related", sct.related);
            opt_bool(&mut sf, "primary", sct.primary);
            ef.push(("showColumnTypes".into(), GoValue::Struct(sf)));
        }
        if let Some(d) = er.distance {
            ef.push(("distance".into(), GoValue::Int(d)));
        }
        opt_str(&mut ef, "font", &er.font);
        f.push(("er".into(), GoValue::Struct(ef)));
    }
    opt_strs(&mut f, "include", &c.include);
    opt_strs(&mut f, "exclude", &c.exclude);
    if c.distance != 0 {
        f.push(("distance".into(), GoValue::Int(c.distance)));
    }
    if !lint_is_zero(&c.lint) {
        f.push(("lint".into(), lint_value(&c.lint)));
    }
    opt_strs(&mut f, "lintExclude", &c.lint_exclude);
    if !c.viewpoints.is_empty() {
        let v = c
            .viewpoints
            .iter()
            .map(|vp| {
                let mut f = Vec::new();
                opt_str(&mut f, "id", &vp.id);
                opt_str(&mut f, "name", &vp.name);
                opt_str(&mut f, "desc", &vp.desc);
                opt_strs(&mut f, "labels", &vp.labels);
                opt_strs(&mut f, "tables", &vp.tables);
                if !vp.groups.is_empty() {
                    let g = vp
                        .groups
                        .iter()
                        .map(|g| {
                            let mut f = Vec::new();
                            opt_str(&mut f, "name", &g.name);
                            opt_str(&mut f, "desc", &g.desc);
                            opt_strs(&mut f, "labels", &g.labels);
                            opt_strs(&mut f, "tables", &g.tables);
                            opt_str(&mut f, "color", &g.color);
                            GoValue::Struct(f)
                        })
                        .collect();
                    f.push(("groups".into(), GoValue::Seq(g)));
                }
                if vp.distance != 0 {
                    f.push(("distance".into(), GoValue::Int(vp.distance)));
                }
                GoValue::Struct(f)
            })
            .collect();
        f.push(("viewpoints".into(), GoValue::Seq(v)));
    }
    if !c.relations.is_empty() {
        let v = c
            .relations
            .iter()
            .map(|r| {
                let mut f = vec![
                    ("table".to_string(), s(&r.table)),
                    ("columns".to_string(), strs(&r.columns)),
                ];
                opt_str(&mut f, "cardinality", &r.cardinality);
                f.push(("parentTable".into(), s(&r.parent_table)));
                f.push(("parentColumns".into(), strs(&r.parent_columns)));
                opt_str(&mut f, "parentCardinality", &r.parent_cardinality);
                opt_str(&mut f, "def", &r.def);
                opt_bool(&mut f, "override", r.r#override);
                GoValue::Struct(f)
            })
            .collect();
        f.push(("relations".into(), GoValue::Seq(v)));
    }
    if !c.comments.is_empty() {
        let v = c
            .comments
            .iter()
            .map(|a| {
                let mut f = vec![("table".to_string(), s(&a.table))];
                opt_str(&mut f, "tableComment", &a.table_comment);
                opt_map(&mut f, "columnComments", &a.column_comments);
                if !a.column_labels.is_empty() {
                    f.push((
                        "columnLabels".into(),
                        GoValue::Map(
                            a.column_labels
                                .iter()
                                .map(|(k, v)| (k.clone(), strs(v)))
                                .collect(),
                        ),
                    ));
                }
                opt_map(&mut f, "indexComments", &a.index_comments);
                opt_map(&mut f, "constraintComments", &a.constraint_comments);
                opt_map(&mut f, "triggerComments", &a.trigger_comments);
                opt_strs(&mut f, "labels", &a.labels);
                GoValue::Struct(f)
            })
            .collect();
        f.push(("comments".into(), GoValue::Seq(v)));
    }
    // `dict` (dict.Dict, only an unexported field) is always omitted by omitempty.
    let t = &c.templates;
    let mut tf = Vec::new();
    {
        let mut m = Vec::new();
        opt_str(&mut m, "index", &t.md.index);
        opt_str(&mut m, "table", &t.md.table);
        opt_str(&mut m, "viewpoint", &t.md.viewpoint);
        opt_str(&mut m, "enum", &t.md.r#enum);
        if !m.is_empty() {
            tf.push(("md".to_string(), GoValue::Struct(m)));
        }
        let pairs = [
            ("dot", &t.dot.schema, &t.dot.table),
            ("puml", &t.puml.schema, &t.puml.table),
            ("mermaid", &t.mermaid.schema, &t.mermaid.table),
        ];
        for (name, sch, tbl) in pairs {
            let mut m = Vec::new();
            opt_str(&mut m, "schema", sch);
            opt_str(&mut m, "table", tbl);
            if !m.is_empty() {
                tf.push((name.to_string(), GoValue::Struct(m)));
            }
        }
    }
    if !tf.is_empty() {
        f.push(("templates".into(), GoValue::Struct(tf)));
    }
    let dvr = &c.detect_virtual_relations;
    if dvr.enabled || !dvr.strategy.is_empty() {
        let mut df = Vec::new();
        opt_bool(&mut df, "enabled", dvr.enabled);
        opt_str(&mut df, "strategy", &dvr.strategy);
        f.push(("detectVirtualRelations".into(), GoValue::Struct(df)));
    }
    opt_str(&mut f, "baseUrl", &c.base_url);
    opt_str(&mut f, "requiredVersion", &c.required_version);
    opt_bool(&mut f, "disableOutputSchema", c.disable_output_schema);
    GoValue::Struct(f)
}

/// `(*config.Config).OutputSchema`: the bytes `tbls out -t config` writes for `config`
/// (the loaded config, after `Load` with the command-line options) and the schema.
pub fn output_config(config: &Config, s: &Schema) -> Result<Vec<u8>> {
    let c = fill_comments(config, s);
    let mut arena = Arena::new();
    if !s.holds_go_bytes() {
        return Ok(marshal(&mut arena, &config_value(&c))?.into_bytes());
    }
    // ADR-018: the table and column names of the comments are written as Go's bytes.
    let _go_bytes = schema_rs::gostr::Scope::new(true);
    let mut fix = Vec::new();
    let v = crate::schema_yaml::go_bytes_value(config_value(&c), false, true, &mut fix)?;
    let out = crate::schema_yaml::apply_quote_fixes(marshal(&mut arena, &v)?, &fix)?;
    Ok(schema_rs::gostr::unescape_buffer(out.into_bytes()))
}

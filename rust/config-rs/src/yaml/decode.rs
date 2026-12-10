//! Decoding a parsed YAML document over a [`Config`], with go-yaml v1.19.2's rules
//! (`decodeStruct` / `createDecodedNewValue` / `convertValue`) and tbls' custom
//! `UnmarshalYAML` methods (`DSN`, `Format`, `dict.Dict`).
//!
//! Overlay semantics: a key that is absent or `null` keeps the field's prior value (a
//! pointer field becomes nil on `null`), a struct is decoded over its prior value, while
//! slices and maps are replaced. Every go-yaml decode error is `Unsupported` (go-yaml's
//! messages quote the source and are not reproduced).

use super::parse::{Node, Scalar, parse};
use super::scalar::{Plain, resolve_plain};
use crate::config::*;
use crate::error::{Result, unsupported};
use crate::gostr::go_format_float_v;
use crate::lint::*;
use std::collections::{BTreeMap, HashSet};

/// Decode the (already `expand`ed) YAML text over `c`.
pub(crate) fn decode_config(src: &str, c: &mut Config) -> Result<()> {
    let parsed = parse(src)?;
    match parsed.root {
        // go-yaml sets the whole value to its zero value for an empty document.
        None => {
            *c = Config::default();
            Ok(())
        }
        Some(node) => config(&node, c),
    }
}

/// Is this node go-yaml's NullNode (no value, or a plain `null`/`~`/...)?
fn is_null(n: &Node) -> bool {
    match n {
        Node::Empty => true,
        Node::Scalar(s) => s.plain && resolve_plain(&s.text) == Plain::Null,
        _ => false,
    }
}

fn type_err(what: &str) -> crate::error::Error {
    unsupported(format!(
        "YAML decode error (go-yaml message not reproduced): {what}"
    ))
}

/// The struct fields of a mapping node: string keys only, no duplicates.
fn fields(n: &Node) -> Result<BTreeMap<&str, &Node>> {
    let entries = match n {
        Node::Map(e) => e,
        _ => return Err(type_err("a non-mapping value where a struct is expected")),
    };
    let mut m = BTreeMap::new();
    for (k, v) in entries {
        if k.plain && resolve_plain(&k.text) != Plain::Str {
            // go-yaml's keyToNodeMap returns (nil, nil) and the struct is left untouched.
            return Err(unsupported(
                "non-string key in a YAML mapping decoded as a struct",
            ));
        }
        if m.insert(k.text.as_str(), v).is_some() {
            return Err(type_err("duplicate mapping key"));
        }
    }
    Ok(m)
}

/// go-yaml `convertValue` of a scalar into a Go `string`.
fn scalar_string(s: &Scalar) -> Result<Option<String>> {
    if !s.plain {
        return Ok(Some(s.text.clone()));
    }
    Ok(match resolve_plain(&s.text) {
        Plain::Null => None,
        Plain::Bool(b) => Some(b.to_string()),
        Plain::Int(i) => Some(i.to_string()),
        Plain::Uint(u) => Some(u.to_string()),
        Plain::Float(f) => Some(go_format_float_v(f)),
        Plain::Special => return Err(unsupported("YAML .inf/.nan decoded as a string")),
        Plain::Str => Some(s.text.clone()),
    })
}

/// A Go `string` field: null keeps the prior value.
fn string(n: &Node, dst: &mut String) -> Result<()> {
    match n {
        Node::Empty => Ok(()),
        Node::Scalar(s) => {
            if let Some(v) = scalar_string(s)? {
                *dst = v;
            }
            Ok(())
        }
        _ => Err(type_err("a collection where a string is expected")),
    }
}

/// A string element (slice item or map value): null is "".
fn string_elem(n: &Node) -> Result<String> {
    let mut s = String::new();
    string(n, &mut s)?;
    Ok(s)
}

fn boolean(n: &Node, dst: &mut bool) -> Result<()> {
    if is_null(n) {
        return Ok(());
    }
    match n {
        Node::Scalar(s) if s.plain => match resolve_plain(&s.text) {
            Plain::Bool(b) => {
                *dst = b;
                Ok(())
            }
            _ => Err(type_err("a non-bool where a bool is expected")),
        },
        _ => Err(type_err("a non-bool where a bool is expected")),
    }
}

const SAFE_INT_FLOAT: f64 = 9_007_199_254_740_992.0; // 2^53

/// Strict decimal float syntax (optional sign) that Go's `strconv.ParseFloat` accepts.
fn parse_float_strict(s: &str) -> Option<f64> {
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    let b = body.as_bytes();
    let mut i = 0;
    let mut digits = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
        digits += 1;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            digits += 1;
        }
    }
    if digits == 0 {
        return None;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let st = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == st {
            return None;
        }
    }
    if i != b.len() {
        return None;
    }
    s.parse().ok()
}

/// A Go `int` field.
fn int(n: &Node, dst: &mut i64) -> Result<()> {
    if is_null(n) {
        return Ok(());
    }
    let s = match n {
        Node::Scalar(s) => s,
        _ => return Err(type_err("a collection where an int is expected")),
    };
    let from_float = |f: f64| -> Result<i64> {
        if f.is_finite() && f.abs() < SAFE_INT_FLOAT {
            Ok(f.trunc() as i64)
        } else {
            Err(unsupported(
                "YAML float out of the exactly reproduced int range",
            ))
        }
    };
    let v = if s.plain {
        match resolve_plain(&s.text) {
            Plain::Int(i) => i,
            Plain::Uint(u) => i64::try_from(u).map_err(|_| type_err("int overflow"))?,
            Plain::Float(f) => from_float(f)?,
            Plain::Str => string_to_int(&s.text)?,
            _ => return Err(type_err("a non-number where an int is expected")),
        }
    } else {
        string_to_int(&s.text)?
    };
    *dst = v;
    Ok(())
}

/// go-yaml's "scientific notation" path: `strconv.ParseFloat` then `0 <= f`.
fn string_to_int(s: &str) -> Result<i64> {
    match parse_float_strict(s) {
        Some(f) if (0.0..SAFE_INT_FLOAT).contains(&f) => Ok(f.trunc() as i64),
        _ => Err(unsupported(format!(
            "string {s:?} decoded as an int (go-yaml error or exotic ParseFloat form)"
        ))),
    }
}

fn opt_int(n: &Node, dst: &mut Option<i64>) -> Result<()> {
    if is_null(n) {
        *dst = None;
        return Ok(());
    }
    let mut v = dst.unwrap_or(0);
    int(n, &mut v)?;
    *dst = Some(v);
    Ok(())
}

fn string_vec(n: &Node, dst: &mut Vec<String>) -> Result<()> {
    if is_null(n) {
        return Ok(());
    }
    match n {
        Node::Seq(items) => {
            let mut v = Vec::with_capacity(items.len());
            for it in items {
                v.push(string_elem(it)?);
            }
            *dst = v;
            Ok(())
        }
        _ => Err(type_err("a non-sequence where a sequence is expected")),
    }
}

/// A key of a Go `map[string]...`: converted like a string value (null is "").
fn map_key(k: &Scalar) -> Result<String> {
    Ok(scalar_string(k)?.unwrap_or_default())
}

fn map_entries(n: &Node) -> Result<Vec<(String, &Node)>> {
    let entries = match n {
        Node::Map(e) => e,
        _ => return Err(type_err("a non-mapping where a map is expected")),
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (k, v) in entries {
        let key = map_key(k)?;
        if !seen.insert(key.clone()) {
            return Err(type_err("duplicate map key"));
        }
        out.push((key, v));
    }
    Ok(out)
}

fn string_map(n: &Node, dst: &mut BTreeMap<String, String>) -> Result<()> {
    if is_null(n) {
        return Ok(());
    }
    let mut m = BTreeMap::new();
    for (k, v) in map_entries(n)? {
        m.insert(k, string_elem(v)?);
    }
    *dst = m;
    Ok(())
}

fn string_list_map(n: &Node, dst: &mut BTreeMap<String, Vec<String>>) -> Result<()> {
    if is_null(n) {
        return Ok(());
    }
    let mut m = BTreeMap::new();
    for (k, v) in map_entries(n)? {
        let mut l = Vec::new();
        string_vec(v, &mut l)?;
        m.insert(k, l);
    }
    *dst = m;
    Ok(())
}

/// A slice of structs: replaced; each element decoded from its zero value.
fn struct_vec<T: Default>(
    n: &Node,
    dst: &mut Vec<T>,
    f: impl Fn(&Node, &mut T) -> Result<()>,
) -> Result<()> {
    if is_null(n) {
        return Ok(());
    }
    match n {
        Node::Seq(items) => {
            let mut v = Vec::with_capacity(items.len());
            for it in items {
                let mut t = T::default();
                if !is_null(it) {
                    f(it, &mut t)?;
                }
                v.push(t);
            }
            *dst = v;
            Ok(())
        }
        _ => Err(type_err("a non-sequence where a sequence is expected")),
    }
}

/// A struct field: null keeps the prior value; a mapping is decoded over it.
fn strukt<T>(n: &Node, dst: &mut T, f: impl Fn(&Node, &mut T) -> Result<()>) -> Result<()> {
    if is_null(n) {
        return Ok(());
    }
    f(n, dst)
}

/// A pointer-to-struct field: null sets nil; a mapping is decoded over the prior value.
fn opt_struct<T: Default + Clone>(
    n: &Node,
    dst: &mut Option<T>,
    f: impl Fn(&Node, &mut T) -> Result<()>,
) -> Result<()> {
    if is_null(n) {
        *dst = None;
        return Ok(());
    }
    let mut v = dst.clone().unwrap_or_default();
    f(n, &mut v)?;
    *dst = Some(v);
    Ok(())
}

macro_rules! decode_fields {
    ($node:expr, { $($key:literal => $body:expr),* $(,)? }) => {{
        let fs = fields($node)?;
        $(
            if let Some(v) = fs.get($key) {
                let v: &Node = v;
                $body(v)?;
            }
        )*
        Ok(())
    }};
}

fn config(n: &Node, c: &mut Config) -> Result<()> {
    decode_fields!(n, {
        "name" => |v| string(v, &mut c.name),
        "desc" => |v| string(v, &mut c.desc),
        "labels" => |v| string_vec(v, &mut c.labels),
        "dsn" => |v| dsn(v, &mut c.dsn),
        "docPath" => |v| string(v, &mut c.doc_path),
        "format" => |v| format(v, &mut c.format),
        "er" => |v| strukt(v, &mut c.er, er),
        "include" => |v| string_vec(v, &mut c.include),
        "exclude" => |v| string_vec(v, &mut c.exclude),
        "distance" => |v| int(v, &mut c.distance),
        "lint" => |v| strukt(v, &mut c.lint, lint),
        "lintExclude" => |v| string_vec(v, &mut c.lint_exclude),
        "viewpoints" => |v| struct_vec(v, &mut c.viewpoints, viewpoint),
        "relations" => |v| struct_vec(v, &mut c.relations, relation),
        "comments" => |v| struct_vec(v, &mut c.comments, comment),
        "dict" => |v| dict(v, &mut c.dict),
        "templates" => |v| strukt(v, &mut c.templates, templates),
        "detectVirtualRelations" => |v| strukt(v, &mut c.detect_virtual_relations, detect),
        "baseUrl" => |v| string(v, &mut c.base_url),
        "requiredVersion" => |v| string(v, &mut c.required_version),
        "disableOutputSchema" => |v| boolean(v, &mut c.disable_output_schema),
    })
}

/// `DSN.UnmarshalYAML`: a string sets the URL; a mapping replaces the whole DSN.
fn dsn(n: &Node, d: &mut Dsn) -> Result<()> {
    if is_null(n) {
        return Ok(());
    }
    match n {
        Node::Scalar(s) => {
            if s.plain && resolve_plain(&s.text) != Plain::Str {
                return Err(type_err("a non-string scalar as dsn"));
            }
            d.url = s.text.clone();
            Ok(())
        }
        Node::Map(_) => {
            let mut p = Dsn::default();
            decode_fields!(n, {
                "url" => |v| string(v, &mut p.url),
                "headers" => |v| string_map(v, &mut p.headers),
                "tls" => |v| opt_struct(v, &mut p.tls, tls),
            })?;
            *d = p;
            Ok(())
        }
        _ => Err(type_err("a sequence as dsn")),
    }
}

fn tls(n: &Node, t: &mut Tls) -> Result<()> {
    decode_fields!(n, {
        "ca" => |v| string(v, &mut t.ca),
        "cert" => |v| string(v, &mut t.cert),
        "key" => |v| string(v, &mut t.key),
        "verify" => |v| string(v, &mut t.verify),
    })
}

/// `Format.UnmarshalYAML`: the four bools are always overwritten; `hideColumnsWithoutValues`
/// is `true` (all hideable columns), a list (its string items only), or left alone.
fn format(n: &Node, f: &mut Format) -> Result<()> {
    if is_null(n) {
        return Ok(());
    }
    let (mut adjust, mut sort, mut number, mut first) = (false, false, false, false);
    let fs = fields(n)?;
    if let Some(v) = fs.get("adjust") {
        boolean(v, &mut adjust)?;
    }
    if let Some(v) = fs.get("sort") {
        boolean(v, &mut sort)?;
    }
    if let Some(v) = fs.get("number") {
        boolean(v, &mut number)?;
    }
    if let Some(v) = fs.get("showOnlyFirstParagraph") {
        boolean(v, &mut first)?;
    }
    let hide: Option<&Node> = fs.get("hideColumnsWithoutValues").copied();
    f.adjust = adjust;
    f.sort = sort;
    f.number = number;
    f.show_only_first_paragraph = first;
    match hide {
        Some(Node::Scalar(s)) if s.plain && resolve_plain(&s.text) == Plain::Bool(true) => {
            f.hide_columns_without_values = schema_rs::HIDEABLE_COLUMNS
                .iter()
                .map(|s| s.to_string())
                .collect();
        }
        Some(Node::Seq(items)) => {
            let mut values = Vec::new();
            for it in items {
                if let Node::Scalar(s) = it
                    && (!s.plain || resolve_plain(&s.text) == Plain::Str)
                {
                    values.push(s.text.clone());
                }
            }
            f.hide_columns_without_values = values;
        }
        _ => {}
    }
    Ok(())
}

fn er(n: &Node, e: &mut Er) -> Result<()> {
    decode_fields!(n, {
        "skip" => |v| boolean(v, &mut e.skip),
        "format" => |v| string(v, &mut e.format),
        "comment" => |v| boolean(v, &mut e.comment),
        "hideDef" => |v| boolean(v, &mut e.hide_def),
        "showColumnTypes" => |v| opt_struct(v, &mut e.show_column_types, show_column_types),
        "distance" => |v| opt_int(v, &mut e.distance),
        "font" => |v| string(v, &mut e.font),
    })
}

fn show_column_types(n: &Node, s: &mut ShowColumnTypes) -> Result<()> {
    decode_fields!(n, {
        "related" => |v| boolean(v, &mut s.related),
        "primary" => |v| boolean(v, &mut s.primary),
    })
}

fn viewpoint(n: &Node, v: &mut Viewpoint) -> Result<()> {
    decode_fields!(n, {
        "id" => |x| string(x, &mut v.id),
        "name" => |x| string(x, &mut v.name),
        "desc" => |x| string(x, &mut v.desc),
        "labels" => |x| string_vec(x, &mut v.labels),
        "tables" => |x| string_vec(x, &mut v.tables),
        "groups" => |x| struct_vec(x, &mut v.groups, viewpoint_group),
        "distance" => |x| int(x, &mut v.distance),
    })
}

fn viewpoint_group(n: &Node, g: &mut ViewpointGroup) -> Result<()> {
    decode_fields!(n, {
        "name" => |x| string(x, &mut g.name),
        "desc" => |x| string(x, &mut g.desc),
        "labels" => |x| string_vec(x, &mut g.labels),
        "tables" => |x| string_vec(x, &mut g.tables),
        "color" => |x| string(x, &mut g.color),
    })
}

fn relation(n: &Node, r: &mut AdditionalRelation) -> Result<()> {
    decode_fields!(n, {
        "table" => |x| string(x, &mut r.table),
        "columns" => |x| string_vec(x, &mut r.columns),
        "cardinality" => |x| string(x, &mut r.cardinality),
        "parentTable" => |x| string(x, &mut r.parent_table),
        "parentColumns" => |x| string_vec(x, &mut r.parent_columns),
        "parentCardinality" => |x| string(x, &mut r.parent_cardinality),
        "def" => |x| string(x, &mut r.def),
        "override" => |x| boolean(x, &mut r.r#override),
    })
}

fn comment(n: &Node, c: &mut AdditionalComment) -> Result<()> {
    decode_fields!(n, {
        "table" => |x| string(x, &mut c.table),
        "tableComment" => |x| string(x, &mut c.table_comment),
        "columnComments" => |x| string_map(x, &mut c.column_comments),
        "columnLabels" => |x| string_list_map(x, &mut c.column_labels),
        "indexComments" => |x| string_map(x, &mut c.index_comments),
        "constraintComments" => |x| string_map(x, &mut c.constraint_comments),
        "triggerComments" => |x| string_map(x, &mut c.trigger_comments),
        "labels" => |x| string_vec(x, &mut c.labels),
    })
}

/// `Dict.UnmarshalYAML`: a `map[string]string` stored into the existing dict.
fn dict(n: &Node, d: &mut schema_rs::Dict) -> Result<()> {
    if is_null(n) {
        return Ok(());
    }
    let mut m = BTreeMap::new();
    string_map(n, &mut m)?;
    d.merge(m);
    Ok(())
}

fn templates(n: &Node, t: &mut Templates) -> Result<()> {
    decode_fields!(n, {
        "md" => |x| strukt(x, &mut t.md, |n, m: &mut MdTemplates| decode_fields!(n, {
            "index" => |y| string(y, &mut m.index),
            "table" => |y| string(y, &mut m.table),
            "viewpoint" => |y| string(y, &mut m.viewpoint),
            "enum" => |y| string(y, &mut m.r#enum),
        })),
        "dot" => |x| strukt(x, &mut t.dot, |n, m: &mut DotTemplates| decode_fields!(n, {
            "schema" => |y| string(y, &mut m.schema),
            "table" => |y| string(y, &mut m.table),
        })),
        "puml" => |x| strukt(x, &mut t.puml, |n, m: &mut PumlTemplates| decode_fields!(n, {
            "schema" => |y| string(y, &mut m.schema),
            "table" => |y| string(y, &mut m.table),
        })),
        "mermaid" => |x| strukt(x, &mut t.mermaid, |n, m: &mut MermaidTemplates| decode_fields!(n, {
            "schema" => |y| string(y, &mut m.schema),
            "table" => |y| string(y, &mut m.table),
        })),
    })
}

fn detect(n: &Node, d: &mut DetectVirtualRelations) -> Result<()> {
    decode_fields!(n, {
        "enabled" => |x| boolean(x, &mut d.enabled),
        "strategy" => |x| string(x, &mut d.strategy),
    })
}

fn excl(n: &Node, e: &mut Vec<String>) -> Result<()> {
    string_vec(n, e)
}

fn lint(n: &Node, l: &mut Lint) -> Result<()> {
    decode_fields!(n, {
        "requireTableComment" => |x| strukt(x, &mut l.require_table_comment, |n, r: &mut RequireTableComment| decode_fields!(n, {
            "enabled" => |y| boolean(y, &mut r.enabled),
            "allOrNothing" => |y| boolean(y, &mut r.all_or_nothing),
            "exclude" => |y| excl(y, &mut r.exclude),
        })),
        "requireColumnComment" => |x| strukt(x, &mut l.require_column_comment, |n, r: &mut RequireColumnComment| decode_fields!(n, {
            "enabled" => |y| boolean(y, &mut r.enabled),
            "allOrNothing" => |y| boolean(y, &mut r.all_or_nothing),
            "exclude" => |y| excl(y, &mut r.exclude),
            "excludeTables" => |y| excl(y, &mut r.exclude_tables),
        })),
        "requireIndexComment" => |x| strukt(x, &mut l.require_index_comment, |n, r: &mut RequireIndexComment| decode_fields!(n, {
            "enabled" => |y| boolean(y, &mut r.enabled),
            "allOrNothing" => |y| boolean(y, &mut r.all_or_nothing),
            "exclude" => |y| excl(y, &mut r.exclude),
            "excludeTables" => |y| excl(y, &mut r.exclude_tables),
        })),
        "requireConstraintComment" => |x| strukt(x, &mut l.require_constraint_comment, |n, r: &mut RequireConstraintComment| decode_fields!(n, {
            "enabled" => |y| boolean(y, &mut r.enabled),
            "allOrNothing" => |y| boolean(y, &mut r.all_or_nothing),
            "exclude" => |y| excl(y, &mut r.exclude),
            "excludeTables" => |y| excl(y, &mut r.exclude_tables),
        })),
        "requireTriggerComment" => |x| strukt(x, &mut l.require_trigger_comment, |n, r: &mut RequireTriggerComment| decode_fields!(n, {
            "enabled" => |y| boolean(y, &mut r.enabled),
            "allOrNothing" => |y| boolean(y, &mut r.all_or_nothing),
            "exclude" => |y| excl(y, &mut r.exclude),
            "excludeTables" => |y| excl(y, &mut r.exclude_tables),
        })),
        "requireTableLabels" => |x| strukt(x, &mut l.require_table_labels, |n, r: &mut RequireTableLabels| decode_fields!(n, {
            "enabled" => |y| boolean(y, &mut r.enabled),
            "allOrNothing" => |y| boolean(y, &mut r.all_or_nothing),
            "exclude" => |y| excl(y, &mut r.exclude),
        })),
        "unrelatedTable" => |x| strukt(x, &mut l.unrelated_table, |n, r: &mut UnrelatedTable| decode_fields!(n, {
            "enabled" => |y| boolean(y, &mut r.enabled),
            "allOrNothing" => |y| boolean(y, &mut r.all_or_nothing),
            "exclude" => |y| excl(y, &mut r.exclude),
        })),
        "columnCount" => |x| strukt(x, &mut l.column_count, |n, r: &mut ColumnCount| decode_fields!(n, {
            "enabled" => |y| boolean(y, &mut r.enabled),
            "max" => |y| int(y, &mut r.max),
            "exclude" => |y| excl(y, &mut r.exclude),
        })),
        "requireColumns" => |x| strukt(x, &mut l.require_columns, |n, r: &mut RequireColumns| decode_fields!(n, {
            "enabled" => |y| boolean(y, &mut r.enabled),
            "columns" => |y| struct_vec(y, &mut r.columns, |n, c: &mut RequireColumnsColumn| decode_fields!(n, {
                "name" => |z| string(z, &mut c.name),
                "exclude" => |z| excl(z, &mut c.exclude),
            })),
        })),
        "duplicateRelations" => |x| strukt(x, &mut l.duplicate_relations, |n, r: &mut DuplicateRelations| decode_fields!(n, {
            "enabled" => |y| boolean(y, &mut r.enabled),
        })),
        "requireForeignKeyIndex" => |x| strukt(x, &mut l.require_foreign_key_index, |n, r: &mut RequireForeignKeyIndex| decode_fields!(n, {
            "enabled" => |y| boolean(y, &mut r.enabled),
            "exclude" => |y| excl(y, &mut r.exclude),
        })),
        "labelStyleBigQuery" => |x| strukt(x, &mut l.label_style_big_query, |n, r: &mut LabelStyleBigQuery| decode_fields!(n, {
            "enabled" => |y| boolean(y, &mut r.enabled),
            "exclude" => |y| excl(y, &mut r.exclude),
        })),
        "requireViewpoints" => |x| strukt(x, &mut l.require_viewpoints, |n, r: &mut RequireViewpoints| decode_fields!(n, {
            "enabled" => |y| boolean(y, &mut r.enabled),
            "exclude" => |y| excl(y, &mut r.exclude),
        })),
    })
}

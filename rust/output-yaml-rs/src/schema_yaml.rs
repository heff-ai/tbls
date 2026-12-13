//! Port of `output/yaml` (`tbls out -t yaml`) and the `MarshalYAML` methods of
//! `schema/yaml.go`: the schema is turned into the Go value goccy/go-yaml reflects over.

use crate::error::Result;
use crate::goyaml::{GoValue, marshal, token::Arena};
use schema_rs::{ColumnId, Labels, Relation, Schema, TableId};

fn s(v: &str) -> GoValue {
    GoValue::Str(v.to_string())
}

fn strs(v: &[String]) -> GoValue {
    GoValue::Seq(v.iter().map(|x| s(x)).collect())
}

/// `omitempty` on a string.
fn opt_str(f: &mut Vec<(String, GoValue)>, name: &str, v: &str) {
    if !v.is_empty() {
        f.push((name.into(), s(v)));
    }
}

/// `omitempty` on a slice of strings.
fn opt_strs(f: &mut Vec<(String, GoValue)>, name: &str, v: &[String]) {
    if !v.is_empty() {
        f.push((name.into(), strs(v)));
    }
}

type Nils<'a> = Option<&'a std::collections::BTreeSet<usize>>;

/// Whether element `i` of a `[]*T` is a nil pointer (`schema_rs::NilElements`): encoded as
/// `null`.
fn is_nil(nils: Nils<'_>, i: usize) -> bool {
    nils.is_some_and(|n| n.contains(&i))
}

/// `schema.Labels` (`[]*Label`, `Label{name, virtual,omitempty}`).
fn labels(l: &Labels, nils: Nils<'_>) -> GoValue {
    GoValue::Seq(
        l.iter()
            .enumerate()
            .map(|(i, x)| {
                if is_nil(nils, i) {
                    return GoValue::Nil;
                }
                let mut f = vec![("name".to_string(), s(&x.name))];
                if x.is_virtual {
                    f.push(("virtual".into(), GoValue::Bool(true)));
                }
                GoValue::Struct(f)
            })
            .collect(),
    )
}

fn opt_labels(f: &mut Vec<(String, GoValue)>, l: &Labels, nils: Nils<'_>) {
    if !l.is_empty() {
        f.push(("labels".into(), labels(l, nils)));
    }
}

/// `Column.MarshalYAML` (both variants: `Default` is the only difference).
fn column_value(sc: &Schema, cid: ColumnId) -> GoValue {
    let c = sc.column(cid);
    let mut f = vec![
        ("name".to_string(), s(&c.name)),
        ("type".to_string(), s(&c.r#type)),
        ("nullable".to_string(), GoValue::Bool(c.nullable)),
    ];
    if let Some(d) = &c.default {
        f.push(("default".into(), s(d)));
    }
    opt_str(&mut f, "extraDef", &c.extra_def);
    opt_labels(&mut f, &c.labels, sc.nil_elements().column_labels.get(&cid));
    opt_str(&mut f, "comment", &c.comment);
    GoValue::Marshal(Box::new(GoValue::Struct(f)))
}

fn opt_ptr_str(v: &Option<String>) -> GoValue {
    match v {
        Some(x) => s(x),
        None => GoValue::Nil,
    }
}

/// `Table.MarshalYAML`.
fn table_value(sc: &Schema, tid: TableId) -> GoValue {
    let t = sc.table(tid);
    let nils = sc.nil_elements();
    let mut f = vec![
        ("name".to_string(), s(&t.name)),
        ("type".to_string(), s(&t.r#type)),
    ];
    opt_str(&mut f, "comment", &t.comment);
    f.push((
        "columns".into(),
        GoValue::Seq(t.columns.iter().map(|&c| column_value(sc, c)).collect()),
    ));
    if !t.indexes.is_empty() {
        let v = t
            .indexes
            .iter()
            .map(|i| {
                let mut f = vec![
                    ("name".to_string(), s(&i.name)),
                    ("def".to_string(), s(&i.def)),
                    ("table".to_string(), opt_ptr_str(&i.table)),
                    (
                        "columns".to_string(),
                        strs(i.columns.as_deref().unwrap_or(&[])),
                    ),
                ];
                opt_str(&mut f, "comment", &i.comment);
                GoValue::Struct(f)
            })
            .collect();
        f.push(("indexes".into(), GoValue::Seq(v)));
    }
    if !t.constraints.is_empty() {
        let v = t
            .constraints
            .iter()
            .map(|c| {
                let mut f = vec![
                    ("name".to_string(), s(&c.name)),
                    ("type".to_string(), s(&c.r#type)),
                    ("def".to_string(), s(&c.def)),
                    ("table".to_string(), opt_ptr_str(&c.table)),
                ];
                if let Some(rt) = &c.referenced_table {
                    f.push(("referencedTable".into(), s(rt)));
                }
                opt_strs(&mut f, "columns", &c.columns);
                opt_strs(&mut f, "referencedColumns", &c.referenced_columns);
                opt_str(&mut f, "comment", &c.comment);
                GoValue::Struct(f)
            })
            .collect();
        f.push(("constraints".into(), GoValue::Seq(v)));
    }
    if !t.triggers.is_empty() {
        let v = t
            .triggers
            .iter()
            .enumerate()
            .map(|(i, tr)| {
                if is_nil(nils.table_triggers.get(&tid), i) {
                    return GoValue::Nil;
                }
                let mut f = vec![
                    ("name".to_string(), s(&tr.name)),
                    ("def".to_string(), s(&tr.def)),
                ];
                opt_str(&mut f, "comment", &tr.comment);
                GoValue::Struct(f)
            })
            .collect();
        f.push(("triggers".into(), GoValue::Seq(v)));
    }
    opt_str(&mut f, "def", &t.def);
    opt_labels(&mut f, &t.labels, nils.table_labels.get(&tid));
    if !t.referenced_tables.is_empty() {
        let names: Vec<String> = t
            .referenced_tables
            .iter()
            .map(|&rt| sc.table(rt).name.clone())
            .collect();
        f.push(("referencedTables".into(), strs(&names)));
    }
    GoValue::Marshal(Box::new(GoValue::Struct(f)))
}

/// `Relation.MarshalYAML`.
fn relation_value(sc: &Schema, r: &Relation) -> GoValue {
    let cols: Vec<String> = r
        .columns
        .iter()
        .map(|&c| sc.column(c).name.clone())
        .collect();
    let pcols: Vec<String> = r
        .parent_columns
        .iter()
        .map(|&c| sc.column(c).name.clone())
        .collect();
    let mut f = vec![
        ("table".to_string(), s(&sc.table(r.table).name)),
        ("columns".to_string(), strs(&cols)),
    ];
    opt_str(&mut f, "cardinality", r.cardinality.as_str());
    f.push(("parentTable".into(), s(&sc.table(r.parent_table).name)));
    f.push(("parentColumns".into(), strs(&pcols)));
    opt_str(&mut f, "parentCardinality", r.parent_cardinality.as_str());
    f.push(("def".into(), s(&r.def)));
    f.push(("virtual".into(), GoValue::Bool(r.is_virtual)));
    GoValue::Marshal(Box::new(GoValue::Struct(f)))
}

/// The Go value of a `*schema.Schema` as goccy/go-yaml encodes it.
pub fn schema_value(sc: &Schema) -> GoValue {
    let mut f = Vec::new();
    opt_str(&mut f, "name", &sc.name);
    opt_str(&mut f, "desc", &sc.desc);
    f.push((
        "tables".into(),
        GoValue::Seq(sc.tables.iter().map(|&t| table_value(sc, t)).collect()),
    ));
    if !sc.relations.is_empty() {
        f.push((
            "relations".into(),
            GoValue::Seq(
                sc.relations
                    .iter()
                    .map(|&r| relation_value(sc, sc.relation(r)))
                    .collect(),
            ),
        ));
    }
    if !sc.functions.is_empty() {
        let v = sc
            .functions
            .iter()
            .map(|x| {
                GoValue::Struct(vec![
                    ("name".into(), s(&x.name)),
                    ("returnType".into(), s(&x.return_type)),
                    ("arguments".into(), s(&x.arguments)),
                    ("type".into(), s(&x.r#type)),
                ])
            })
            .collect();
        f.push(("functions".into(), GoValue::Seq(v)));
    }
    if !sc.enums.is_empty() {
        let v = sc
            .enums
            .iter()
            .enumerate()
            .map(|(i, e)| {
                if is_nil(Some(&sc.nil_elements().enums), i) {
                    return GoValue::Nil;
                }
                GoValue::Struct(vec![
                    ("name".into(), s(&e.name)),
                    ("values".into(), strs(e.values.as_deref().unwrap_or(&[]))),
                ])
            })
            .collect();
        f.push(("enums".into(), GoValue::Seq(v)));
    }
    if let Some(d) = &sc.driver {
        let mut df = vec![("name".to_string(), s(&d.name))];
        opt_str(&mut df, "databaseVersion", &d.database_version);
        if let Some(m) = &d.meta {
            let mut mf = Vec::new();
            opt_str(&mut mf, "currentSchema", &m.current_schema);
            opt_strs(&mut mf, "searchPaths", &m.search_paths);
            if m.dict.is_some() {
                // *dict.Dict: a struct with only an unexported field, encoded as `{}`.
                mf.push(("dict".into(), GoValue::Struct(Vec::new())));
            }
            df.push(("meta".into(), GoValue::Struct(mf)));
        }
        f.push(("driver".into(), GoValue::Struct(df)));
    }
    opt_labels(&mut f, &sc.labels, Some(&sc.nil_elements().schema_labels));
    if !sc.viewpoints.is_empty() {
        let v = sc
            .viewpoints
            .iter()
            .enumerate()
            .map(|(vi, vp)| {
                let mut f = Vec::new();
                opt_str(&mut f, "id", &vp.id);
                f.push(("name".into(), s(&vp.name)));
                f.push(("desc".into(), s(&vp.desc)));
                opt_strs(&mut f, "labels", &vp.labels);
                opt_strs(&mut f, "tables", &vp.tables);
                if vp.distance != 0 {
                    f.push(("distance".into(), GoValue::Int(vp.distance)));
                }
                if !vp.groups.is_empty() {
                    let g = vp
                        .groups
                        .iter()
                        .enumerate()
                        .map(|(gi, g)| {
                            if is_nil(sc.nil_elements().viewpoint_groups.get(&vi), gi) {
                                return GoValue::Nil;
                            }
                            let mut f = vec![
                                ("name".to_string(), s(&g.name)),
                                ("desc".to_string(), s(&g.desc)),
                            ];
                            opt_strs(&mut f, "labels", &g.labels);
                            opt_strs(&mut f, "tables", &g.tables);
                            opt_str(&mut f, "color", &g.color);
                            GoValue::Struct(f)
                        })
                        .collect();
                    f.push(("groups".into(), GoValue::Seq(g)));
                }
                GoValue::Struct(f)
            })
            .collect();
        f.push(("viewpoints".into(), GoValue::Seq(v)));
    }
    GoValue::Struct(f)
}

/// ADR-018: a schema holding text that is not UTF-8 (escapes, `schema_rs::gostr`). Inside a
/// `MarshalYAML` result (tables, columns, relations: every string the database supplies)
/// goccy/go-yaml parses the bytes again: a plain scalar's invalid bytes become U+FFFD each
/// (the scanner's `[]rune`), and a quoted one (`strconv.Quote`: `\xff`) decodes each to the
/// rune of the same number (U+00FF). The strings are mapped to those values before encoding,
/// so the encoder sees valid UTF-8, as Go's printer does after the re-parse. Outside, Go
/// writes the bytes as they are (the caller writes the escapes as bytes): a plain scalar keeps
/// its escapes, and a quoted one is `strconv.Quote` of Go's bytes (`\xNN` per invalid byte),
/// which the encoder cannot write: such a scalar is encoded as a unique placeholder the
/// encoder quotes, and `fix` receives the placeholder's quoted text and Go's, for the caller
/// to replace ([`apply_quote_fixes`]). Map keys are treated like values, and a map whose keys
/// hold escapes is ordered by Go's bytes (goccy sorts `map[string]V` keys as Go strings).
pub(crate) fn go_bytes_value(
    v: GoValue,
    in_marshal: bool,
    fix: &mut Vec<(String, String)>,
) -> Result<GoValue> {
    use schema_rs::gostr::{go_bytes, has_escapes};
    Ok(match v {
        GoValue::Str(x) => GoValue::Str(go_bytes_str(x, in_marshal, fix)),
        GoValue::Seq(xs) => GoValue::Seq(
            xs.into_iter()
                .map(|x| go_bytes_value(x, in_marshal, fix))
                .collect::<Result<_>>()?,
        ),
        GoValue::Map(xs) if xs.iter().any(|(k, _)| has_escapes(k)) => {
            // Ordered here by Go's bytes, and kept in that order (a struct encodes like a map
            // but unsorted): the encoder would sort the mapped keys otherwise.
            let mut xs = xs;
            xs.sort_by(|a, b| go_bytes(&a.0).cmp(&go_bytes(&b.0)));
            GoValue::Struct(
                xs.into_iter()
                    .map(|(k, x)| {
                        Ok((
                            go_bytes_str(k, in_marshal, fix),
                            go_bytes_value(x, in_marshal, fix)?,
                        ))
                    })
                    .collect::<Result<_>>()?,
            )
        }
        GoValue::Map(xs) => GoValue::Map(
            xs.into_iter()
                .map(|(k, x)| Ok((k, go_bytes_value(x, in_marshal, fix)?)))
                .collect::<Result<_>>()?,
        ),
        GoValue::Struct(xs) => GoValue::Struct(
            xs.into_iter()
                .map(|(k, x)| Ok((k, go_bytes_value(x, in_marshal, fix)?)))
                .collect::<Result<_>>()?,
        ),
        GoValue::Marshal(x) => GoValue::Marshal(Box::new(go_bytes_value(*x, true, fix)?)),
        other => other,
    })
}

/// One string of [`go_bytes_value`].
fn go_bytes_str(x: String, in_marshal: bool, fix: &mut Vec<(String, String)>) -> String {
    use schema_rs::gostr::{go_bytes, go_lossy, has_escapes};
    if !has_escapes(&x) {
        return x;
    }
    let lossy = go_lossy(&x).into_owned();
    // goccy decides on Go's string, whose invalid bytes `range` reads as U+FFFD each.
    let quoted = crate::goyaml::token::is_need_quoted(&lossy).unwrap_or(true);
    if !in_marshal {
        if quoted {
            // A placeholder the encoder quotes (a leading `@` is a reserved indicator),
            // replaced afterwards by Go's `strconv.Quote` of the bytes.
            let placeholder = format!("@tbls-go-bytes-quote-{}@", fix.len());
            let ours = crate::goyaml::gostr::go_quote(&placeholder);
            fix.push((ours, strconv_quote_bytes(&go_bytes(&x))));
            return placeholder;
        }
        return x;
    }
    if quoted {
        // strconv.Quote writes each invalid byte as \xNN; the re-parse decodes it to the
        // rune NN.
        let b = go_bytes(&x);
        let mut out = String::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            let rest = b.get(i..).unwrap_or_default();
            let valid = match std::str::from_utf8(rest) {
                Ok(v) => v,
                Err(e) => std::str::from_utf8(rest.get(..e.valid_up_to()).unwrap_or_default())
                    .unwrap_or_default(),
            };
            out.push_str(valid);
            i += valid.len();
            if let Some(&c) = b.get(i) {
                out.push(char::from(c));
                i += 1;
            }
        }
        out
    } else {
        lossy
    }
}

/// Go `strconv.Quote` of a byte string: each byte `utf8.DecodeRune` rejects is `\xNN`
/// (lowercase hex), every rune as `strconv.Quote` writes it.
pub(crate) fn strconv_quote_bytes(b: &[u8]) -> String {
    let mut out = String::from("\"");
    let mut i = 0;
    while i < b.len() {
        let rest = b.get(i..).unwrap_or_default();
        let (valid, bad) = match std::str::from_utf8(rest) {
            Ok(v) => (v, 0),
            Err(e) => (
                std::str::from_utf8(rest.get(..e.valid_up_to()).unwrap_or_default())
                    .unwrap_or_default(),
                e.error_len().unwrap_or(rest.len() - e.valid_up_to()),
            ),
        };
        if !valid.is_empty() {
            let q = crate::goyaml::gostr::go_quote(valid);
            out.push_str(q.get(1..q.len() - 1).unwrap_or_default());
        }
        i += valid.len();
        // A maximal invalid subsequence: every byte of it is rejected on its own by Go.
        for &c in b.get(i..i + bad).unwrap_or_default() {
            out.push_str(&format!("\\x{c:02x}"));
        }
        i += bad;
    }
    out.push('"');
    out
}

/// Replaces each placeholder the encoder quoted for text that is not UTF-8 by Go's
/// `strconv.Quote` of its bytes (see [`go_bytes_value`]).
pub(crate) fn apply_quote_fixes(mut out: String, fix: &[(String, String)]) -> Result<String> {
    for (ours, go) in fix {
        out = out.replace(ours.as_str(), go);
    }
    Ok(out)
}

/// The value to encode for `v` of `sc` (see [`go_bytes_value`]).
fn encodable(sc: &Schema, v: GoValue, fix: &mut Vec<(String, String)>) -> Result<GoValue> {
    if !sc.holds_go_bytes() {
        return Ok(v);
    }
    let _go_bytes = schema_rs::gostr::Scope::new(true);
    go_bytes_value(v, false, fix)
}

/// `(*yaml.YAML).OutputSchema`: the bytes `tbls out -t yaml` writes.
///
/// `Err(Error::Go(msg))` is the error Go returns (tbls prints `msg` and exits 1), e.g. a
/// syntax error from re-parsing a `MarshalYAML` result with mixed line breaks.
pub fn output_schema(sc: &Schema) -> Result<Vec<u8>> {
    let mut arena = Arena::new();
    let mut fix = Vec::new();
    let v = encodable(sc, schema_value(sc), &mut fix)?;
    let out = apply_quote_fixes(marshal(&mut arena, &v)?, &fix)?.into_bytes();
    if !sc.holds_go_bytes() {
        return Ok(out);
    }
    // ADR-018: the scalars goccy writes unquoted keep Go's bytes (escapes in the text).
    let _go_bytes = schema_rs::gostr::Scope::new(true);
    Ok(schema_rs::gostr::unescape_buffer(out))
}

/// `(*yaml.YAML).OutputTable`.
pub fn output_table(sc: &Schema, t: TableId) -> Result<Vec<u8>> {
    let mut arena = Arena::new();
    let mut fix = Vec::new();
    let v = encodable(sc, table_value(sc, t), &mut fix)?;
    Ok(apply_quote_fixes(marshal(&mut arena, &v)?, &fix)?.into_bytes())
}

/// The bytes of a `MarshalYAML` method: goccy `yaml.Marshal` of its anonymous struct.
fn method_yaml(sc: &Schema, v: GoValue) -> Result<Vec<u8>> {
    let inner = match v {
        GoValue::Marshal(b) => *b,
        v => v,
    };
    let mut arena = Arena::new();
    let mut fix = Vec::new();
    let v = encodable(sc, inner, &mut fix)?;
    Ok(apply_quote_fixes(marshal(&mut arena, &v)?, &fix)?.into_bytes())
}

/// `Table.MarshalYAML()` (a template can call it).
pub fn table_marshal_yaml(sc: &Schema, t: TableId) -> Result<Vec<u8>> {
    method_yaml(sc, table_value(sc, t))
}

/// `Column.MarshalYAML()`.
pub fn column_marshal_yaml(sc: &Schema, c: ColumnId) -> Result<Vec<u8>> {
    method_yaml(sc, column_value(sc, c))
}

/// `Relation.MarshalYAML()`.
pub fn relation_marshal_yaml(sc: &Schema, r: schema_rs::RelationId) -> Result<Vec<u8>> {
    method_yaml(sc, relation_value(sc, sc.relation(r)))
}

/// `yaml.Marshal(map[string]string)` (`dict.Dict.MarchalYAML`): keys sorted.
pub fn string_map_yaml(m: &std::collections::BTreeMap<String, String>) -> Result<Vec<u8>> {
    let mut arena = Arena::new();
    let v = GoValue::Map(m.iter().map(|(k, v)| (k.clone(), s(v))).collect());
    Ok(marshal(&mut arena, &v)?.into_bytes())
}

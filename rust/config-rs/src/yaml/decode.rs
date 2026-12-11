//! `yaml.Unmarshal(expanded, c)` for [`Config`]: tbls' config structs described as go-yaml
//! types ([`goyaml::decode::Ty`]) and decoded by the goccy/go-yaml decoder port, with tbls'
//! own `UnmarshalYAML` methods (`DSN`, `Format` in `config/yaml.go`, `dict.Dict`).
//!
//! Each Rust struct maps to a Go struct through [`GoVal`]: its type (field order, Go field
//! names and `yaml` tags), and the conversion to and from the decoder's values, so a
//! config is decoded over its prior value exactly as Go decodes over `*c`.

use std::collections::BTreeMap;
use std::rc::Rc;

use crate::config::*;
use crate::lint::*;
use goyaml::decode::{Any, CustomTy, DResult, DecErr, FieldTy, StructTy, Ty, Val, unmarshal};

/// A Rust value that stands for a Go value of a fixed type.
pub(crate) trait GoVal: Sized {
    fn ty() -> Ty;
    fn to_val(&self) -> Val;
    fn from_val(v: Val) -> Self;
}

impl GoVal for String {
    fn ty() -> Ty {
        Ty::Str
    }
    fn to_val(&self) -> Val {
        Val::Str(self.clone())
    }
    fn from_val(v: Val) -> Self {
        match v {
            Val::Str(s) => s,
            _ => String::new(),
        }
    }
}

impl GoVal for bool {
    fn ty() -> Ty {
        Ty::Bool
    }
    fn to_val(&self) -> Val {
        Val::Bool(*self)
    }
    fn from_val(v: Val) -> Self {
        matches!(v, Val::Bool(true))
    }
}

impl GoVal for i64 {
    fn ty() -> Ty {
        Ty::Int
    }
    fn to_val(&self) -> Val {
        Val::Int(*self)
    }
    fn from_val(v: Val) -> Self {
        match v {
            Val::Int(i) => i,
            _ => 0,
        }
    }
}

impl<T: GoVal> GoVal for Vec<T> {
    fn ty() -> Ty {
        Ty::Slice(Rc::new(T::ty()))
    }
    fn to_val(&self) -> Val {
        // A Rust Vec cannot tell nil from empty; tbls never distinguishes them.
        if self.is_empty() {
            Val::Slice(None)
        } else {
            Val::Slice(Some(self.iter().map(GoVal::to_val).collect()))
        }
    }
    fn from_val(v: Val) -> Self {
        match v {
            Val::Slice(Some(items)) => items.into_iter().map(T::from_val).collect(),
            _ => Vec::new(),
        }
    }
}

impl<T: GoVal> GoVal for BTreeMap<String, T> {
    fn ty() -> Ty {
        Ty::MapStr(Rc::new(T::ty()))
    }
    fn to_val(&self) -> Val {
        if self.is_empty() {
            Val::Map(None)
        } else {
            Val::Map(Some(
                self.iter().map(|(k, v)| (k.clone(), v.to_val())).collect(),
            ))
        }
    }
    fn from_val(v: Val) -> Self {
        match v {
            Val::Map(Some(m)) => m.into_iter().map(|(k, v)| (k, T::from_val(v))).collect(),
            _ => BTreeMap::new(),
        }
    }
}

/// Go `*T`.
impl<T: GoVal> GoVal for Option<T> {
    fn ty() -> Ty {
        Ty::Ptr(Rc::new(T::ty()))
    }
    fn to_val(&self) -> Val {
        Val::Ptr(self.as_ref().map(|v| Box::new(v.to_val())))
    }
    fn from_val(v: Val) -> Self {
        match v {
            Val::Ptr(Some(b)) => Some(T::from_val(*b)),
            _ => None,
        }
    }
}

/// `go_struct!(RustType, "GoName", "pkg.GoName", { "GoField" "yamlKey" rust_field, ... })`.
macro_rules! go_struct {
    ($t:ty, $name:literal, $ident:literal, { $($go:literal $key:literal $f:ident),* $(,)? }) => {
        impl GoVal for $t {
            fn ty() -> Ty {
                Ty::Struct(Rc::new(StructTy {
                    name: $name,
                    ident: $ident,
                    fields: vec![$(FieldTy {
                        go_name: $go,
                        render: $key,
                        ty: field_ty(|x: &$t| &x.$f),
                    }),*],
                }))
            }
            fn to_val(&self) -> Val {
                Val::Struct(vec![$(self.$f.to_val()),*])
            }
            fn from_val(v: Val) -> Self {
                let mut out = <$t>::default();
                if let Val::Struct(fs) = v {
                    let mut it = fs.into_iter();
                    $(
                        if let Some(x) = it.next() {
                            out.$f = GoVal::from_val(x);
                        }
                    )*
                }
                out
            }
        }
    };
}

/// The [`Ty`] of a field, inferred from an accessor.
fn field_ty<S, F: GoVal>(_: impl Fn(&S) -> &F) -> Ty {
    F::ty()
}

go_struct!(Config, "Config", "config.Config", {
    "Name" "name" name,
    "Desc" "desc" desc,
    "Labels" "labels" labels,
    "DSN" "dsn" dsn,
    "DocPath" "docPath" doc_path,
    "Format" "format" format,
    "ER" "er" er,
    "Include" "include" include,
    "Exclude" "exclude" exclude,
    "Distance" "distance" distance,
    "Lint" "lint" lint,
    "LintExclude" "lintExclude" lint_exclude,
    "Viewpoints" "viewpoints" viewpoints,
    "Relations" "relations" relations,
    "Comments" "comments" comments,
    "Dict" "dict" dict,
    "Templates" "templates" templates,
    "DetectVirtualRelations" "detectVirtualRelations" detect_virtual_relations,
    "BaseURL" "baseUrl" base_url,
    "RequiredVersion" "requiredVersion" required_version,
    "DisableOutputSchema" "disableOutputSchema" disable_output_schema,
});

go_struct!(Tls, "TLS", "config.TLS", {
    "CA" "ca" ca,
    "Cert" "cert" cert,
    "Key" "key" key,
    "Verify" "verify" verify,
});

go_struct!(Er, "ER", "config.ER", {
    "Skip" "skip" skip,
    "Format" "format" format,
    "Comment" "comment" comment,
    "HideDef" "hideDef" hide_def,
    "ShowColumnTypes" "showColumnTypes" show_column_types,
    "Distance" "distance" distance,
    "Font" "font" font,
});

go_struct!(ShowColumnTypes, "ShowColumnTypes", "config.ShowColumnTypes", {
    "Related" "related" related,
    "Primary" "primary" primary,
});

go_struct!(Viewpoint, "Viewpoint", "config.Viewpoint", {
    "ID" "id" id,
    "Name" "name" name,
    "Desc" "desc" desc,
    "Labels" "labels" labels,
    "Tables" "tables" tables,
    "Groups" "groups" groups,
    "Distance" "distance" distance,
});

go_struct!(ViewpointGroup, "ViewpointGroup", "config.ViewpointGroup", {
    "Name" "name" name,
    "Desc" "desc" desc,
    "Labels" "labels" labels,
    "Tables" "tables" tables,
    "Color" "color" color,
});

go_struct!(AdditionalRelation, "AdditionalRelation", "config.AdditionalRelation", {
    "Table" "table" table,
    "Columns" "columns" columns,
    "Cardinality" "cardinality" cardinality,
    "ParentTable" "parentTable" parent_table,
    "ParentColumns" "parentColumns" parent_columns,
    "ParentCardinality" "parentCardinality" parent_cardinality,
    "Def" "def" def,
    "Override" "override" r#override,
});

go_struct!(AdditionalComment, "AdditionalComment", "config.AdditionalComment", {
    "Table" "table" table,
    "TableComment" "tableComment" table_comment,
    "ColumnComments" "columnComments" column_comments,
    "ColumnLabels" "columnLabels" column_labels,
    "IndexComments" "indexComments" index_comments,
    "ConstraintComments" "constraintComments" constraint_comments,
    "TriggerComments" "triggerComments" trigger_comments,
    "Labels" "labels" labels,
});

go_struct!(DetectVirtualRelations, "DetectVirtualRelations", "config.DetectVirtualRelations", {
    "Enabled" "enabled" enabled,
    "Strategy" "strategy" strategy,
});

go_struct!(Templates, "Templates", "config.Templates", {
    "MD" "md" md,
    "Dot" "dot" dot,
    "PUML" "puml" puml,
    "Mermaid" "mermaid" mermaid,
});

go_struct!(MdTemplates, "MD", "config.MD", {
    "Index" "index" index,
    "Table" "table" table,
    "Viewpoint" "viewpoint" viewpoint,
    "Enum" "enum" r#enum,
});

go_struct!(DotTemplates, "Dot", "config.Dot", {
    "Schema" "schema" schema,
    "Table" "table" table,
});

go_struct!(PumlTemplates, "PUML", "config.PUML", {
    "Schema" "schema" schema,
    "Table" "table" table,
});

go_struct!(MermaidTemplates, "Mermaid", "config.Mermaid", {
    "Schema" "schema" schema,
    "Table" "table" table,
});

go_struct!(Lint, "Lint", "config.Lint", {
    "RequireTableComment" "requireTableComment" require_table_comment,
    "RequireColumnComment" "requireColumnComment" require_column_comment,
    "RequireIndexComment" "requireIndexComment" require_index_comment,
    "RequireConstraintComment" "requireConstraintComment" require_constraint_comment,
    "RequireTriggerComment" "requireTriggerComment" require_trigger_comment,
    "RequireTableLabels" "requireTableLabels" require_table_labels,
    "UnrelatedTable" "unrelatedTable" unrelated_table,
    "ColumnCount" "columnCount" column_count,
    "RequireColumns" "requireColumns" require_columns,
    "DuplicateRelations" "duplicateRelations" duplicate_relations,
    "RequireForeignKeyIndex" "requireForeignKeyIndex" require_foreign_key_index,
    "LabelStyleBigQuery" "labelStyleBigQuery" label_style_big_query,
    "RequireViewpoints" "requireViewpoints" require_viewpoints,
});

go_struct!(RequireTableComment, "RequireTableComment", "config.RequireTableComment", {
    "Enabled" "enabled" enabled,
    "AllOrNothing" "allOrNothing" all_or_nothing,
    "Exclude" "exclude" exclude,
});

go_struct!(RequireColumnComment, "RequireColumnComment", "config.RequireColumnComment", {
    "Enabled" "enabled" enabled,
    "AllOrNothing" "allOrNothing" all_or_nothing,
    "Exclude" "exclude" exclude,
    "ExcludeTables" "excludeTables" exclude_tables,
});

go_struct!(RequireIndexComment, "RequireIndexComment", "config.RequireIndexComment", {
    "Enabled" "enabled" enabled,
    "AllOrNothing" "allOrNothing" all_or_nothing,
    "Exclude" "exclude" exclude,
    "ExcludeTables" "excludeTables" exclude_tables,
});

go_struct!(RequireConstraintComment, "RequireConstraintComment", "config.RequireConstraintComment", {
    "Enabled" "enabled" enabled,
    "AllOrNothing" "allOrNothing" all_or_nothing,
    "Exclude" "exclude" exclude,
    "ExcludeTables" "excludeTables" exclude_tables,
});

go_struct!(RequireTriggerComment, "RequireTriggerComment", "config.RequireTriggerComment", {
    "Enabled" "enabled" enabled,
    "AllOrNothing" "allOrNothing" all_or_nothing,
    "Exclude" "exclude" exclude,
    "ExcludeTables" "excludeTables" exclude_tables,
});

go_struct!(RequireTableLabels, "RequireTableLabels", "config.RequireTableLabels", {
    "Enabled" "enabled" enabled,
    "AllOrNothing" "allOrNothing" all_or_nothing,
    "Exclude" "exclude" exclude,
});

go_struct!(UnrelatedTable, "UnrelatedTable", "config.UnrelatedTable", {
    "Enabled" "enabled" enabled,
    "AllOrNothing" "allOrNothing" all_or_nothing,
    "Exclude" "exclude" exclude,
});

go_struct!(ColumnCount, "ColumnCount", "config.ColumnCount", {
    "Enabled" "enabled" enabled,
    "Max" "max" max,
    "Exclude" "exclude" exclude,
});

go_struct!(RequireColumns, "RequireColumns", "config.RequireColumns", {
    "Enabled" "enabled" enabled,
    "Columns" "columns" columns,
});

go_struct!(RequireColumnsColumn, "RequireColumnsColumn", "config.RequireColumnsColumn", {
    "Name" "name" name,
    "Exclude" "exclude" exclude,
});

go_struct!(DuplicateRelations, "DuplicateRelations", "config.DuplicateRelations", {
    "Enabled" "enabled" enabled,
});

go_struct!(RequireForeignKeyIndex, "RequireForeignKeyIndex", "config.RequireForeignKeyIndex", {
    "Enabled" "enabled" enabled,
    "Exclude" "exclude" exclude,
});

go_struct!(LabelStyleBigQuery, "LabelStyleBigQuery", "config.LabelStyleBigQuery", {
    "Enabled" "enabled" enabled,
    "Exclude" "exclude" exclude,
});

go_struct!(RequireViewpoints, "RequireViewpoints", "config.RequireViewpoints", {
    "Enabled" "enabled" enabled,
    "Exclude" "exclude" exclude,
});

// ---------------------------------------------------------------------------------------
// DSN (config/yaml.go): `UnmarshalYAML` decodes into interface{} first; a string sets the
// URL, anything else non-nil re-decodes the text into `type plain DSN` and replaces it.

/// `type plain DSN` (the same fields, no `UnmarshalYAML`).
#[derive(Default)]
struct DsnPlain(Dsn);

impl GoVal for DsnPlain {
    fn ty() -> Ty {
        Ty::Struct(Rc::new(StructTy {
            name: "plain",
            ident: "config.plain",
            fields: vec![
                FieldTy {
                    go_name: "URL",
                    render: "url",
                    ty: Ty::Str,
                },
                FieldTy {
                    go_name: "Headers",
                    render: "headers",
                    ty: <BTreeMap<String, String>>::ty(),
                },
                FieldTy {
                    go_name: "TLS",
                    render: "tls",
                    ty: <Option<Tls>>::ty(),
                },
            ],
        }))
    }
    fn to_val(&self) -> Val {
        Val::Struct(vec![
            self.0.url.to_val(),
            self.0.headers.to_val(),
            self.0.tls.to_val(),
        ])
    }
    fn from_val(v: Val) -> Self {
        let mut d = Dsn::default();
        if let Val::Struct(fs) = v {
            let mut it = fs.into_iter();
            d.url = it.next().map(String::from_val).unwrap_or_default();
            d.headers = it.next().map(GoVal::from_val).unwrap_or_default();
            d.tls = it.next().map(GoVal::from_val).unwrap_or_default();
        }
        DsnPlain(d)
    }
}

fn dsn_unmarshal(text: &str, dst: &mut Val) -> DResult<()> {
    let mut raw = Val::Iface(Any::Nil);
    unmarshal(text, &Ty::Iface, &mut raw)?;
    match raw {
        Val::Iface(Any::Str(s)) => {
            if let Val::Struct(fs) = dst
                && let Some(u) = fs.get_mut(0)
            {
                *u = Val::Str(s);
            }
            Ok(())
        }
        Val::Iface(Any::Nil) => Ok(()),
        _ => {
            let ty = DsnPlain::ty();
            let mut p = ty.zero();
            unmarshal(text, &ty, &mut p)?;
            *dst = p;
            Ok(())
        }
    }
}

impl GoVal for Dsn {
    fn ty() -> Ty {
        Ty::Custom(Rc::new(CustomTy {
            ident: "config.DSN",
            repr: DsnPlain::ty(),
            unmarshal: dsn_unmarshal,
        }))
    }
    fn to_val(&self) -> Val {
        DsnPlain(self.clone()).to_val()
    }
    fn from_val(v: Val) -> Self {
        DsnPlain::from_val(v).0
    }
}

// Format (config/yaml.go): decoded through an anonymous struct whose
// `hideColumnsWithoutValues` is an interface{}.

fn format_anon_ty() -> Ty {
    let b = |go: &'static str, key: &'static str| FieldTy {
        go_name: go,
        render: key,
        ty: Ty::Bool,
    };
    Ty::Struct(Rc::new(StructTy {
        name: "",
        ident: "struct { Adjust bool \"yaml:\\\"adjust,omitempty\\\"\"; Sort bool \"yaml:\\\"sort,omitempty\\\"\"; Number bool \"yaml:\\\"number,omitempty\\\"\"; ShowOnlyFirstParagraph bool \"yaml:\\\"showOnlyFirstParagraph,omitempty\\\"\"; HideColumnsWithoutValues interface {} \"yaml:\\\"hideColumnsWithoutValues,omitempty\\\"\" }",
        fields: vec![
            b("Adjust", "adjust"),
            b("Sort", "sort"),
            b("Number", "number"),
            b("ShowOnlyFirstParagraph", "showOnlyFirstParagraph"),
            FieldTy {
                go_name: "HideColumnsWithoutValues",
                render: "hideColumnsWithoutValues",
                ty: Ty::Iface,
            },
        ],
    }))
}

fn format_unmarshal(text: &str, dst: &mut Val) -> DResult<()> {
    let ty = format_anon_ty();
    let mut s = ty.zero();
    unmarshal(text, &ty, &mut s)?;
    let (Val::Struct(src), Val::Struct(d)) = (s, dst) else {
        return Err(DecErr::Unsupported("internal: Format value".into()));
    };
    let mut src = src.into_iter();
    for slot in d.iter_mut().take(4) {
        if let Some(v) = src.next() {
            *slot = v;
        }
    }
    let hide = src.next();
    let values: Option<Vec<String>> = match hide {
        Some(Val::Iface(Any::Bool(true))) => Some(
            schema_rs::HIDEABLE_COLUMNS
                .iter()
                .map(|s| s.to_string())
                .collect(),
        ),
        Some(Val::Iface(Any::Seq(items))) => Some(
            items
                .into_iter()
                .filter_map(|it| match it {
                    Any::Str(s) => Some(s),
                    _ => None,
                })
                .collect(),
        ),
        _ => None,
    };
    if let Some(v) = values
        && let Some(slot) = d.get_mut(4)
    {
        *slot = v.to_val_nonnil();
    }
    Ok(())
}

trait NonNil {
    fn to_val_nonnil(&self) -> Val;
}

impl NonNil for Vec<String> {
    fn to_val_nonnil(&self) -> Val {
        Val::Slice(Some(self.iter().map(GoVal::to_val).collect()))
    }
}

impl GoVal for Format {
    fn ty() -> Ty {
        Ty::Custom(Rc::new(CustomTy {
            ident: "config.Format",
            repr: Ty::Struct(Rc::new(StructTy {
                name: "Format",
                ident: "config.Format",
                fields: vec![
                    FieldTy {
                        go_name: "Adjust",
                        render: "adjust",
                        ty: Ty::Bool,
                    },
                    FieldTy {
                        go_name: "Sort",
                        render: "sort",
                        ty: Ty::Bool,
                    },
                    FieldTy {
                        go_name: "Number",
                        render: "number",
                        ty: Ty::Bool,
                    },
                    FieldTy {
                        go_name: "ShowOnlyFirstParagraph",
                        render: "showOnlyFirstParagraph",
                        ty: Ty::Bool,
                    },
                    FieldTy {
                        go_name: "HideColumnsWithoutValues",
                        render: "hideColumnsWithoutValues",
                        ty: <Vec<String>>::ty(),
                    },
                ],
            })),
            unmarshal: format_unmarshal,
        }))
    }
    fn to_val(&self) -> Val {
        Val::Struct(vec![
            self.adjust.to_val(),
            self.sort.to_val(),
            self.number.to_val(),
            self.show_only_first_paragraph.to_val(),
            self.hide_columns_without_values.to_val(),
        ])
    }
    fn from_val(v: Val) -> Self {
        let mut f = Format::default();
        if let Val::Struct(fs) = v {
            let mut it = fs.into_iter();
            f.adjust = it.next().map(bool::from_val).unwrap_or_default();
            f.sort = it.next().map(bool::from_val).unwrap_or_default();
            f.number = it.next().map(bool::from_val).unwrap_or_default();
            f.show_only_first_paragraph = it.next().map(bool::from_val).unwrap_or_default();
            f.hide_columns_without_values = it.next().map(GoVal::from_val).unwrap_or_default();
        }
        f
    }
}

// dict.Dict: `UnmarshalYAML` decodes a map[string]string and stores every entry.

fn dict_unmarshal(text: &str, dst: &mut Val) -> DResult<()> {
    let ty = <BTreeMap<String, String>>::ty();
    let mut m = Val::Map(Some(BTreeMap::new()));
    unmarshal(text, &ty, &mut m)?;
    if let Val::Map(Some(entries)) = m {
        let target = match dst {
            Val::Map(Some(t)) => t,
            other => {
                *other = Val::Map(Some(BTreeMap::new()));
                match other {
                    Val::Map(Some(t)) => t,
                    _ => return Err(DecErr::Unsupported("internal: Dict value".into())),
                }
            }
        };
        for (k, v) in entries {
            target.insert(k, v);
        }
    }
    Ok(())
}

impl GoVal for schema_rs::Dict {
    fn ty() -> Ty {
        Ty::Custom(Rc::new(CustomTy {
            ident: "dict.Dict",
            repr: <BTreeMap<String, String>>::ty(),
            unmarshal: dict_unmarshal,
        }))
    }
    fn to_val(&self) -> Val {
        self.dump().to_val()
    }
    fn from_val(v: Val) -> Self {
        let mut d = schema_rs::Dict::new();
        d.merge(<BTreeMap<String, String>>::from_val(v));
        d
    }
}

/// Decode the (already `expand`ed) YAML text over `c`; a document-less text resets `c` to
/// its zero value (Go sets `*c` to `Config{}`, unexported fields included).
pub(crate) fn decode_config(src: &str, c: &mut Config) -> crate::Result<()> {
    let ty = Config::ty();
    let mut v = c.to_val();
    let r = unmarshal(src, &ty, &mut v);
    let zero = matches!(&r, Ok(true));
    match r {
        Ok(_) => {}
        Err(DecErr::Unsupported(m)) => return Err(crate::Error::Unsupported(m)),
        Err(e) => {
            return Err(crate::Error::Go(format!(
                "failed to load config file: {}",
                e.message()
            )));
        }
    }
    let path = std::mem::take(&mut c.path);
    let root = std::mem::take(&mut c.root);
    let include_labels = std::mem::take(&mut c.include_labels);
    let merged_dict = std::mem::take(&mut c.merged_dict);
    // Not a Go field: whether this is an escaped run (crate::argbytes).
    let escaped = c.escaped;
    *c = Config::from_val(v);
    c.escaped = escaped;
    if !zero {
        c.path = path;
        c.root = root;
        c.include_labels = include_labels;
        c.merged_dict = merged_dict;
    }
    Ok(())
}

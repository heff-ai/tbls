//! User templates (`templates:` in the config, README "Personalized Templates"): the Go
//! values tbls passes to `text/template` (`*schema.Schema`, `*schema.Table`, ... with
//! their exact type names, fields and method sets), the `output.Funcs` function map, and
//! the reading, parsing and execution of a template file, on `crates/gotemplate`.
//!
//! The schema's pointer graph is exposed lazily: a `*schema.Table` is an arena id that
//! becomes a struct value only when a template dereferences it. Pointer identity (Go
//! `eq` on pointers) is the identity of the arena object.

use config_rs::ShowColumnTypes;
use gotemplate::value::{
    BoxPointee, CallErr, CallResult, Data, FieldInfo, FuncSig, Kind, MethodImpl, MethodInfo,
    Pointee, Slice, StructData, Type, TypeInfo, V, Val, intern, lookup_type, types,
};
use gotemplate::{Func, FuncMap, Template};
use schema_rs::{
    Cardinality, ColumnId, Dict, Error, RelationId, Schema, TableId, go_wildcard_match,
};

type Result<T, E = Error> = std::result::Result<T, E>;
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::rc::Rc;

use crate::funcs as f;

#[path = "tmpl_methods.rs"]
mod methods;
use methods::{NullField, NullKind, StrField};
pub use methods::{Run, current};

/// Output of a user template: what Go writes before an execution error, and the error.
pub struct Rendered {
    pub out: String,
    pub err: Option<Error>,
    /// `out` escapes bytes that are not UTF-8 outside a Go-bytes scope ([`scope_form`]).
    pub raw: bool,
}

// ---------------------------------------------------------------------------------------
// reading and executing a template file

/// Go `&PathError{Op, Path, Err}` of a template file (Go's `EINVAL` for a NUL byte in the
/// path; an errno gosys has no text for gets Rust's: both fail on the same call, exit 1).
fn path_error(op: &str, path: &str, e: &std::io::Error) -> Error {
    Error::Go(gosys::oserror::path_error_any(op, path, e).unwrap_or_else(|t| t))
}

/// Go `os.ReadFile(path)` of a user template, relative paths against `cwd` (the process
/// working directory when `None`). Bytes that are not UTF-8 are kept (escaped).
pub fn read_template(path: &str, cwd: Option<&Path>) -> Result<String> {
    if path.contains('\0') {
        let e = std::io::Error::from(std::io::ErrorKind::InvalidInput);
        return Err(path_error("open", path, &e));
    }
    let p = match cwd {
        Some(c) if !gosys::filepath::is_abs(path) => c.join(path),
        _ => Path::new(path).to_path_buf(),
    };
    let mut file = std::fs::File::open(&p).map_err(|e| path_error("open", path, &e))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|e| path_error("read", path, &e))?;
    // Go's bytes, in gotemplate's form (escapes for bytes that are not UTF-8).
    Ok(gotemplate::gobytes::from_bytes(&buf))
}

/// Go `template.Must(template.New(name).Funcs(output.Funcs(dict)).Parse(text))` then
/// `Execute(wr, data)`, `text` as [`read_template`] gives it. A parse error makes Go panic in
/// `template.Must` with the error (`panic: <err.Error()>`): recorded as a crash (ADR-024)
/// before anything is written. Text that is not UTF-8 (in the template or the schema, ADR-018)
/// is Go's bytes throughout ([`Rendered::raw`]).
pub fn execute<'a>(name: &str, text: &str, dict: &'a Dict, data: Val<'a>) -> Result<Rendered> {
    let t = match Template::new(name)
        .funcs(funcs(dict))
        .parse_go_bytes(&gotemplate::gobytes::to_bytes(text))
    {
        Ok(t) => t,
        Err(gotemplate::Error::Go(e)) => {
            return Err(Error::Unsupported(godiag::crash::panic(e)));
        }
        Err(gotemplate::Error::Unsupported(u)) => return Err(Error::Unsupported(u)),
    };
    let (out, err) = t.execute_bytes(Some(data));
    let (out, raw) = scope_form(out);
    match err {
        None => Ok(Rendered {
            out,
            err: None,
            raw,
        }),
        Some(gotemplate::Error::Go(e)) => Ok(Rendered {
            out,
            err: Some(Error::Go(e)),
            raw,
        }),
        Some(gotemplate::Error::Unsupported(u)) => Err(Error::Unsupported(u)),
    }
}

/// Go's bytes `b` as the outputs carry text: inside a `schema_rs::gostr::Scope` escapes are
/// bytes; outside, valid UTF-8 is plain text and anything else is escaped with `raw` set (the
/// writer must turn every escape into its byte).
pub fn scope_form(b: Vec<u8>) -> (String, bool) {
    if schema_rs::gostr::active() {
        return (schema_rs::gostr::from_go_bytes(&b).into_owned(), false);
    }
    match String::from_utf8(b) {
        Ok(s) => (s, false),
        Err(e) => (
            schema_rs::gostr::from_go_bytes(e.as_bytes()).into_owned(),
            true,
        ),
    }
}

/// Go `%q` of a template name, as text/template's errors quote it.
pub fn quote_name(name: &str) -> String {
    gotemplate::fmt::quote(name)
}

/// The bytes to write for `out` ([`scope_form`]).
pub fn write_form(out: &str, raw: bool) -> std::borrow::Cow<'_, [u8]> {
    if raw {
        schema_rs::gostr::unescape(out)
    } else {
        schema_rs::gostr::go_bytes(out)
    }
}

// ---------------------------------------------------------------------------------------
// output.Funcs

fn str_func<'a>(imp: impl Fn(&str) -> String + 'a) -> Func<'a> {
    Func {
        sig: FuncSig {
            ins: vec![types::string()],
            variadic: false,
            outs: vec!["string".into()],
        },
        imp: Rc::new(move |a: &[V<'a>]| {
            let s = a[0]
                .as_ref()
                .map(|v| v.str().to_string())
                .unwrap_or_default();
            Ok(Some(Val::string(&imp(&s))))
        }),
    }
}

/// The `switch c` of Go's `lcardi`/`rcardi`: an exact comparison with the four
/// `schema.Cardinality` constants (no alias or case folding, unlike
/// `schema.ToCardinality`); any other string takes the `default` branch.
fn cardinality_of(v: &V<'_>) -> Result<Cardinality, CallErr> {
    let s = v.as_ref().map(|v| v.str().to_string()).unwrap_or_default();
    Ok(match s.as_str() {
        "zero_or_one" => Cardinality::ZeroOrOne,
        "exactly_one" => Cardinality::ExactlyOne,
        "zero_or_more" => Cardinality::ZeroOrMore,
        "one_or_more" => Cardinality::OneOrMore,
        _ => Cardinality::Unknown,
    })
}

/// Go `output.Funcs(&config.MergedDict)`.
pub fn funcs(dict: &Dict) -> FuncMap<'_> {
    let mut m = FuncMap::new();
    m.insert("nl2br".into(), str_func(f::nl2br));
    m.insert("nl2br_slash".into(), str_func(f::nl2br_slash));
    m.insert("nl2mdnl".into(), str_func(f::nl2mdnl));
    m.insert("nl2space".into(), str_func(f::nl2space));
    m.insert("escape_nl".into(), str_func(f::escape_nl));
    m.insert(
        "escape_double_quote".into(),
        str_func(f::escape_double_quote),
    );
    m.insert(
        "show_only_first_paragraph".into(),
        str_func(f::show_only_first_paragraph),
    );
    m.insert("lookup".into(), str_func(move |s| f::lookup(dict, s)));
    m.insert("escape".into(), str_func(f::escape));
    m.insert("escape_mermaid".into(), str_func(f::escape_mermaid));
    m.insert(
        "label_join".into(),
        Func {
            sig: FuncSig {
                ins: vec![ty("schema.Labels")],
                variadic: false,
                outs: vec!["string".into()],
            },
            imp: Rc::new(|a: &[V]| {
                let names = label_names(a[0].as_ref())?;
                let s = if names.is_empty() {
                    String::new()
                } else {
                    format!("`{}`", names.join("` `"))
                };
                Ok(Some(Val::string(&s)))
            }),
        },
    );
    for (name, left) in [("lcardi", true), ("rcardi", false)] {
        m.insert(
            name.into(),
            Func {
                sig: FuncSig {
                    ins: vec![ty("schema.Cardinality")],
                    variadic: false,
                    outs: vec!["string".into()],
                },
                imp: Rc::new(move |a: &[V]| {
                    let c = cardinality_of(&a[0])?;
                    let s = if left { f::lcardi(c) } else { f::rcardi(c) };
                    Ok(Some(Val::string(s)))
                }),
            },
        );
    }
    m
}

/// The names of the labels of a `schema.Labels` value (`[]*Label`; a nil element panics
/// in Go).
fn label_names(v: Option<&Val<'_>>) -> Result<Vec<String>, CallErr> {
    let Some(v) = v else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for l in v.slice_items() {
        let Some(e) = l.elem() else {
            return Err(nil_deref());
        };
        out.push(e.field(0).str().to_string());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------
// the object graph

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum LabelOwner {
    Schema,
    Table(TableId),
    Column(ColumnId),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Obj {
    Schema(usize),
    Table(usize, TableId),
    Column(usize, ColumnId),
    Relation(usize, RelationId),
    Index(usize, TableId, usize),
    Constraint(usize, TableId, usize),
    Trigger(usize, TableId, usize),
    TableViewpoint(usize, TableId, usize),
    Label(usize, LabelOwner, usize),
    Function(usize, usize),
    Enum(usize, usize),
    Driver(usize),
    DriverMeta(usize),
    Dict(usize),
    Viewpoint(usize, usize),
    ViewpointGroup(usize, usize, usize),
}

/// The schemas a template can reach and the identities of their objects.
pub struct Ctx<'a> {
    schemas: RefCell<Vec<&'a Schema>>,
    ids: RefCell<HashMap<Obj, usize>>,
    /// `[]string` values read from schema fields, by the address of their items (kept alive
    /// here), with the field they came from (`NormalizeTableNames` rewrites it in place).
    #[allow(clippy::type_complexity)]
    strings: RefCell<HashMap<usize, (Rc<Vec<Val<'a>>>, usize, StrField)>>,
}

/// Builds the Go values of the template data.
#[derive(Clone)]
pub struct GoData<'a> {
    ctx: Rc<Ctx<'a>>,
}

struct GoPtr<'a> {
    ctx: Rc<Ctx<'a>>,
    obj: Obj,
}

struct GoStruct<'a> {
    ctx: Rc<Ctx<'a>>,
    obj: Obj,
}

impl<'a> Pointee<'a> for GoPtr<'a> {
    fn load(&self) -> Val<'a> {
        let mut v = Val::new(
            ty(struct_type_of(self.obj)),
            Data::Struct(Rc::new(GoStruct {
                ctx: self.ctx.clone(),
                obj: self.obj,
            })),
        );
        v.addr = true;
        v
    }
    fn id(&self) -> usize {
        let mut ids = self.ctx.ids.borrow_mut();
        let n = ids.len() + 1;
        *ids.entry(self.obj).or_insert(n)
    }
}

fn struct_type_of(o: Obj) -> &'static str {
    match o {
        Obj::Schema(_) => "schema.Schema",
        Obj::Table(..) => "schema.Table",
        Obj::Column(..) => "schema.Column",
        Obj::Relation(..) => "schema.Relation",
        Obj::Index(..) => "schema.Index",
        Obj::Constraint(..) => "schema.Constraint",
        Obj::Trigger(..) => "schema.Trigger",
        Obj::TableViewpoint(..) => "schema.TableViewpoint",
        Obj::Label(..) => "schema.Label",
        Obj::Function(..) => "schema.Function",
        Obj::Enum(..) => "schema.Enum",
        Obj::Driver(_) => "schema.Driver",
        Obj::DriverMeta(_) => "schema.DriverMeta",
        Obj::Dict(_) => "dict.Dict",
        Obj::Viewpoint(..) => "schema.Viewpoint",
        Obj::ViewpointGroup(..) => "schema.ViewpointGroup",
    }
}

fn s_val<'a>(s: &str) -> Val<'a> {
    Val::string(s)
}

fn b_val<'a>(b: bool) -> Val<'a> {
    Val::bool_(b)
}

fn strings_val<'a>(v: &[String]) -> Val<'a> {
    let items = v.iter().map(|s| Val::string(s)).collect();
    maybe_nil_slice(ty("[]string"), items)
}

/// A slice whose nil-ness the Rust model does not keep (an empty Rust vector may be a Go
/// nil or empty slice).
fn maybe_nil_slice<'a>(t: Type, items: Vec<Val<'a>>) -> Val<'a> {
    slice_val(t, items, true)
}

/// A `[]*T` built with `[]*T{}` + `append`: never nil, also when empty.
fn non_nil_slice<'a>(t: Type, items: Vec<Val<'a>>) -> Val<'a> {
    slice_val(t, items, false)
}

fn slice_val<'a>(t: Type, items: Vec<Val<'a>>, nil_if_empty: bool) -> Val<'a> {
    let len = items.len();
    Val::new(
        t,
        Data::Slice(Some(Slice {
            items: Rc::new(items),
            off: 0,
            len,
            cap: None,
            maybe_nil: nil_if_empty && len == 0,
        })),
    )
}

fn str_ptr<'a>(s: Option<&String>) -> Val<'a> {
    match s {
        Some(s) => Val::new(
            ty("*string"),
            Data::Ptr(Some(Rc::new(BoxPointee(Val::string(s))))),
        ),
        None => Val::new(ty("*string"), Data::Ptr(None)),
    }
}

fn card_val<'a>(c: Cardinality) -> Val<'a> {
    Val::typed_string(ty("schema.Cardinality"), c.as_str())
}

thread_local! {
    /// The viewpoints whose groups' table names Go has normalized in place so far
    /// (`SeparateTablesThatAreIncludedOrNot` aliases `g.Tables`; dot and md do it for each
    /// viewpoint they render, before its template runs), by address.
    static NORMALIZED_GROUPS: RefCell<std::collections::HashSet<usize>> =
        RefCell::new(std::collections::HashSet::new());
}

/// Which of a schema's slices Go holds as non-nil even when empty ([`note_non_nil_slices`],
/// [`note_viewpoint_schemas`]); the model does not record nil-ness, and an empty slice is
/// otherwise read as nil (tbls builds most slices with `append` from nil).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct NonNil {
    /// `Schema.Tables`.
    pub tables: bool,
    /// `Schema.Relations`.
    pub relations: bool,
    /// Every column's `ChildRelations` and `ParentRelations`.
    pub column_relations: bool,
}

thread_local! {
    /// [`NonNil`] by schema address, until the outermost [`Run`](crate::tmpl::Run) ends.
    static NON_NIL_SLICES: RefCell<HashMap<usize, NonNil>> = RefCell::new(HashMap::new());
}

/// Records which empty slices of `s` are non-nil in Go, for the caller that knows where the
/// schema came from: Go's drivers build `Tables` and most build `Relations` with `[]*T{}`
/// (PostgreSQL, MySQL, SQLite, SQL Server, Spanner; `Tables` also MongoDB, DynamoDB,
/// BigQuery, Snowflake), and `json.Unmarshal` of `"tables": []` / `"relations": []` gives
/// non-nil slices where a missing key or `null` gives nil. Seen by templates as
/// `ne .Relations nil`, `eq .Tables .Tables` (Go: non-comparable type) and `%#v`
/// (`[]*schema.Table{}`). Lasts until the outermost [`Run`](crate::tmpl::Run) ends.
pub fn note_non_nil_slices(s: &Schema, n: NonNil) {
    NON_NIL_SLICES.with(|m| {
        let mut m = m.borrow_mut();
        for a in [
            std::ptr::from_ref(s) as usize,
            std::ptr::from_ref(current(s)) as usize,
        ] {
            let e = m.entry(a).or_default();
            e.tables |= n.tables;
            e.relations |= n.relations;
            e.column_relations |= n.column_relations;
        }
    });
}

/// Records the viewpoint schemas of `s` whose slices Go rebuilt as `[]*T{}`: `Repair`
/// clones the schema (a JSON round trip, which leaves empty slices nil) and `Filter`s it;
/// each excluded table goes through `excludeTableFromSchema`, which rebuilds `Tables`,
/// `Relations` and every column's `ChildRelations`/`ParentRelations` with `[]*T{}` +
/// `append`. A table was excluded exactly when the viewpoint schema holds fewer tables than
/// `s`.
pub fn note_viewpoint_schemas(s: &Schema) {
    for v in s.viewpoints.iter() {
        if let Some(vs) = v.schema.as_deref()
            && vs.tables.len() < s.tables.len()
        {
            note_non_nil_slices(
                vs,
                NonNil {
                    tables: true,
                    relations: true,
                    column_relations: true,
                },
            );
        }
    }
}

/// What [`note_non_nil_slices`] recorded for `s`, or what its data source recorded in the
/// schema itself ([`Schema::non_nil_slices`]: driver, JSON, `Filter`).
fn non_nil_slices(s: &Schema) -> NonNil {
    let noted = NON_NIL_SLICES.with(|m| {
        m.borrow()
            .get(&(std::ptr::from_ref(s) as usize))
            .copied()
            .unwrap_or_default()
    });
    let own = s.non_nil_slices();
    NonNil {
        tables: noted.tables || own.tables,
        relations: noted.relations || own.relations,
        column_relations: noted.column_relations || own.column_relations,
    }
}

/// Forgets the address-keyed records of one output run (a later schema can reuse an
/// address): called when the outermost [`Run`](crate::tmpl::Run) ends.
pub(crate) fn clear_run_records() {
    NON_NIL_SLICES.with(|m| m.borrow_mut().clear());
    NORMALIZED_GROUPS.with(|m| m.borrow_mut().clear());
    NIL_GROUPS.with(|m| m.borrow_mut().clear());
}

thread_local! {
    /// The viewpoints whose `Groups` hold nil elements (`schema_rs::NilElements`), by address,
    /// with the positions: [`register_nil_groups`].
    static NIL_GROUPS: RefCell<HashMap<usize, std::collections::BTreeSet<usize>>> =
        RefCell::new(HashMap::new());
}

/// Records the nil viewpoint groups of `s` (Go keeps a nil `*ViewpointGroup` from JSON
/// `null`), for the outputs that only get a `&Viewpoint` ([`nil_group`]).
pub fn register_nil_groups(s: &Schema) {
    NIL_GROUPS.with(|m| {
        let mut m = m.borrow_mut();
        for (vi, set) in &s.nil_elements().viewpoint_groups {
            if let Some(v) = s.viewpoints.get(*vi) {
                m.insert(v as *const _ as usize, set.clone());
            }
        }
    });
}

/// Whether group `g` of `v` is a nil pointer in Go ([`register_nil_groups`]).
pub fn nil_group(v: &schema_rs::Viewpoint, g: usize) -> bool {
    NIL_GROUPS.with(|m| {
        m.borrow()
            .get(&(v as *const _ as usize))
            .is_some_and(|s| s.contains(&g))
    })
}

/// Records that Go has normalized the group table names of `v` in place (dot's and md's
/// `OutputViewpoint`): from now on templates read them normalized.
pub fn normalize_groups_in_place(v: &schema_rs::Viewpoint) {
    NORMALIZED_GROUPS.with(|n| n.borrow_mut().insert(v as *const _ as usize));
}

fn groups_normalized(v: &schema_rs::Viewpoint) -> bool {
    NORMALIZED_GROUPS.with(|n| n.borrow().contains(&(v as *const _ as usize)))
}

impl<'a> GoStruct<'a> {
    fn data(&self) -> GoData<'a> {
        GoData {
            ctx: self.ctx.clone(),
        }
    }

    fn schema(&self, si: usize) -> &'a Schema {
        self.ctx.schemas.borrow()[si]
    }

    fn field_value(&self, i: usize) -> Result<Val<'a>, CallErr> {
        let d = self.data();
        Ok(match self.obj {
            Obj::Schema(si) => {
                let s = self.schema(si);
                match i {
                    0 => s_val(&s.name),
                    1 => s_val(&s.desc),
                    2 => d.schema_tables_in(si, &s.tables),
                    3 => d.schema_relations_in(si, &s.relations, false),
                    4 => maybe_nil_slice(
                        ty("[]*schema.Function"),
                        (0..s.functions.len())
                            .map(|k| d.ptr("*schema.Function", Obj::Function(si, k)))
                            .collect(),
                    ),
                    5 => maybe_nil_slice(
                        ty("[]*schema.Enum"),
                        (0..s.enums.len())
                            .map(|k| {
                                if s.nil_elements().enums.contains(&k) {
                                    nil_ptr("*schema.Enum")
                                } else {
                                    d.ptr("*schema.Enum", Obj::Enum(si, k))
                                }
                            })
                            .collect(),
                    ),
                    6 => match &s.driver {
                        Some(_) => d.ptr("*schema.Driver", Obj::Driver(si)),
                        None => nil_ptr("*schema.Driver"),
                    },
                    7 => d.labels(si, LabelOwner::Schema, s.labels.len()),
                    _ => maybe_nil_slice(
                        ty("schema.Viewpoints"),
                        (0..s.viewpoints.len())
                            .map(|k| d.ptr("*schema.Viewpoint", Obj::Viewpoint(si, k)))
                            .collect(),
                    ),
                }
            }
            Obj::Table(si, t) => {
                let s = self.schema(si);
                let tb = s.table(t);
                match i {
                    0 => s_val(&tb.name),
                    1 => s_val(&tb.r#type),
                    2 => s_val(&tb.comment),
                    3 => maybe_nil_slice(
                        ty("[]*schema.Column"),
                        tb.columns
                            .iter()
                            .map(|&c| d.ptr("*schema.Column", Obj::Column(si, c)))
                            .collect(),
                    ),
                    4 => maybe_nil_slice(
                        ty("[]*schema.TableViewpoint"),
                        (0..tb.viewpoints.len())
                            .map(|k| d.ptr("*schema.TableViewpoint", Obj::TableViewpoint(si, t, k)))
                            .collect(),
                    ),
                    5 => maybe_nil_slice(
                        ty("[]*schema.Index"),
                        (0..tb.indexes.len())
                            .map(|k| d.ptr("*schema.Index", Obj::Index(si, t, k)))
                            .collect(),
                    ),
                    6 => maybe_nil_slice(
                        ty("[]*schema.Constraint"),
                        (0..tb.constraints.len())
                            .map(|k| d.ptr("*schema.Constraint", Obj::Constraint(si, t, k)))
                            .collect(),
                    ),
                    7 => maybe_nil_slice(
                        ty("[]*schema.Trigger"),
                        (0..tb.triggers.len())
                            .map(|k| {
                                let nil = s
                                    .nil_elements()
                                    .table_triggers
                                    .get(&t)
                                    .is_some_and(|n| n.contains(&k));
                                if nil {
                                    nil_ptr("*schema.Trigger")
                                } else {
                                    d.ptr("*schema.Trigger", Obj::Trigger(si, t, k))
                                }
                            })
                            .collect(),
                    ),
                    8 => s_val(&tb.def),
                    9 => d.labels(si, LabelOwner::Table(t), tb.labels.len()),
                    10 => d.tables_in(si, &tb.referenced_tables),
                    _ => b_val(tb.external),
                }
            }
            Obj::Column(si, c) => {
                let s = self.schema(si);
                let col = s.column(c);
                match i {
                    0 => s_val(&col.name),
                    1 => s_val(&col.r#type),
                    2 => b_val(col.nullable),
                    3 => self.null_field(si, c, NullKind::String),
                    4 => s_val(&col.comment),
                    5 => s_val(&col.extra_def),
                    6 => self.null_field(si, c, NullKind::Int32),
                    7 => self.null_field(si, c, NullKind::Float64),
                    8 => d.labels(si, LabelOwner::Column(c), col.labels.len()),
                    9 => d.schema_relations_in(si, &col.parent_relations, true),
                    10 => d.schema_relations_in(si, &col.child_relations, true),
                    11 => b_val(col.pk),
                    12 => b_val(col.fk),
                    _ => b_val(col.hide_for_er),
                }
            }
            Obj::Relation(si, r) => {
                let s = self.schema(si);
                let rel = s.relation(r);
                match i {
                    0 => d.ptr("*schema.Table", Obj::Table(si, rel.table)),
                    1 => d.columns_in(si, &rel.columns),
                    2 => d.ptr("*schema.Table", Obj::Table(si, rel.parent_table)),
                    3 => d.columns_in(si, &rel.parent_columns),
                    4 => card_val(rel.cardinality),
                    5 => card_val(rel.parent_cardinality),
                    6 => s_val(&rel.def),
                    7 => b_val(rel.is_virtual),
                    _ => b_val(rel.hide_for_er),
                }
            }
            Obj::Index(si, t, k) => {
                let ix = &self.schema(si).table(t).indexes[k];
                match i {
                    0 => s_val(&ix.name),
                    1 => s_val(&ix.def),
                    2 => str_ptr(ix.table.as_ref()),
                    3 => match &ix.columns {
                        Some(c) => d.field_strings(si, StrField::IndexColumns(t, k), c),
                        None => Val::new(ty("[]string"), Data::Slice(None)),
                    },
                    _ => s_val(&ix.comment),
                }
            }
            Obj::Constraint(si, t, k) => {
                let c = &self.schema(si).table(t).constraints[k];
                match i {
                    0 => s_val(&c.name),
                    1 => s_val(&c.r#type),
                    2 => s_val(&c.def),
                    3 => str_ptr(c.table.as_ref()),
                    4 => str_ptr(c.referenced_table.as_ref()),
                    5 => d.field_strings(si, StrField::ConstraintColumns(t, k), &c.columns),
                    6 => d.field_strings(
                        si,
                        StrField::ConstraintReferencedColumns(t, k),
                        &c.referenced_columns,
                    ),
                    _ => s_val(&c.comment),
                }
            }
            Obj::Trigger(si, t, k) => {
                let tr = &self.schema(si).table(t).triggers[k];
                match i {
                    0 => s_val(&tr.name),
                    1 => s_val(&tr.def),
                    _ => s_val(&tr.comment),
                }
            }
            Obj::TableViewpoint(si, t, k) => {
                let v = &self.schema(si).table(t).viewpoints[k];
                match i {
                    0 => Val::int(v.index),
                    1 => s_val(&v.id),
                    2 => s_val(&v.name),
                    _ => s_val(&v.desc),
                }
            }
            Obj::Label(si, owner, k) => {
                let s = self.schema(si);
                let labels = match owner {
                    LabelOwner::Schema => &s.labels,
                    LabelOwner::Table(t) => &s.table(t).labels,
                    LabelOwner::Column(c) => &s.column(c).labels,
                };
                let l = &labels[k];
                match i {
                    0 => s_val(&l.name),
                    _ => b_val(l.is_virtual),
                }
            }
            Obj::Function(si, k) => {
                let fun = &self.schema(si).functions[k];
                match i {
                    0 => s_val(&fun.name),
                    1 => s_val(&fun.return_type),
                    2 => s_val(&fun.arguments),
                    _ => s_val(&fun.r#type),
                }
            }
            Obj::Enum(si, k) => {
                let e = &self.schema(si).enums[k];
                match i {
                    0 => s_val(&e.name),
                    _ => match &e.values {
                        Some(v) => d.field_strings(si, StrField::EnumValues(k), v),
                        None => Val::new(ty("[]string"), Data::Slice(None)),
                    },
                }
            }
            Obj::Driver(si) => {
                let dr = self.schema(si).driver.as_ref().ok_or_else(nil_deref)?;
                match i {
                    0 => s_val(&dr.name),
                    1 => s_val(&dr.database_version),
                    _ => match &dr.meta {
                        Some(_) => d.ptr("*schema.DriverMeta", Obj::DriverMeta(si)),
                        None => nil_ptr("*schema.DriverMeta"),
                    },
                }
            }
            Obj::DriverMeta(si) => {
                let m = self
                    .schema(si)
                    .driver
                    .as_ref()
                    .and_then(|d| d.meta.as_ref())
                    .ok_or_else(nil_deref)?;
                match i {
                    0 => s_val(&m.current_schema),
                    1 => d.field_strings(si, StrField::SearchPaths, &m.search_paths),
                    _ => match &m.dict {
                        Some(_) => d.ptr("*dict.Dict", Obj::Dict(si)),
                        None => nil_ptr("*dict.Dict"),
                    },
                }
            }
            Obj::Dict(_) => {
                // The unexported sync.Map: printing it would show runtime internals.
                Val::new(
                    ty("sync.Map"),
                    Data::Ptr(Some(Rc::new(BoxPointee(s_val(""))))),
                )
            }
            Obj::Viewpoint(si, k) => {
                let s = self.schema(si);
                let v = &s.viewpoints[k];
                match i {
                    0 => s_val(&v.id),
                    1 => s_val(&v.name),
                    2 => s_val(&v.desc),
                    3 => d.field_strings(si, StrField::ViewpointLabels(k), &v.labels),
                    // ModifySchema normalized them in place already (config-rs).
                    4 => d.field_strings(si, StrField::ViewpointTables(k), &v.tables),
                    5 => Val::int(v.distance),
                    6 => maybe_nil_slice(
                        ty("[]*schema.ViewpointGroup"),
                        (0..v.groups.len())
                            .map(|g| {
                                let nil = s
                                    .nil_elements()
                                    .viewpoint_groups
                                    .get(&k)
                                    .is_some_and(|n| n.contains(&g));
                                if nil {
                                    nil_ptr("*schema.ViewpointGroup")
                                } else {
                                    d.ptr("*schema.ViewpointGroup", Obj::ViewpointGroup(si, k, g))
                                }
                            })
                            .collect(),
                    ),
                    _ => match v.schema.as_deref() {
                        Some(vs) => {
                            note_viewpoint_schemas(s);
                            d.schema_ptr(vs)
                        }
                        None => nil_ptr("*schema.Schema"),
                    },
                }
            }
            Obj::ViewpointGroup(si, k, gi) => {
                let s = self.schema(si);
                let v = &s.viewpoints[k];
                let g = &v.groups[gi];
                match i {
                    0 => s_val(&g.name),
                    1 => s_val(&g.desc),
                    2 => d.field_strings(si, StrField::GroupLabels(k, gi), &g.labels),
                    3 => {
                        let f = StrField::GroupTables(k, gi);
                        if groups_normalized(v) {
                            let vs = v.schema.as_deref().unwrap_or(s);
                            let mut t = g.tables.clone();
                            vs.normalize_table_names(&mut t);
                            d.field_strings(si, f, &t)
                        } else {
                            d.field_strings(si, f, &g.tables)
                        }
                    }
                    _ => s_val(&g.color),
                }
            }
        })
    }
}

impl<'a> StructData<'a> for GoStruct<'a> {
    fn field(&self, i: usize) -> Val<'a> {
        // Only for comparisons of comparable structs (none of them can fail).
        self.field_value(i).unwrap_or_else(|_| s_val(""))
    }

    fn try_field(&self, i: usize) -> Result<Val<'a>, String> {
        // Only a nil driver/meta read through an object made for a non-nil one fails here:
        // Go's nil dereference (recorded as its crash, D7).
        self.field_value(i).map_err(|e| match e {
            CallErr::Go(_) => godiag::crash::nil_dereference(),
            CallErr::Unsupported(m) => m,
        })
    }

    fn call_method(&self, name: &str, args: &[V<'a>]) -> Option<CallResult<'a>> {
        self.method(name, args)
    }
}

/// A `[]byte` value.
fn byte_slice<'a>(b: &[u8]) -> Val<'a> {
    Val::slice_unknown_cap(
        ty("[]uint8"),
        b.iter()
            .map(|&x| Val::new(types::uint8(), Data::Uint(u64::from(x))))
            .collect(),
    )
}

fn nil_ptr<'a>(t: &str) -> Val<'a> {
    Val::new(ty(t), Data::Ptr(None))
}

impl<'a> GoData<'a> {
    /// A new context (one per template execution).
    pub fn new() -> Self {
        GoData {
            ctx: Rc::new(Ctx {
                schemas: RefCell::new(Vec::new()),
                ids: RefCell::new(HashMap::new()),
                strings: RefCell::new(HashMap::new()),
            }),
        }
    }

    fn schema_index(&self, s: &'a Schema) -> usize {
        // A schema a template changed in place is read in its changed form.
        let s = current(s);
        let mut v = self.ctx.schemas.borrow_mut();
        if let Some(i) = v.iter().position(|x| std::ptr::eq(*x, s)) {
            return i;
        }
        v.push(s);
        v.len() - 1
    }

    fn ptr(&self, t: &str, obj: Obj) -> Val<'a> {
        Val::new(
            ty(t),
            Data::Ptr(Some(Rc::new(GoPtr {
                ctx: self.ctx.clone(),
                obj,
            }))),
        )
    }

    fn labels(&self, si: usize, owner: LabelOwner, n: usize) -> Val<'a> {
        let s = self.ctx.schemas.borrow().get(si).copied();
        let nils = s.and_then(|s| {
            let n = s.nil_elements();
            match owner {
                LabelOwner::Schema => Some(&n.schema_labels),
                LabelOwner::Table(t) => n.table_labels.get(&t),
                LabelOwner::Column(c) => n.column_labels.get(&c),
            }
        });
        maybe_nil_slice(
            ty("schema.Labels"),
            (0..n)
                .map(|k| {
                    if nils.is_some_and(|n| n.contains(&k)) {
                        nil_ptr("*schema.Label")
                    } else {
                        self.ptr("*schema.Label", Obj::Label(si, owner, k))
                    }
                })
                .collect(),
        )
    }

    fn tables_in(&self, si: usize, ids: &[TableId]) -> Val<'a> {
        maybe_nil_slice(
            ty("[]*schema.Table"),
            ids.iter()
                .map(|&t| self.ptr("*schema.Table", Obj::Table(si, t)))
                .collect(),
        )
    }

    fn relations_in(&self, si: usize, ids: &[RelationId]) -> Val<'a> {
        maybe_nil_slice(
            ty("[]*schema.Relation"),
            ids.iter()
                .map(|&r| self.ptr("*schema.Relation", Obj::Relation(si, r)))
                .collect(),
        )
    }

    /// A schema's `Tables` ([`note_viewpoint_schemas`] decides whether an empty one is nil).
    fn schema_tables_in(&self, si: usize, ids: &[TableId]) -> Val<'a> {
        if ids.is_empty() && non_nil_slices(self.ctx.schemas.borrow()[si]).tables {
            return self.tables_non_nil_in(si, ids);
        }
        self.tables_in(si, ids)
    }

    /// A schema's `Relations` or a column's `ChildRelations`/`ParentRelations`
    /// ([`note_viewpoint_schemas`] decides whether an empty one is nil).
    fn schema_relations_in(&self, si: usize, ids: &[RelationId], column: bool) -> Val<'a> {
        let n = non_nil_slices(self.ctx.schemas.borrow()[si]);
        if ids.is_empty()
            && if column {
                n.column_relations
            } else {
                n.relations
            }
        {
            return self.relations_non_nil_in(si, ids);
        }
        self.relations_in(si, ids)
    }

    fn tables_non_nil_in(&self, si: usize, ids: &[TableId]) -> Val<'a> {
        non_nil_slice(
            ty("[]*schema.Table"),
            ids.iter()
                .map(|&t| self.ptr("*schema.Table", Obj::Table(si, t)))
                .collect(),
        )
    }

    fn relations_non_nil_in(&self, si: usize, ids: &[RelationId]) -> Val<'a> {
        non_nil_slice(
            ty("[]*schema.Relation"),
            ids.iter()
                .map(|&r| self.ptr("*schema.Relation", Obj::Relation(si, r)))
                .collect(),
        )
    }

    fn columns_in(&self, si: usize, ids: &[ColumnId]) -> Val<'a> {
        maybe_nil_slice(
            ty("[]*schema.Column"),
            ids.iter()
                .map(|&c| self.ptr("*schema.Column", Obj::Column(si, c)))
                .collect(),
        )
    }

    /// `*schema.Schema`.
    pub fn schema_ptr(&self, s: &'a Schema) -> Val<'a> {
        let si = self.schema_index(s);
        self.ptr("*schema.Schema", Obj::Schema(si))
    }

    /// `*schema.Table` (a table of `s`).
    pub fn table_ptr(&self, s: &'a Schema, t: TableId) -> Val<'a> {
        let si = self.schema_index(s);
        self.ptr("*schema.Table", Obj::Table(si, t))
    }

    /// `[]*schema.Table`.
    pub fn tables(&self, s: &'a Schema, ids: &[TableId]) -> Val<'a> {
        let si = self.schema_index(s);
        self.tables_in(si, ids)
    }

    /// `[]*schema.Relation`.
    pub fn relations(&self, s: &'a Schema, ids: &[RelationId]) -> Val<'a> {
        let si = self.schema_index(s);
        self.relations_in(si, ids)
    }

    /// `s.Tables` itself (nil when empty unless [`note_viewpoint_schemas`] recorded `s`).
    pub fn schema_tables(&self, s: &'a Schema) -> Val<'a> {
        let si = self.schema_index(s);
        let ids = self.ctx.schemas.borrow()[si].tables.clone();
        self.schema_tables_in(si, &ids)
    }

    /// `s.Relations` itself (nil when empty unless [`note_viewpoint_schemas`] recorded `s`).
    pub fn schema_relations(&self, s: &'a Schema) -> Val<'a> {
        let si = self.schema_index(s);
        let ids = self.ctx.schemas.borrow()[si].relations.clone();
        self.schema_relations_in(si, &ids, false)
    }

    /// A `[]*schema.Table` Go builds with `[]*Table{}` (`CollectTablesAndRelations`,
    /// `tables[1:]` of it, `SeparateTablesThatAreIncludedOrNot`, `lo.Without`): never nil.
    pub fn tables_non_nil(&self, s: &'a Schema, ids: &[TableId]) -> Val<'a> {
        let si = self.schema_index(s);
        self.tables_non_nil_in(si, ids)
    }

    /// A `[]*schema.Relation` Go builds with `[]*Relation{}` (`CollectTablesAndRelations`):
    /// never nil.
    pub fn relations_non_nil(&self, s: &'a Schema, ids: &[RelationId]) -> Val<'a> {
        let si = self.schema_index(s);
        self.relations_non_nil_in(si, ids)
    }

    /// `*config.ShowColumnTypes`.
    pub fn show_column_types(&self, sct: Option<&ShowColumnTypes>) -> Val<'a> {
        match sct {
            None => nil_ptr("*config.ShowColumnTypes"),
            Some(x) => {
                let v = Val::struct_(
                    ty("config.ShowColumnTypes"),
                    vec![b_val(x.related), b_val(x.primary)],
                );
                Val::new(
                    ty("*config.ShowColumnTypes"),
                    Data::Ptr(Some(Rc::new(BoxPointee(v)))),
                )
            }
        }
    }

    /// `[][]string` (built by `append`: capacity unknown).
    pub fn rows(&self, rows: &[Vec<String>]) -> Val<'a> {
        let items = rows
            .iter()
            .map(|r| {
                Val::slice_unknown_cap(ty("[]string"), r.iter().map(|c| Val::string(c)).collect())
            })
            .collect();
        Val::slice_unknown_cap(ty("[][]string"), items)
    }

    /// `map[string]interface{}` with the given entries.
    pub fn map(&self, entries: Vec<(&str, Val<'a>)>) -> Val<'a> {
        let any = types::any();
        let es = entries
            .into_iter()
            .map(|(k, v)| (Val::string(k), Val::iface(any.clone(), Some(v))))
            .collect();
        Val::map(ty("map[string]interface {}"), es)
    }

    /// `[]map[string]interface{}` (built by `append`).
    pub fn maps(&self, items: Vec<Val<'a>>) -> Val<'a> {
        Val::slice_unknown_cap(ty("[]map[string]interface {}"), items)
    }

    /// A Go `string`.
    pub fn string(&self, s: &str) -> Val<'a> {
        Val::string(s)
    }

    /// A Go `bool`.
    pub fn bool(&self, b: bool) -> Val<'a> {
        Val::bool_(b)
    }
}

impl Default for GoData<'_> {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------------------
// types

fn nil_deref() -> CallErr {
    CallErr::Go("runtime error: invalid memory address or nil pointer dereference".into())
}

fn m(name: &str, ptr: bool, ins: &[&str], outs: &[&str], imp: MethodImpl) -> MethodInfo {
    MethodInfo {
        name: name.into(),
        ptr_recv: ptr,
        sig: FuncSig {
            ins: ins.iter().map(|t| ty(t)).collect(),
            variadic: false,
            outs: outs.iter().map(|s| s.to_string()).collect(),
        },
        imp,
    }
}

/// Entries of methods `text/template` refuses to call (no result or three results).
const ARITY: MethodImpl = methods::refused_by_arity;

fn named(name: &str, kind: Kind, underlying: &str) -> TypeInfo {
    let mut t = TypeInfo::new(name, kind);
    t.named = true;
    t.underlying = underlying.into();
    t
}

fn strukt(name: &str, fields: &[&str], comparable: bool) -> TypeInfo {
    let mut t = named(name, Kind::Struct, &format!("<{name}>"));
    t.fields = fields
        .iter()
        .map(|f| FieldInfo {
            name: f.to_string(),
            exported: f.chars().next().is_some_and(char::is_uppercase),
        })
        .collect();
    t.comparable = comparable;
    t
}

/// The interned type named `name` (Go `reflect.Type.String()`).
pub fn ty(name: &str) -> Type {
    if let Some(t) = lookup_type(name) {
        return t;
    }
    if let Some(e) = name.strip_prefix("[]") {
        return types::slice(&ty(e));
    }
    if let Some(e) = name.strip_prefix('*') {
        return types::ptr(&ty(e));
    }
    let t = match name {
        "string" => return types::string(),
        "bool" => return types::bool_(),
        "int" => return types::int(),
        "int32" => return types::int32(),
        "int64" => return types::int64(),
        "uint8" => return types::uint8(),
        "float64" => return types::float64(),
        "interface {}" => return types::any(),
        "error" => return types::error(),
        "map[string]interface {}" => return types::map(&types::string(), &types::any()),
        "map[string]string" => return types::map(&types::string(), &types::string()),
        "func(interface {}, interface {}) bool" => {
            return types::func(FuncSig {
                ins: vec![types::any(), types::any()],
                variadic: false,
                outs: vec!["bool".into()],
            });
        }
        "driver.Value" => named("driver.Value", Kind::Interface, "interface {}"),
        "sync.Map" => named("sync.Map", Kind::Ptr, "<sync.Map>"),
        "schema.FilterOption" => strukt(
            "schema.FilterOption",
            &["Include", "Exclude", "IncludeLabels", "Distance"],
            false,
        ),
        "schema.Cardinality" => {
            let mut t = named("schema.Cardinality", Kind::String, "string");
            t.methods = vec![m("String", false, &[], &["string"], card_string)];
            t
        }
        "schema.Labels" => {
            let mut t = named("schema.Labels", Kind::Slice, "[]*schema.Label");
            t.elem = Some(ty("*schema.Label"));
            t.comparable = false;
            t.methods = vec![
                m("Contains", false, &["string"], &["bool"], labels_contains),
                m(
                    "Merge",
                    false,
                    &["string"],
                    &["schema.Labels"],
                    labels_merge,
                ),
            ];
            t
        }
        "schema.Viewpoints" => {
            let mut t = named("schema.Viewpoints", Kind::Slice, "[]*schema.Viewpoint");
            t.elem = Some(ty("*schema.Viewpoint"));
            t.comparable = false;
            t.methods = vec![m(
                "Merge",
                false,
                &["*schema.Viewpoint"],
                &["schema.Viewpoints"],
                methods::viewpoints_merge,
            )];
            t
        }
        "schema.Label" => strukt("schema.Label", &["Name", "Virtual"], true),
        "schema.Trigger" => strukt("schema.Trigger", &["Name", "Def", "Comment"], true),
        "schema.Function" => strukt(
            "schema.Function",
            &["Name", "ReturnType", "Arguments", "Type"],
            true,
        ),
        "schema.TableViewpoint" => strukt(
            "schema.TableViewpoint",
            &["Index", "ID", "Name", "Desc"],
            true,
        ),
        "schema.Enum" => strukt("schema.Enum", &["Name", "Values"], false),
        "schema.Index" => strukt(
            "schema.Index",
            &["Name", "Def", "Table", "Columns", "Comment"],
            false,
        ),
        "schema.Constraint" => strukt(
            "schema.Constraint",
            &[
                "Name",
                "Type",
                "Def",
                "Table",
                "ReferencedTable",
                "Columns",
                "ReferencedColumns",
                "Comment",
            ],
            false,
        ),
        "schema.ViewpointGroup" => strukt(
            "schema.ViewpointGroup",
            &["Name", "Desc", "Labels", "Tables", "Color"],
            false,
        ),
        "schema.Viewpoint" => strukt(
            "schema.Viewpoint",
            &[
                "ID", "Name", "Desc", "Labels", "Tables", "Distance", "Groups", "Schema",
            ],
            false,
        ),
        "schema.Driver" => {
            let mut t = strukt("schema.Driver", &["Name", "DatabaseVersion", "Meta"], true);
            t.methods = vec![m(
                "ToJSONObject",
                true,
                &[],
                &["*schema.DriverJSON"],
                methods::nil_driver_json,
            )];
            t
        }
        "schema.DriverMeta" => {
            let mut t = strukt(
                "schema.DriverMeta",
                &["CurrentSchema", "SearchPaths", "Dict"],
                false,
            );
            t.methods = vec![m(
                "ToJSONObject",
                true,
                &[],
                &["*schema.DriverMetaJSON"],
                methods::nil_driver_json,
            )];
            t
        }
        "dict.Dict" => {
            let mut t = strukt("dict.Dict", &["s"], false);
            t.methods = vec![
                m("Delete", true, &["string"], &[], ARITY),
                m("Dump", true, &[], &["map[string]string"], ptr_method),
                m("Lookup", true, &["string"], &["string"], ptr_method),
                m("MarchalYAML", true, &[], &["[]uint8", "error"], ptr_method),
                m("MarshalJSON", true, &[], &["[]uint8", "error"], ptr_method),
                m("Merge", true, &["map[string]string"], &[], ARITY),
                m(
                    "MergeIfNotPresent",
                    true,
                    &["map[string]string"],
                    &[],
                    ARITY,
                ),
                m(
                    "Range",
                    true,
                    &["func(interface {}, interface {}) bool"],
                    &[],
                    ARITY,
                ),
                m("Store", true, &["string", "string"], &[], ARITY),
                m("UnmarshalJSON", true, &["[]uint8"], &["error"], ptr_method),
                m("UnmarshalYAML", true, &["[]uint8"], &["error"], ptr_method),
            ];
            t
        }
        "sql.NullString" | "sql.NullInt32" | "sql.NullFloat64" => {
            let first = match name {
                "sql.NullString" => "String",
                "sql.NullInt32" => "Int32",
                _ => "Float64",
            };
            let mut t = strukt(name, &[first, "Valid"], true);
            t.methods = vec![
                m("Value", false, &[], &["driver.Value", "error"], null_value),
                m("Scan", true, &["interface {}"], &["error"], ptr_method),
            ];
            t
        }
        "config.ShowColumnTypes" => strukt("config.ShowColumnTypes", &["Related", "Primary"], true),
        "schema.Schema" => {
            let mut t = strukt(
                "schema.Schema",
                &[
                    "Name",
                    "Desc",
                    "Tables",
                    "Relations",
                    "Functions",
                    "Enums",
                    "Driver",
                    "Labels",
                    "Viewpoints",
                ],
                false,
            );
            t.methods = vec![
                m(
                    "MarshalJSON",
                    false,
                    &[],
                    &["[]uint8", "error"],
                    methods::nil_marshal_json,
                ),
                m(
                    "ToJSONObject",
                    false,
                    &[],
                    &["schema.SchemaJSON"],
                    methods::nil_to_json_object,
                ),
                m("Clone", true, &[], &["*schema.Schema", "error"], ptr_method),
                m(
                    "CloneWithoutViewpoints",
                    true,
                    &[],
                    &["*schema.Schema", "error"],
                    ptr_method,
                ),
                m(
                    "Filter",
                    true,
                    &["*schema.FilterOption"],
                    &["error"],
                    ptr_method,
                ),
                m(
                    "FindRelation",
                    true,
                    &["[]*schema.Column", "[]*schema.Column"],
                    &["*schema.Relation", "error"],
                    ptr_method,
                ),
                m(
                    "FindTableByName",
                    true,
                    &["string"],
                    &["*schema.Table", "error"],
                    ptr_method,
                ),
                m(
                    "FindViewpoint",
                    true,
                    &["string"],
                    &["*schema.Viewpoint", "int", "error"],
                    ARITY,
                ),
                m("HasTableWithLabels", true, &[], &["bool"], ptr_method),
                m(
                    "MatchTablesByName",
                    true,
                    &["string"],
                    &["[]*schema.Table", "error"],
                    ptr_method,
                ),
                m(
                    "NormalizeTableName",
                    true,
                    &["string"],
                    &["string"],
                    ptr_method,
                ),
                m(
                    "NormalizeTableNames",
                    true,
                    &["[]string"],
                    &["[]string"],
                    ptr_method,
                ),
                m("Repair", true, &[], &["error"], ptr_method),
                m(
                    "SeparateFunctionsThatAreIncludedOrNot",
                    true,
                    &["*schema.FilterOption"],
                    &["[]*schema.Function", "[]*schema.Function", "error"],
                    ARITY,
                ),
                m(
                    "SeparateTablesThatAreIncludedOrNot",
                    true,
                    &["*schema.FilterOption"],
                    &["[]*schema.Table", "[]*schema.Table", "error"],
                    ARITY,
                ),
                m("Sort", true, &[], &["error"], ptr_method),
            ];
            t
        }
        "schema.Table" => {
            let mut t = strukt(
                "schema.Table",
                &[
                    "Name",
                    "Type",
                    "Comment",
                    "Columns",
                    "Viewpoints",
                    "Indexes",
                    "Constraints",
                    "Triggers",
                    "Def",
                    "Labels",
                    "ReferencedTables",
                    "External",
                ],
                false,
            );
            t.methods = vec![
                m(
                    "MarshalJSON",
                    false,
                    &[],
                    &["[]uint8", "error"],
                    methods::nil_marshal_json,
                ),
                m(
                    "MarshalYAML",
                    false,
                    &[],
                    &["[]uint8", "error"],
                    methods::nil_marshal_yaml,
                ),
                m(
                    "ToJSONObject",
                    false,
                    &[],
                    &["schema.TableJSON"],
                    methods::nil_to_json_object,
                ),
                m(
                    "CollectTablesAndRelations",
                    true,
                    &["int", "bool"],
                    &["[]*schema.Table", "[]*schema.Relation", "error"],
                    ARITY,
                ),
                m(
                    "FindColumnByName",
                    true,
                    &["string"],
                    &["*schema.Column", "error"],
                    ptr_method,
                ),
                m(
                    "FindConstrainsByColumnName",
                    true,
                    &["string"],
                    &["[]*schema.Constraint"],
                    ptr_method,
                ),
                m(
                    "FindConstraintByName",
                    true,
                    &["string"],
                    &["*schema.Constraint", "error"],
                    ptr_method,
                ),
                m(
                    "FindIndexByName",
                    true,
                    &["string"],
                    &["*schema.Index", "error"],
                    ptr_method,
                ),
                m(
                    "FindTriggerByName",
                    true,
                    &["string"],
                    &["*schema.Trigger", "error"],
                    ptr_method,
                ),
                m(
                    "ShowColumn",
                    true,
                    &["string", "[]string"],
                    &["bool"],
                    ptr_method,
                ),
                m("UnmarshalJSON", true, &["[]uint8"], &["error"], ptr_method),
                m("UnmarshalYAML", true, &["[]uint8"], &["error"], ptr_method),
            ];
            t
        }
        "schema.Column" | "schema.Relation" => {
            let (fields, json): (&[&str], &str) = if name == "schema.Column" {
                (
                    &[
                        "Name",
                        "Type",
                        "Nullable",
                        "Default",
                        "Comment",
                        "ExtraDef",
                        "Occurrences",
                        "Percents",
                        "Labels",
                        "ParentRelations",
                        "ChildRelations",
                        "PK",
                        "FK",
                        "HideForER",
                    ],
                    "schema.ColumnJSON",
                )
            } else {
                (
                    &[
                        "Table",
                        "Columns",
                        "ParentTable",
                        "ParentColumns",
                        "Cardinality",
                        "ParentCardinality",
                        "Def",
                        "Virtual",
                        "HideForER",
                    ],
                    "schema.RelationJSON",
                )
            };
            let mut t = strukt(name, fields, false);
            t.methods = vec![
                m(
                    "MarshalJSON",
                    false,
                    &[],
                    &["[]uint8", "error"],
                    methods::nil_marshal_json,
                ),
                m(
                    "MarshalYAML",
                    false,
                    &[],
                    &["[]uint8", "error"],
                    methods::nil_marshal_yaml,
                ),
                m(
                    "ToJSONObject",
                    false,
                    &[],
                    &[json],
                    methods::nil_to_json_object,
                ),
                m("UnmarshalJSON", true, &["[]uint8"], &["error"], ptr_method),
                m("UnmarshalYAML", true, &["[]uint8"], &["error"], ptr_method),
            ];
            t
        }
        other if methods::ERROR_TYPES.contains(&other) => methods::error_type(other),
        other => methods::json_type(other).unwrap_or_else(|| strukt(other, &[], false)),
    };
    intern(t)
}

// ---------------------------------------------------------------------------------------
// methods

/// The struct behind a receiver (a pointer, or the value itself), with the Go panic text
/// for a nil pointer.
fn recv_struct<'a>(r: &Val<'a>) -> Result<Val<'a>, CallErr> {
    let mut v = r.clone();
    while v.kind() == Kind::Ptr {
        v = v.elem().ok_or_else(nil_deref)?;
    }
    Ok(v)
}

/// A value-receiver method called through a nil pointer (Go `panicwrap`).
fn value_recv<'a>(r: &Val<'a>, pkg_type: &str, method: &str) -> Result<Val<'a>, CallErr> {
    if r.kind() == Kind::Ptr && r.is_nil() {
        let (pkg, short) = pkg_type.rsplit_once('.').unwrap_or(("main", pkg_type));
        return Err(CallErr::Go(format!(
            "value method {pkg}.{short}.{method} called using nil *{short} pointer"
        )));
    }
    recv_struct(r)
}

fn card_string<'a>(r: &Val<'a>, _: &[V<'a>]) -> CallResult<'a> {
    let v = value_recv(r, "github.com/k1LoW/tbls/schema.Cardinality", "String")?;
    Ok(Some(Val::string(v.str())))
}

fn labels_contains<'a>(r: &Val<'a>, a: &[V<'a>]) -> CallResult<'a> {
    let v = value_recv(r, "github.com/k1LoW/tbls/schema.Labels", "Contains")?;
    let name = a[0]
        .as_ref()
        .map(|v| v.str().to_string())
        .unwrap_or_default();
    let names = label_names(Some(&v))?;
    Ok(Some(Val::bool_(names.contains(&name))))
}

fn labels_merge<'a>(r: &Val<'a>, a: &[V<'a>]) -> CallResult<'a> {
    let v = value_recv(r, "github.com/k1LoW/tbls/schema.Labels", "Merge")?;
    let name = a[0]
        .as_ref()
        .map(|v| v.str().to_string())
        .unwrap_or_default();
    let names = label_names(Some(&v))?;
    if names.contains(&name) {
        let mut out = v.clone();
        out.addr = false;
        return Ok(Some(out));
    }
    let mut items = v.slice_items();
    items.push(Val::new(
        ty("*schema.Label"),
        Data::Ptr(Some(Rc::new(BoxPointee(Val::struct_(
            ty("schema.Label"),
            vec![Val::string(&name), Val::bool_(true)],
        ))))),
    ));
    Ok(Some(Val::slice_unknown_cap(ty("schema.Labels"), items)))
}

fn null_value<'a>(r: &Val<'a>, _: &[V<'a>]) -> CallResult<'a> {
    let tn = recv_type_name(r);
    let v = value_recv(
        r,
        &format!("database/sql.{}", tn.trim_start_matches("sql.")),
        "Value",
    )?;
    let dv = ty("driver.Value");
    if !v.field(1).bool() {
        return Ok(Some(Val::iface(dv, None)));
    }
    let x = v.field(0);
    let inner = match x.kind() {
        Kind::Int32 => Val::new(types::int64(), Data::Int(x.int_val())),
        _ => x,
    };
    Ok(Some(Val::iface(dv, Some(inner))))
}

fn recv_type_name(r: &Val<'_>) -> String {
    r.ty.name.trim_start_matches('*').to_string()
}

fn first_string(a: &[V<'_>]) -> String {
    a.first()
        .and_then(|v| v.as_ref())
        .map(|v| v.str().to_string())
        .unwrap_or_default()
}

fn go_err(e: Error) -> CallErr {
    match e {
        Error::Go(m) => CallErr::Go(m),
        Error::Unsupported(u) => CallErr::Unsupported(u),
    }
}

/// The type's entry for methods implemented by [`GoStruct::call_method`]: reached only
/// with a nil receiver (Go panics dereferencing it).
fn ptr_method<'a>(r: &Val<'a>, _: &[V<'a>]) -> CallResult<'a> {
    if r.kind() == Kind::Ptr && r.is_nil() {
        return Err(nil_deref());
    }
    // Every non-nil pointer of these types is an arena object (`GoData::ptr`), whose methods
    // `GoStruct::call_method` answers; no template value reaches this.
    Err(CallErr::Go(format!(
        "tbls: method of a {} value that is not a schema object",
        r.ty.name
    )))
}

impl<'a> GoStruct<'a> {
    fn dict(&self, si: usize) -> Result<&'a Dict, CallErr> {
        self.schema(si)
            .driver
            .as_ref()
            .and_then(|d| d.meta.as_ref())
            .and_then(|m| m.dict.as_ref())
            .ok_or_else(nil_deref)
    }

    fn method(&self, name: &str, a: &[V<'a>]) -> Option<CallResult<'a>> {
        let d = self.data();
        let arg = first_string(a);
        Some(match (self.obj, name) {
            (Obj::Schema(si), "FindTableByName") => {
                let s = self.schema(si);
                s.find_table_by_name(&arg)
                    .map(|t| Some(d.ptr("*schema.Table", Obj::Table(si, t))))
                    .map_err(go_err)
            }
            // `json.Marshal` of the value (`[]byte`, nil error): compact JSON as schema-rs
            // writes it for `Schema.MarshalJSON` / `Table.MarshalJSON`.
            (Obj::Schema(si), "MarshalJSON") => {
                Ok(Some(byte_slice(&self.schema(si).marshal_json())))
            }
            (Obj::Table(si, t), "MarshalJSON") => {
                Ok(Some(byte_slice(&self.schema(si).table_marshal_json(t))))
            }
            (Obj::Schema(si), "HasTableWithLabels") => {
                Ok(Some(Val::bool_(self.schema(si).has_table_with_labels())))
            }
            (Obj::Schema(si), "MatchTablesByName") => {
                let s = self.schema(si);
                let want = s.normalize_table_name(&arg);
                let ids: Vec<TableId> = s
                    .tables
                    .iter()
                    .copied()
                    .filter(|&t| {
                        go_wildcard_match(&want, &s.normalize_table_name(&s.table(t).name))
                    })
                    .collect();
                if ids.is_empty() {
                    Err(CallErr::Go(format!("not found table '{arg}'")))
                } else {
                    let items = ids
                        .iter()
                        .map(|&t| d.ptr("*schema.Table", Obj::Table(si, t)))
                        .collect();
                    Ok(Some(Val::slice_unknown_cap(ty("[]*schema.Table"), items)))
                }
            }
            (Obj::Schema(si), "NormalizeTableName") => Ok(Some(Val::string(
                &self.schema(si).normalize_table_name(&arg),
            ))),
            (Obj::Table(si, t), "FindColumnByName") => self
                .schema(si)
                .find_column_by_name(t, &arg)
                .map(|c| Some(d.ptr("*schema.Column", Obj::Column(si, c))))
                .map_err(go_err),
            (Obj::Table(si, t), "FindIndexByName") => self
                .schema(si)
                .find_index_by_name(t, &arg)
                .map(|k| Some(d.ptr("*schema.Index", Obj::Index(si, t, k))))
                .map_err(go_err),
            (Obj::Table(si, t), "FindConstraintByName") => self
                .schema(si)
                .find_constraint_by_name(t, &arg)
                .map(|k| Some(d.ptr("*schema.Constraint", Obj::Constraint(si, t, k))))
                .map_err(go_err),
            (Obj::Table(si, t), "FindTriggerByName") => self
                .schema(si)
                .find_trigger_by_name(t, &arg)
                .map(|k| Some(d.ptr("*schema.Trigger", Obj::Trigger(si, t, k))))
                .map_err(go_err),
            (Obj::Table(si, t), "FindConstrainsByColumnName") => {
                let ks = self.schema(si).find_constrains_by_column_name(t, &arg);
                let items = ks
                    .into_iter()
                    .map(|k| d.ptr("*schema.Constraint", Obj::Constraint(si, t, k)))
                    .collect();
                Ok(Some(Val::slice_unknown_cap(
                    ty("[]*schema.Constraint"),
                    items,
                )))
            }
            (Obj::Table(si, t), "ShowColumn") => {
                let hide: Vec<String> = a
                    .get(1)
                    .and_then(|v| v.as_ref())
                    .map(|v| {
                        v.slice_items()
                            .iter()
                            .map(|x| x.str().to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(Some(Val::bool_(
                    self.schema(si).show_column(t, &arg, &hide),
                )))
            }
            (Obj::Dict(si), "Lookup") => self
                .dict(si)
                .map(|dict| Some(Val::string(dict.lookup(&arg)))),
            (Obj::Dict(si), "Dump") => self.dict(si).map(|dict| {
                let es = dict
                    .dump()
                    .into_iter()
                    .map(|(k, v)| (Val::string(&k), Val::string(&v)))
                    .collect();
                Some(Val::map(ty("map[string]string"), es))
            }),
            _ => return self.more_methods(name, a),
        })
    }

    fn null_field(&self, si: usize, c: ColumnId, which: NullKind) -> Val<'a> {
        Val::new(
            ty(which.type_name()),
            Data::Struct(Rc::new(NullField {
                ctx: self.ctx.clone(),
                si,
                col: c,
                which,
            })),
        )
    }
}

/// A Go value of the template data.
pub type GoValue<'a> = Val<'a>;

#[cfg(test)]
mod tests {
    use super::*;

    /// Go's `lcardi`/`rcardi` switch on the exact constant: aliases (`"1"`, `"*"`,
    /// `"zero or one"`) and other cases take the `default` branch (Go 1.27.3 `./tbls`,
    /// `{{ lcardi "1" }}|...` as an index template: `}|}||}||}|`).
    #[test]
    fn cardi_exact_constants() {
        let dict = Dict::default();
        let t = r#"{{ lcardi "1" }}|{{ lcardi "ZERO_OR_ONE" }}|{{ rcardi "*" }}|{{ lcardi "zero or more" }}|{{ rcardi "" }}|{{ lcardi "" }}|{{ lcardi "zero_or_one" }}{{ rcardi "one_or_more" }}"#;
        let r = execute("index", t, &dict, Val::int(0)).unwrap();
        assert!(r.err.is_none());
        assert_eq!(r.out, "}|}||}||}||o|{");
    }
}

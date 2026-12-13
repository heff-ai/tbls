//! The tbls methods a user template can call beyond the lookups of [`super`]: JSON/YAML
//! marshaling, `ToJSONObject`, `Clone`, `FindRelation`, `Filter`, and the methods that
//! change the schema in place (`Sort`, `Repair`, `sql.Null*.Scan`, `Unmarshal{JSON,YAML}`,
//! `NormalizeTableNames` of a schema slice, `Viewpoints.Merge` of a schema slice).
//!
//! Changes in place: Go's template data holds pointers into the schema tbls renders, so a
//! change made by one template is seen by the rest of that template, by every later page
//! and image of the same run and by `schema.json`. The port keeps the schemas immutable:
//! the changed schema is a copy (leaked: it lives as long as the run, like Go's), and
//! [`current`] maps the schema a caller holds to its latest copy. The outputs that render
//! several pages read [`current`] before each one (Go re-reads `s.Tables[i]` the same way).
//! One aliasing effect is not kept: a slice value a template bound to a variable before the
//! change keeps its old elements (Go's variable shares the changed backing array).

use super::*;
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------------------
// schemas changed in place

thread_local! {
    /// Schemas a template changed in place, by the address of the schema the caller holds
    /// (and of every earlier copy) -> the latest copy.
    static CHANGED: RefCell<HashMap<usize, &'static Schema>> = RefCell::new(HashMap::new());
    /// The value an `sql.Null*` field keeps after a failed `Scan` set `Valid` false (Go
    /// 1.27 leaves `String`/`Int32`/`Float64` as they were; the model's `Option` cannot), by
    /// schema address, column and field.
    static REMNANTS: RefCell<HashMap<(usize, ColumnId, u8), Remnant>> = RefCell::new(HashMap::new());
}

#[derive(Clone, PartialEq)]
enum Remnant {
    Str(String),
    Int(i32),
    Float(f64),
}

thread_local! {
    static RUN_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// One output run (`tbls doc`, `tbls out`, one diff): the schema changes templates make
/// last until the outermost run ends (they are keyed by address, which a later schema can
/// reuse). Every public output entry point opens one; nested ones share the outer run.
pub struct Run(());

impl Run {
    pub fn begin() -> Run {
        RUN_DEPTH.with(|d| d.set(d.get() + 1));
        Run(())
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let depth = RUN_DEPTH.with(|d| {
            d.set(d.get().saturating_sub(1));
            d.get()
        });
        if depth == 0 {
            crate::tmpl::clear_run_records();
            CHANGED.with(|m| m.borrow_mut().clear());
            REMNANTS.with(|r| r.borrow_mut().clear());
        }
    }
}

fn addr(s: &Schema) -> usize {
    std::ptr::from_ref(s) as usize
}

/// The schema `s` is now: `s` itself, or the copy a template changed in place.
pub fn current(s: &Schema) -> &Schema {
    match CHANGED.with(|m| m.borrow().get(&addr(s)).copied()) {
        Some(c) => c,
        None => s,
    }
}

/// A copy of `s` to change: Go's in-place state that the port keeps beside the schema is
/// written into it (group table names Go normalized in place, viewpoint schemas changed).
fn snapshot(s: &Schema) -> Schema {
    let mut c = s.clone();
    for (i, v) in c.viewpoints.iter_mut().enumerate() {
        let orig = &s.viewpoints[i];
        if groups_normalized(orig) {
            let vs = orig.schema.as_deref().unwrap_or(s);
            for g in &mut v.groups {
                vs.normalize_table_names(&mut g.tables);
            }
        }
        if let (Some(o), Some(b)) = (orig.schema.as_deref(), v.schema.as_mut()) {
            let cur = current(o);
            if !std::ptr::eq(cur, o) {
                **b = cur.clone();
            }
        }
    }
    c
}

/// Makes `new` the current form of `old` (and of every schema `old` replaced).
fn commit(old: &Schema, new: Schema) -> &'static Schema {
    let leaked: &'static Schema = Box::leak(Box::new(new));
    let o = addr(old);
    CHANGED.with(|m| {
        let mut m = m.borrow_mut();
        for v in m.values_mut() {
            if addr(v) == o {
                *v = leaked;
            }
        }
        m.insert(o, leaked);
    });
    REMNANTS.with(|r| {
        let mut r = r.borrow_mut();
        let moved: Vec<_> = r
            .iter()
            .filter(|((a, _, _), _)| *a == o)
            .map(|((_, c, k), v)| ((addr(leaked), *c, *k), v.clone()))
            .collect();
        r.extend(moved);
    });
    register_nil_groups(leaked);
    leaked
}

// ---------------------------------------------------------------------------------------
// values

/// A Go `error` holding `msg`, of dynamic type `*<pkg>.<name>` (`Error()` gives `msg`).
pub(super) fn error_val<'a>(pkg_type: &str, msg: &str) -> Val<'a> {
    let v = Val::struct_(ty(pkg_type), vec![Val::string(msg)]);
    let p = Val::new(
        types::ptr(&ty(pkg_type)),
        Data::Ptr(Some(Rc::new(BoxPointee(v)))),
    );
    Val::iface(types::error(), Some(p))
}

/// A nil `error`.
fn nil_error<'a>() -> Val<'a> {
    Val::iface(types::error(), None)
}

/// The error types [`error_val`] makes: a struct with the message and a pointer-receiver
/// `Error` method.
pub(super) fn error_type(name: &str) -> TypeInfo {
    let mut t = strukt(name, &["msg"], true);
    t.methods = vec![m("Error", true, &[], &["string"], error_method)];
    t
}

pub(super) const ERROR_TYPES: [&str; 3] = [
    "errors.errorString",
    "errors.errorWithStack",
    "json.UnmarshalTypeError",
];

fn error_method<'a>(r: &Val<'a>, _: &[V<'a>]) -> CallResult<'a> {
    let v = recv_struct(r)?;
    Ok(Some(Val::string(v.field(0).str())))
}

/// `[]byte` of a template argument.
fn arg_bytes(a: &[V<'_>]) -> Vec<u8> {
    a.first()
        .and_then(|v| v.as_ref())
        .map(|v| v.slice_items().iter().map(|x| x.uint_val() as u8).collect())
        .unwrap_or_default()
}

/// A `[]string` that is nil when `v` is empty (Go `var x []string` + `append`).
fn appended_strings<'a>(v: &[String]) -> Val<'a> {
    if v.is_empty() {
        return Val::new(ty("[]string"), Data::Slice(None));
    }
    Val::slice_unknown_cap(ty("[]string"), v.iter().map(|s| Val::string(s)).collect())
}

/// A pointer to a fresh struct value (`&x`).
fn boxed<'a>(t: &str, v: Val<'a>) -> Val<'a> {
    Val::new(types::ptr(&ty(t)), Data::Ptr(Some(Rc::new(BoxPointee(v)))))
}

fn ptrs_or_nil<'a>(t: &str, items: Vec<Val<'a>>) -> Val<'a> {
    if items.is_empty() {
        return Val::new(ty(t), Data::Slice(None));
    }
    Val::slice_unknown_cap(ty(t), items)
}

/// The struct types of `schema/json.go`.
pub(super) fn json_type(name: &str) -> Option<TypeInfo> {
    let fields: &[&str] = match name {
        "schema.SchemaJSON" => &[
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
        "schema.TableJSON" => &[
            "Name",
            "Type",
            "Comment",
            "Columns",
            "Indexes",
            "Constraints",
            "Triggers",
            "Def",
            "Labels",
            "ReferencedTables",
        ],
        "schema.ColumnJSON" => &[
            "Name", "Type", "Nullable", "Default", "ExtraDef", "Labels", "Comment",
        ],
        "schema.RelationJSON" => &[
            "Table",
            "Columns",
            "Cardinality",
            "ParentTable",
            "ParentColumns",
            "ParentCardinality",
            "Def",
            "Virtual",
        ],
        "schema.DriverJSON" => &["Name", "DatabaseVersion", "Meta"],
        "schema.DriverMetaJSON" => &["CurrentSchema", "SearchPaths", "Dict"],
        _ => return None,
    };
    Some(strukt(name, fields, name == "schema.DriverJSON"))
}

impl<'a> GoStruct<'a> {
    fn field_of(&self, obj: Obj, i: usize) -> Result<Val<'a>, CallErr> {
        GoStruct {
            ctx: self.ctx.clone(),
            obj,
        }
        .field_value(i)
    }

    /// `Column.ToJSONObject()`.
    fn column_json(&self, si: usize, c: ColumnId) -> Result<Val<'a>, CallErr> {
        let col = self.schema(si).column(c);
        let default = match &col.default {
            Some(d) => Val::new(
                ty("*string"),
                Data::Ptr(Some(Rc::new(BoxPointee(Val::string(d))))),
            ),
            None => nil_ptr("*string"),
        };
        Ok(Val::struct_(
            ty("schema.ColumnJSON"),
            vec![
                s_val(&col.name),
                s_val(&col.r#type),
                b_val(col.nullable),
                default,
                s_val(&col.extra_def),
                self.field_of(Obj::Column(si, c), 8)?,
                s_val(&col.comment),
            ],
        ))
    }

    /// `Table.ToJSONObject()`.
    fn table_json(&self, si: usize, t: TableId) -> Result<Val<'a>, CallErr> {
        let s = self.schema(si);
        let tb = s.table(t);
        let refs: Vec<String> = tb
            .referenced_tables
            .iter()
            .map(|&r| s.table(r).name.clone())
            .collect();
        let mut cols = Vec::new();
        for &c in &tb.columns {
            cols.push(boxed("schema.ColumnJSON", self.column_json(si, c)?));
        }
        let obj = Obj::Table(si, t);
        Ok(Val::struct_(
            ty("schema.TableJSON"),
            vec![
                s_val(&tb.name),
                s_val(&tb.r#type),
                s_val(&tb.comment),
                ptrs_or_nil("[]*schema.ColumnJSON", cols),
                self.field_of(obj, 5)?,
                self.field_of(obj, 6)?,
                self.field_of(obj, 7)?,
                s_val(&tb.def),
                self.field_of(obj, 9)?,
                appended_strings(&refs),
            ],
        ))
    }

    /// `Relation.ToJSONObject()`.
    fn relation_json(&self, si: usize, r: RelationId) -> Val<'a> {
        let s = self.schema(si);
        let rel = s.relation(r);
        let names = |cs: &[ColumnId]| -> Vec<String> {
            cs.iter().map(|&c| s.column(c).name.clone()).collect()
        };
        Val::struct_(
            ty("schema.RelationJSON"),
            vec![
                s_val(&s.table(rel.table).name),
                appended_strings(&names(&rel.columns)),
                s_val(rel.cardinality.as_str()),
                s_val(&s.table(rel.parent_table).name),
                appended_strings(&names(&rel.parent_columns)),
                s_val(rel.parent_cardinality.as_str()),
                s_val(&rel.def),
                b_val(rel.is_virtual),
            ],
        )
    }

    /// `(*DriverMeta).ToJSONObject()` (`nil` for a nil receiver).
    fn driver_meta_json(&self, si: usize) -> Val<'a> {
        let Some(m) = self
            .schema(si)
            .driver
            .as_ref()
            .and_then(|d| d.meta.as_ref())
        else {
            return nil_ptr("*schema.DriverMetaJSON");
        };
        let dict = match &m.dict {
            Some(d) => Val::map(
                ty("map[string]string"),
                d.dump()
                    .into_iter()
                    .map(|(k, v)| (Val::string(&k), Val::string(&v)))
                    .collect(),
            ),
            None => Val::new(ty("map[string]string"), Data::Map(None)),
        };
        boxed(
            "schema.DriverMetaJSON",
            Val::struct_(
                ty("schema.DriverMetaJSON"),
                vec![s_val(&m.current_schema), strings_val(&m.search_paths), dict],
            ),
        )
    }

    /// `(*Driver).ToJSONObject()` (`nil` for a nil receiver).
    fn driver_json(&self, si: usize) -> Val<'a> {
        let Some(d) = self.schema(si).driver.as_ref() else {
            return nil_ptr("*schema.DriverJSON");
        };
        boxed(
            "schema.DriverJSON",
            Val::struct_(
                ty("schema.DriverJSON"),
                vec![
                    s_val(&d.name),
                    s_val(&d.database_version),
                    self.driver_meta_json(si),
                ],
            ),
        )
    }

    /// `Schema.ToJSONObject()`.
    fn schema_json(&self, si: usize) -> Result<Val<'a>, CallErr> {
        let s = self.schema(si);
        let mut tables = Vec::new();
        for &t in &s.tables {
            tables.push(boxed("schema.TableJSON", self.table_json(si, t)?));
        }
        let relations = s
            .relations
            .iter()
            .map(|&r| boxed("schema.RelationJSON", self.relation_json(si, r)))
            .collect();
        let obj = Obj::Schema(si);
        Ok(Val::struct_(
            ty("schema.SchemaJSON"),
            vec![
                s_val(&s.name),
                s_val(&s.desc),
                ptrs_or_nil("[]*schema.TableJSON", tables),
                ptrs_or_nil("[]*schema.RelationJSON", relations),
                self.field_of(obj, 4)?,
                self.field_of(obj, 5)?,
                self.driver_json(si),
                self.field_of(obj, 7)?,
                self.field_of(obj, 8)?,
            ],
        ))
    }

    /// The arena object a pointer argument points to (one of this execution's objects).
    fn obj_of(&self, v: &Val<'a>) -> Option<Obj> {
        let Data::Ptr(Some(p)) = &v.data else {
            return None;
        };
        let id = p.id();
        self.ctx
            .ids
            .borrow()
            .iter()
            .find(|(_, n)| **n == id)
            .map(|(o, _)| *o)
    }

    /// Changes schema `si` in place (see the module documentation): `f` changes a copy,
    /// which becomes the schema every later read sees.
    fn change<R>(&self, si: usize, f: impl FnOnce(&mut Schema) -> R) -> R {
        let old = self.schema(si);
        let mut c = snapshot(old);
        let r = f(&mut c);
        let new = commit(old, c);
        self.ctx.schemas.borrow_mut()[si] = new;
        r
    }

    /// Methods of [`super::GoStruct::method`] beyond the lookups.
    pub(super) fn more_methods(&self, name: &str, a: &[V<'a>]) -> Option<CallResult<'a>> {
        let d = self.data();
        Some(match (self.obj, name) {
            (Obj::Schema(si), "ToJSONObject") => self.schema_json(si).map(Some),
            (Obj::Schema(si), "Clone" | "CloneWithoutViewpoints") => {
                let s = self.schema(si);
                let r = if name == "Clone" {
                    s.clone_schema()
                } else {
                    s.clone_without_viewpoints()
                };
                match r {
                    Ok(c) => {
                        let leaked: &'static Schema = Box::leak(Box::new(c));
                        register_nil_groups(leaked);
                        Ok(Some(d.schema_ptr(leaked)))
                    }
                    Err(e) => Err(CallErr::Go(e.to_string())),
                }
            }
            // `opt.Include` of the nil `*FilterOption` (no template value of that type can be
            // anything but nil).
            (Obj::Schema(_), "Filter") => Err(nil_deref()),
            (Obj::Schema(si), "FindRelation") => self.find_relation(si, a),
            (Obj::Schema(si), "Sort") => self.sort(si),
            (Obj::Schema(si), "Repair") => {
                let r = self.change(si, Schema::repair);
                Ok(Some(match r {
                    Ok(()) => nil_error(),
                    Err(e) => error_val("errors.errorWithStack", &e.to_string()),
                }))
            }
            (Obj::Schema(si), "NormalizeTableNames") => self.normalize_table_names(si, a),
            (Obj::Table(si, t), "MarshalYAML") => yaml_bytes(
                output_yaml_rs::schema_yaml::table_marshal_yaml(self.schema(si), t),
            ),
            (Obj::Table(si, t), "ToJSONObject") => self.table_json(si, t).map(Some),
            (Obj::Column(si, c), "MarshalJSON") => {
                Ok(Some(byte_slice(&self.schema(si).column_marshal_json(c))))
            }
            (Obj::Column(si, c), "MarshalYAML") => yaml_bytes(
                output_yaml_rs::schema_yaml::column_marshal_yaml(self.schema(si), c),
            ),
            (Obj::Column(si, c), "ToJSONObject") => self.column_json(si, c).map(Some),
            (Obj::Relation(si, r), "MarshalJSON") => {
                Ok(Some(byte_slice(&self.schema(si).relation_marshal_json(r))))
            }
            (Obj::Relation(si, r), "MarshalYAML") => yaml_bytes(
                output_yaml_rs::schema_yaml::relation_marshal_yaml(self.schema(si), r),
            ),
            (Obj::Relation(si, r), "ToJSONObject") => Ok(Some(self.relation_json(si, r))),
            (Obj::Driver(si), "ToJSONObject") => Ok(Some(self.driver_json(si))),
            (Obj::DriverMeta(si), "ToJSONObject") => Ok(Some(self.driver_meta_json(si))),
            (Obj::Dict(si), "MarshalJSON") => self
                .dict(si)
                .map(|dict| Some(byte_slice(&string_map_json(&dict.dump())))),
            (Obj::Dict(si), "MarchalYAML") => match self.dict(si) {
                Ok(dict) => yaml_bytes(output_yaml_rs::schema_yaml::string_map_yaml(&dict.dump())),
                Err(e) => Err(e),
            },
            (
                Obj::Table(..) | Obj::Column(..) | Obj::Relation(..) | Obj::Dict(..),
                "UnmarshalJSON" | "UnmarshalYAML",
            ) => self.unmarshal(name, a),
            // `vs[i] = in` of `Viewpoints.Merge` on a slice of this schema's viewpoints.
            (Obj::Viewpoint(si, k), REPLACE_VIEWPOINT) => {
                let src = a
                    .first()
                    .and_then(|v| v.as_ref())
                    .and_then(|v| self.obj_of(v));
                if let Some(Obj::Viewpoint(si2, k2)) = src
                    && (si2, k2) != (si, k)
                {
                    let v = self.schema(si2).viewpoints[k2].clone();
                    self.change(si, |c| c.viewpoints[k] = v);
                }
                Ok(None)
            }
            _ => return None,
        })
    }

    /// `Schema.FindRelation(cs, pcs)`: by pointer identity, as Go compares `*Column`s.
    fn find_relation(&self, si: usize, a: &[V<'a>]) -> CallResult<'a> {
        let objs = |v: &V<'a>| -> Vec<Option<Obj>> {
            v.as_ref()
                .map(|v| v.slice_items().iter().map(|x| self.obj_of(x)).collect())
                .unwrap_or_default()
        };
        let cs = objs(a.first().unwrap_or(&None));
        let pcs = objs(a.get(1).unwrap_or(&None));
        let s = self.schema(si);
        let has = |set: &[Option<Obj>], c: ColumnId| set.contains(&Some(Obj::Column(si, c)));
        for &rid in &s.relations {
            let r = s.relation(rid);
            if r.columns.len() != cs.len() || r.parent_columns.len() != pcs.len() {
                continue;
            }
            if r.columns.iter().all(|&c| has(&cs, c))
                && r.parent_columns.iter().all(|&c| has(&pcs, c))
            {
                return Ok(Some(
                    self.data().ptr("*schema.Relation", Obj::Relation(si, rid)),
                ));
            }
        }
        // fmt.Errorf("not found relation '%v, %v'", cs, pcs): `%v` of a `[]*Column` prints
        // each pointer's address (Go's heap address; the port's fixed one, as in fmt).
        let addrs = |n: usize| -> String {
            let one = format!("0x{:x}", gotemplate::fmt::PTR_ADDR_PLACEHOLDER);
            format!("[{}]", vec![one; n].join(" "))
        };
        Err(CallErr::Go(format!(
            "not found relation '{}, {}'",
            addrs(cs.len()),
            addrs(pcs.len())
        )))
    }

    /// `Schema.Sort()`: a nil element in a slice it sorts (two or more elements) makes Go
    /// panic in the comparison (`error calling Sort: runtime error: ...`).
    fn sort(&self, si: usize) -> CallResult<'a> {
        let s = self.schema(si);
        let n = s.nil_elements();
        let nil_in = |len: usize, set: Option<&std::collections::BTreeSet<usize>>| {
            len >= 2 && set.is_some_and(|x| !x.is_empty())
        };
        if nil_in(s.enums.len(), Some(&n.enums))
            || s.tables
                .iter()
                .any(|&t| nil_in(s.table(t).triggers.len(), n.table_triggers.get(&t)))
        {
            return Err(nil_deref());
        }
        self.change(si, |c| {
            // Viewpoints move: their nil groups (by viewpoint position) move with them.
            let order: Vec<usize> = {
                let _go_bytes =
                    schema_rs::gostr::Scope::new(c.holds_go_bytes() || schema_rs::gostr::active());
                let mut idx: Vec<usize> = (0..c.viewpoints.len()).collect();
                idx.sort_by(|&x, &y| {
                    schema_rs::gostr::go_cmp(&c.viewpoints[x].name, &c.viewpoints[y].name)
                });
                idx
            };
            let groups = std::mem::take(&mut c.nil_elements_mut().viewpoint_groups);
            let _ = c.sort();
            for (new, old) in order.iter().enumerate() {
                if let Some(set) = groups.get(old) {
                    c.nil_elements_mut()
                        .viewpoint_groups
                        .insert(new, set.clone());
                }
            }
        });
        Ok(Some(nil_error()))
    }

    /// `Schema.NormalizeTableNames(names)`: rewrites `names` in place and returns it. When
    /// the slice is a field of a schema (a viewpoint's or group's tables, ...), the field
    /// changes.
    fn normalize_table_names(&self, si: usize, a: &[V<'a>]) -> CallResult<'a> {
        let s = self.schema(si);
        let Some(v) = a.first().cloned().flatten() else {
            return Ok(Some(Val::new(ty("[]string"), Data::Slice(None))));
        };
        let names: Vec<String> = v
            .slice_items()
            .iter()
            .map(|x| x.str().to_string())
            .collect();
        let mut normalized = names.clone();
        s.normalize_table_names(&mut normalized);
        if normalized == names {
            let mut v = v;
            v.addr = false;
            return Ok(Some(v));
        }
        if let Data::Slice(Some(sl)) = &v.data
            && let Some((osi, field)) = self.string_field_of(sl)
        {
            let (off, new) = (sl.off, normalized.clone());
            self.change(osi, |c| field.write(c, off, &new));
        }
        Ok(Some(strings_val(&normalized)))
    }

    /// The schema field a `[]string` value was read from ([`GoData::field_strings`]).
    fn string_field_of(&self, sl: &Slice<'a>) -> Option<(usize, StrField)> {
        let key = Rc::as_ptr(&sl.items) as usize;
        self.ctx
            .strings
            .borrow()
            .get(&key)
            .map(|(_, si, f)| (*si, *f))
    }
}

/// The name of the hidden method `Viewpoints.Merge` writes a slot with (not an identifier,
/// so no template can call it).
pub(super) const REPLACE_VIEWPOINT: &str = "\u{0}replace viewpoint";

/// A `[]string` field of a schema object that [`GoStruct::normalize_table_names`] can
/// rewrite in place.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum StrField {
    ViewpointTables(usize),
    ViewpointLabels(usize),
    GroupTables(usize, usize),
    GroupLabels(usize, usize),
    IndexColumns(TableId, usize),
    ConstraintColumns(TableId, usize),
    ConstraintReferencedColumns(TableId, usize),
    EnumValues(usize),
    SearchPaths,
}

impl StrField {
    fn write(self, c: &mut Schema, off: usize, new: &[String]) {
        let set = |v: &mut Vec<String>| {
            for (i, n) in new.iter().enumerate() {
                if let Some(x) = v.get_mut(off + i) {
                    x.clone_from(n);
                }
            }
        };
        match self {
            StrField::ViewpointTables(k) => set(&mut c.viewpoints[k].tables),
            StrField::ViewpointLabels(k) => set(&mut c.viewpoints[k].labels),
            StrField::GroupTables(k, g) => set(&mut c.viewpoints[k].groups[g].tables),
            StrField::GroupLabels(k, g) => set(&mut c.viewpoints[k].groups[g].labels),
            StrField::IndexColumns(t, k) => {
                if let Some(v) = c.table_mut(t).indexes[k].columns.as_mut() {
                    set(v);
                }
            }
            StrField::ConstraintColumns(t, k) => set(&mut c.table_mut(t).constraints[k].columns),
            StrField::ConstraintReferencedColumns(t, k) => {
                set(&mut c.table_mut(t).constraints[k].referenced_columns)
            }
            StrField::EnumValues(k) => {
                if let Some(v) = c.enums[k].values.as_mut() {
                    set(v);
                }
            }
            StrField::SearchPaths => {
                if let Some(m) = c.driver.as_mut().and_then(|d| d.meta.as_mut()) {
                    set(&mut m.search_paths);
                }
            }
        }
    }
}

impl<'a> GoData<'a> {
    /// A `[]string` field of schema `si`, remembered as such ([`StrField`]).
    pub(super) fn field_strings(&self, si: usize, f: StrField, v: &[String]) -> Val<'a> {
        let val = strings_val(v);
        if let Data::Slice(Some(sl)) = &val.data {
            let key = Rc::as_ptr(&sl.items) as usize;
            self.ctx
                .strings
                .borrow_mut()
                .insert(key, (sl.items.clone(), si, f));
        }
        val
    }
}

fn yaml_bytes<'a>(r: Result<Vec<u8>>) -> CallResult<'a> {
    match r {
        Ok(b) => Ok(Some(byte_slice(&b))),
        Err(Error::Go(m)) => Err(CallErr::Go(m)),
        Err(Error::Unsupported(u)) => Err(CallErr::Unsupported(u)),
    }
}

/// Go `json.Marshal(map[string]string)`: keys sorted, HTML-escaped strings.
fn string_map_json(m: &BTreeMap<String, String>) -> Vec<u8> {
    let mut out = String::from("{");
    let mut keys: Vec<&String> = m.keys().collect();
    keys.sort_by(|a, b| schema_rs::gostr::go_cmp(a, b));
    for (i, k) in keys.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&schema_rs::go_json_string(k));
        out.push(':');
        out.push_str(&schema_rs::go_json_string(&m[*k]));
    }
    out.push('}');
    schema_rs::gostr::go_bytes(&out).into_owned()
}

// ---------------------------------------------------------------------------------------
// sql.Null*: fields of a column that `Scan` changes in place

/// `Column.Default` (`sql.NullString`), `.Occurrences` (`sql.NullInt32`) or `.Percents`
/// (`sql.NullFloat64`) of a column, read from the current schema.
pub(super) struct NullField<'a> {
    pub(super) ctx: Rc<Ctx<'a>>,
    pub(super) si: usize,
    pub(super) col: ColumnId,
    pub(super) which: NullKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum NullKind {
    String,
    Int32,
    Float64,
}

impl NullKind {
    pub(super) fn type_name(self) -> &'static str {
        match self {
            NullKind::String => "sql.NullString",
            NullKind::Int32 => "sql.NullInt32",
            NullKind::Float64 => "sql.NullFloat64",
        }
    }
}

impl<'a> NullField<'a> {
    fn schema(&self) -> &'a Schema {
        self.ctx.schemas.borrow()[self.si]
    }

    fn remnant(&self) -> Option<Remnant> {
        let key = (addr(self.schema()), self.col, self.which as u8);
        REMNANTS.with(|r| r.borrow().get(&key).cloned())
    }

    /// `(value, Valid)`.
    fn parts(&self) -> (Val<'a>, bool) {
        let c = self.schema().column(self.col);
        let rem = self.remnant();
        match self.which {
            NullKind::String => {
                let kept = match rem {
                    Some(Remnant::Str(s)) => s,
                    _ => String::new(),
                };
                (
                    Val::string(c.default.as_deref().unwrap_or(&kept)),
                    c.default.is_some(),
                )
            }
            NullKind::Int32 => {
                let kept = match rem {
                    Some(Remnant::Int(i)) => i,
                    _ => 0,
                };
                (
                    Val::new(
                        types::int32(),
                        Data::Int(i64::from(c.occurrences.unwrap_or(kept))),
                    ),
                    c.occurrences.is_some(),
                )
            }
            NullKind::Float64 => {
                let kept = match rem {
                    Some(Remnant::Float(f)) => f,
                    _ => 0.0,
                };
                (
                    Val::float64(c.percents.unwrap_or(kept)),
                    c.percents.is_some(),
                )
            }
        }
    }

    /// `(*sql.NullX).Scan(value)`.
    fn scan(&self, a: &[V<'a>]) -> Val<'a> {
        let mut src = a.first().cloned().flatten();
        while let Some(v) = &src
            && v.kind() == Kind::Interface
        {
            src = v.elem();
        }
        let col = self.col;
        let which = self.which;
        let st = GoStruct {
            ctx: self.ctx.clone(),
            obj: Obj::Column(self.si, col),
        };
        // What the field holds now (its value also when not Valid).
        let (old, _) = self.parts();
        // Go 1.27: nil sets the zero value and Valid false; otherwise the converted value
        // and Valid true, or on a conversion error Valid false and the value unchanged.
        let conv: Option<std::result::Result<Remnant, String>> =
            src.as_ref().map(|src| match which {
                NullKind::String => assign_string(src).map(Remnant::Str),
                NullKind::Int32 => parse_int32(&as_string(src), src).map(Remnant::Int),
                NullKind::Float64 => parse_float64(&as_string(src), src).map(Remnant::Float),
            });
        let kept = match which {
            NullKind::String => Remnant::Str(old.str().to_string()),
            NullKind::Int32 => Remnant::Int(old.int_val() as i32),
            NullKind::Float64 => Remnant::Float(old.float_val()),
        };
        let (value, remnant, err) = match conv {
            None => (None, None, None),
            Some(Ok(v)) => (Some(v), None, None),
            Some(Err(e)) => (None, Some(kept), Some(e)),
        };
        st.change(self.si, |c| {
            let cm = c.column_mut(col);
            match (which, value) {
                (NullKind::String, Some(Remnant::Str(v))) => cm.default = Some(v),
                (NullKind::String, _) => cm.default = None,
                (NullKind::Int32, Some(Remnant::Int(v))) => cm.occurrences = Some(v),
                (NullKind::Int32, _) => cm.occurrences = None,
                (NullKind::Float64, Some(Remnant::Float(v))) => cm.percents = Some(v),
                (NullKind::Float64, _) => cm.percents = None,
            }
        });
        let key = (addr(self.schema()), col, which as u8);
        REMNANTS.with(|r| {
            let mut r = r.borrow_mut();
            match remnant {
                Some(v) => r.insert(key, v),
                None => r.remove(&key),
            };
        });
        match err {
            None => nil_error(),
            Some(m) => error_val("errors.errorString", &m),
        }
    }
}

impl<'a> StructData<'a> for NullField<'a> {
    fn field(&self, i: usize) -> Val<'a> {
        let (v, valid) = self.parts();
        if i == 0 { v } else { b_val(valid) }
    }

    fn call_method(&self, name: &str, args: &[V<'a>]) -> Option<CallResult<'a>> {
        (name == "Scan").then(|| Ok(Some(self.scan(args))))
    }
}

/// Go `%T` of a value.
fn type_of(v: &Val<'_>) -> String {
    v.ty.name.clone()
}

/// Go `fmt.Sprintf("%v", v)`.
fn sprint_v(v: &Val<'_>) -> String {
    gotemplate::fmt::sprintf("%v", &[Some(v.clone())]).unwrap_or_default()
}

/// `database/sql.asString`.
fn as_string(v: &Val<'_>) -> String {
    let k = v.kind();
    if k == Kind::String {
        return v.str().to_string();
    }
    if v.ty.name == "[]uint8" {
        return String::from_utf8_lossy(&bytes_of(v)).into_owned();
    }
    if k.is_int() {
        return v.int_val().to_string();
    }
    if k.is_uint() {
        return v.uint_val().to_string();
    }
    if k == Kind::Float64 || k == Kind::Float32 {
        let bits = if k == Kind::Float32 { 32 } else { 64 };
        return gotemplate::fmt::format_float_bits(v.float_val(), b'g', -1, bits)
            .unwrap_or_default();
    }
    if k == Kind::Bool {
        return v.bool().to_string();
    }
    sprint_v(v)
}

fn bytes_of(v: &Val<'_>) -> Vec<u8> {
    v.slice_items().iter().map(|x| x.uint_val() as u8).collect()
}

/// `convertAssign(&ns.String, src)` with `src` non-nil.
fn assign_string(src: &Val<'_>) -> std::result::Result<String, String> {
    let k = src.kind();
    if k == Kind::String {
        // A string or a type whose kind is string (converted, like `schema.Cardinality`).
        return Ok(src.str().to_string());
    }
    if src.ty.name == "[]uint8" {
        return Ok(String::from_utf8_lossy(&bytes_of(src)).into_owned());
    }
    if k == Kind::Bool || k.is_int() || k.is_uint() || k == Kind::Float32 || k == Kind::Float64 {
        return Ok(as_string(src));
    }
    Err(format!(
        "unsupported Scan, storing driver.Value type {} into type *string",
        type_of(src)
    ))
}

fn parse_int32(s: &str, src: &Val<'_>) -> std::result::Result<i32, String> {
    // A source of kind int32 is assigned as is; any other goes through asString.
    if src.kind() == Kind::Int32 {
        return Ok(src.int_val() as i32);
    }
    match s.parse::<i64>() {
        Ok(v) if i32::try_from(v).is_ok() => Ok(v as i32),
        Ok(_) => Err(conv_error(src, s, "int32", "value out of range")),
        Err(e) => {
            let why = match e.kind() {
                std::num::IntErrorKind::PosOverflow | std::num::IntErrorKind::NegOverflow => {
                    "value out of range"
                }
                _ => "invalid syntax",
            };
            Err(conv_error(src, s, "int32", why))
        }
    }
}

fn parse_float64(s: &str, src: &Val<'_>) -> std::result::Result<f64, String> {
    if src.kind() == Kind::Float64 {
        return Ok(src.float_val());
    }
    match goyaml::gostr::go_parse_float(s) {
        Ok(v) => Ok(v),
        Err(goyaml::gostr::NumErr::Range) => {
            Err(conv_error(src, s, "float64", "value out of range"))
        }
        Err(goyaml::gostr::NumErr::Syntax) => Err(conv_error(src, s, "float64", "invalid syntax")),
    }
}

fn conv_error(src: &Val<'_>, s: &str, kind: &str, why: &str) -> String {
    format!(
        "converting driver.Value type {} ({}) to a {kind}: {why}",
        type_of(src),
        gotemplate::fmt::quote(s)
    )
}

// ---------------------------------------------------------------------------------------
// nil receivers (the type's method entries; a non-nil receiver is answered above)

/// A value-receiver method of a schema type called through a nil pointer: Go's `panicwrap`.
pub(super) fn nil_value_method<'a>(r: &Val<'a>, _: &[V<'a>]) -> CallResult<'a> {
    let t = r.ty.name.trim_start_matches('*').to_string();
    let short = t.rsplit_once('.').map_or(t.as_str(), |(_, s)| s);
    let method = THIS_METHOD.with(|m| m.borrow().clone());
    value_recv(r, &format!("github.com/k1LoW/tbls/schema.{short}"), &method)?;
    Err(internal(
        "value method of a value that is not a schema object",
    ))
}

thread_local! {
    /// The method [`nil_value_method`] stands for (set by its per-method wrappers).
    static THIS_METHOD: RefCell<String> = const { RefCell::new(String::new()) };
}

macro_rules! value_method_entries {
    ($($f:ident => $name:literal),* $(,)?) => {
        $(
            pub(super) fn $f<'a>(r: &Val<'a>, a: &[V<'a>]) -> CallResult<'a> {
                THIS_METHOD.with(|m| *m.borrow_mut() = $name.to_string());
                nil_value_method(r, a)
            }
        )*
    };
}

value_method_entries! {
    nil_marshal_json => "MarshalJSON",
    nil_marshal_yaml => "MarshalYAML",
    nil_to_json_object => "ToJSONObject",
}

/// `(*Driver).ToJSONObject()` / `(*DriverMeta).ToJSONObject()` on a nil receiver: `nil`.
pub(super) fn nil_driver_json<'a>(r: &Val<'a>, _: &[V<'a>]) -> CallResult<'a> {
    if r.kind() == Kind::Ptr && r.is_nil() {
        let t = if r.ty.name == "*schema.Driver" {
            "*schema.DriverJSON"
        } else {
            "*schema.DriverMetaJSON"
        };
        return Ok(Some(nil_ptr(t)));
    }
    Err(internal(
        "ToJSONObject of a value that is not a schema object",
    ))
}

/// A method signature `gotemplate` refuses before calling it (no result, or three: Go's
/// `goodFunc`), so its entry is never run.
pub(super) fn refused_by_arity<'a>(_: &Val<'a>, _: &[V<'a>]) -> CallResult<'a> {
    Err(internal("a method text/template cannot call was called"))
}

/// An invariant of the port failed (never a Go behaviour).
fn internal(why: &str) -> CallErr {
    CallErr::Go(format!("tbls: internal error: {why}"))
}

/// `Viewpoints.Merge(in)` (value receiver): `vs[i] = in` for the first viewpoint with
/// `in`'s name (written into the schema when `vs` holds the schema's viewpoints), else
/// `append(vs, in)`.
pub(super) fn viewpoints_merge<'a>(r: &Val<'a>, a: &[V<'a>]) -> CallResult<'a> {
    let input = a.first().cloned().flatten();
    let in_name = |inp: &Option<Val<'a>>| -> Result<String, CallErr> {
        let v = inp.as_ref().and_then(|v| v.elem()).ok_or_else(nil_deref)?;
        Ok(v.field(1).str().to_string())
    };
    let vs = value_recv(r, "github.com/k1LoW/tbls/schema.Viewpoints", "Merge")?;
    let mut items = vs.slice_items();
    for i in 0..items.len() {
        let v = items[i].elem().ok_or_else(nil_deref)?;
        if v.field(1).str() == in_name(&input)? {
            // Write the slot (a schema's viewpoint is changed in place).
            if let Data::Struct(sd) = &v.data {
                let arg = input.clone();
                if let Some(Err(e)) = sd.call_method(REPLACE_VIEWPOINT, &[arg]) {
                    return Err(e);
                }
            }
            items[i] = input
                .clone()
                .unwrap_or_else(|| nil_ptr("*schema.Viewpoint"));
            return Ok(Some(Val::slice_unknown_cap(ty("schema.Viewpoints"), items)));
        }
    }
    items.push(input.unwrap_or_else(|| nil_ptr("*schema.Viewpoint")));
    Ok(Some(Val::slice_unknown_cap(ty("schema.Viewpoints"), items)))
}

// ---------------------------------------------------------------------------------------
// UnmarshalJSON / UnmarshalYAML of Table, Column, Relation and dict.Dict

/// A column as `Column.Unmarshal*` reads it (the fields of its anonymous struct).
#[derive(Default, Clone)]
struct ColumnIn {
    name: String,
    r#type: String,
    nullable: bool,
    default: Option<String>,
    comment: String,
    extra_def: String,
    /// `None` elements are nil pointers.
    labels: Vec<Option<schema_rs::Label>>,
}

#[derive(Default)]
struct TableIn {
    name: String,
    r#type: String,
    comment: String,
    columns: Vec<ColumnIn>,
    indexes: Vec<schema_rs::Index>,
    constraints: Vec<schema_rs::Constraint>,
    triggers: Vec<Option<schema_rs::Trigger>>,
    def: String,
    labels: Vec<Option<schema_rs::Label>>,
    referenced_tables: Vec<String>,
}

#[derive(Default)]
struct RelationIn {
    table: String,
    columns: Vec<String>,
    cardinality: String,
    parent_table: String,
    parent_columns: Vec<String>,
    parent_cardinality: String,
    def: String,
    is_virtual: bool,
}

/// What an `Unmarshal*` decoded (Go assigns it only when decoding succeeded).
enum Decoded {
    Table(TableIn),
    Column(ColumnIn),
    Relation(RelationIn),
    Dict(Vec<(String, String)>),
}

/// Go `reflect.Type.String()` of an anonymous struct: `struct { F T "tag"; ... }`.
fn anon_struct(fields: &[(&str, &str, &str)]) -> String {
    let parts: Vec<String> = fields
        .iter()
        .map(|(n, t, tag)| format!("{n} {t} {}", gotemplate::fmt::quote(tag)))
        .collect();
    format!("struct {{ {} }}", parts.join("; "))
}

fn table_anon(json: bool) -> String {
    let k = if json { "json" } else { "yaml" };
    let tag =
        |name: &str, omit: bool| format!("{k}:\"{name}{}\"", if omit { ",omitempty" } else { "" });
    let refs = if json {
        "referenced_tables"
    } else {
        "referencedTables"
    };
    let f = [
        ("Name", "string", tag("name", false)),
        ("Type", "string", tag("type", false)),
        ("Comment", "string", tag("comment", true)),
        ("Columns", "[]*schema.Column", tag("columns", false)),
        ("Indexes", "[]*schema.Index", tag("indexes", true)),
        (
            "Constraints",
            "[]*schema.Constraint",
            tag("constraints", true),
        ),
        ("Triggers", "[]*schema.Trigger", tag("triggers", true)),
        ("Def", "string", tag("def", true)),
        ("Labels", "schema.Labels", tag("labels", true)),
        ("ReferencedTables", "[]string", tag(refs, true)),
    ];
    let f: Vec<(&str, &str, &str)> = f.iter().map(|(a, b, c)| (*a, *b, c.as_str())).collect();
    anon_struct(&f)
}

fn column_anon(json: bool) -> String {
    let k = if json { "json" } else { "yaml" };
    let tag =
        |name: &str, omit: bool| format!("{k}:\"{name}{}\"", if omit { ",omitempty" } else { "" });
    let extra = if json { "extra_def" } else { "extraDef" };
    let mut f = vec![
        ("Name", "string", tag("name", false)),
        ("Type", "string", tag("type", false)),
        ("Nullable", "bool", tag("nullable", false)),
        ("Default", "*string", tag("default", true)),
    ];
    if json {
        f.push(("Comment", "string", tag("comment", true)));
        f.push(("ExtraDef", "string", tag(extra, true)));
        f.push(("Labels", "schema.Labels", tag("labels", true)));
    } else {
        f.push(("Comment", "string", tag("comment", true)));
        f.push(("ExtraDef", "string", tag(extra, true)));
        f.push(("Labels", "schema.Labels", tag("labels", true)));
        f.push((
            "ParentRelations",
            "[]*schema.Relation",
            "yaml:\"-\"".to_string(),
        ));
        f.push((
            "ChildRelations",
            "[]*schema.Relation",
            "yaml:\"-\"".to_string(),
        ));
    }
    let f: Vec<(&str, &str, &str)> = f.iter().map(|(a, b, c)| (*a, *b, c.as_str())).collect();
    anon_struct(&f)
}

fn relation_anon(json: bool) -> String {
    let k = if json { "json" } else { "yaml" };
    let tag =
        |name: &str, omit: bool| format!("{k}:\"{name}{}\"", if omit { ",omitempty" } else { "" });
    let (pt, pc, pcard) = if json {
        ("parent_table", "parent_columns", "parent_cardinality")
    } else {
        ("parentTable", "parentColumns", "parentCardinality")
    };
    let virt = if json {
        tag("virtual", true)
    } else {
        tag("virtual", false)
    };
    let f = [
        ("Table", "string", tag("table", false)),
        ("Columns", "[]string", tag("columns", false)),
        ("Cardinality", "string", tag("cardinality", true)),
        ("ParentTable", "string", tag(pt, false)),
        ("ParentColumns", "[]string", tag(pc, false)),
        ("ParentCardinality", "string", tag(pcard, true)),
        ("Def", "string", tag("def", false)),
        ("Virtual", "bool", virt),
    ];
    let f: Vec<(&str, &str, &str)> = f.iter().map(|(a, b, c)| (*a, *b, c.as_str())).collect();
    anon_struct(&f)
}

// --- JSON (Go 1.27 encoding/json, v1 semantics)

/// Go's `foldName` restricted to what can equal an ASCII field name.
fn fold_char(c: char) -> Option<char> {
    match c {
        'a'..='z' => Some(c.to_ascii_uppercase()),
        '\u{17F}' => Some('S'),
        '\u{212A}' => Some('K'),
        c if c.is_ascii() => Some(c),
        _ => None,
    }
}

/// A JSON object key matches a field's name: exactly, else case-insensitively.
fn key_matches(key: &str, field: &str) -> bool {
    if key == field {
        return true;
    }
    let mut kc = key.chars();
    let mut fc = field.bytes();
    loop {
        match (kc.next(), fc.next()) {
            (None, None) => return true,
            (Some(k), Some(f)) => match fold_char(k) {
                Some(k) if k == (f as char).to_ascii_uppercase() => {}
                _ => return false,
            },
            _ => return false,
        }
    }
}

use gojson::{Kind as J, Node};

/// One `json.Unmarshal` run: the first `*UnmarshalTypeError` and the path to the value
/// being decoded (from the root of the method's own `json.Unmarshal`, type name "").
#[derive(Default)]
struct JDec {
    err: Option<String>,
    path: Vec<String>,
    /// The type of the root value (its `Go value of type ...` error).
    root_ty: String,
}

impl JDec {
    fn type_error(&mut self, v: &Node, ty: &str) {
        if self.err.is_some() {
            return;
        }
        let kind = v.value_name();
        let field = self.path.join(".");
        self.err = Some(if field.is_empty() {
            format!("json: cannot unmarshal {kind} into Go value of type {ty}")
        } else {
            let last = &field[field.rfind('.').map_or(0, |i| i + 1)..];
            let into = if !last.is_empty() && last.bytes().all(|c| c.is_ascii_digit()) {
                ""
            } else {
                "Go struct field "
            };
            format!("json: cannot unmarshal {kind} into {into}.{field} of type {ty}")
        });
    }

    /// The members of an object matched to `names` (first match of each key), or a type
    /// error with `ty` (`null` decodes nothing).
    fn fields<'n>(
        &mut self,
        v: &'n Node,
        ty: &str,
        names: &[&str],
        mut f: impl FnMut(&mut Self, usize, &'n Node),
    ) {
        match &v.kind {
            J::Object(members) => {
                for (k, val) in members {
                    let exact = names.iter().position(|n| *n == k.as_str());
                    let Some(i) = exact.or_else(|| names.iter().position(|n| key_matches(k, n)))
                    else {
                        continue;
                    };
                    self.path.push(k.replace('~', "~0").replace('/', "~1"));
                    f(self, i, val);
                    self.path.pop();
                }
            }
            J::Null => {}
            _ => self.type_error(v, ty),
        }
    }

    fn string(&mut self, v: &Node, dst: &mut String) {
        match &v.kind {
            J::String(s) => *dst = s.clone(),
            J::Null => {}
            _ => self.type_error(v, "string"),
        }
    }

    fn bool(&mut self, v: &Node, dst: &mut bool) {
        match &v.kind {
            J::Bool(b) => *dst = *b,
            J::Null => {}
            _ => self.type_error(v, "bool"),
        }
    }

    fn opt_string(&mut self, v: &Node, dst: &mut Option<String>) {
        match &v.kind {
            J::String(s) => *dst = Some(s.clone()),
            J::Null => *dst = None,
            _ => self.type_error(v, "string"),
        }
    }

    /// A slice: `None` elements are JSON `null` (nil pointers); a `null` slice is empty.
    fn slice<T: Default>(
        &mut self,
        v: &Node,
        ty: &str,
        mut elem: impl FnMut(&mut Self, &Node) -> T,
    ) -> Vec<Option<T>> {
        match &v.kind {
            J::Array(items) => items
                .iter()
                .enumerate()
                .map(|(i, it)| {
                    self.path.push(i.to_string());
                    let r = if matches!(it.kind, J::Null) {
                        None
                    } else {
                        Some(elem(self, it))
                    };
                    self.path.pop();
                    r
                })
                .collect(),
            J::Null => Vec::new(),
            _ => {
                self.type_error(v, ty);
                Vec::new()
            }
        }
    }

    fn strings(&mut self, v: &Node) -> Vec<String> {
        self.slice(v, "[]string", |d, it| {
            let mut s = String::new();
            d.string(it, &mut s);
            s
        })
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect()
    }

    fn labels(&mut self, v: &Node) -> Vec<Option<schema_rs::Label>> {
        self.slice(v, "schema.Labels", |d, it| {
            let mut l = schema_rs::Label::default();
            d.fields(
                it,
                "schema.Label",
                &["name", "virtual"],
                |d, i, x| match i {
                    0 => d.string(x, &mut l.name),
                    _ => d.bool(x, &mut l.is_virtual),
                },
            );
            l
        })
    }

    /// `Column.UnmarshalJSON(data)` of an element: its own `json.Unmarshal` (root "").
    fn column_method(&mut self, v: &Node) -> ColumnIn {
        let path = std::mem::take(&mut self.path);
        let root = std::mem::replace(&mut self.root_ty, column_anon(true));
        let mut sub = JDec {
            root_ty: self.root_ty.clone(),
            ..JDec::default()
        };
        let c = sub.column(v);
        if self.err.is_none() {
            self.err = sub.err;
        }
        self.path = path;
        self.root_ty = root;
        c
    }

    fn column(&mut self, v: &Node) -> ColumnIn {
        let mut c = ColumnIn::default();
        let ty = column_anon(true);
        let names = [
            "name",
            "type",
            "nullable",
            "default",
            "comment",
            "extra_def",
            "labels",
        ];
        self.fields(v, &ty, &names, |d, i, x| match i {
            0 => d.string(x, &mut c.name),
            1 => d.string(x, &mut c.r#type),
            2 => d.bool(x, &mut c.nullable),
            3 => d.opt_string(x, &mut c.default),
            4 => d.string(x, &mut c.comment),
            5 => d.string(x, &mut c.extra_def),
            _ => c.labels = d.labels(x),
        });
        c
    }

    fn table(&mut self, v: &Node) -> TableIn {
        let mut t = TableIn::default();
        let ty = table_anon(true);
        let names = [
            "name",
            "type",
            "comment",
            "columns",
            "indexes",
            "constraints",
            "triggers",
            "def",
            "labels",
            "referenced_tables",
        ];
        self.fields(v, &ty, &names, |d, i, x| match i {
            0 => d.string(x, &mut t.name),
            1 => d.string(x, &mut t.r#type),
            2 => d.string(x, &mut t.comment),
            3 => {
                t.columns = d
                    .slice(x, "[]*schema.Column", |d, it| d.column_method(it))
                    .into_iter()
                    .map(Option::unwrap_or_default)
                    .collect();
            }
            4 => {
                t.indexes = d
                    .slice(x, "[]*schema.Index", |d, it| {
                        let mut ix = schema_rs::Index::default();
                        let n = ["name", "def", "table", "columns", "comment"];
                        d.fields(it, "schema.Index", &n, |d, i, y| match i {
                            0 => d.string(y, &mut ix.name),
                            1 => d.string(y, &mut ix.def),
                            2 => d.opt_string(y, &mut ix.table),
                            3 => {
                                ix.columns = match y.kind {
                                    J::Null => None,
                                    _ => Some(d.strings(y)),
                                }
                            }
                            _ => d.string(y, &mut ix.comment),
                        });
                        ix
                    })
                    .into_iter()
                    .map(Option::unwrap_or_default)
                    .collect();
            }
            5 => {
                t.constraints = d
                    .slice(x, "[]*schema.Constraint", |d, it| {
                        let mut c = schema_rs::Constraint::default();
                        let n = [
                            "name",
                            "type",
                            "def",
                            "table",
                            "referenced_table",
                            "columns",
                            "referenced_columns",
                            "comment",
                        ];
                        d.fields(it, "schema.Constraint", &n, |d, i, y| match i {
                            0 => d.string(y, &mut c.name),
                            1 => d.string(y, &mut c.r#type),
                            2 => d.string(y, &mut c.def),
                            3 => d.opt_string(y, &mut c.table),
                            4 => d.opt_string(y, &mut c.referenced_table),
                            5 => c.columns = d.strings(y),
                            6 => c.referenced_columns = d.strings(y),
                            _ => d.string(y, &mut c.comment),
                        });
                        c
                    })
                    .into_iter()
                    .map(Option::unwrap_or_default)
                    .collect();
            }
            6 => {
                t.triggers = d.slice(x, "[]*schema.Trigger", |d, it| {
                    let mut tr = schema_rs::Trigger::default();
                    d.fields(
                        it,
                        "schema.Trigger",
                        &["name", "def", "comment"],
                        |d, i, y| match i {
                            0 => d.string(y, &mut tr.name),
                            1 => d.string(y, &mut tr.def),
                            _ => d.string(y, &mut tr.comment),
                        },
                    );
                    tr
                });
            }
            7 => d.string(x, &mut t.def),
            8 => t.labels = d.labels(x),
            _ => t.referenced_tables = d.strings(x),
        });
        t
    }

    fn relation(&mut self, v: &Node) -> RelationIn {
        let mut r = RelationIn::default();
        let ty = relation_anon(true);
        let names = [
            "table",
            "columns",
            "cardinality",
            "parent_table",
            "parent_columns",
            "parent_cardinality",
            "def",
            "virtual",
        ];
        self.fields(v, &ty, &names, |d, i, x| match i {
            0 => d.string(x, &mut r.table),
            1 => r.columns = d.strings(x),
            2 => d.string(x, &mut r.cardinality),
            3 => d.string(x, &mut r.parent_table),
            4 => r.parent_columns = d.strings(x),
            5 => d.string(x, &mut r.parent_cardinality),
            6 => d.string(x, &mut r.def),
            _ => d.bool(x, &mut r.is_virtual),
        });
        r
    }

    fn dict(&mut self, v: &Node) -> Vec<(String, String)> {
        match &v.kind {
            J::Object(members) => {
                let mut out: Vec<(String, String)> = Vec::new();
                for (k, x) in members {
                    self.path.push(k.replace('~', "~0").replace('/', "~1"));
                    let mut s = String::new();
                    self.string(x, &mut s);
                    self.path.pop();
                    match out.iter_mut().find(|(kk, _)| kk == k) {
                        Some(e) => e.1 = s,
                        None => out.push((k.clone(), s)),
                    }
                }
                out
            }
            J::Null => Vec::new(),
            _ => {
                self.type_error(v, "map[string]string");
                Vec::new()
            }
        }
    }
}

fn decode_json(target: Obj, data: &[u8]) -> std::result::Result<Decoded, String> {
    gojson::check_valid(data)?;
    let v = gojson::parse_valid(data);
    let mut d = JDec::default();
    let out = match target {
        Obj::Table(..) => Decoded::Table(d.table(&v)),
        Obj::Column(..) => Decoded::Column(d.column(&v)),
        Obj::Relation(..) => Decoded::Relation(d.relation(&v)),
        _ => Decoded::Dict(d.dict(&v)),
    };
    match d.err {
        Some(e) => Err(e),
        None => Ok(out),
    }
}

// --- YAML (goccy/go-yaml via crates/goyaml)

mod y {
    pub use goyaml::decode::{CustomTy, DResult, FieldTy, StructTy, Ty, Val, unmarshal};
}

fn y_field(go_name: &'static str, render: &'static str, ty: y::Ty) -> y::FieldTy {
    y::FieldTy {
        go_name,
        render,
        ty,
    }
}

fn y_struct(name: &'static str, ident: String, fields: Vec<y::FieldTy>) -> y::Ty {
    y::Ty::Struct(Rc::new(y::StructTy {
        name,
        ident: Box::leak(ident.into_boxed_str()),
        fields,
    }))
}

fn y_strings() -> y::Ty {
    y::Ty::Slice(Rc::new(y::Ty::Str))
}

fn y_labels() -> y::Ty {
    let label = y_struct(
        "Label",
        "schema.Label".into(),
        vec![
            y_field("Name", "name", y::Ty::Str),
            y_field("Virtual", "virtual", y::Ty::Bool),
        ],
    );
    y::Ty::Custom(Rc::new(y::CustomTy {
        ident: "schema.Labels",
        repr: y::Ty::Slice(Rc::new(y::Ty::Ptr(Rc::new(label)))),
        unmarshal: labels_passthrough,
    }))
}

/// `schema.Labels` has no `UnmarshalYAML`: never called (the repr is decoded directly).
fn labels_passthrough(_: &str, _: &mut y::Val) -> y::DResult<()> {
    Ok(())
}

fn y_column_anon() -> y::Ty {
    y_struct(
        "",
        column_anon(false),
        vec![
            y_field("Name", "name", y::Ty::Str),
            y_field("Type", "type", y::Ty::Str),
            y_field("Nullable", "nullable", y::Ty::Bool),
            y_field("Default", "default", y::Ty::Ptr(Rc::new(y::Ty::Str))),
            y_field("Comment", "comment", y::Ty::Str),
            y_field("ExtraDef", "extraDef", y::Ty::Str),
            y_field("Labels", "labels", y_labels_plain()),
        ],
    )
}

/// `schema.Labels` as goccy sees it (a named slice type without its own unmarshaler).
fn y_labels_plain() -> y::Ty {
    match y_labels() {
        y::Ty::Custom(c) => c.repr.clone(),
        t => t,
    }
}

/// `(*Column).UnmarshalYAML(data)` for an element of a table's `columns`.
fn column_yaml_method(text: &str, dst: &mut y::Val) -> y::DResult<()> {
    let ty = y_column_anon();
    let mut v = ty.zero();
    y::unmarshal(text, &ty, &mut v)?;
    *dst = v;
    Ok(())
}

fn y_table_anon() -> y::Ty {
    let column = y::Ty::Custom(Rc::new(y::CustomTy {
        ident: "schema.Column",
        repr: y_column_anon(),
        unmarshal: column_yaml_method,
    }));
    let index = y_struct(
        "Index",
        "schema.Index".into(),
        vec![
            y_field("Name", "name", y::Ty::Str),
            y_field("Def", "def", y::Ty::Str),
            y_field("Table", "table", y::Ty::Ptr(Rc::new(y::Ty::Str))),
            y_field("Columns", "columns", y_strings()),
            y_field("Comment", "comment", y::Ty::Str),
        ],
    );
    let constraint = y_struct(
        "Constraint",
        "schema.Constraint".into(),
        vec![
            y_field("Name", "name", y::Ty::Str),
            y_field("Type", "type", y::Ty::Str),
            y_field("Def", "def", y::Ty::Str),
            y_field("Table", "table", y::Ty::Ptr(Rc::new(y::Ty::Str))),
            y_field(
                "ReferencedTable",
                "referencedTable",
                y::Ty::Ptr(Rc::new(y::Ty::Str)),
            ),
            y_field("Columns", "columns", y_strings()),
            y_field("ReferencedColumns", "referencedColumns", y_strings()),
            y_field("Comment", "comment", y::Ty::Str),
        ],
    );
    let trigger = y_struct(
        "Trigger",
        "schema.Trigger".into(),
        vec![
            y_field("Name", "name", y::Ty::Str),
            y_field("Def", "def", y::Ty::Str),
            y_field("Comment", "comment", y::Ty::Str),
        ],
    );
    let ptrs = |t: y::Ty| y::Ty::Slice(Rc::new(y::Ty::Ptr(Rc::new(t))));
    y_struct(
        "",
        table_anon(false),
        vec![
            y_field("Name", "name", y::Ty::Str),
            y_field("Type", "type", y::Ty::Str),
            y_field("Comment", "comment", y::Ty::Str),
            y_field("Columns", "columns", ptrs(column)),
            y_field("Indexes", "indexes", ptrs(index)),
            y_field("Constraints", "constraints", ptrs(constraint)),
            y_field("Triggers", "triggers", ptrs(trigger)),
            y_field("Def", "def", y::Ty::Str),
            y_field("Labels", "labels", y_labels_plain()),
            y_field("ReferencedTables", "referencedTables", y_strings()),
        ],
    )
}

fn y_relation_anon() -> y::Ty {
    y_struct(
        "",
        relation_anon(false),
        vec![
            y_field("Table", "table", y::Ty::Str),
            y_field("Columns", "columns", y_strings()),
            y_field("Cardinality", "cardinality", y::Ty::Str),
            y_field("ParentTable", "parentTable", y::Ty::Str),
            y_field("ParentColumns", "parentColumns", y_strings()),
            y_field("ParentCardinality", "parentCardinality", y::Ty::Str),
            y_field("Def", "def", y::Ty::Str),
            y_field("Virtual", "virtual", y::Ty::Bool),
        ],
    )
}

fn yv_str(v: &y::Val) -> String {
    match v {
        y::Val::Str(s) => s.clone(),
        _ => String::new(),
    }
}

fn yv_bool(v: &y::Val) -> bool {
    matches!(v, y::Val::Bool(true))
}

fn yv_opt_str(v: &y::Val) -> Option<String> {
    match v {
        y::Val::Ptr(Some(b)) => Some(yv_str(b)),
        _ => None,
    }
}

fn yv_items(v: &y::Val) -> Vec<y::Val> {
    match v {
        y::Val::Slice(Some(items)) => items.clone(),
        _ => Vec::new(),
    }
}

fn yv_fields(v: &y::Val) -> Vec<y::Val> {
    match v {
        y::Val::Struct(f) => f.clone(),
        y::Val::Ptr(Some(b)) => yv_fields(b),
        _ => Vec::new(),
    }
}

/// Elements of a `[]*T`: `None` for a nil pointer.
fn yv_ptrs(v: &y::Val) -> Vec<Option<Vec<y::Val>>> {
    yv_items(v)
        .iter()
        .map(|e| match e {
            y::Val::Ptr(None) => None,
            e => Some(yv_fields(e)),
        })
        .collect()
}

fn yv_labels(v: &y::Val) -> Vec<Option<schema_rs::Label>> {
    yv_ptrs(v)
        .into_iter()
        .map(|f| {
            f.map(|f| schema_rs::Label {
                name: yv_str(&f[0]),
                is_virtual: yv_bool(&f[1]),
            })
        })
        .collect()
}

fn yv_column(f: &[y::Val]) -> ColumnIn {
    ColumnIn {
        name: yv_str(&f[0]),
        r#type: yv_str(&f[1]),
        nullable: yv_bool(&f[2]),
        default: yv_opt_str(&f[3]),
        comment: yv_str(&f[4]),
        extra_def: yv_str(&f[5]),
        labels: yv_labels(&f[6]),
    }
}

fn decode_yaml(target: Obj, data: &[u8]) -> std::result::Result<Decoded, CallErr> {
    let text = String::from_utf8_lossy(data).into_owned();
    let run = |ty: &y::Ty| -> std::result::Result<y::Val, CallErr> {
        let mut v = ty.zero();
        match y::unmarshal(&text, ty, &mut v) {
            Ok(_) => Ok(v),
            Err(e) => match e.into_error() {
                Error::Go(m) => Err(CallErr::Go(m)),
                Error::Unsupported(u) => Err(CallErr::Unsupported(u)),
            },
        }
    };
    Ok(match target {
        Obj::Column(..) => Decoded::Column(yv_column(&yv_fields(&run(&y_column_anon())?))),
        Obj::Relation(..) => {
            let f = yv_fields(&run(&y_relation_anon())?);
            let strs = |v: &y::Val| yv_items(v).iter().map(yv_str).collect::<Vec<_>>();
            Decoded::Relation(RelationIn {
                table: yv_str(&f[0]),
                columns: strs(&f[1]),
                cardinality: yv_str(&f[2]),
                parent_table: yv_str(&f[3]),
                parent_columns: strs(&f[4]),
                parent_cardinality: yv_str(&f[5]),
                def: yv_str(&f[6]),
                is_virtual: yv_bool(&f[7]),
            })
        }
        Obj::Table(..) => {
            let f = yv_fields(&run(&y_table_anon())?);
            let strs = |v: &y::Val| yv_items(v).iter().map(yv_str).collect::<Vec<_>>();
            Decoded::Table(TableIn {
                name: yv_str(&f[0]),
                r#type: yv_str(&f[1]),
                comment: yv_str(&f[2]),
                columns: yv_ptrs(&f[3])
                    .into_iter()
                    .map(|c| c.map(|c| yv_column(&c)).unwrap_or_default())
                    .collect(),
                indexes: yv_ptrs(&f[4])
                    .into_iter()
                    .map(|x| {
                        x.map(|x| schema_rs::Index {
                            name: yv_str(&x[0]),
                            def: yv_str(&x[1]),
                            table: yv_opt_str(&x[2]),
                            columns: match &x[3] {
                                y::Val::Slice(None) => None,
                                v => Some(strs(v)),
                            },
                            comment: yv_str(&x[4]),
                        })
                        .unwrap_or_default()
                    })
                    .collect(),
                constraints: yv_ptrs(&f[5])
                    .into_iter()
                    .map(|x| {
                        x.map(|x| schema_rs::Constraint {
                            name: yv_str(&x[0]),
                            r#type: yv_str(&x[1]),
                            def: yv_str(&x[2]),
                            table: yv_opt_str(&x[3]),
                            referenced_table: yv_opt_str(&x[4]),
                            columns: strs(&x[5]),
                            referenced_columns: strs(&x[6]),
                            comment: yv_str(&x[7]),
                        })
                        .unwrap_or_default()
                    })
                    .collect(),
                triggers: yv_ptrs(&f[6])
                    .into_iter()
                    .map(|x| {
                        x.map(|x| schema_rs::Trigger {
                            name: yv_str(&x[0]),
                            def: yv_str(&x[1]),
                            comment: yv_str(&x[2]),
                        })
                    })
                    .collect(),
                def: yv_str(&f[7]),
                labels: yv_labels(&f[8]),
                referenced_tables: strs(&f[9]),
            })
        }
        _ => {
            let ty = y::Ty::MapStr(Rc::new(y::Ty::Str));
            match run(&ty)? {
                y::Val::Map(Some(m)) => {
                    Decoded::Dict(m.iter().map(|(k, v)| (k.clone(), yv_str(v))).collect())
                }
                _ => Decoded::Dict(Vec::new()),
            }
        }
    })
}

/// Labels with nil elements: the values (a default at each nil) and the nil positions.
fn split_labels(
    l: Vec<Option<schema_rs::Label>>,
) -> (schema_rs::Labels, std::collections::BTreeSet<usize>) {
    let nils = l
        .iter()
        .enumerate()
        .filter(|(_, x)| x.is_none())
        .map(|(i, _)| i)
        .collect();
    (
        schema_rs::Labels(l.into_iter().map(Option::unwrap_or_default).collect()),
        nils,
    )
}

fn set_nils<K: Ord>(
    m: &mut BTreeMap<K, std::collections::BTreeSet<usize>>,
    k: K,
    nils: std::collections::BTreeSet<usize>,
) {
    if nils.is_empty() {
        m.remove(&k);
    } else {
        m.insert(k, nils);
    }
}

fn apply_column(c: &mut Schema, id: ColumnId, x: ColumnIn) {
    let (labels, nils) = split_labels(x.labels);
    let col = c.column_mut(id);
    col.name = x.name;
    col.r#type = x.r#type;
    col.nullable = x.nullable;
    col.default = x.default;
    col.extra_def = x.extra_def;
    col.labels = labels;
    col.comment = x.comment;
    set_nils(&mut c.nil_elements_mut().column_labels, id, nils);
}

fn apply_table(c: &mut Schema, t: TableId, x: TableIn) {
    let mut cols = Vec::with_capacity(x.columns.len());
    for ci in x.columns {
        let id = c.alloc_column(schema_rs::Column::default());
        apply_column(c, id, ci);
        cols.push(id);
    }
    let mut refs = Vec::new();
    for name in x.referenced_tables {
        refs.push(c.alloc_table(schema_rs::Table {
            name,
            ..Default::default()
        }));
    }
    let trigger_nils: std::collections::BTreeSet<usize> = x
        .triggers
        .iter()
        .enumerate()
        .filter(|(_, v)| v.is_none())
        .map(|(i, _)| i)
        .collect();
    let (labels, label_nils) = split_labels(x.labels);
    let tb = c.table_mut(t);
    tb.name = x.name;
    tb.r#type = x.r#type;
    tb.comment = x.comment;
    tb.columns = cols;
    tb.indexes = x.indexes;
    tb.constraints = x.constraints;
    tb.triggers = x
        .triggers
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect();
    tb.def = x.def;
    tb.labels = labels;
    // `append(t.ReferencedTables, &Table{Name: rt})`.
    tb.referenced_tables.extend(refs);
    let n = c.nil_elements_mut();
    set_nils(&mut n.table_triggers, t, trigger_nils);
    set_nils(&mut n.table_labels, t, label_nils);
}

/// `Relation.Unmarshal*` after decoding: tables and columns become new objects holding
/// only a name; a bad cardinality fails after the tables and columns were set (as in Go).
fn apply_relation(c: &mut Schema, r: RelationId, x: RelationIn) -> std::result::Result<(), String> {
    let table = c.alloc_table(schema_rs::Table {
        name: x.table,
        ..Default::default()
    });
    let columns: Vec<ColumnId> = x
        .columns
        .into_iter()
        .map(|name| {
            c.alloc_column(schema_rs::Column {
                name,
                ..Default::default()
            })
        })
        .collect();
    {
        let rel = c.relation_mut(r);
        rel.table = table;
        rel.columns = columns;
    }
    let card = schema_rs::to_cardinality(&x.cardinality).map_err(|e| e.to_string())?;
    c.relation_mut(r).cardinality = card;
    let parent = c.alloc_table(schema_rs::Table {
        name: x.parent_table,
        ..Default::default()
    });
    let pcols: Vec<ColumnId> = x
        .parent_columns
        .into_iter()
        .map(|name| {
            c.alloc_column(schema_rs::Column {
                name,
                ..Default::default()
            })
        })
        .collect();
    {
        let rel = c.relation_mut(r);
        rel.parent_table = parent;
        rel.parent_columns = pcols;
    }
    let pcard = schema_rs::to_cardinality(&x.parent_cardinality).map_err(|e| e.to_string())?;
    let rel = c.relation_mut(r);
    rel.parent_cardinality = pcard;
    rel.def = x.def;
    rel.is_virtual = x.is_virtual;
    Ok(())
}

impl<'a> GoStruct<'a> {
    /// `(*Table|*Column|*Relation|*dict.Dict).UnmarshalJSON|UnmarshalYAML(data) error`: the
    /// error is the method's result value (a template prints it), the object changes in place.
    fn unmarshal(&self, name: &str, a: &[V<'a>]) -> CallResult<'a> {
        let data = arg_bytes(a);
        let json = name == "UnmarshalJSON";
        let decoded = if json {
            decode_json(self.obj, &data).map_err(CallErr::Go)
        } else {
            decode_yaml(self.obj, &data)
        };
        let decoded = match decoded {
            Ok(d) => d,
            Err(CallErr::Go(m)) => {
                let t = if json {
                    "json.UnmarshalTypeError"
                } else {
                    "errors.errorString"
                };
                return Ok(Some(error_val(t, &m)));
            }
            Err(e) => return Err(e),
        };
        let si = match self.obj {
            Obj::Table(si, _) | Obj::Column(si, _) | Obj::Relation(si, _) | Obj::Dict(si) => si,
            _ => return Err(internal("Unmarshal of an unexpected object")),
        };
        if let Obj::Dict(_) = self.obj {
            // Go dereferences the nil `*Dict` only when storing: an empty map stores nothing.
            self.dict(si)?;
        }
        let obj = self.obj;
        let r = self.change(si, |c| match (obj, decoded) {
            (Obj::Table(_, t), Decoded::Table(x)) => {
                apply_table(c, t, x);
                Ok(())
            }
            (Obj::Column(_, id), Decoded::Column(x)) => {
                apply_column(c, id, x);
                Ok(())
            }
            (Obj::Relation(_, r), Decoded::Relation(x)) => apply_relation(c, r, x),
            (_, Decoded::Dict(entries)) => {
                if let Some(d) = c
                    .driver
                    .as_mut()
                    .and_then(|d| d.meta.as_mut())
                    .and_then(|m| m.dict.as_mut())
                {
                    for (k, v) in entries {
                        d.store(k, v);
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        });
        Ok(Some(match r {
            Ok(()) => nil_error(),
            Err(m) => error_val("errors.errorString", &m),
        }))
    }
}

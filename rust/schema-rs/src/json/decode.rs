//! Go 1.27.3 `encoding/json` decoding of a [`Schema`]: the default struct decoding of
//! `Schema`, `Driver`, `Index`, ... plus the custom `UnmarshalJSON` of `Table`, `Column`,
//! `Relation` (`schema/json.go`) and `dict.Dict`.
//!
//! Go 1.27's `encoding/json` is the v1 API implemented on json/v2 (GOEXPERIMENT=jsonv2 is on
//! by default, and tbls is built that way), so it keeps v1's legacy semantics
//! (`DefaultOptionsV1`) with v2's error reporting:
//!
//! - keys match fields exactly, else case-insensitively (`foldName`: ASCII upper-casing and the
//!   smallest rune of each `unicode.SimpleFold` orbit, so `ſ` folds to `S` and the Kelvin sign
//!   to `K`), unknown keys are ignored;
//! - a key given twice merges into the earlier value (`MergeWithLegacySemantics`): scalars are
//!   overwritten, structs merged field by field, slices element by element (elements beyond the
//!   new length stay in the backing array and are merged into again by a later, longer
//!   duplicate; an empty array drops them), `Table.UnmarshalJSON` called again appends its
//!   referenced tables, `Dict.UnmarshalJSON` merges keys;
//! - `null` leaves strings, bools, ints and structs untouched (also `[]string` elements, which
//!   keep a stale backing value) and makes slices, maps and pointers nil;
//! - type errors do not stop decoding; the first one in document order is reported as
//!   `*UnmarshalTypeError`: the JSON kind ("number <literal>" for an int out of range or not
//!   integral), the root type's name and the JSON pointer of the value ('.'-joined, `~0`/`~1`
//!   escapes kept, "Go struct field " omitted when the last token is an index), and the Go
//!   type (the element type for pointers). `UnmarshalJSON` methods run their own
//!   `json.Unmarshal` into an anonymous struct or map (root name "", paths relative to the
//!   method's value) and their errors are returned verbatim, so `invalid cardinality: x` is
//!   reported where its relation ends.
//!
//! Reported as [`Error::Unsupported`]: `null` elements in slices of pointers (Go keeps a nil
//! pointer and panics or prints `null` later).

use super::parse::Value;
use crate::cardinality::{Cardinality, to_cardinality};
use crate::dict::Dict;
use crate::error::Error;
use crate::model::*;

/// Go's `foldName` (`foldRune`: smallest rune of the `SimpleFold` orbit) restricted to what
/// can equal an ASCII field name: the only non-ASCII runes whose orbit holds an ASCII
/// letter are U+017F (s) and U+212A (k).
fn fold_char(c: char) -> Option<char> {
    match c {
        'a'..='z' => Some(c.to_ascii_uppercase()),
        '\u{17F}' => Some('S'),
        '\u{212A}' => Some('K'),
        c if c.is_ascii() => Some(c),
        _ => None,
    }
}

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

/// The Go type of the anonymous struct `Table.UnmarshalJSON` decodes into.
const TABLE_ANON: &str = r#"struct { Name string "json:\"name\""; Type string "json:\"type\""; Comment string "json:\"comment,omitempty\""; Columns []*schema.Column "json:\"columns\""; Indexes []*schema.Index "json:\"indexes,omitempty\""; Constraints []*schema.Constraint "json:\"constraints,omitempty\""; Triggers []*schema.Trigger "json:\"triggers,omitempty\""; Def string "json:\"def,omitempty\""; Labels schema.Labels "json:\"labels,omitempty\""; ReferencedTables []string "json:\"referenced_tables,omitempty\"" }"#;
/// The Go type of the anonymous struct `Column.UnmarshalJSON` decodes into.
const COLUMN_ANON: &str = r#"struct { Name string "json:\"name\""; Type string "json:\"type\""; Nullable bool "json:\"nullable\""; Default *string "json:\"default,omitempty\""; Comment string "json:\"comment,omitempty\""; ExtraDef string "json:\"extra_def,omitempty\""; Labels schema.Labels "json:\"labels,omitempty\"" }"#;
/// The Go type of the anonymous struct `Relation.UnmarshalJSON` decodes into.
const RELATION_ANON: &str = r#"struct { Table string "json:\"table\""; Columns []string "json:\"columns\""; Cardinality string "json:\"cardinality,omitempty\""; ParentTable string "json:\"parent_table\""; ParentColumns []string "json:\"parent_columns\""; ParentCardinality string "json:\"parent_cardinality,omitempty\""; Def string "json:\"def\""; Virtual bool "json:\"virtual,omitempty\"" }"#;

/// A slice being decoded with Go's legacy merge semantics: the backing array (every element
/// decoded at each index since the slice was last emptied) and the length (`None`: nil).
struct Slice<T> {
    back: Vec<T>,
    len: Option<usize>,
    /// Positions holding a nil pointer (a JSON `null` element of a `[]*T`).
    nils: std::collections::BTreeSet<usize>,
}

impl<T> Default for Slice<T> {
    fn default() -> Self {
        Slice {
            back: Vec::new(),
            len: None,
            nils: std::collections::BTreeSet::new(),
        }
    }
}

impl<T> Slice<T> {
    /// The slice of a struct being decoded (its backing array holds the elements).
    fn from_vec(v: Vec<T>) -> Self {
        let len = Some(v.len());
        Slice {
            back: v,
            len,
            nils: std::collections::BTreeSet::new(),
        }
    }

    /// The Go slice value.
    fn finish(mut self) -> Option<Vec<T>> {
        let len = self.len?;
        self.back.truncate(len);
        Some(self.back)
    }

    fn finish_vec(self) -> Vec<T> {
        self.finish().unwrap_or_default()
    }

    /// Whether the Go slice holds a nil pointer.
    fn has_nil(&self) -> bool {
        let len = self.len.unwrap_or(0);
        self.nils.iter().any(|&i| i < len)
    }
}

pub(crate) struct Decoder<'s> {
    pub(crate) schema: &'s mut Schema,
    first_err: Option<Error>,
    /// The root type name of the running `json.Unmarshal` ("Schema", or "" inside an
    /// `UnmarshalJSON` method's own `json.Unmarshal`).
    root: &'static str,
    /// JSON pointer tokens (escaped) from that root to the value being decoded.
    path: Vec<String>,
    /// Go's backing arrays past the length of the slices of values decoded so far (a key
    /// given twice shortens a slice; when its struct is decoded into again, Go's array still
    /// holds those elements and decodes into them): by JSON pointer and field.
    tails: std::collections::HashMap<String, Box<dyn std::any::Any>>,
    /// Depth of values being decoded into values Go decoded before (a key given twice, or a
    /// slice element reused from the backing array).
    reused: usize,
    /// A nil element that Go's `Repair` dereferences (see [`Decoder::nil_walked`]).
    nil_crash: bool,
}

/// Iterate over an object's members matched to `fields`: calls `f(field_index, value)` with
/// the member's escaped name pushed on the path. A non-object reports a type error with `ty`
/// (`null` does nothing).
macro_rules! fields {
    ($self:ident, $v:expr, $ty:expr, [$($name:expr),* $(,)?], |$idx:ident, $val:ident| $body:block) => {{
        const NAMES: &[&str] = &[$($name),*];
        match $v {
            Value::Object(members) => {
                for (k, $val) in members {
                    let exact = NAMES.iter().position(|n| *n == k.as_str());
                    let pos = exact.or_else(|| NAMES.iter().position(|n| key_matches(k, n)));
                    let Some($idx) = pos else { continue };
                    $self.path.push(pointer_token(k));
                    $body
                    $self.path.pop();
                }
            }
            Value::Null => {}
            other => $self.type_error(other, $ty),
        }
    }};
}

/// A JSON pointer reference token (RFC 6901 escaping).
fn pointer_token(k: &str) -> String {
    k.replace('~', "~0").replace('/', "~1")
}

/// jsonwire.ParseInt for a Go `int` (64-bit): integer syntax only.
fn parse_go_int(lit: &str) -> Option<i64> {
    let digits = lit.strip_prefix('-').unwrap_or(lit);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    lit.parse::<i64>().ok()
}

impl<'s> Decoder<'s> {
    pub(crate) fn new(schema: &'s mut Schema) -> Self {
        Decoder {
            schema,
            first_err: None,
            root: "Schema",
            path: Vec::new(),
            tails: std::collections::HashMap::new(),
            reused: 0,
            nil_crash: false,
        }
    }

    pub(crate) fn finish(self) -> Option<Error> {
        if self.first_err.is_none() && self.nil_crash {
            return Some(Error::unsupported(godiag::crash::nil_dereference()));
        }
        self.first_err
    }

    fn fail(&mut self, e: Error) {
        if self.first_err.is_none() {
            self.first_err = Some(e);
        }
    }

    /// `*json.UnmarshalTypeError` for `value` ("string", "number 1.5", ...) at the current path.
    fn type_error_value(&mut self, value: &str, ty: &str) {
        if self.first_err.is_some() {
            return;
        }
        let field = self.path.join(".");
        let root = if field.is_empty() { "" } else { self.root };
        let msg = if !root.is_empty() || !field.is_empty() {
            let last = &field[field.rfind('.').map_or(0, |i| i + 1)..];
            let into = if !last.is_empty() && last.bytes().all(|c| c.is_ascii_digit()) {
                ""
            } else {
                "Go struct field "
            };
            format!("json: cannot unmarshal {value} into {into}{root}.{field} of type {ty}")
        } else {
            format!("json: cannot unmarshal {value} into Go value of type {ty}")
        };
        self.fail(Error::go(msg));
    }

    fn type_error(&mut self, v: &Value, ty: &str) {
        self.type_error_value(v.kind(), ty);
    }

    /// Run an `UnmarshalJSON` method's own `json.Unmarshal` (root type name "").
    fn method<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        let root = std::mem::take(&mut self.root);
        let path = std::mem::take(&mut self.path);
        let out = f(self);
        self.root = root;
        self.path = path;
        out
    }

    fn string(&mut self, v: &Value, dst: &mut String) {
        match v {
            Value::String(s) => *dst = s.clone(),
            Value::Null => {}
            other => self.type_error(other, "string"),
        }
    }

    fn bool(&mut self, v: &Value, dst: &mut bool) {
        match v {
            Value::Bool(b) => *dst = *b,
            Value::Null => {}
            other => self.type_error(other, "bool"),
        }
    }

    fn int(&mut self, v: &Value, dst: &mut i64) {
        match v {
            Value::Number(n) => match parse_go_int(n) {
                Some(i) => *dst = i,
                None => self.type_error_value(&format!("number {n}"), "int"),
            },
            Value::Null => {}
            other => self.type_error(other, "int"),
        }
    }

    /// `*string` (a type error names the element type `string`).
    fn opt_string(&mut self, v: &Value, dst: &mut Option<String>) {
        match v {
            Value::String(s) => *dst = Some(s.clone()),
            Value::Null => *dst = None,
            other => self.type_error(other, "string"),
        }
    }

    /// A slice: `elem(decoder, value, backing element or None)` decodes one element (into the
    /// stale backing element when there is one).
    fn slice<T>(
        &mut self,
        v: &Value,
        ty: &str,
        st: &mut Slice<T>,
        mut elem: impl FnMut(&mut Self, &Value, Option<T>) -> T,
    ) {
        match v {
            Value::Array(items) => {
                if items.is_empty() {
                    st.back.clear();
                    st.nils.clear();
                    st.len = Some(0);
                    return;
                }
                for (i, it) in items.iter().enumerate() {
                    if matches!(it, Value::Null) {
                        st.nils.insert(i);
                    } else {
                        st.nils.remove(&i);
                    }
                    self.path.push(i.to_string());
                    if i < st.back.len() {
                        let old = st.back.remove(i);
                        self.reused += 1;
                        let new = elem(self, it, Some(old));
                        self.reused -= 1;
                        st.back.insert(i, new);
                    } else {
                        let new = elem(self, it, None);
                        st.back.push(new);
                    }
                    self.path.pop();
                }
                st.len = Some(items.len());
            }
            Value::Null => {
                st.back.clear();
                st.nils.clear();
                st.len = None;
            }
            other => self.type_error(other, ty),
        }
    }

    fn tail_key(&self, field: &str) -> String {
        format!("{}#{field}", self.path.join("/"))
    }

    /// The slice `field` of the struct being decoded; when Go decodes into a value it decoded
    /// before (see [`Decoder::reused`]), its backing array still holds the elements past the
    /// length that [`Decoder::keep_tail`] kept.
    fn reuse_slice<T: 'static>(&mut self, v: Vec<T>, field: &str) -> Slice<T> {
        let reused = self.reused > 0;
        self.reuse_slice_if(v, reused, field)
    }

    fn reuse_slice_if<T: 'static>(&mut self, v: Vec<T>, reused: bool, field: &str) -> Slice<T> {
        let mut st = Slice::from_vec(v);
        if reused
            && let Some(tail) = self.tails.remove(&self.tail_key(field))
            && let Ok(tail) = tail.downcast::<Vec<T>>()
        {
            st.back.extend(*tail);
        }
        st
    }

    /// Keep the elements of `st`'s backing array past its length (see [`Decoder::tails`]).
    fn keep_tail<T: Clone + 'static>(&mut self, st: &Slice<T>, field: &str) {
        let key = self.tail_key(field);
        match st.len {
            Some(len) if st.back.len() > len => {
                let tail: Vec<T> = st.back.get(len..).unwrap_or_default().to_vec();
                self.tails.insert(key, Box::new(tail));
            }
            _ => {
                self.tails.remove(&key);
            }
        }
    }

    /// A `[]*T` that held a nil pointer: Go's `Repair` (run on every decoded schema)
    /// dereferences every element of the slices it walks (tables, columns, relations,
    /// functions, viewpoints, indexes, constraints), so the process crashes once decoding
    /// succeeded (D7); recorded here, raised by [`Decoder::finish`].
    fn nil_walked<T>(&mut self, st: &Slice<T>) {
        if st.has_nil() {
            self.nil_crash = true;
        }
    }

    /// The nil pointers of a `[]*T` that `Repair` does not walk (enums, labels, triggers,
    /// viewpoint groups): Go keeps them, and its outputs print `null` for them or crash on
    /// them depending on the format; recorded in [`crate::NilElements`].
    fn nil_kept<T>(&self, st: &Slice<T>) -> std::collections::BTreeSet<usize> {
        let len = st.len.unwrap_or(0);
        st.nils.iter().copied().filter(|&i| i < len).collect()
    }

    /// `[]string`.
    fn strings(&mut self, v: &Value, st: &mut Slice<String>) {
        self.slice(v, "[]string", st, |d, it, old| {
            let mut s = old.unwrap_or_default();
            d.string(it, &mut s);
            s
        });
    }

    /// `[]*T` for a struct `T` decoded field by field.
    fn ptr_structs<T: Default>(
        &mut self,
        v: &Value,
        ty: &str,
        elem_ty: &'static str,
        st: &mut Slice<T>,
        mut f: impl FnMut(&mut Self, &Value, &mut T),
    ) {
        self.slice(v, ty, st, |d, it, old| {
            let mut x = old.unwrap_or_default();
            match it {
                // A nil pointer: tracked by `slice` (Slice::nils).
                Value::Null => {}
                Value::Object(_) => f(d, it, &mut x),
                other => d.type_error(other, elem_ty),
            }
            x
        });
    }

    pub(crate) fn schema(&mut self, v: &Value) {
        let mut name = std::mem::take(&mut self.schema.name);
        let mut desc = std::mem::take(&mut self.schema.desc);
        let mut tables: Slice<TableId> = Slice::default();
        let mut relations: Slice<RelationId> = Slice::default();
        let mut functions: Slice<Function> = Slice::default();
        let mut enums: Slice<Enum> = Slice::default();
        let mut driver = None;
        let mut labels: Slice<Label> = Slice::default();
        let mut viewpoints: Slice<Viewpoint> = Slice::default();
        fields!(
            self,
            v,
            "schema.Schema",
            [
                "name",
                "desc",
                "tables",
                "relations",
                "functions",
                "enums",
                "driver",
                "labels",
                "viewpoints"
            ],
            |i, val| {
                match i {
                    0 => self.string(val, &mut name),
                    1 => self.string(val, &mut desc),
                    2 => self.slice(val, "[]*schema.Table", &mut tables, |d, x, old| {
                        d.table(x, old)
                    }),
                    3 => self.slice(val, "[]*schema.Relation", &mut relations, |d, x, old| {
                        d.relation(x, old)
                    }),
                    4 => self.ptr_structs(
                        val,
                        "[]*schema.Function",
                        "schema.Function",
                        &mut functions,
                        |d, x, f| d.function(x, f),
                    ),
                    5 => self.ptr_structs(
                        val,
                        "[]*schema.Enum",
                        "schema.Enum",
                        &mut enums,
                        |d, x, e| d.enum_(x, e),
                    ),
                    6 => self.driver(val, &mut driver),
                    7 => self.labels(val, &mut labels),
                    _ => self.ptr_structs(
                        val,
                        "schema.Viewpoints",
                        "schema.Viewpoint",
                        &mut viewpoints,
                        |d, x, vp| d.viewpoint(x, vp),
                    ),
                }
            }
        );
        self.nil_walked(&tables);
        self.nil_walked(&relations);
        self.nil_walked(&functions);
        self.nil_walked(&viewpoints);
        let nil_enums = self.nil_kept(&enums);
        let nil_labels = self.nil_kept(&labels);
        let s = &mut *self.schema;
        s.nils.enums = nil_enums;
        s.nils.schema_labels = nil_labels;
        s.name = name;
        s.desc = desc;
        // `"tables": []` / `"relations": []` decode to non-nil slices; a missing key or
        // `null` leaves them nil (templates tell them apart, `NonNilSlices`).
        // Only an empty slice's nil-ness is recorded (a non-empty one is non-nil anyway).
        s.non_nil.tables = tables.len == Some(0);
        s.non_nil.relations = relations.len == Some(0);
        s.tables = tables.finish_vec();
        s.relations = relations.finish_vec();
        s.functions = functions.finish_vec();
        s.enums = enums.finish_vec();
        s.driver = driver;
        s.labels = Labels(labels.finish_vec());
        s.viewpoints = Viewpoints(viewpoints.finish_vec());
    }

    /// A `[]*schema.Table` element: `Table.UnmarshalJSON` (into `old` when Go reuses a
    /// pointer from the backing array).
    fn table(&mut self, v: &Value, old: Option<TableId>) -> TableId {
        if let Value::Null = v {
            // A nil pointer (Slice::nils): Repair dereferences it (crash, D7).
            return old.unwrap_or_else(|| self.schema.alloc_table(Table::default()));
        }
        let mut name = String::new();
        let mut ty = String::new();
        let mut comment = String::new();
        let mut columns: Slice<Option<ColumnId>> = Slice::default();
        let mut indexes: Slice<Index> = Slice::default();
        let mut constraints: Slice<Constraint> = Slice::default();
        let mut triggers: Slice<Trigger> = Slice::default();
        let mut def = String::new();
        let mut labels: Slice<Label> = Slice::default();
        let mut referenced: Slice<String> = Slice::default();
        self.method(|d| {
            fields!(
                d,
                v,
                TABLE_ANON,
                [
                    "name",
                    "type",
                    "comment",
                    "columns",
                    "indexes",
                    "constraints",
                    "triggers",
                    "def",
                    "labels",
                    "referenced_tables"
                ],
                |i, val| {
                    match i {
                        0 => d.string(val, &mut name),
                        1 => d.string(val, &mut ty),
                        2 => d.string(val, &mut comment),
                        3 => d.slice(val, "[]*schema.Column", &mut columns, |d, x, old| {
                            Some(d.column(x, old.flatten()))
                        }),
                        4 => d.ptr_structs(
                            val,
                            "[]*schema.Index",
                            "schema.Index",
                            &mut indexes,
                            |d, x, ix| d.index(x, ix),
                        ),
                        5 => d.ptr_structs(
                            val,
                            "[]*schema.Constraint",
                            "schema.Constraint",
                            &mut constraints,
                            |d, x, c| d.constraint(x, c),
                        ),
                        6 => d.ptr_structs(
                            val,
                            "[]*schema.Trigger",
                            "schema.Trigger",
                            &mut triggers,
                            |d, x, t| d.trigger(x, t),
                        ),
                        7 => d.string(val, &mut def),
                        8 => d.labels(val, &mut labels),
                        _ => d.slice(val, "[]string", &mut referenced, |d, it, old| {
                            let mut s = old.unwrap_or_default();
                            d.string(it, &mut s);
                            s
                        }),
                    }
                }
            );
        });
        self.nil_walked(&columns);
        self.nil_walked(&indexes);
        self.nil_walked(&constraints);
        let nil_triggers = self.nil_kept(&triggers);
        let nil_labels = self.nil_kept(&labels);
        let columns: Vec<ColumnId> = columns.finish_vec().into_iter().flatten().collect();
        let referenced = referenced.finish_vec();
        let stubs: Vec<TableId> = referenced
            .into_iter()
            .map(|name| {
                self.schema.alloc_table(Table {
                    name,
                    ..Default::default()
                })
            })
            .collect();
        let id = old.unwrap_or_else(|| self.schema.alloc_table(Table::default()));
        set_or_remove(&mut self.schema.nils.table_triggers, id, nil_triggers);
        set_or_remove(&mut self.schema.nils.table_labels, id, nil_labels);
        let t = self.schema.table_mut(id);
        t.name = name;
        t.r#type = ty;
        t.comment = comment;
        t.columns = columns;
        t.indexes = indexes.finish_vec();
        t.constraints = constraints.finish_vec();
        t.triggers = triggers.finish_vec();
        t.def = def;
        t.labels = Labels(labels.finish_vec());
        // `t.ReferencedTables = append(t.ReferencedTables, ...)`.
        t.referenced_tables.extend(stubs);
        id
    }

    /// A `[]*schema.Column` element: `Column.UnmarshalJSON` (assigns every field).
    fn column(&mut self, v: &Value, old: Option<ColumnId>) -> ColumnId {
        if let Value::Null = v {
            // A nil pointer (Slice::nils): Repair dereferences it (crash, D7).
            return old.unwrap_or_else(|| self.schema.alloc_column(Column::default()));
        }
        let mut name = String::new();
        let mut ty = String::new();
        let mut nullable = false;
        let mut default = None;
        let mut comment = String::new();
        let mut extra_def = String::new();
        let mut labels: Slice<Label> = Slice::default();
        self.method(|d| {
            fields!(
                d,
                v,
                COLUMN_ANON,
                [
                    "name",
                    "type",
                    "nullable",
                    "default",
                    "comment",
                    "extra_def",
                    "labels"
                ],
                |i, val| {
                    match i {
                        0 => d.string(val, &mut name),
                        1 => d.string(val, &mut ty),
                        2 => d.bool(val, &mut nullable),
                        3 => d.opt_string(val, &mut default),
                        4 => d.string(val, &mut comment),
                        5 => d.string(val, &mut extra_def),
                        _ => d.labels(val, &mut labels),
                    }
                }
            );
        });
        let nil_labels = self.nil_kept(&labels);
        let id = old.unwrap_or_else(|| self.schema.alloc_column(Column::default()));
        set_or_remove(&mut self.schema.nils.column_labels, id, nil_labels);
        let c = self.schema.column_mut(id);
        c.name = name;
        c.r#type = ty;
        c.nullable = nullable;
        c.default = default;
        c.extra_def = extra_def;
        c.labels = Labels(labels.finish_vec());
        c.comment = comment;
        id
    }

    /// A `[]*schema.Relation` element: `Relation.UnmarshalJSON` (assigns every field).
    fn relation(&mut self, v: &Value, old: Option<RelationId>) -> RelationId {
        let mut table = String::new();
        let mut columns: Slice<String> = Slice::default();
        let mut cardinality = String::new();
        let mut parent_table = String::new();
        let mut parent_columns: Slice<String> = Slice::default();
        let mut parent_cardinality = String::new();
        let mut def = String::new();
        let mut is_virtual = false;
        // A null element is a nil pointer (Slice::nils): Repair dereferences it (D7).
        self.method(|d| {
            fields!(
                d,
                v,
                RELATION_ANON,
                [
                    "table",
                    "columns",
                    "cardinality",
                    "parent_table",
                    "parent_columns",
                    "parent_cardinality",
                    "def",
                    "virtual"
                ],
                |i, val| {
                    match i {
                        0 => d.string(val, &mut table),
                        1 => d.strings(val, &mut columns),
                        2 => d.string(val, &mut cardinality),
                        3 => d.string(val, &mut parent_table),
                        4 => d.strings(val, &mut parent_columns),
                        5 => d.string(val, &mut parent_cardinality),
                        6 => d.string(val, &mut def),
                        _ => d.bool(val, &mut is_virtual),
                    }
                }
            );
        });
        let t = self.schema.alloc_table(Table {
            name: table,
            ..Default::default()
        });
        let pt = self.schema.alloc_table(Table {
            name: parent_table,
            ..Default::default()
        });
        let mut r = Relation::new(t, pt);
        for name in columns.finish_vec() {
            r.columns.push(self.schema.alloc_column(Column {
                name,
                ..Default::default()
            }));
        }
        r.cardinality = self.cardinality(&cardinality);
        for name in parent_columns.finish_vec() {
            r.parent_columns.push(self.schema.alloc_column(Column {
                name,
                ..Default::default()
            }));
        }
        r.parent_cardinality = self.cardinality(&parent_cardinality);
        r.def = def;
        r.is_virtual = is_virtual;
        match old {
            Some(id) => {
                let hide = self.schema.relation(id).hide_for_er;
                r.hide_for_er = hide;
                *self.schema.relation_mut(id) = r;
                id
            }
            None => self.schema.alloc_relation(r),
        }
    }

    fn cardinality(&mut self, s: &str) -> Cardinality {
        match to_cardinality(s) {
            Ok(c) => c,
            Err(e) => {
                self.fail(e);
                Cardinality::Unknown
            }
        }
    }

    fn index(&mut self, v: &Value, x: &mut Index) {
        let mut columns = x
            .columns
            .take()
            .map_or_else(Slice::default, |c| self.reuse_slice(c, "columns"));
        fields!(
            self,
            v,
            "schema.Index",
            ["name", "def", "table", "columns", "comment"],
            |i, val| {
                match i {
                    0 => self.string(val, &mut x.name),
                    1 => self.string(val, &mut x.def),
                    2 => self.opt_string(val, &mut x.table),
                    3 => self.strings(val, &mut columns),
                    _ => self.string(val, &mut x.comment),
                }
            }
        );
        self.keep_tail(&columns, "columns");
        x.columns = columns.finish();
    }

    fn constraint(&mut self, v: &Value, x: &mut Constraint) {
        let mut columns = self.reuse_slice(std::mem::take(&mut x.columns), "columns");
        let mut referenced_columns = self.reuse_slice(
            std::mem::take(&mut x.referenced_columns),
            "referenced_columns",
        );
        fields!(
            self,
            v,
            "schema.Constraint",
            [
                "name",
                "type",
                "def",
                "table",
                "referenced_table",
                "columns",
                "referenced_columns",
                "comment"
            ],
            |i, val| {
                match i {
                    0 => self.string(val, &mut x.name),
                    1 => self.string(val, &mut x.r#type),
                    2 => self.string(val, &mut x.def),
                    3 => self.opt_string(val, &mut x.table),
                    4 => self.opt_string(val, &mut x.referenced_table),
                    5 => self.strings(val, &mut columns),
                    6 => self.strings(val, &mut referenced_columns),
                    _ => self.string(val, &mut x.comment),
                }
            }
        );
        self.keep_tail(&columns, "columns");
        self.keep_tail(&referenced_columns, "referenced_columns");
        x.columns = columns.finish_vec();
        x.referenced_columns = referenced_columns.finish_vec();
    }

    fn trigger(&mut self, v: &Value, x: &mut Trigger) {
        fields!(
            self,
            v,
            "schema.Trigger",
            ["name", "def", "comment"],
            |i, val| {
                match i {
                    0 => self.string(val, &mut x.name),
                    1 => self.string(val, &mut x.def),
                    _ => self.string(val, &mut x.comment),
                }
            }
        );
    }

    fn function(&mut self, v: &Value, x: &mut Function) {
        fields!(
            self,
            v,
            "schema.Function",
            ["name", "return_type", "arguments", "type"],
            |i, val| {
                match i {
                    0 => self.string(val, &mut x.name),
                    1 => self.string(val, &mut x.return_type),
                    2 => self.string(val, &mut x.arguments),
                    _ => self.string(val, &mut x.r#type),
                }
            }
        );
    }

    fn enum_(&mut self, v: &Value, x: &mut Enum) {
        let mut values = x
            .values
            .take()
            .map_or_else(Slice::default, |c| self.reuse_slice(c, "values"));
        fields!(self, v, "schema.Enum", ["name", "values"], |i, val| {
            match i {
                0 => self.string(val, &mut x.name),
                _ => self.strings(val, &mut values),
            }
        });
        self.keep_tail(&values, "values");
        x.values = values.finish();
    }

    /// `*schema.Driver`.
    fn driver(&mut self, v: &Value, dst: &mut Option<Driver>) {
        match v {
            Value::Null => *dst = None,
            Value::Object(_) => {
                let reused = dst.is_some();
                let mut x = dst.take().unwrap_or_default();
                self.reused += usize::from(reused);
                fields!(
                    self,
                    v,
                    "schema.Driver",
                    ["name", "database_version", "meta"],
                    |i, val| {
                        match i {
                            0 => self.string(val, &mut x.name),
                            1 => self.string(val, &mut x.database_version),
                            _ => self.driver_meta(val, &mut x.meta),
                        }
                    }
                );
                self.reused -= usize::from(reused);
                *dst = Some(x);
            }
            other => self.type_error(other, "schema.Driver"),
        }
    }

    /// `*schema.DriverMeta`.
    fn driver_meta(&mut self, v: &Value, dst: &mut Option<DriverMeta>) {
        match v {
            Value::Null => *dst = None,
            Value::Object(_) => {
                let reused = dst.is_some() || self.reused > 0;
                let mut x = dst.take().unwrap_or_default();
                let mut search_paths = self.reuse_slice_if(
                    std::mem::take(&mut x.search_paths),
                    reused,
                    "search_paths",
                );
                fields!(
                    self,
                    v,
                    "schema.DriverMeta",
                    ["current_schema", "search_paths", "dict"],
                    |i, val| {
                        match i {
                            0 => self.string(val, &mut x.current_schema),
                            1 => self.strings(val, &mut search_paths),
                            _ => self.dict(val, &mut x.dict),
                        }
                    }
                );
                self.keep_tail(&search_paths, "search_paths");
                x.search_paths = search_paths.finish_vec();
                *dst = Some(x);
            }
            other => self.type_error(other, "schema.DriverMeta"),
        }
    }

    /// `*dict.Dict`: `Dict.UnmarshalJSON` (`json.Unmarshal` into a `map[string]string`, then
    /// stored into the existing dict; on an error nothing is stored, but then the whole decode
    /// fails anyway).
    fn dict(&mut self, v: &Value, dst: &mut Option<Dict>) {
        if let Value::Null = v {
            *dst = None;
            return;
        }
        let mut d = dst.take().unwrap_or_default();
        let entries = self.method(|dec| match v {
            Value::Object(members) => {
                let mut out = Vec::with_capacity(members.len());
                for (k, val) in members {
                    dec.path.push(pointer_token(k));
                    let mut s = String::new();
                    dec.string(val, &mut s);
                    dec.path.pop();
                    out.push((k.clone(), s));
                }
                Some(out)
            }
            other => {
                dec.type_error(other, "map[string]string");
                None
            }
        });
        for (k, s) in entries.unwrap_or_default() {
            d.store(k, s);
        }
        *dst = Some(d);
    }

    /// `schema.Labels` (`[]*schema.Label`).
    fn labels(&mut self, v: &Value, st: &mut Slice<Label>) {
        self.ptr_structs(v, "schema.Labels", "schema.Label", st, |d, x, l| {
            fields!(d, x, "schema.Label", ["name", "virtual"], |i, val| {
                match i {
                    0 => d.string(val, &mut l.name),
                    _ => d.bool(val, &mut l.is_virtual),
                }
            });
        });
    }

    fn viewpoint(&mut self, v: &Value, x: &mut Viewpoint) {
        let mut labels = self.reuse_slice(std::mem::take(&mut x.labels), "labels");
        let mut tables = self.reuse_slice(std::mem::take(&mut x.tables), "tables");
        let mut groups = self.reuse_slice(std::mem::take(&mut x.groups), "groups");
        fields!(
            self,
            v,
            "schema.Viewpoint",
            [
                "id", "name", "desc", "labels", "tables", "distance", "groups"
            ],
            |i, val| {
                match i {
                    0 => self.string(val, &mut x.id),
                    1 => self.string(val, &mut x.name),
                    2 => self.string(val, &mut x.desc),
                    3 => self.strings(val, &mut labels),
                    4 => self.strings(val, &mut tables),
                    5 => self.int(val, &mut x.distance),
                    _ => self.ptr_structs(
                        val,
                        "[]*schema.ViewpointGroup",
                        "schema.ViewpointGroup",
                        &mut groups,
                        |d, y, g| d.viewpoint_group(y, g),
                    ),
                }
            }
        );
        let nil_groups = self.nil_kept(&groups);
        // The viewpoint's position in `viewpoints` (the last JSON pointer token).
        if let Some(i) = self.path.last().and_then(|t| t.parse::<usize>().ok()) {
            set_or_remove(&mut self.schema.nils.viewpoint_groups, i, nil_groups);
        }
        self.keep_tail(&labels, "labels");
        self.keep_tail(&tables, "tables");
        self.keep_tail(&groups, "groups");
        x.labels = labels.finish_vec();
        x.tables = tables.finish_vec();
        x.groups = groups.finish_vec();
    }

    fn viewpoint_group(&mut self, v: &Value, x: &mut ViewpointGroup) {
        let mut labels = self.reuse_slice(std::mem::take(&mut x.labels), "labels");
        let mut tables = self.reuse_slice(std::mem::take(&mut x.tables), "tables");
        fields!(
            self,
            v,
            "schema.ViewpointGroup",
            ["name", "desc", "labels", "tables", "color"],
            |i, val| {
                match i {
                    0 => self.string(val, &mut x.name),
                    1 => self.string(val, &mut x.desc),
                    2 => self.strings(val, &mut labels),
                    3 => self.strings(val, &mut tables),
                    _ => self.string(val, &mut x.color),
                }
            }
        );
        self.keep_tail(&labels, "labels");
        self.keep_tail(&tables, "tables");
        x.labels = labels.finish_vec();
        x.tables = tables.finish_vec();
    }
}

/// Record `set` under `key` (or forget `key` when `set` is empty).
fn set_or_remove<K: Ord>(
    map: &mut std::collections::BTreeMap<K, std::collections::BTreeSet<usize>>,
    key: K,
    set: std::collections::BTreeSet<usize>,
) {
    if set.is_empty() {
        map.remove(&key);
    } else {
        map.insert(key, set);
    }
}

#[cfg(test)]
mod tests {
    use super::key_matches;

    #[test]
    fn fold() {
        assert!(key_matches("NAME", "name"));
        assert!(key_matches("Name", "name"));
        assert!(key_matches("de\u{17F}c", "desc"));
        assert!(!key_matches("\u{130}d", "id"));
        assert!(!key_matches("\u{131}d", "id"));
        assert!(!key_matches("nam", "name"));
        assert!(!key_matches("namé", "name"));
        assert!(!key_matches("parent-table", "parent_table"));
    }
}

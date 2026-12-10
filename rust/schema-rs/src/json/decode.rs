//! `encoding/json` (v1) decoding of a [`Schema`]: the default struct decoding of
//! `Schema`, `Driver`, `Index`, ... plus the custom `UnmarshalJSON` of `Table`, `Column`,
//! `Relation` (`schema/json.go`) and `dict.Dict`.
//!
//! Go semantics kept: keys match fields exactly or case-insensitively (Go's `foldName`:
//! ASCII upper-casing, and the smallest rune of each `unicode.SimpleFold` orbit, so `ſ`
//! folds to `S` and the Kelvin sign to `K`; `ı` and `İ` fold to themselves), unknown keys are ignored, `null` leaves
//! scalars untouched and makes slices/pointers nil, a `null` string-slice element is `""`,
//! and the first error in document order wins (an `UnmarshalJSON` error such as
//! `invalid cardinality: x` is reported where its object ends).
//!
//! Reported as [`Error::Unsupported`] instead: type mismatches (Go's message names
//! reflection paths), a key given twice for the same field (Go merges into the existing
//! value), and `null` elements in slices of pointers (Go keeps a nil pointer and panics or
//! prints `null` later).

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

pub(crate) struct Decoder<'s> {
    pub(crate) schema: &'s mut Schema,
    first_err: Option<Error>,
}

/// Iterate over an object's members matched to `fields`: calls `f(field_index, value)`.
macro_rules! fields {
    ($self:ident, $v:expr, $ty:expr, [$($name:expr),* $(,)?], |$idx:ident, $val:ident| $body:block) => {{
        const NAMES: &[&str] = &[$($name),*];
        match $v {
            Value::Object(members) => {
                let mut seen = [false; NAMES.len()];
                for (k, $val) in members {
                    let exact = NAMES.iter().position(|n| *n == k.as_str());
                    let pos = exact.or_else(|| NAMES.iter().position(|n| key_matches(k, n)));
                    let Some($idx) = pos else { continue };
                    if seen[$idx] {
                        $self.fail(Error::unsupported(format!(
                            "JSON key {:?} given twice for field {} of {}",
                            k, NAMES[$idx], $ty
                        )));
                        continue;
                    }
                    seen[$idx] = true;
                    $body
                }
            }
            Value::Null => {}
            other => $self.type_error(other, $ty),
        }
    }};
}

impl<'s> Decoder<'s> {
    pub(crate) fn new(schema: &'s mut Schema) -> Self {
        Decoder {
            schema,
            first_err: None,
        }
    }

    pub(crate) fn finish(self) -> Option<Error> {
        self.first_err
    }

    fn fail(&mut self, e: Error) {
        if self.first_err.is_none() {
            self.first_err = Some(e);
        }
    }

    fn type_error(&mut self, v: &Value, ty: &str) {
        self.fail(Error::unsupported(format!(
            "json: cannot unmarshal {} into Go value of type {}",
            v.kind(),
            ty
        )));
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
            Value::Number(n) => match n.parse::<i64>() {
                Ok(i) => *dst = i,
                Err(_) => self.fail(Error::unsupported(format!(
                    "json: cannot unmarshal number {n} into Go value of type int"
                ))),
            },
            Value::Null => {}
            other => self.type_error(other, "int"),
        }
    }

    fn opt_string(&mut self, v: &Value, dst: &mut Option<String>) {
        match v {
            Value::String(s) => *dst = Some(s.clone()),
            Value::Null => *dst = None,
            other => self.type_error(other, "*string"),
        }
    }

    /// `[]string`: `None` for null.
    fn strings(&mut self, v: &Value) -> Option<Vec<String>> {
        match v {
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    let mut s = String::new();
                    self.string(it, &mut s);
                    out.push(s);
                }
                Some(out)
            }
            Value::Null => None,
            other => {
                self.type_error(other, "[]string");
                None
            }
        }
    }

    /// `[]*T`: decode each element with `f`; `null` elements are unsupported.
    fn ptr_slice<T>(
        &mut self,
        v: &Value,
        ty: &str,
        mut f: impl FnMut(&mut Self, &Value) -> T,
    ) -> Vec<T> {
        match v {
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    if let Value::Null = it {
                        self.fail(Error::unsupported(format!(
                            "null element in []*{ty} (Go keeps a nil pointer)"
                        )));
                        continue;
                    }
                    out.push(f(self, it));
                }
                out
            }
            Value::Null => Vec::new(),
            other => {
                self.type_error(other, &format!("[]*{ty}"));
                Vec::new()
            }
        }
    }

    pub(crate) fn schema(&mut self, v: &Value) {
        let mut name = String::new();
        let mut desc = String::new();
        let mut tables = Vec::new();
        let mut relations = Vec::new();
        let mut functions = Vec::new();
        let mut enums = Vec::new();
        let mut driver = None;
        let mut labels = Labels::default();
        let mut viewpoints = Vec::new();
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
                    2 => tables = self.ptr_slice(val, "schema.Table", |d, x| d.table(x)),
                    3 => relations = self.ptr_slice(val, "schema.Relation", |d, x| d.relation(x)),
                    4 => functions = self.ptr_slice(val, "schema.Function", |d, x| d.function(x)),
                    5 => enums = self.ptr_slice(val, "schema.Enum", |d, x| d.enum_(x)),
                    6 => driver = self.driver(val),
                    7 => labels = self.labels(val),
                    _ => {
                        viewpoints = self.ptr_slice(val, "schema.Viewpoint", |d, x| d.viewpoint(x))
                    }
                }
            }
        );
        let s = &mut *self.schema;
        s.name = name;
        s.desc = desc;
        s.tables = tables;
        s.relations = relations;
        s.functions = functions;
        s.enums = enums;
        s.driver = driver;
        s.labels = labels;
        s.viewpoints = Viewpoints(viewpoints);
    }

    fn table(&mut self, v: &Value) -> TableId {
        let mut t = Table::default();
        let mut referenced: Vec<String> = Vec::new();
        fields!(
            self,
            v,
            "schema.Table",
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
                    0 => self.string(val, &mut t.name),
                    1 => self.string(val, &mut t.r#type),
                    2 => self.string(val, &mut t.comment),
                    3 => t.columns = self.ptr_slice(val, "schema.Column", |d, x| d.column(x)),
                    4 => t.indexes = self.ptr_slice(val, "schema.Index", |d, x| d.index(x)),
                    5 => {
                        t.constraints =
                            self.ptr_slice(val, "schema.Constraint", |d, x| d.constraint(x))
                    }
                    6 => t.triggers = self.ptr_slice(val, "schema.Trigger", |d, x| d.trigger(x)),
                    7 => self.string(val, &mut t.def),
                    8 => t.labels = self.labels(val),
                    _ => referenced = self.strings(val).unwrap_or_default(),
                }
            }
        );
        for name in referenced {
            let stub = self.schema.alloc_table(Table {
                name,
                ..Default::default()
            });
            t.referenced_tables.push(stub);
        }
        self.schema.alloc_table(t)
    }

    fn column(&mut self, v: &Value) -> ColumnId {
        let mut c = Column::default();
        fields!(
            self,
            v,
            "schema.Column",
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
                    0 => self.string(val, &mut c.name),
                    1 => self.string(val, &mut c.r#type),
                    2 => self.bool(val, &mut c.nullable),
                    3 => self.opt_string(val, &mut c.default),
                    4 => self.string(val, &mut c.comment),
                    5 => self.string(val, &mut c.extra_def),
                    _ => c.labels = self.labels(val),
                }
            }
        );
        self.schema.alloc_column(c)
    }

    fn relation(&mut self, v: &Value) -> RelationId {
        let mut table = String::new();
        let mut columns: Vec<String> = Vec::new();
        let mut cardinality = String::new();
        let mut parent_table = String::new();
        let mut parent_columns: Vec<String> = Vec::new();
        let mut parent_cardinality = String::new();
        let mut def = String::new();
        let mut is_virtual = false;
        fields!(
            self,
            v,
            "schema.Relation",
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
                    0 => self.string(val, &mut table),
                    1 => columns = self.strings(val).unwrap_or_default(),
                    2 => self.string(val, &mut cardinality),
                    3 => self.string(val, &mut parent_table),
                    4 => parent_columns = self.strings(val).unwrap_or_default(),
                    5 => self.string(val, &mut parent_cardinality),
                    6 => self.string(val, &mut def),
                    _ => self.bool(val, &mut is_virtual),
                }
            }
        );
        let t = self.schema.alloc_table(Table {
            name: table,
            ..Default::default()
        });
        let pt = self.schema.alloc_table(Table {
            name: parent_table,
            ..Default::default()
        });
        let mut r = Relation::new(t, pt);
        for name in columns {
            r.columns.push(self.schema.alloc_column(Column {
                name,
                ..Default::default()
            }));
        }
        r.cardinality = self.cardinality(&cardinality);
        for name in parent_columns {
            r.parent_columns.push(self.schema.alloc_column(Column {
                name,
                ..Default::default()
            }));
        }
        r.parent_cardinality = self.cardinality(&parent_cardinality);
        r.def = def;
        r.is_virtual = is_virtual;
        self.schema.alloc_relation(r)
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

    fn index(&mut self, v: &Value) -> Index {
        let mut x = Index::default();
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
                    3 => x.columns = self.strings(val),
                    _ => self.string(val, &mut x.comment),
                }
            }
        );
        x
    }

    fn constraint(&mut self, v: &Value) -> Constraint {
        let mut x = Constraint::default();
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
                    5 => x.columns = self.strings(val).unwrap_or_default(),
                    6 => x.referenced_columns = self.strings(val).unwrap_or_default(),
                    _ => self.string(val, &mut x.comment),
                }
            }
        );
        x
    }

    fn trigger(&mut self, v: &Value) -> Trigger {
        let mut x = Trigger::default();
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
        x
    }

    fn function(&mut self, v: &Value) -> Function {
        let mut x = Function::default();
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
        x
    }

    fn enum_(&mut self, v: &Value) -> Enum {
        let mut x = Enum::default();
        fields!(self, v, "schema.Enum", ["name", "values"], |i, val| {
            match i {
                0 => self.string(val, &mut x.name),
                _ => x.values = self.strings(val),
            }
        });
        x
    }

    fn driver(&mut self, v: &Value) -> Option<Driver> {
        if let Value::Null = v {
            return None;
        }
        let mut x = Driver::default();
        fields!(
            self,
            v,
            "schema.Driver",
            ["name", "database_version", "meta"],
            |i, val| {
                match i {
                    0 => self.string(val, &mut x.name),
                    1 => self.string(val, &mut x.database_version),
                    _ => x.meta = self.driver_meta(val),
                }
            }
        );
        Some(x)
    }

    fn driver_meta(&mut self, v: &Value) -> Option<DriverMeta> {
        if let Value::Null = v {
            return None;
        }
        let mut x = DriverMeta::default();
        fields!(
            self,
            v,
            "schema.DriverMeta",
            ["current_schema", "search_paths", "dict"],
            |i, val| {
                match i {
                    0 => self.string(val, &mut x.current_schema),
                    1 => x.search_paths = self.strings(val).unwrap_or_default(),
                    _ => x.dict = self.dict(val),
                }
            }
        );
        Some(x)
    }

    fn dict(&mut self, v: &Value) -> Option<Dict> {
        match v {
            Value::Null => None,
            Value::Object(members) => {
                let mut d = Dict::new();
                for (k, val) in members {
                    let mut s = String::new();
                    self.string(val, &mut s);
                    d.store(k.clone(), s);
                }
                Some(d)
            }
            other => {
                self.type_error(other, "map[string]string");
                Some(Dict::new())
            }
        }
    }

    fn labels(&mut self, v: &Value) -> Labels {
        Labels(self.ptr_slice(v, "schema.Label", |d, x| {
            let mut l = Label::default();
            fields!(d, x, "schema.Label", ["name", "virtual"], |i, val| {
                match i {
                    0 => d.string(val, &mut l.name),
                    _ => d.bool(val, &mut l.is_virtual),
                }
            });
            l
        }))
    }

    fn viewpoint(&mut self, v: &Value) -> Viewpoint {
        let mut x = Viewpoint::default();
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
                    3 => x.labels = self.strings(val).unwrap_or_default(),
                    4 => x.tables = self.strings(val).unwrap_or_default(),
                    5 => self.int(val, &mut x.distance),
                    _ => {
                        x.groups = self
                            .ptr_slice(val, "schema.ViewpointGroup", |d, y| d.viewpoint_group(y))
                    }
                }
            }
        );
        x
    }

    fn viewpoint_group(&mut self, v: &Value) -> ViewpointGroup {
        let mut x = ViewpointGroup::default();
        fields!(
            self,
            v,
            "schema.ViewpointGroup",
            ["name", "desc", "labels", "tables", "color"],
            |i, val| {
                match i {
                    0 => self.string(val, &mut x.name),
                    1 => self.string(val, &mut x.desc),
                    2 => x.labels = self.strings(val).unwrap_or_default(),
                    3 => x.tables = self.strings(val).unwrap_or_default(),
                    _ => self.string(val, &mut x.color),
                }
            }
        );
        x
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

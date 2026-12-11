//! `encoding/json` encoding of the schema JSON objects (`schema/json.go`: `SchemaJSON`,
//! `TableJSON`, `ColumnJSON`, `RelationJSON`, `DriverJSON`, `DriverMetaJSON`, plus the
//! default encoding of `Index`, `Constraint`, `Trigger`, `Function`, `Enum`, `Label`,
//! `Viewpoint`, `ViewpointGroup`), and Go's `Encoder.SetIndent("", "  ")` layout.

use crate::model::*;

/// An encoded JSON value in Go field order.
pub(crate) enum J {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(&'static str, J)>),
    /// An object with dynamic keys (a Go map; keys already sorted).
    Map(Vec<(String, J)>),
}

/// Go `encodeState.string` with `escapeHTML` true.
pub(crate) fn write_go_string(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    if crate::gostr::active() && crate::gostr::has_escapes(s) {
        // Each byte utf8.DecodeRune rejects is written as U+FFFD, unescaped (Go 1.27's
        // encoding/json, v1 on v2: AllowInvalidUTF8).
        let b = crate::gostr::go_bytes(s);
        let mut i = 0;
        while i < b.len() {
            let rest = b.get(i..).unwrap_or_default();
            let valid = match std::str::from_utf8(rest) {
                Ok(v) => v,
                Err(e) => std::str::from_utf8(rest.get(..e.valid_up_to()).unwrap_or_default())
                    .unwrap_or_default(),
            };
            for c in valid.chars() {
                write_char(out, c);
            }
            i += valid.len();
            if i < b.len() {
                out.extend_from_slice("\u{FFFD}".as_bytes());
                i += 1;
            }
        }
    } else {
        for c in s.chars() {
            write_char(out, c);
        }
    }
    out.push(b'"');
}

fn write_char(out: &mut Vec<u8>, c: char) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    match c {
        '"' => out.extend_from_slice(b"\\\""),
        '\\' => out.extend_from_slice(b"\\\\"),
        '\u{8}' => out.extend_from_slice(b"\\b"),
        '\u{c}' => out.extend_from_slice(b"\\f"),
        '\n' => out.extend_from_slice(b"\\n"),
        '\r' => out.extend_from_slice(b"\\r"),
        '\t' => out.extend_from_slice(b"\\t"),
        '<' | '>' | '&' | '\u{0}'..='\u{1f}' => {
            let b = c as u8;
            out.extend_from_slice(b"\\u00");
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0xf) as usize]);
        }
        '\u{2028}' => out.extend_from_slice(b"\\u2028"),
        '\u{2029}' => out.extend_from_slice(b"\\u2029"),
        c => {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
}

fn newline(out: &mut Vec<u8>, level: usize) {
    out.push(b'\n');
    for _ in 0..level {
        out.extend_from_slice(b"  ");
    }
}

impl J {
    /// Compact (`json.Marshal`) when `indent` is false, else Go's `Indent(dst, src, "", "  ")`.
    pub(crate) fn write(&self, out: &mut Vec<u8>, indent: bool, level: usize) {
        match self {
            J::Null => out.extend_from_slice(b"null"),
            J::Bool(true) => out.extend_from_slice(b"true"),
            J::Bool(false) => out.extend_from_slice(b"false"),
            J::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
            J::Str(s) => write_go_string(out, s),
            J::Arr(items) => {
                out.push(b'[');
                if !items.is_empty() {
                    for (i, it) in items.iter().enumerate() {
                        if i > 0 {
                            out.push(b',');
                        }
                        if indent {
                            newline(out, level + 1);
                        }
                        it.write(out, indent, level + 1);
                    }
                    if indent {
                        newline(out, level);
                    }
                }
                out.push(b']');
            }
            J::Obj(members) => {
                let members = members.iter().map(|(k, v)| (*k, v));
                Self::write_object(out, members, indent, level);
            }
            J::Map(members) => {
                let members = members.iter().map(|(k, v)| (k.as_str(), v));
                Self::write_object(out, members, indent, level);
            }
        }
    }

    fn write_object<'a>(
        out: &mut Vec<u8>,
        members: impl ExactSizeIterator<Item = (&'a str, &'a J)>,
        indent: bool,
        level: usize,
    ) {
        out.push(b'{');
        let empty = members.len() == 0;
        for (i, (k, v)) in members.enumerate() {
            if i > 0 {
                out.push(b',');
            }
            if indent {
                newline(out, level + 1);
            }
            write_go_string(out, k);
            out.push(b':');
            if indent {
                out.push(b' ');
            }
            v.write(out, indent, level + 1);
        }
        if indent && !empty {
            newline(out, level);
        }
        out.push(b'}');
    }
}

/// Builder for a struct with `omitempty` fields.
struct Obj(Vec<(&'static str, J)>);

impl Obj {
    fn new() -> Self {
        Obj(Vec::new())
    }
    fn f(mut self, k: &'static str, v: J) -> Self {
        self.0.push((k, v));
        self
    }
    fn s(self, k: &'static str, v: &str) -> Self {
        self.f(k, J::Str(v.to_string()))
    }
    fn s_omit(self, k: &'static str, v: &str) -> Self {
        if v.is_empty() { self } else { self.s(k, v) }
    }
    fn strs_omit(self, k: &'static str, v: &[String]) -> Self {
        if v.is_empty() {
            self
        } else {
            self.f(k, strs(v))
        }
    }
    fn arr_omit(self, k: &'static str, v: Vec<J>) -> Self {
        if v.is_empty() {
            self
        } else {
            self.f(k, J::Arr(v))
        }
    }
    fn end(self) -> J {
        J::Obj(self.0)
    }
}

fn strs(v: &[String]) -> J {
    J::Arr(v.iter().map(|s| J::Str(s.clone())).collect())
}

fn opt_str(v: &Option<String>) -> J {
    match v {
        Some(s) => J::Str(s.clone()),
        None => J::Null,
    }
}

/// A nil-able slice built with `append` from nil: `null` when empty.
fn appended(v: Vec<J>) -> J {
    if v.is_empty() { J::Null } else { J::Arr(v) }
}

/// `items` with Go's nil pointers (`NilElements`) as `null`.
fn with_nils(items: Vec<J>, nils: Option<&std::collections::BTreeSet<usize>>) -> Vec<J> {
    match nils {
        None => items,
        Some(n) => items
            .into_iter()
            .enumerate()
            .map(|(i, j)| if n.contains(&i) { J::Null } else { j })
            .collect(),
    }
}

fn labels(l: &Labels) -> Vec<J> {
    l.iter()
        .map(|l| {
            let o = Obj::new().s("name", &l.name);
            if l.is_virtual {
                o.f("virtual", J::Bool(true))
            } else {
                o
            }
            .end()
        })
        .collect()
}

fn index(i: &Index) -> J {
    Obj::new()
        .s("name", &i.name)
        .s("def", &i.def)
        .f("table", opt_str(&i.table))
        .f(
            "columns",
            match &i.columns {
                Some(c) => strs(c),
                None => J::Null,
            },
        )
        .s_omit("comment", &i.comment)
        .end()
}

fn constraint(c: &Constraint) -> J {
    let mut o = Obj::new()
        .s("name", &c.name)
        .s("type", &c.r#type)
        .s("def", &c.def)
        .f("table", opt_str(&c.table));
    if c.referenced_table.is_some() {
        o = o.f("referenced_table", opt_str(&c.referenced_table));
    }
    o.strs_omit("columns", &c.columns)
        .strs_omit("referenced_columns", &c.referenced_columns)
        .s_omit("comment", &c.comment)
        .end()
}

fn trigger(t: &Trigger) -> J {
    Obj::new()
        .s("name", &t.name)
        .s("def", &t.def)
        .s_omit("comment", &t.comment)
        .end()
}

fn function(f: &Function) -> J {
    Obj::new()
        .s("name", &f.name)
        .s("return_type", &f.return_type)
        .s("arguments", &f.arguments)
        .s("type", &f.r#type)
        .end()
}

fn enum_(e: &Enum) -> J {
    Obj::new()
        .s("name", &e.name)
        .f(
            "values",
            match &e.values {
                Some(v) => strs(v),
                None => J::Null,
            },
        )
        .end()
}

fn viewpoint(v: &Viewpoint, nil_groups: Option<&std::collections::BTreeSet<usize>>) -> J {
    let o = Obj::new()
        .s_omit("id", &v.id)
        .s("name", &v.name)
        .s("desc", &v.desc)
        .strs_omit("labels", &v.labels)
        .strs_omit("tables", &v.tables);
    let o = if v.distance != 0 {
        o.f("distance", J::Int(v.distance))
    } else {
        o
    };
    o.arr_omit(
        "groups",
        with_nils(
            v.groups
                .iter()
                .map(|g| {
                    Obj::new()
                        .s("name", &g.name)
                        .s("desc", &g.desc)
                        .strs_omit("labels", &g.labels)
                        .strs_omit("tables", &g.tables)
                        .s_omit("color", &g.color)
                        .end()
                })
                .collect(),
            nil_groups,
        ),
    )
    .end()
}

fn driver(d: &Driver) -> J {
    let o = Obj::new()
        .s("name", &d.name)
        .s_omit("database_version", &d.database_version);
    match &d.meta {
        None => o.end(),
        Some(m) => {
            let mut mo = Obj::new()
                .s_omit("current_schema", &m.current_schema)
                .strs_omit("search_paths", &m.search_paths);
            if let Some(dict) = &m.dict
                && !dict.is_empty()
            {
                mo = mo.f(
                    "dict",
                    J::Map(
                        dict.iter()
                            .map(|(k, v)| (k.clone(), J::Str(v.clone())))
                            .collect(),
                    ),
                );
            }
            o.f("meta", mo.end()).end()
        }
    }
}

impl Schema {
    /// Go `Column.ToJSONObject` encoded.
    pub(crate) fn column_json(&self, cid: ColumnId) -> J {
        let c = self.column(cid);
        let o = Obj::new()
            .s("name", &c.name)
            .s("type", &c.r#type)
            .f("nullable", J::Bool(c.nullable));
        let o = match &c.default {
            Some(d) => o.s("default", d),
            None => o,
        };
        o.s_omit("extra_def", &c.extra_def)
            .arr_omit(
                "labels",
                with_nils(labels(&c.labels), self.nils.column_labels.get(&cid)),
            )
            .s_omit("comment", &c.comment)
            .end()
    }

    /// Go `Table.ToJSONObject` encoded.
    pub(crate) fn table_json(&self, t: TableId) -> J {
        let table = self.table(t);
        Obj::new()
            .s("name", &table.name)
            .s("type", &table.r#type)
            .s_omit("comment", &table.comment)
            .f(
                "columns",
                appended(table.columns.iter().map(|&c| self.column_json(c)).collect()),
            )
            .arr_omit("indexes", table.indexes.iter().map(index).collect())
            .arr_omit(
                "constraints",
                table.constraints.iter().map(constraint).collect(),
            )
            .arr_omit(
                "triggers",
                with_nils(
                    table.triggers.iter().map(trigger).collect(),
                    self.nils.table_triggers.get(&t),
                ),
            )
            .s_omit("def", &table.def)
            .arr_omit(
                "labels",
                with_nils(labels(&table.labels), self.nils.table_labels.get(&t)),
            )
            .arr_omit(
                "referenced_tables",
                table
                    .referenced_tables
                    .iter()
                    .map(|&rt| J::Str(self.table(rt).name.clone()))
                    .collect(),
            )
            .end()
    }

    /// Go `Relation.ToJSONObject` encoded.
    pub(crate) fn relation_json(&self, r: RelationId) -> J {
        let r = self.relation(r);
        let names = |cs: &[ColumnId]| -> J {
            appended(
                cs.iter()
                    .map(|&c| J::Str(self.column(c).name.clone()))
                    .collect(),
            )
        };
        let o = Obj::new()
            .s("table", &self.table(r.table).name)
            .f("columns", names(&r.columns))
            .s_omit("cardinality", r.cardinality.as_str())
            .s("parent_table", &self.table(r.parent_table).name)
            .f("parent_columns", names(&r.parent_columns))
            .s_omit("parent_cardinality", r.parent_cardinality.as_str())
            .s("def", &r.def);
        if r.is_virtual {
            o.f("virtual", J::Bool(true)).end()
        } else {
            o.end()
        }
    }

    /// Go `Schema.ToJSONObject` encoded.
    pub(crate) fn schema_json(&self) -> J {
        let o = Obj::new()
            .s_omit("name", &self.name)
            .s_omit("desc", &self.desc)
            .f(
                "tables",
                appended(self.tables.iter().map(|&t| self.table_json(t)).collect()),
            )
            .arr_omit(
                "relations",
                self.relations
                    .iter()
                    .map(|&r| self.relation_json(r))
                    .collect(),
            )
            .arr_omit("functions", self.functions.iter().map(function).collect())
            .arr_omit(
                "enums",
                with_nils(
                    self.enums.iter().map(enum_).collect(),
                    Some(&self.nils.enums),
                ),
            );
        let o = match &self.driver {
            Some(d) => o.f("driver", driver(d)),
            None => o,
        };
        o.arr_omit(
            "labels",
            with_nils(labels(&self.labels), Some(&self.nils.schema_labels)),
        )
        .arr_omit(
            "viewpoints",
            self.viewpoints
                .iter()
                .enumerate()
                .map(|(i, v)| viewpoint(v, self.nils.viewpoint_groups.get(&i)))
                .collect(),
        )
        .end()
    }
}

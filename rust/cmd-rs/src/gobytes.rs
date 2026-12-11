//! One convention for Go strings in an escaped run (`config_rs::argbytes`, ADR-018).
//!
//! An escaped run carries argument, environment and working-directory bytes as escapes
//! (U+10FF00 + byte, collision-free: a real U+10FF80..U+10FFFF is carried byte by byte). A
//! SQLite schema holding text that is not UTF-8 uses the same convention
//! (`Schema::holds_go_bytes`). Other sources (`json://`, the other drivers, config text merged
//! into the schema) keep real characters of that range as text. Where an escaped run prints
//! the schema next to argument bytes (doc file names and paths, `diff` labels, the `config`
//! output's DSN), the outputs must read every escape as a byte: [`to_go_bytes`] puts the
//! schema into the convention first (a real character of the range becomes its four bytes'
//! escapes, which print as the same UTF-8) and marks it.

use config_rs::argbytes::{escape_str, has_escapes};
use schema_rs::Schema;

fn esc(s: &mut String) {
    if has_escapes(s) {
        *s = escape_str(s).into_owned();
    }
}

fn esc_all(v: &mut [String]) {
    v.iter_mut().for_each(esc);
}

fn esc_labels(l: &mut schema_rs::Labels) {
    for x in &mut l.0 {
        esc(&mut x.name);
    }
}

/// Whether `s` holds a real U+10FF80..U+10FFFF as text (not already in the convention).
pub fn holds_real_escape_chars(s: &Schema) -> bool {
    !s.holds_go_bytes() && config_rs::argbytes::bytes_hold_escapes(&s.to_json_output(false))
}

/// Marks `s` as holding Go bytes as escapes; a schema that did not already (its real
/// U+10FF80..U+10FFFF are text) has every such character escaped byte by byte first.
pub fn to_go_bytes(s: &mut Schema) {
    if s.holds_go_bytes() {
        return;
    }
    if config_rs::argbytes::bytes_hold_escapes(&s.to_json_output(false)) {
        escape_schema(s);
    }
    s.set_holds_go_bytes(true);
}

fn escape_schema(s: &mut Schema) {
    esc(&mut s.name);
    esc(&mut s.desc);
    esc_labels(&mut s.labels);
    for f in &mut s.functions {
        esc(&mut f.name);
        esc(&mut f.return_type);
        esc(&mut f.arguments);
        esc(&mut f.r#type);
    }
    for e in &mut s.enums {
        esc(&mut e.name);
        if let Some(v) = e.values.as_mut() {
            esc_all(v);
        }
    }
    if let Some(d) = s.driver.as_mut() {
        esc(&mut d.name);
        esc(&mut d.database_version);
        if let Some(m) = d.meta.as_mut() {
            esc(&mut m.current_schema);
            esc_all(&mut m.search_paths);
        }
    }
    for v in &mut s.viewpoints.0 {
        esc(&mut v.id);
        esc(&mut v.name);
        esc(&mut v.desc);
        esc_all(&mut v.labels);
        esc_all(&mut v.tables);
        for g in &mut v.groups {
            esc(&mut g.name);
            esc(&mut g.desc);
            esc_all(&mut g.labels);
            esc_all(&mut g.tables);
            esc(&mut g.color);
        }
        if let Some(vs) = v.schema.as_mut() {
            escape_schema(vs);
            vs.set_holds_go_bytes(true);
        }
    }
    // Every table the schema can reach: its own, and those its relations and references name.
    let mut tables = s.tables.clone();
    for &r in &s.relations {
        let rel = s.relation(r);
        tables.push(rel.table);
        tables.push(rel.parent_table);
    }
    for &t in &s.tables {
        tables.extend(s.table(t).referenced_tables.iter().copied());
    }
    let mut seen = Vec::new();
    for t in tables {
        if seen.contains(&t) {
            continue;
        }
        seen.push(t);
        let columns = s.table(t).columns.clone();
        let tb = s.table_mut(t);
        esc(&mut tb.name);
        esc(&mut tb.r#type);
        esc(&mut tb.comment);
        esc(&mut tb.def);
        esc_labels(&mut tb.labels);
        for v in &mut tb.viewpoints {
            esc(&mut v.id);
            esc(&mut v.name);
            esc(&mut v.desc);
        }
        for i in &mut tb.indexes {
            esc(&mut i.name);
            esc(&mut i.def);
            esc(&mut i.comment);
            if let Some(x) = i.table.as_mut() {
                esc(x);
            }
            if let Some(x) = i.columns.as_mut() {
                esc_all(x);
            }
        }
        for c in &mut tb.constraints {
            esc(&mut c.name);
            esc(&mut c.r#type);
            esc(&mut c.def);
            esc(&mut c.comment);
            if let Some(x) = c.table.as_mut() {
                esc(x);
            }
            if let Some(x) = c.referenced_table.as_mut() {
                esc(x);
            }
            esc_all(&mut c.columns);
            esc_all(&mut c.referenced_columns);
        }
        for g in &mut tb.triggers {
            esc(&mut g.name);
            esc(&mut g.def);
            esc(&mut g.comment);
        }
        for c in columns {
            let col = s.column_mut(c);
            esc(&mut col.name);
            esc(&mut col.r#type);
            esc(&mut col.comment);
            esc(&mut col.extra_def);
            if let Some(d) = col.default.as_mut() {
                esc(d);
            }
            esc_labels(&mut col.labels);
        }
    }
    for r in s.relations.clone() {
        esc(&mut s.relation_mut(r).def);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn real_escape_range_text_becomes_bytes() {
        let mut s = schema_rs::Schema::new();
        let mut t = schema_rs::Table {
            name: "x\u{10FF80}y".into(),
            ..schema_rs::Table::default()
        };
        t.comment = "plain".into();
        s.push_table(t);
        super::to_go_bytes(&mut s);
        assert!(s.holds_go_bytes());
        let (_, t) = s.iter_tables().next().unwrap_or_else(|| unreachable!());
        assert_eq!(
            config_rs::argbytes::unescape(&t.name),
            "x\u{10FF80}y".as_bytes()
        );
        assert_eq!(t.comment, "plain");
    }
}

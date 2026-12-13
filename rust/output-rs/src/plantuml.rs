//! Port of `output/plantuml/plantuml.go` and its embedded templates
//! `templates/schema.puml.tmpl` and `templates/table.puml.tmpl`.

use crate::Output;
use crate::exec::{Rendered, er_distance, er_switches, run_user, user_template};
use crate::funcs::{escape_nl, html, lcardi, nl2space, rcardi};
use crate::tmpl::GoData;
use config_rs::Config;
use schema_rs::{RelationId, Result, Schema, TableId};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Go `plantuml.PlantUML`.
pub struct PlantUml<'a> {
    config: &'a Config,
    cwd: Option<PathBuf>,
}

const HEADER: &str = "@startuml\n!define table(name, desc) entity name as \"desc\" << (T,#5DBCD2) >>\n!define view(name, desc) entity name as \"desc\" << (V,#C6EDDB) >>\n!define column(name, type, desc) name <font color=\"#666666\">[type]</font><font color=\"#333333\">desc</font>\nhide methods\nhide stereotypes\n\nskinparam class {\n  BackgroundColor White\n  BorderColor #6E6E6E\n  ArrowColor #6E6E6E\n}\n\n' tables";

/// One `table(...) { column(...) ... }` / `view(...)` entity.
fn write_entity(o: &mut String, s: &Schema, t: TableId, sc: bool) {
    let table = s.table(t);
    o.push('\n');
    o.push_str(if table.r#type != "VIEW" {
        "table(\""
    } else {
        "view(\""
    });
    o.push_str(&table.name);
    o.push_str("\", \"");
    o.push_str(&table.name);
    if sc && !table.comment.is_empty() {
        o.push_str("\\n");
        o.push_str(&escape_nl(&html(&table.comment)));
    }
    o.push_str("\") {");
    for (_, c) in s.table_columns(t) {
        if c.hide_for_er {
            continue;
        }
        o.push_str("\n  column(\"");
        if c.pk {
            o.push_str("+ ");
        }
        if c.fk {
            o.push_str("# ");
        }
        o.push_str(&html(&c.name));
        o.push_str("\", \"");
        o.push_str(&html(&c.r#type));
        o.push_str("\", \"");
        if sc && !c.comment.is_empty() {
            o.push(' ');
            o.push_str(&nl2space(&html(&c.comment)));
        }
        o.push_str("\")");
    }
    o.push_str("\n}");
}

fn write_relations(o: &mut String, s: &Schema, relations: &[RelationId], sd: bool) {
    o.push_str("\n\n' relations");
    for &rid in relations {
        let r = s.relation(rid);
        if r.hide_for_er {
            continue;
        }
        o.push_str("\n\"");
        o.push_str(&s.table(r.table).name);
        o.push_str("\" ");
        o.push_str(lcardi(r.cardinality));
        o.push_str("--");
        o.push_str(rcardi(r.parent_cardinality));
        o.push_str(" \"");
        o.push_str(&s.table(r.parent_table).name);
        o.push_str("\" : \"");
        if sd {
            o.push_str(&html(&r.def));
        }
        o.push('"');
    }
    o.push_str("\n\n@enduml\n");
}

impl<'a> PlantUml<'a> {
    /// Go `plantuml.New`.
    pub fn new(c: &'a Config) -> Self {
        PlantUml {
            config: c,
            cwd: None,
        }
    }

    /// Read relative user template paths against `cwd` instead of the process's working
    /// directory.
    pub fn with_cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    fn cwd(&self) -> Option<&Path> {
        self.cwd.as_deref()
    }

    fn user_schema(&self, s: &Schema, text: &str) -> Result<Rendered> {
        let (sc, sd) = er_switches(self.config);
        let g = GoData::new();
        let data = g.map(vec![
            ("Schema", g.schema_ptr(s)),
            ("showComment", g.bool(sc)),
            ("showDef", g.bool(sd)),
            (
                "showColumnTypes",
                g.show_column_types(self.config.er.show_column_types.as_ref()),
            ),
        ]);
        run_user(&s.name, text, self.config, data)
    }

    fn user_table(
        &self,
        s: &Schema,
        t: TableId,
        tables: &[TableId],
        relations: &[RelationId],
        text: &str,
    ) -> Result<Rendered> {
        let (sc, sd) = er_switches(self.config);
        let Some((&main, others)) = tables.split_first() else {
            // `tables[0]`: CollectTablesAndRelations always returns the table first, so Go's
            // index panic (D7) cannot happen; kept as Go's behaviour.
            return Err(schema_rs::Error::Unsupported(
                godiag::crash::index_out_of_range(0, 0),
            ));
        };
        let g = GoData::new();
        let data = g.map(vec![
            ("Table", g.table_ptr(s, main)),
            ("Tables", g.tables_non_nil(s, others)),
            ("Relations", g.relations_non_nil(s, relations)),
            ("showComment", g.bool(sc)),
            ("showDef", g.bool(sd)),
            (
                "showColumnTypes",
                g.show_column_types(self.config.er.show_column_types.as_ref()),
            ),
        ]);
        run_user(&s.table(t).name, text, self.config, data)
    }

    fn render_schema(&self, s: &Schema) -> Result<Rendered> {
        if let Some(text) = user_template(&self.config.templates.puml.schema, self.cwd())? {
            return self.user_schema(s, &text);
        }
        let (sc, sd) = er_switches(self.config);
        let mut o = String::from(HEADER);
        for &t in &s.tables {
            write_entity(&mut o, s, t, sc);
        }
        write_relations(&mut o, s, &s.relations, sd);
        Ok(Rendered::ok(o))
    }

    fn render_table(&self, s: &Schema, t: TableId) -> Result<Rendered> {
        let distance = er_distance(self.config)?;
        let (tables, relations) = s.collect_tables_and_relations(t, distance, true)?;
        if let Some(text) = user_template(&self.config.templates.puml.table, self.cwd())? {
            return self.user_table(s, t, &tables, &relations, &text);
        }
        let (sc, sd) = er_switches(self.config);
        let mut o = String::from(HEADER);
        for &tt in &tables {
            write_entity(&mut o, s, tt, sc);
        }
        write_relations(&mut o, s, &relations, sd);
        Ok(Rendered::ok(o))
    }
}

impl Output for PlantUml<'_> {
    fn output_schema(&self, wr: &mut dyn Write, s: &Schema) -> Result<()> {
        let _run = crate::tmpl::Run::begin();
        let _go_bytes = schema_rs::gostr::Scope::new(s.holds_go_bytes());
        self.render_schema(s)?.emit(wr)
    }

    fn output_table(&self, wr: &mut dyn Write, s: &Schema, t: TableId) -> Result<()> {
        let _run = crate::tmpl::Run::begin();
        let _go_bytes = schema_rs::gostr::Scope::new(s.holds_go_bytes());
        self.render_table(s, t)?.emit(wr)
    }
}

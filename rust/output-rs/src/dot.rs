//! Port of `output/dot/dot.go` and its embedded templates `templates/schema.dot.tmpl` and
//! `templates/table.dot.tmpl` (rendered by code that writes the same bytes).

use crate::Output;
use crate::exec::{
    INDEX_OUT_OF_RANGE, Rendered, er_distance, er_switches, exec_error, run_user, user_template,
};
use crate::funcs::{html, nl2br_slash, nl2space};
use crate::tmpl::GoData;
use config_rs::Config;
use schema_rs::{Error, FilterOption, RelationId, Result, Schema, TableId, Viewpoint};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Go `defaultColors` of the viewpoint groups.
const DEFAULT_COLORS: [&str; 4] = ["#1F91BE", "#B2CF3E", "#F0BA32", "#8858AA"];

/// Go `dot.Dot`.
pub struct Dot<'a> {
    config: &'a Config,
    cwd: Option<PathBuf>,
}

/// One entry of the template's `.Groups`.
struct Group<'a> {
    name: &'a str,
    color: &'a str,
    tables: Vec<TableId>,
}

/// Indentation of a table node in the templates (they differ between the copies).
struct NodeStyle {
    /// Indent of the `"name" [shape=none, ...` line.
    head: &'static str,
    /// Indent of the `<tr>` rows.
    row: &'static str,
    /// Indent of `</table>>];`.
    close: &'static str,
    /// `border` attribute of the HTML table.
    border: &'static str,
}

const GROUP_NODE: NodeStyle = NodeStyle {
    head: "    ",
    row: "                   ",
    close: "                ",
    border: "0",
};
const NODE: NodeStyle = NodeStyle {
    head: "  ",
    row: "                 ",
    close: "              ",
    border: "0",
};
const MAIN_NODE: NodeStyle = NodeStyle {
    head: "  ",
    row: "                 ",
    close: "              ",
    border: "3",
};

const HEADER: &str = " {\n  // Config\n  graph [rankdir=TB, layout=dot, fontname=\"Arial\"];\n  node [shape=record, fontsize=14, margin=0.6, fontname=\"Arial\"];\n  edge [fontsize=10, labelfloat=false, splines=none, fontname=\"Arial\"];\n\n  // Tables";

/// Template positions of the two `index` calls of the relation line.
struct IndexPos {
    line: usize,
    columns_col: usize,
    parent_columns_col: usize,
}

const SCHEMA_INDEX: IndexPos = IndexPos {
    line: 41,
    columns_col: 33,
    parent_columns_col: 111,
};
const TABLE_INDEX: IndexPos = IndexPos {
    line: 30,
    columns_col: 33,
    parent_columns_col: 111,
};

fn write_node(o: &mut String, s: &Schema, t: TableId, st: &NodeStyle, sc: bool) {
    let table = s.table(t);
    o.push('\n');
    o.push_str(st.head);
    o.push('"');
    o.push_str(&table.name);
    o.push_str("\" [shape=none, label=<<table border=\"");
    o.push_str(st.border);
    o.push_str("\" cellborder=\"1\" cellspacing=\"0\" cellpadding=\"6\">\n");
    o.push_str(st.row);
    o.push_str("<tr><td bgcolor=\"#EFEFEF\"><font face=\"Arial Bold\" point-size=\"18\">");
    o.push_str(&html(&table.name));
    o.push_str("</font>&nbsp;&nbsp;&nbsp;&nbsp;<font color=\"#666666\">[");
    o.push_str(&html(&table.r#type));
    o.push_str("]</font>");
    if sc && !table.comment.is_empty() {
        o.push_str("<br /><font color=\"#333333\">");
        o.push_str(&nl2br_slash(&html(&table.comment)));
        o.push_str("</font>");
    }
    o.push_str("</td></tr>");
    for (_, c) in s.table_columns(t) {
        if c.hide_for_er {
            continue;
        }
        o.push('\n');
        o.push_str(st.row);
        o.push_str("<tr><td port=\"");
        o.push_str(&html(&c.name));
        o.push_str("\" align=\"left\">");
        o.push_str(&html(&c.name));
        o.push_str(" <font color=\"#666666\">[");
        o.push_str(&html(&c.r#type));
        o.push_str("]</font>");
        if sc && !c.comment.is_empty() {
            o.push(' ');
            o.push_str(&nl2space(&html(&c.comment)));
        }
        o.push_str("</td></tr>");
    }
    o.push('\n');
    o.push_str(st.close);
    o.push_str("</table>>];");
}

/// The `// Relations` block; on an empty `Columns`/`ParentColumns` it stops like Go's
/// `index` and returns the error.
#[allow(clippy::too_many_arguments)]
fn write_relations(
    o: &mut String,
    s: &Schema,
    relations: &[RelationId],
    sd: bool,
    style_attr: &str,
    tname: &str,
    pos: &IndexPos,
) -> Option<Error> {
    o.push_str("\n\n  // Relations");
    for &rid in relations {
        let r = s.relation(rid);
        if r.hide_for_er {
            continue;
        }
        o.push_str("\n  \"");
        o.push_str(&s.table(r.table).name);
        o.push_str("\":");
        let Some(&c) = r.columns.first() else {
            return Some(exec_error(
                tname,
                pos.line,
                pos.columns_col,
                "index $r.Columns 0",
                INDEX_OUT_OF_RANGE,
            ));
        };
        o.push('"');
        o.push_str(&s.column(c).name);
        o.push_str("\" -> \"");
        o.push_str(&s.table(r.parent_table).name);
        o.push_str("\":");
        let Some(&pc) = r.parent_columns.first() else {
            return Some(exec_error(
                tname,
                pos.line,
                pos.parent_columns_col,
                "index $r.ParentColumns 0",
                INDEX_OUT_OF_RANGE,
            ));
        };
        o.push('"');
        o.push_str(&s.column(pc).name);
        o.push_str("\" [dir=back, arrowtail=crow, ");
        if r.is_virtual {
            o.push_str(style_attr);
        }
        o.push_str(" taillabel=<<table cellpadding=\"5\" border=\"0\" cellborder=\"0\"><tr><td>");
        if sd {
            o.push_str(&html(&r.def));
        }
        o.push_str("</td></tr></table>>];");
    }
    o.push_str("\n}\n");
    None
}

/// `templates/schema.dot.tmpl` executed as template `tname`.
#[allow(clippy::too_many_arguments)]
fn render_schema_template(
    tname: &str,
    name: &str,
    s: &Schema,
    groups: &[Group<'_>],
    tables: &[TableId],
    relations: &[RelationId],
    sc: bool,
    sd: bool,
) -> Rendered {
    let mut o = String::new();
    o.push_str("digraph \"");
    o.push_str(name);
    o.push('"');
    o.push_str(HEADER);
    for (i, g) in groups.iter().enumerate() {
        o.push_str(&format!("\n  subgraph cluster_group_{i} {{\n    label=\""));
        o.push_str(g.name);
        o.push_str("\";\n    style = \"rounded,filled,setlinewidth(3),bold\";\n    color = \"");
        o.push_str(g.color);
        o.push_str("\";\n    fillcolor = \"#FFFFFF00\"");
        for &t in &g.tables {
            write_node(&mut o, s, t, &GROUP_NODE, sc);
        }
        o.push_str("\n  }");
    }
    for &t in tables {
        write_node(&mut o, s, t, &NODE, sc);
    }
    let err = write_relations(
        &mut o,
        s,
        relations,
        sd,
        "style=\"dashed\",",
        tname,
        &SCHEMA_INDEX,
    );
    Rendered {
        out: o,
        err,
        raw: false,
    }
}

impl<'a> Dot<'a> {
    /// Go `dot.New`.
    pub fn new(c: &'a Config) -> Self {
        Dot {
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

    /// Go `OutputSchema`, rendered into a buffer.
    fn render_schema(&self, s: &Schema) -> Result<Rendered> {
        let (sc, sd) = er_switches(self.config);
        if let Some(text) = user_template(&self.config.templates.dot.schema, self.cwd())? {
            let g = GoData::new();
            let data = g.map(vec![
                ("Name", g.string(&s.name)),
                ("Tables", g.schema_tables(s)),
                ("Relations", g.schema_relations(s)),
                ("showComment", g.bool(sc)),
                ("showDef", g.bool(sd)),
            ]);
            return run_user(&s.name, &text, self.config, data);
        }
        Ok(render_schema_template(
            &s.name,
            &s.name,
            s,
            &[],
            &s.tables,
            &s.relations,
            sc,
            sd,
        ))
    }

    /// Go `OutputTable`, rendered into a buffer.
    fn render_table(&self, s: &Schema, t: TableId) -> Result<Rendered> {
        let distance = er_distance(self.config)?;
        let (tables, relations) = s.collect_tables_and_relations(t, distance, true)?;
        let user = user_template(&self.config.templates.dot.table, self.cwd())?;
        let (sc, sd) = er_switches(self.config);
        let Some((&main, others)) = tables.split_first() else {
            // `tables[0]`: CollectTablesAndRelations always returns the table first, so Go's
            // index panic (D7) cannot happen; kept as Go's behaviour.
            return Err(Error::Unsupported(godiag::crash::index_out_of_range(0, 0)));
        };
        if let Some(text) = user {
            let g = GoData::new();
            let data = g.map(vec![
                ("Table", g.table_ptr(s, main)),
                ("Tables", g.tables_non_nil(s, others)),
                ("Relations", g.relations_non_nil(s, &relations)),
                ("showComment", g.bool(sc)),
                ("showDef", g.bool(sd)),
            ]);
            return run_user(&s.table(t).name, &text, self.config, data);
        }
        let tname = s.table(t).name.as_str();
        let mut o = String::new();
        o.push_str("digraph \"");
        o.push_str(&s.table(main).name);
        o.push('"');
        o.push_str(HEADER);
        write_node(&mut o, s, main, &MAIN_NODE, sc);
        for &tt in others {
            write_node(&mut o, s, tt, &NODE, sc);
        }
        let err = write_relations(
            &mut o,
            s,
            &relations,
            sd,
            "style =\"dashed\",",
            tname,
            &TABLE_INDEX,
        );
        Ok(Rendered {
            out: o,
            err,
            raw: false,
        })
    }

    /// Go `OutputViewpoint`, rendered into a buffer.
    fn render_viewpoint(&self, v: &Viewpoint) -> Result<Rendered> {
        let user = user_template(&self.config.templates.dot.schema, self.cwd())?;
        let Some(vs) = v.schema.as_deref() else {
            // Go dereferences the nil *Schema (ADR-024); Repair and ModifySchema set every
            // viewpoint's schema, so this is a guard.
            return Err(Error::Unsupported(godiag::crash::nil_dereference()));
        };
        let mut tables: Vec<TableId> = vs.tables.clone();
        let mut groups: Vec<Group<'_>> = Vec::new();
        let mut nogroup: Vec<TableId> = vs.tables.clone();
        for (i, g) in v.groups.iter().enumerate() {
            if crate::tmpl::nil_group(v, i) {
                // `g.Tables` of a nil *ViewpointGroup (D7).
                return Err(Error::Unsupported(godiag::crash::nil_dereference()));
            }
            let mut opt = FilterOption {
                include: g.tables.clone(),
                exclude: Vec::new(),
                include_labels: g.labels.clone(),
                distance: 0,
            };
            let (gtables, _) = vs.separate_tables_that_are_included_or_not(&mut opt)?;
            let color = if g.color.is_empty() {
                DEFAULT_COLORS[i % DEFAULT_COLORS.len()]
            } else {
                g.color.as_str()
            };
            // lo.Without(nogroup, tables...)
            nogroup.retain(|t| !gtables.contains(t));
            groups.push(Group {
                name: &g.name,
                color,
                tables: gtables,
            });
        }
        // Go normalized every group's table names in place (aliased `g.Tables`).
        crate::tmpl::normalize_groups_in_place(v);
        // `lo.Without` makes a new slice: never nil.
        let from_nogroup = !v.groups.is_empty() && !nogroup.is_empty();
        if from_nogroup {
            tables = nogroup;
        }
        let (sc, sd) = er_switches(self.config);
        if let Some(text) = user {
            let g = GoData::new();
            let gs = groups
                .iter()
                .zip(&v.groups)
                .map(|(gr, vg)| {
                    g.map(vec![
                        ("Name", g.string(gr.name)),
                        ("Desc", g.string(&vg.desc)),
                        ("Tables", g.tables_non_nil(vs, &gr.tables)),
                        ("Color", g.string(gr.color)),
                    ])
                })
                .collect();
            let data = g.map(vec![
                ("Name", g.string(&v.name)),
                (
                    "Tables",
                    if from_nogroup {
                        g.tables_non_nil(vs, &tables)
                    } else {
                        g.schema_tables(vs)
                    },
                ),
                ("Relations", g.schema_relations(vs)),
                ("Groups", g.maps(gs)),
                ("showComment", g.bool(sc)),
                ("showDef", g.bool(sd)),
            ]);
            return run_user(&v.name, &text, self.config, data);
        }
        Ok(render_schema_template(
            &v.name,
            &v.name,
            vs,
            &groups,
            &tables,
            &vs.relations,
            sc,
            sd,
        ))
    }

    /// Go `OutputViewpoint`: the viewpoint's schema with its groups as clusters.
    pub fn output_viewpoint(&self, wr: &mut dyn Write, v: &Viewpoint) -> Result<()> {
        let _run = crate::tmpl::Run::begin();
        self.render_viewpoint(v)?.emit(wr)
    }

    /// [`Dot::output_viewpoint`] for a viewpoint of `s`: what Go's filter left nil or not
    /// in the viewpoint's schema is known ([`crate::tmpl::note_viewpoint_schemas`]).
    pub fn output_viewpoint_of(&self, wr: &mut dyn Write, s: &Schema, v: &Viewpoint) -> Result<()> {
        let _run = crate::tmpl::Run::begin();
        crate::tmpl::note_viewpoint_schemas(s);
        self.render_viewpoint(v)?.emit(wr)
    }
}

impl Output for Dot<'_> {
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

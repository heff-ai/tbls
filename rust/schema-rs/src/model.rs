//! The schema types (port of the type declarations in `schema/schema.go`).
//!
//! # The pointer graph
//!
//! Go's schema is a pointer graph: `Relation.Table`/`ParentTable` point at `*Table`,
//! `Relation.Columns` at `*Column`, `Column.ParentRelations`/`ChildRelations` at
//! `*Relation`, and `Table.ReferencedTables` at `*Table`. Those pointers keep working after
//! the pointee leaves `Schema.Tables`/`Schema.Relations` (a filtered-out referenced table is
//! still read by the Markdown output), and stub objects created while decoding JSON
//! (`&Table{Name: ...}` in `Relation.UnmarshalJSON`) live outside the lists.
//!
//! This port keeps that graph in an arena owned by each [`Schema`]: every table, column and
//! relation ever created lives in the arena and is addressed by a typed index
//! ([`TableId`], [`ColumnId`], [`RelationId`]). `Schema::tables` and `Schema::relations` are
//! lists of ids, exactly like Go's slices of pointers, so `Sort` permutes ids, `Filter`
//! drops ids, and pointer identity (`r == cc`, `map[*Relation]bool`) is id equality.
//! Ids are only meaningful for the schema that created them; a [`Schema::clone_schema`]
//! (Go `Clone`, a JSON round trip) gets a fresh arena, while Rust's derived `Clone` copies
//! the arena so ids stay valid in the copy.

use crate::cardinality::Cardinality;
use crate::dict::Dict;
use std::ops::{Deref, DerefMut};

/// Go `schema.TypeFK`.
pub const TYPE_FK: &str = "FOREIGN KEY";

/// Go `schema.ColumnExtraDef`.
pub const COLUMN_EXTRA_DEF: &str = "ExtraDef";
/// Go `schema.ColumnOccurrences`.
pub const COLUMN_OCCURRENCES: &str = "Occurrences";
/// Go `schema.ColumnPercents`.
pub const COLUMN_PERCENTS: &str = "Percents";
/// Go `schema.ColumnChildren`.
pub const COLUMN_CHILDREN: &str = "Children";
/// Go `schema.ColumnParents`.
pub const COLUMN_PARENTS: &str = "Parents";
/// Go `schema.ColumnComment`.
pub const COLUMN_COMMENT: &str = "Comment";
/// Go `schema.ColumnLabels`.
pub const COLUMN_LABELS: &str = "Labels";

/// Go `schema.DefaultHideColumns`.
pub const DEFAULT_HIDE_COLUMNS: [&str; 4] = [
    COLUMN_EXTRA_DEF,
    COLUMN_OCCURRENCES,
    COLUMN_PERCENTS,
    COLUMN_LABELS,
];
/// Go `schema.HideableColumns`.
pub const HIDEABLE_COLUMNS: [&str; 7] = [
    COLUMN_EXTRA_DEF,
    COLUMN_OCCURRENCES,
    COLUMN_PERCENTS,
    COLUMN_CHILDREN,
    COLUMN_PARENTS,
    COLUMN_COMMENT,
    COLUMN_LABELS,
];

/// Index of a table in its schema's arena (Go `*Table`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TableId(pub(crate) usize);
/// Index of a column in its schema's arena (Go `*Column`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ColumnId(pub(crate) usize);
/// Index of a relation in its schema's arena (Go `*Relation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelationId(pub(crate) usize);

impl TableId {
    /// Raw arena index.
    pub fn index(self) -> usize {
        self.0
    }
}
impl ColumnId {
    /// Raw arena index.
    pub fn index(self) -> usize {
        self.0
    }
}
impl RelationId {
    /// Raw arena index.
    pub fn index(self) -> usize {
        self.0
    }
}

/// Go `schema.Label`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Label {
    /// `json:"name"`
    pub name: String,
    /// `json:"virtual,omitempty"`
    pub is_virtual: bool,
}

/// Go `schema.Labels` (`[]*Label`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Labels(pub Vec<Label>);

impl Labels {
    /// Go `Labels.Merge`: append a virtual label unless one with that name exists.
    pub fn merge(mut self, name: &str) -> Labels {
        if self.contains(name) {
            return self;
        }
        self.0.push(Label {
            name: name.to_string(),
            is_virtual: true,
        });
        self
    }

    /// Go `Labels.Contains`.
    pub fn contains(&self, name: &str) -> bool {
        self.0.iter().any(|l| l.name == name)
    }
}

impl Deref for Labels {
    type Target = Vec<Label>;
    fn deref(&self) -> &Vec<Label> {
        &self.0
    }
}
impl DerefMut for Labels {
    fn deref_mut(&mut self) -> &mut Vec<Label> {
        &mut self.0
    }
}

/// Go `schema.Viewpoint`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Viewpoint {
    /// `json:"id,omitempty"`
    pub id: String,
    /// `json:"name"`
    pub name: String,
    /// `json:"desc"`
    pub desc: String,
    /// `json:"labels,omitempty"`
    pub labels: Vec<String>,
    /// `json:"tables,omitempty"`
    pub tables: Vec<String>,
    /// `json:"distance,omitempty"` (Go `int`)
    pub distance: i64,
    /// `json:"groups,omitempty"`
    pub groups: Vec<ViewpointGroup>,
    /// `json:"-"`: the filtered schema built by `Repair`.
    pub schema: Option<Box<Schema>>,
}

/// Go `schema.ViewpointGroup`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ViewpointGroup {
    /// `json:"name"`
    pub name: String,
    /// `json:"desc"`
    pub desc: String,
    /// `json:"labels,omitempty"`
    pub labels: Vec<String>,
    /// `json:"tables,omitempty"`
    pub tables: Vec<String>,
    /// `json:"color,omitempty"`
    pub color: String,
}

/// Go `schema.Viewpoints`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Viewpoints(pub Vec<Viewpoint>);

impl Viewpoints {
    /// Go `Viewpoints.Merge`: replace the viewpoint with the same name, else append.
    pub fn merge(mut self, input: Viewpoint) -> Viewpoints {
        if let Some(v) = self.0.iter_mut().find(|v| v.name == input.name) {
            *v = input;
            return self;
        }
        self.0.push(input);
        self
    }
}

impl Deref for Viewpoints {
    type Target = Vec<Viewpoint>;
    fn deref(&self) -> &Vec<Viewpoint> {
        &self.0
    }
}
impl DerefMut for Viewpoints {
    fn deref_mut(&mut self) -> &mut Vec<Viewpoint> {
        &mut self.0
    }
}

/// Go `schema.ViewpointName`: the basename used for a viewpoint's output file.
pub fn viewpoint_name(id: &str, index: i64) -> String {
    if !id.is_empty() && !id.contains(['/', '\\']) {
        return format!("viewpoint-{id}");
    }
    format!("viewpoint-{index}")
}

/// Go `schema.Index`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Index {
    /// `json:"name"`
    pub name: String,
    /// `json:"def"`
    pub def: String,
    /// `json:"table"` (`*string`: `None` is `null`)
    pub table: Option<String>,
    /// `json:"columns"` (`None` is a nil slice, marshaled as `null`)
    pub columns: Option<Vec<String>>,
    /// `json:"comment,omitempty"`
    pub comment: String,
}

/// Go `schema.Constraint`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Constraint {
    /// `json:"name"`
    pub name: String,
    /// `json:"type"`
    pub r#type: String,
    /// `json:"def"`
    pub def: String,
    /// `json:"table"` (`*string`)
    pub table: Option<String>,
    /// `json:"referenced_table,omitempty"` (`*string`: only `None` is omitted)
    pub referenced_table: Option<String>,
    /// `json:"columns,omitempty"`
    pub columns: Vec<String>,
    /// `json:"referenced_columns,omitempty"`
    pub referenced_columns: Vec<String>,
    /// `json:"comment,omitempty"`
    pub comment: String,
}

/// Go `schema.Trigger`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Trigger {
    /// `json:"name"`
    pub name: String,
    /// `json:"def"`
    pub def: String,
    /// `json:"comment,omitempty"`
    pub comment: String,
}

/// Go `schema.Column`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Column {
    pub name: String,
    pub r#type: String,
    pub nullable: bool,
    /// Go `sql.NullString`.
    pub default: Option<String>,
    pub comment: String,
    pub extra_def: String,
    /// Go `sql.NullInt32`.
    pub occurrences: Option<i32>,
    /// Go `sql.NullFloat64`.
    pub percents: Option<f64>,
    pub labels: Labels,
    pub parent_relations: Vec<RelationId>,
    pub child_relations: Vec<RelationId>,
    pub pk: bool,
    pub fk: bool,
    pub hide_for_er: bool,
}

/// Go `schema.TableViewpoint`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TableViewpoint {
    /// `json:"index"`
    pub index: i64,
    /// `json:"id,omitempty"`
    pub id: String,
    /// `json:"name"`
    pub name: String,
    /// `json:"desc"`
    pub desc: String,
}

/// Go `schema.Table`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Table {
    pub name: String,
    pub r#type: String,
    pub comment: String,
    pub columns: Vec<ColumnId>,
    pub viewpoints: Vec<TableViewpoint>,
    pub indexes: Vec<Index>,
    pub constraints: Vec<Constraint>,
    pub triggers: Vec<Trigger>,
    pub def: String,
    pub labels: Labels,
    pub referenced_tables: Vec<TableId>,
    pub external: bool,
}

/// Go `schema.Relation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relation {
    pub table: TableId,
    pub columns: Vec<ColumnId>,
    pub parent_table: TableId,
    pub parent_columns: Vec<ColumnId>,
    pub cardinality: Cardinality,
    pub parent_cardinality: Cardinality,
    pub def: String,
    pub is_virtual: bool,
    pub hide_for_er: bool,
}

impl Relation {
    /// A relation between two tables with everything else zero.
    pub fn new(table: TableId, parent_table: TableId) -> Self {
        Relation {
            table,
            columns: Vec::new(),
            parent_table,
            parent_columns: Vec::new(),
            cardinality: Cardinality::Unknown,
            parent_cardinality: Cardinality::Unknown,
            def: String::new(),
            is_virtual: false,
            hide_for_er: false,
        }
    }
}

/// Go `schema.DriverMeta`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DriverMeta {
    /// `json:"current_schema,omitempty"`
    pub current_schema: String,
    /// `json:"search_paths,omitempty"`
    pub search_paths: Vec<String>,
    /// `json:"dict,omitempty"` (`*dict.Dict`)
    pub dict: Option<Dict>,
}

/// Go `schema.Function`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Function {
    /// `json:"name"`
    pub name: String,
    /// `json:"return_type"`
    pub return_type: String,
    /// `json:"arguments"`
    pub arguments: String,
    /// `json:"type"`
    pub r#type: String,
}

/// Go `schema.Enum`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Enum {
    /// `json:"name"`
    pub name: String,
    /// `json:"values"` (`None` is a nil slice, marshaled as `null`)
    pub values: Option<Vec<String>>,
}

/// Go `schema.Driver`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Driver {
    /// `json:"name"`
    pub name: String,
    /// `json:"database_version,omitempty"`
    pub database_version: String,
    /// `json:"meta,omitempty"`
    pub meta: Option<DriverMeta>,
}

/// Arena holding every table, column and relation of one schema.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Arena {
    pub(crate) tables: Vec<Table>,
    pub(crate) columns: Vec<Column>,
    pub(crate) relations: Vec<Relation>,
}

/// Elements of `[]*T` slices that are nil pointers in Go (a JSON `null` element that Go's
/// `Repair` does not dereference): the model's vectors hold a default element at each of
/// these positions, and every output must treat it as Go treats the nil pointer (JSON and
/// YAML print `null`; see `research/feature-parity-ledger.md`, P2R).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NilElements {
    /// Positions in `Schema.enums`.
    pub enums: std::collections::BTreeSet<usize>,
    /// Positions in `Schema.labels`.
    pub schema_labels: std::collections::BTreeSet<usize>,
    /// Positions in a table's `labels`.
    pub table_labels: std::collections::BTreeMap<TableId, std::collections::BTreeSet<usize>>,
    /// Positions in a table's `triggers`.
    pub table_triggers: std::collections::BTreeMap<TableId, std::collections::BTreeSet<usize>>,
    /// Positions in a column's `labels`.
    pub column_labels: std::collections::BTreeMap<ColumnId, std::collections::BTreeSet<usize>>,
    /// Positions in a viewpoint's `groups`, by the viewpoint's position in `Schema.viewpoints`.
    pub viewpoint_groups: std::collections::BTreeMap<usize, std::collections::BTreeSet<usize>>,
    /// Relations whose `Table` is a nil pointer (a Databricks foreign key from a table the
    /// driver did not analyze): the model holds a placeholder table there. Such relations
    /// are only reachable through columns' `ChildRelations` / `ParentRelations`.
    pub relation_tables: std::collections::BTreeSet<RelationId>,
    /// Relations whose `ParentTable` is a nil pointer (a foreign key to a table the driver
    /// did not analyze), as [`NilElements::relation_tables`].
    pub relation_parent_tables: std::collections::BTreeSet<RelationId>,
}

impl NilElements {
    /// Whether any element is nil.
    pub fn is_empty(&self) -> bool {
        self.enums.is_empty()
            && self.schema_labels.is_empty()
            && self.table_labels.values().all(|s| s.is_empty())
            && self.table_triggers.values().all(|s| s.is_empty())
            && self.column_labels.values().all(|s| s.is_empty())
            && self.viewpoint_groups.values().all(|s| s.is_empty())
            && self.relation_tables.is_empty()
            && self.relation_parent_tables.is_empty()
    }

    /// Whether the table on the far side of relation `r` is a nil pointer: its
    /// `ParentTable` when `parent`, else its `Table`.
    pub fn relation_side_nil(&self, r: RelationId, parent: bool) -> bool {
        if parent {
            self.relation_parent_tables.contains(&r)
        } else {
            self.relation_tables.contains(&r)
        }
    }
}

/// Which of a schema's slices are non-nil in Go even when empty (the model keeps vectors;
/// Go tells a nil slice from an empty one in templates: `ne .Relations nil`, `%#v`).
/// Drivers build `Tables` and most build `Relations` with `[]*T{}`; `json.Unmarshal` gives a
/// non-nil slice for `"tables": []` and nil for a missing key or `null`; `Filter`'s
/// `excludeTableFromSchema` rebuilds `Tables`, `Relations` and every column's relations
/// with `[]*T{}`. Only meaningful for an empty slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NonNilSlices {
    /// `Schema.Tables`.
    pub tables: bool,
    /// `Schema.Relations`.
    pub relations: bool,
    /// Every column's `ChildRelations` and `ParentRelations`.
    pub column_relations: bool,
}

impl NonNilSlices {
    /// Both or either of two records (a slice is non-nil when either says so).
    pub fn or(self, o: NonNilSlices) -> NonNilSlices {
        NonNilSlices {
            tables: self.tables || o.tables,
            relations: self.relations || o.relations,
            column_relations: self.column_relations || o.column_relations,
        }
    }
}

/// Go `schema.Schema`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Schema {
    /// `json:"name,omitempty"`
    pub name: String,
    /// `json:"desc,omitempty"`
    pub desc: String,
    /// `json:"tables"`: ids of the schema's tables, in order.
    pub tables: Vec<TableId>,
    /// `json:"relations,omitempty"`: ids of the schema's relations, in order.
    pub relations: Vec<RelationId>,
    /// `json:"functions,omitempty"`
    pub functions: Vec<Function>,
    /// `json:"enums,omitempty"`
    pub enums: Vec<Enum>,
    /// `json:"driver,omitempty"`
    pub driver: Option<Driver>,
    /// `json:"labels,omitempty"`
    pub labels: Labels,
    /// `json:"viewpoints,omitempty"`
    pub viewpoints: Viewpoints,
    pub(crate) arena: Arena,
    /// Text that is not UTF-8 is carried with escapes (see [`crate::gostr`]).
    pub(crate) go_bytes: bool,
    pub(crate) nils: NilElements,
    pub(crate) non_nil: NonNilSlices,
}

impl Schema {
    /// An empty schema (Go `&schema.Schema{}`).
    pub fn new() -> Self {
        Self::default()
    }

    /// The elements that are nil pointers in Go ([`NilElements`]).
    pub fn nil_elements(&self) -> &NilElements {
        &self.nils
    }

    /// Whether some `[]*T` element is a nil pointer in Go ([`NilElements`]).
    pub fn holds_nil_elements(&self) -> bool {
        !self.nils.is_empty()
    }

    /// Which empty slices are non-nil in Go ([`NonNilSlices`]).
    pub fn non_nil_slices(&self) -> NonNilSlices {
        self.non_nil
    }

    /// Records which slices are non-nil in Go (the data source's choice, [`NonNilSlices`]).
    pub fn set_non_nil_slices(&mut self, n: NonNilSlices) {
        self.non_nil = n;
    }

    /// Mutable [`NilElements`] (for a caller that rearranges the vectors).
    pub fn nil_elements_mut(&mut self) -> &mut NilElements {
        &mut self.nils
    }

    /// Whether the schema's strings hold Go bytes that are not UTF-8, carried as escape
    /// characters U+10FF80..=U+10FFFF ([`crate::gostr`]); the outputs then write those
    /// characters as the bytes they stand for.
    pub fn holds_go_bytes(&self) -> bool {
        self.go_bytes
    }

    /// Mark the schema as holding escaped Go bytes (a driver that read text that is not
    /// UTF-8; see [`crate::gostr`]).
    pub fn set_holds_go_bytes(&mut self, on: bool) {
        self.go_bytes = on;
    }

    /// Put a table in the arena without listing it in `tables` (Go `&Table{...}`).
    pub fn alloc_table(&mut self, t: Table) -> TableId {
        self.arena.tables.push(t);
        TableId(self.arena.tables.len() - 1)
    }

    /// Put a table in the arena and append it to `tables`.
    pub fn push_table(&mut self, t: Table) -> TableId {
        let id = self.alloc_table(t);
        self.tables.push(id);
        id
    }

    /// Put a column in the arena (Go `&Column{...}`); attach it with `table_mut(t).columns.push`.
    pub fn alloc_column(&mut self, c: Column) -> ColumnId {
        self.arena.columns.push(c);
        ColumnId(self.arena.columns.len() - 1)
    }

    /// Put a column in the arena and append it to the table's columns.
    pub fn push_column(&mut self, t: TableId, c: Column) -> ColumnId {
        let id = self.alloc_column(c);
        self.table_mut(t).columns.push(id);
        id
    }

    /// Put a relation in the arena without listing it in `relations` (Go `&Relation{...}`).
    pub fn alloc_relation(&mut self, r: Relation) -> RelationId {
        self.arena.relations.push(r);
        RelationId(self.arena.relations.len() - 1)
    }

    /// Put a relation in the arena and append it to `relations`.
    pub fn push_relation(&mut self, r: Relation) -> RelationId {
        let id = self.alloc_relation(r);
        self.relations.push(id);
        id
    }

    /// The table behind an id. Panics on an id from another schema (a programming error).
    pub fn table(&self, id: TableId) -> &Table {
        &self.arena.tables[id.0]
    }
    /// Mutable table behind an id.
    pub fn table_mut(&mut self, id: TableId) -> &mut Table {
        &mut self.arena.tables[id.0]
    }
    /// The column behind an id.
    pub fn column(&self, id: ColumnId) -> &Column {
        &self.arena.columns[id.0]
    }
    /// Mutable column behind an id.
    pub fn column_mut(&mut self, id: ColumnId) -> &mut Column {
        &mut self.arena.columns[id.0]
    }
    /// The relation behind an id.
    pub fn relation(&self, id: RelationId) -> &Relation {
        &self.arena.relations[id.0]
    }
    /// Mutable relation behind an id.
    pub fn relation_mut(&mut self, id: RelationId) -> &mut Relation {
        &mut self.arena.relations[id.0]
    }

    /// The schema's tables in order (Go `range s.Tables`).
    pub fn iter_tables(&self) -> impl Iterator<Item = (TableId, &Table)> {
        self.tables.iter().map(|&id| (id, self.table(id)))
    }

    /// The schema's relations in order (Go `range s.Relations`).
    pub fn iter_relations(&self) -> impl Iterator<Item = (RelationId, &Relation)> {
        self.relations.iter().map(|&id| (id, self.relation(id)))
    }

    /// The columns of a table in order.
    pub fn table_columns(&self, t: TableId) -> impl Iterator<Item = (ColumnId, &Column)> {
        self.table(t)
            .columns
            .iter()
            .map(|&id| (id, self.column(id)))
    }
}

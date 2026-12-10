//! The lint settings of a config (the type declarations of `config/lint.go`, data only).
//!
//! The rule checks themselves (`Check` methods in `lint.go`) are not part of this crate.

/// Go `config.Lint` (`yaml:"lint"`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lint {
    pub require_table_comment: RequireTableComment,
    pub require_column_comment: RequireColumnComment,
    pub require_index_comment: RequireIndexComment,
    pub require_constraint_comment: RequireConstraintComment,
    pub require_trigger_comment: RequireTriggerComment,
    pub require_table_labels: RequireTableLabels,
    pub unrelated_table: UnrelatedTable,
    pub column_count: ColumnCount,
    pub require_columns: RequireColumns,
    pub duplicate_relations: DuplicateRelations,
    pub require_foreign_key_index: RequireForeignKeyIndex,
    pub label_style_big_query: LabelStyleBigQuery,
    pub require_viewpoints: RequireViewpoints,
}

/// Go `config.RequireTableComment`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireTableComment {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
}

/// Go `config.RequireColumnComment`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireColumnComment {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
    pub exclude_tables: Vec<String>,
}

/// Go `config.RequireIndexComment`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireIndexComment {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
    pub exclude_tables: Vec<String>,
}

/// Go `config.RequireConstraintComment`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireConstraintComment {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
    pub exclude_tables: Vec<String>,
}

/// Go `config.RequireTriggerComment`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireTriggerComment {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
    pub exclude_tables: Vec<String>,
}

/// Go `config.RequireTableLabels`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireTableLabels {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
}

/// Go `config.UnrelatedTable`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnrelatedTable {
    pub enabled: bool,
    pub all_or_nothing: bool,
    pub exclude: Vec<String>,
}

/// Go `config.ColumnCount`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColumnCount {
    pub enabled: bool,
    /// Go `int`.
    pub max: i64,
    pub exclude: Vec<String>,
}

/// Go `config.RequireColumns`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireColumns {
    pub enabled: bool,
    pub columns: Vec<RequireColumnsColumn>,
}

/// Go `config.RequireColumnsColumn`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireColumnsColumn {
    pub name: String,
    pub exclude: Vec<String>,
}

/// Go `config.DuplicateRelations`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DuplicateRelations {
    pub enabled: bool,
}

/// Go `config.RequireForeignKeyIndex`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireForeignKeyIndex {
    pub enabled: bool,
    pub exclude: Vec<String>,
}

/// Go `config.LabelStyleBigQuery`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabelStyleBigQuery {
    pub enabled: bool,
    pub exclude: Vec<String>,
}

/// Go `config.RequireViewpoints`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequireViewpoints {
    pub enabled: bool,
    pub exclude: Vec<String>,
}

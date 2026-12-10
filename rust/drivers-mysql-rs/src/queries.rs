//! The SQL of `drivers/mysql/mysql.go`, byte for byte (the `queries_are_go_s` test checks
//! each one against the Go source).

/// bulk get indexes.
pub(crate) const QUERY_INDEXES: &str = r#"
SELECT
s.table_name,
(CASE WHEN s.index_name='PRIMARY' AND s.non_unique=0 THEN 'PRIMARY KEY'
      WHEN s.index_name!='PRIMARY' AND s.non_unique=0 THEN 'UNIQUE KEY'
      WHEN s.non_unique=1 THEN 'KEY'
      ELSE null
  END) AS key_type,
s.index_name, GROUP_CONCAT(s.column_name ORDER BY s.seq_in_index SEPARATOR ', '), s.index_type
FROM information_schema.statistics AS s
LEFT JOIN information_schema.columns AS c ON s.table_schema = c.table_schema AND s.table_name = c.table_name AND s.column_name = c.column_name
WHERE s.table_name = c.table_name
AND s.table_schema = ?
GROUP BY s.table_name, key_type, s.table_name, s.index_name, s.index_type"#;

/// bulk get triggers.
pub(crate) const QUERY_TRIGGERS: &str = r#"
SELECT
  event_object_table,
  trigger_name,
  action_timing,
  event_manipulation,
  event_object_table,
  action_orientation,
  action_statement
FROM information_schema.triggers
WHERE event_object_schema = ?
ORDER BY event_object_table, trigger_name
"#;

/// bulk get columns and comments (`columnStmt`).
pub(crate) const QUERY_COLUMNS: &str = r#"
SELECT table_name, column_name, column_default, is_nullable, column_type, column_comment, extra, generation_expression
FROM information_schema.columns
WHERE table_schema = ? ORDER BY table_name, ordinal_position"#;

/// `columnStmt` when generated columns are not supported.
pub(crate) const QUERY_COLUMNS_WITHOUT_GENERATED: &str = r#"
SELECT table_name, column_name, column_default, is_nullable, column_type, column_comment, extra
FROM information_schema.columns
WHERE table_schema = ? ORDER BY table_name, ordinal_position"#;

/// view definition.
pub(crate) const QUERY_VIEW_DEFINITION: &str = r#"
SELECT view_definition FROM information_schema.views
WHERE table_schema = ?
AND table_name = ?;
		"#;

/// bulk get constraints (PRIMARY KEY, UNIQUE, FOREIGN KEY).
pub(crate) const QUERY_CONSTRAINTS: &str = r#"
SELECT
  kcu.table_name,
  kcu.constraint_name,
  sub.constraint_type,
  GROUP_CONCAT(kcu.column_name ORDER BY kcu.ordinal_position, position_in_unique_constraint SEPARATOR ', ') AS column_name,
  kcu.referenced_table_schema,
  kcu.referenced_table_name,
  GROUP_CONCAT(kcu.referenced_column_name ORDER BY kcu.ordinal_position, position_in_unique_constraint SEPARATOR ', ') AS referenced_column_name,
  MAX(rc.update_rule) AS update_rule,
  MAX(rc.delete_rule) AS delete_rule
FROM information_schema.key_column_usage AS kcu
LEFT JOIN information_schema.columns AS c ON kcu.table_schema = c.table_schema AND kcu.table_name = c.table_name AND kcu.column_name = c.column_name
LEFT JOIN information_schema.referential_constraints AS rc
  ON rc.constraint_schema = kcu.constraint_schema
  AND rc.table_name = kcu.table_name
  AND rc.constraint_name = kcu.constraint_name
  AND kcu.referenced_table_name IS NOT NULL
INNER JOIN
  (
   SELECT
   kcu.table_schema,
   kcu.table_name,
   kcu.constraint_name,
   kcu.column_name,
   kcu.referenced_table_name,
   (CASE WHEN kcu.referenced_table_name IS NOT NULL THEN 'FOREIGN KEY'
        WHEN c.column_key = 'PRI' AND kcu.constraint_name = 'PRIMARY' THEN 'PRIMARY KEY'
        WHEN c.column_key = 'PRI' AND kcu.constraint_name != 'PRIMARY' THEN 'UNIQUE'
        WHEN c.column_key = 'UNI' THEN 'UNIQUE'
        WHEN c.column_key = 'MUL' THEN 'UNIQUE'
        ELSE 'UNKNOWN'
   END) AS constraint_type
   FROM information_schema.key_column_usage AS kcu
   LEFT JOIN information_schema.columns AS c ON kcu.table_schema = c.table_schema AND kcu.table_name = c.table_name AND kcu.column_name = c.column_name
   WHERE kcu.ordinal_position = 1
  ) AS sub
ON kcu.constraint_name = sub.constraint_name
  AND kcu.table_schema = sub.table_schema
  AND kcu.table_name = sub.table_name
  AND (kcu.referenced_table_name = sub.referenced_table_name OR (kcu.referenced_table_name IS NULL AND sub.referenced_table_name IS NULL))
WHERE kcu.table_schema= ?
GROUP BY kcu.table_name, kcu.constraint_name, sub.constraint_type, kcu.referenced_table_schema, kcu.referenced_table_name
ORDER BY kcu.table_name, kcu.constraint_name, sub.constraint_type, kcu.referenced_table_schema, kcu.referenced_table_name"#;

/// bulk get constraints (CHECK).
pub(crate) const QUERY_CHECK_CONSTRAINTS: &str = r#"
SELECT
  t.table_name,
  c.constraint_name,
  c.check_clause
FROM information_schema.check_constraints AS c
JOIN information_schema.table_constraints AS t ON c.constraint_schema = t.constraint_schema AND c.constraint_name = t.constraint_name
WHERE t.table_schema = ?
ORDER BY t.table_name, c.constraint_name
"#;

/// `queryFunctions`.
pub(crate) const QUERY_FUNCTIONS: &str = r#"SELECT r.routine_schema as database_name,
r.routine_name,
r.routine_type AS type,
r.data_type AS return_type,
GROUP_CONCAT(CONCAT(p.parameter_name, ' ', p.data_type) SEPARATOR '; ') AS parameter
FROM information_schema.routines r
LEFT JOIN information_schema.parameters p
	 ON p.specific_schema = r.routine_schema
	 AND p.specific_name = r.specific_name
WHERE routine_schema NOT IN ('sys', 'information_schema', 'mysql', 'performance_schema')
GROUP BY r.routine_schema, r.routine_name, r.routine_type, r.data_type, r.routine_definition"#;

/// `Info`.
pub(crate) const QUERY_VERSION: &str = r#"SELECT version();"#;

/// `queryForTables` in maria mode.
pub(crate) const QUERY_TABLES_MARIADB: &str = r#"
SELECT table_name, table_type, table_comment FROM information_schema.tables WHERE table_schema = ? ORDER BY table_name;"#;

/// `queryForTables`.
pub(crate) const QUERY_TABLES: &str = r#"
SELECT table_name, table_type, table_comment FROM information_schema.tables WHERE table_schema = ?;"#;

/// Every query, for the source check.
#[cfg(test)]
pub(crate) const ALL: &[&str] = &[
    QUERY_INDEXES,
    QUERY_TRIGGERS,
    QUERY_COLUMNS,
    QUERY_COLUMNS_WITHOUT_GENERATED,
    QUERY_VIEW_DEFINITION,
    QUERY_CONSTRAINTS,
    QUERY_CHECK_CONSTRAINTS,
    QUERY_FUNCTIONS,
    QUERY_VERSION,
    QUERY_TABLES_MARIADB,
    QUERY_TABLES,
];

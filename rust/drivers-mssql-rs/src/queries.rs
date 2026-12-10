//! The SQL of `drivers/mssql/mssql.go`, byte for byte (a test checks each text against the
//! Go source).

pub(crate) const LIST_TABLES: &str = r#"
SELECT schema_name(schema_id) AS table_schema, o.name, o.object_id, o.type, cast(e.value as NVARCHAR(MAX)) AS table_comment
FROM sys.objects AS o
LEFT JOIN sys.extended_properties AS e ON
e.major_id = o.object_id AND e.name = 'MS_Description' AND e.minor_id = 0
WHERE type IN ('U', 'V')  ORDER BY OBJECT_ID
"#;

pub(crate) const VIEW_DEF: &str = r#"
SELECT definition FROM sys.sql_modules WHERE object_id = @p1
"#;

pub(crate) const COLUMNS: &str = r#"
SELECT
  c.name,
  COALESCE(bt.name, ut.name) AS type,
  CASE WHEN ut.is_user_defined = 1 AND bt.name IS NOT NULL THEN ut.name END AS alias_type,
  c.max_length,
  c.precision,
  c.scale,
  c.is_nullable,
  c.is_identity,
  object_definition(c.default_object_id),
  CAST(e.value AS NVARCHAR(MAX)) AS column_comment
FROM sys.columns AS c
INNER JOIN sys.types AS ut ON c.user_type_id = ut.user_type_id
LEFT JOIN sys.types AS bt ON c.system_type_id = bt.user_type_id
LEFT JOIN sys.extended_properties AS e ON
e.major_id = c.object_id AND e.name = 'MS_Description' AND e.minor_id = c.column_id
WHERE c.object_id = @p1
ORDER BY c.column_id
"#;

pub(crate) const KEY_CONSTRAINTS: &str = r#"
SELECT
  c.name,
  i.type_desc,
  i.is_unique,
  i.is_primary_key,
  i.is_unique_constraint,
  STRING_AGG(CAST(COL_NAME(ic.object_id, ic.column_id) AS NVARCHAR(MAX)), ', ') WITHIN GROUP (ORDER BY ic.key_ordinal) AS index_columns,
  c.is_system_named
FROM sys.key_constraints AS c
INNER JOIN sys.indexes AS i ON i.object_id = c.parent_object_id AND i.index_id = c.unique_index_id
LEFT JOIN sys.index_columns AS ic ON i.object_id = ic.object_id AND i.index_id = ic.index_id
WHERE i.object_id = @p1
GROUP BY c.name, i.index_id, i.type_desc, i.is_unique, i.is_primary_key, i.is_unique_constraint, c.is_system_named, i.object_id
ORDER BY i.index_id
"#;

pub(crate) const FOREIGN_KEYS: &str = r#"
SELECT
  f.name AS f_name,
  OBJECT_NAME(f.parent_object_id) AS table_name,
  OBJECT_NAME(f.referenced_object_id) AS parent_table_name,
  OBJECT_SCHEMA_NAME(f.referenced_object_id) AS parent_schema_name,
  STRING_AGG(CAST(COL_NAME(fc.parent_object_id, fc.parent_column_id) AS NVARCHAR(MAX)), ', ') WITHIN GROUP (ORDER BY fc.constraint_column_id) AS column_names,
  STRING_AGG(CAST(COL_NAME(fc.referenced_object_id, fc.referenced_column_id) AS NVARCHAR(MAX)), ', ') WITHIN GROUP (ORDER BY fc.constraint_column_id) AS parent_column_names,
  f.update_referential_action_desc,
  f.delete_referential_action_desc,
  f.is_system_named
FROM sys.foreign_keys AS f
INNER JOIN sys.foreign_key_columns AS fc ON f.object_id = fc.constraint_object_id
WHERE f.parent_object_id = @p1
GROUP BY f.name, f.parent_object_id, f.referenced_object_id, f.delete_referential_action_desc, f.update_referential_action_desc, f.is_system_named, f.object_id
ORDER BY f.name
"#;

pub(crate) const CHECK_CONSTRAINTS: &str = r#"
SELECT name, definition, is_system_named
FROM sys.check_constraints
WHERE parent_object_id = @p1
"#;

pub(crate) const TRIGGERS: &str = r#"
SELECT name, definition
FROM sys.triggers AS t
INNER JOIN sys.sql_modules AS sm
ON sm.object_id = t.object_id
WHERE type = 'TR'
AND parent_id = @p1
ORDER BY t.object_id
"#;

pub(crate) const INDEXES: &str = r#"
SELECT
  i.name AS index_name,
  i.type_desc,
  i.is_unique,
  i.is_primary_key,
  i.is_unique_constraint,
  STRING_AGG(CAST(COL_NAME(ic.object_id, ic.column_id) AS NVARCHAR(MAX)), ', ') WITHIN GROUP (ORDER BY ic.key_ordinal, ic.index_column_id) AS column_names,
  c.is_system_named
FROM sys.indexes AS i
LEFT JOIN sys.key_constraints AS c
  ON i.object_id = c.parent_object_id AND i.index_id = c.unique_index_id
INNER JOIN sys.index_columns AS ic ON i.object_id = ic.object_id AND i.index_id = ic.index_id
WHERE i.object_id = @p1
  AND i.type <> 0
GROUP BY i.name, i.index_id, i.type_desc, i.is_unique, i.is_primary_key, i.is_unique_constraint, c.is_system_named, i.object_id
ORDER BY i.index_id
"#;

pub(crate) const OBJECT_EXISTS: &str = r#"SELECT COUNT(*) FROM sys.objects WHERE object_id = @p1"#;

pub(crate) const FUNCTIONS: &str = r#"SELECT SCHEMA_NAME(obj.schema_id) AS schema_name,
	obj.name as name,
	CASE type
		WHEN 'FN' THEN 'SQL scalar function'
		WHEN 'TF' THEN 'SQL table-valued-function'
		WHEN 'IF' THEN 'SQL inline table-valued function'
		WHEN 'P' THEN 'SQL Stored Procedure'
		WHEN 'X' THEN 'Extended stored procedure'
	END AS type,
	TYPE_NAME(ret.user_type_id) AS return_type,
	(SELECT STRING_AGG(CAST(p.name + ' ' + TYPE_NAME(p.user_type_id) AS NVARCHAR(MAX)), ', ')
	             WITHIN GROUP (ORDER BY p.parameter_id)
	 FROM sys.parameters p
	 WHERE p.object_id = obj.object_id AND p.parameter_id != 0) AS parameters
FROM sys.objects obj
JOIN sys.sql_modules mod ON mod.object_id = obj.object_id
LEFT JOIN sys.parameters ret
	 ON obj.object_id = ret.object_id
	 AND ret.parameter_id = 0
WHERE obj.type IN ('FN', 'TF', 'IF', 'P', 'X')
ORDER BY schema_name, name;"#;

pub(crate) const VERSION: &str = r#"SELECT @@VERSION"#;


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_are_go_s() {
        let go = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../drivers/mssql/mssql.go"
        ))
        .expect("read drivers/mssql/mssql.go");
        for q in [
            LIST_TABLES,
            VIEW_DEF,
            COLUMNS,
            KEY_CONSTRAINTS,
            FOREIGN_KEYS,
            CHECK_CONSTRAINTS,
            TRIGGERS,
            INDEXES,
            OBJECT_EXISTS,
            FUNCTIONS,
            VERSION,
        ] {
            assert!(go.contains(&format!("`{q}`")), "{q}");
        }
    }
}

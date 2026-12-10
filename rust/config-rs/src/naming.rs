//! Port of `config/naming.go`: naming strategies for detecting virtual relations.

use crate::error::{Result, go_err};
use crate::pluralize;

/// Go `config.NamingStrategy` (the `Namer` pair, as an enum of the built-in strategies).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamingStrategy {
    /// `""` / `"default"`.
    Default,
    /// `"singularTableName"`.
    SingularTableName,
    /// `"identical"`.
    Identical,
    /// `"identicalSingularTableName"`.
    IdenticalSingularTableName,
    /// `"invertedSingularTableName"`.
    InvertedSingularTableName,
}

/// Go `SelectNamingStrategy`.
pub fn select_naming_strategy(name: &str) -> Result<NamingStrategy> {
    Ok(match name {
        "" | "default" => NamingStrategy::Default,
        "singularTableName" => NamingStrategy::SingularTableName,
        "identical" => NamingStrategy::Identical,
        "identicalSingularTableName" => NamingStrategy::IdenticalSingularTableName,
        "invertedSingularTableName" => NamingStrategy::InvertedSingularTableName,
        _ => {
            return Err(go_err(format!(
                "naming strategy does not exist. strategy: {name}"
            )));
        }
    })
}

fn default_parent_table_namer(name: &str) -> Result<String> {
    match name.rfind('_') {
        Some(i) if &name[i + 1..] == "id" => pluralize::plural(&name[..i]),
        _ => Ok(String::new()),
    }
}

fn singular_table_parent_table_namer(name: &str) -> Result<String> {
    match name.rfind('_') {
        Some(i) if &name[i + 1..] == "id" => pluralize::singular(&name[..i]),
        _ => Ok(String::new()),
    }
}

fn inverted_singular_table_parent_table_namer(name: &str) -> Result<String> {
    match name.find('_') {
        Some(i) if &name[..i] == "id" => pluralize::singular(&name[i + 1..]),
        _ => Ok(String::new()),
    }
}

impl NamingStrategy {
    /// Go `NamingStrategy.ParentTableName`.
    pub fn parent_table_name(&self, name: &str) -> Result<String> {
        match self {
            NamingStrategy::Default | NamingStrategy::Identical => default_parent_table_namer(name),
            NamingStrategy::SingularTableName | NamingStrategy::IdenticalSingularTableName => {
                singular_table_parent_table_namer(name)
            }
            NamingStrategy::InvertedSingularTableName => {
                inverted_singular_table_parent_table_namer(name)
            }
        }
    }

    /// Go `NamingStrategy.ParentColumnName`.
    pub fn parent_column_name(&self, name: &str) -> String {
        match self {
            NamingStrategy::Identical | NamingStrategy::IdenticalSingularTableName => {
                name.to_string()
            }
            _ => "id".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Port of `config/naming_test.go`.
    #[test]
    fn naming_strategies() {
        let cases: &[(&str, &str, &str, &str)] = &[
            ("default", "user_id", "users", "id"),
            ("singularTableName", "user_id", "user", "id"),
            ("identical", "user_id", "users", "user_id"),
            ("identicalSingularTableName", "user_id", "user", "user_id"),
            ("invertedSingularTableName", "id_users", "user", "id"),
        ];
        for (s, col, t, c) in cases {
            let ns = select_naming_strategy(s).unwrap();
            assert_eq!(ns.parent_table_name(col).unwrap(), *t, "{s}");
            assert_eq!(ns.parent_column_name(col), *c, "{s}");
        }
        assert_eq!(
            select_naming_strategy("nope").unwrap_err().to_string(),
            "naming strategy does not exist. strategy: nope"
        );
    }
}

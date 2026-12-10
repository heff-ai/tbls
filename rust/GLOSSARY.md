# Glossary

| Term (Go) | Meaning | Rust name |
| --- | --- | --- |
| DSN | Data source name: a URL like `pg://...`, `my://...`, `sq://path`, `json://file` | `datasource::Dsn` (planned) |
| Schema | The documented database: tables, relations, functions, enums, viewpoints | `schema::Schema` |
| Table / Column / Index / Constraint / Trigger | Schema objects read from the DB | `schema::{Table, Column, ...}` |
| Relation | FK or detected/declared relation between tables | `schema::Relation` |
| Viewpoint | A named subset of tables with its own doc page | `schema::Viewpoint` |
| Dict | Translation dictionary for output labels | `dict::Dict` |
| ReferencedTables | Tables a view's DDL reads from (`ddl.ParseReferencedTables`) | `ddl_rs::port::parse_referenced_tables` |
| `when` | Condition expression that gates a command (`--when`, `when:` in config) | `cmdutil` (planned) |
| doc path | Directory `tbls doc` writes and `tbls diff` compares against | `config::Config::doc_path` (planned) |

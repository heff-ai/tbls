//! `cmd/cmd.go` `getSchemaFromJSONorDSN` and the part of `datasource.Analyze` the port can
//! open: `json://` and SQLite. Other data sources decline.

use config_rs::Config;
use datasource_rs::{Analysis, DriverKind};
use drivers_sqlite_rs::Sqlite;
use schema_rs::Schema;

use crate::answer::{Fail, decline};

pub fn schema_from_json_or_dsn(c: &mut Config) -> Result<Schema, Fail> {
    let path = c.schema_file_path();
    // `os.Stat(path)` succeeds (an empty path fails).
    if !path.is_empty() && std::fs::metadata(&path).is_ok() {
        let mut s = datasource_rs::analyze_json_string_or_file(&path)?;
        c.filter_tables(&mut s)?;
        return Ok(s);
    }
    let mut s = analyze(c)?;
    c.modify_schema(&mut s)?;
    Ok(s)
}

pub fn analyze(c: &Config) -> Result<Schema, Fail> {
    if c.dsn.tls.is_some() || !c.dsn.headers.is_empty() {
        return decline("dsn.tls and dsn.headers are not ported");
    }
    let dsn = datasource_rs::Dsn::new(c.dsn.url.clone());
    match datasource_rs::analyze(&dsn)? {
        Analysis::Schema(s) => Ok(*s),
        Analysis::Sql(target) if target.kind == DriverKind::Sqlite => {
            let driver = Sqlite::open(&target.driver_dsn)?;
            let mut s = Schema::default();
            s.name.clone_from(&target.schema_name);
            driver.analyze(&mut s)?;
            Ok(s)
        }
        _ => decline("data source not ported yet"),
    }
}

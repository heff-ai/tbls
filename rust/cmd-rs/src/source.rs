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
    let mut s = Schema::default();
    match datasource_rs::analyze(&dsn)? {
        Analysis::Schema(json) => return Ok(*json),
        Analysis::Sql(t) => {
            s.name.clone_from(&t.schema_name);
            match t.kind {
                DriverKind::Sqlite => Sqlite::open(&t.driver_dsn)?.analyze(&mut s)?,
                DriverKind::Postgres | DriverKind::Redshift => {
                    drivers_postgres_rs::Postgres::open_target(&t)?.analyze(&mut s)?
                }
                DriverKind::Mysql | DriverKind::Mariadb => {
                    let opts = drivers_mysql_rs::Options {
                        show_auto_increment: t.show_auto_increment,
                        hide_auto_increment: t.hide_auto_increment,
                    };
                    let driver = if t.kind == DriverKind::Mariadb {
                        drivers_mysql_rs::Mysql::open_mariadb(&t.driver_dsn, opts)?
                    } else {
                        drivers_mysql_rs::Mysql::open(&t.driver_dsn, opts)?
                    };
                    driver.analyze(&mut s)?
                }
                DriverKind::Mssql => {
                    drivers_mssql_rs::Mssql::open_sql(&t.sql_driver, &t.driver_dsn)?
                        .analyze(&mut s)?
                }
                DriverKind::Clickhouse => {
                    drivers_clickhouse_rs::ClickHouse::open_target(&t)?.analyze(&mut s)?
                }
                _ => return decline("driver not ported yet"),
            }
        }
        Analysis::Mongodb {
            uri,
            db_name,
            sample_size,
            multiple_field_type,
        } => {
            return Ok(drivers_mongodb_rs::analyze_mongodb(
                &uri,
                &db_name,
                sample_size,
                multiple_field_type,
            )?);
        }
        Analysis::Dynamodb {
            region,
            schema_name,
            env,
        } => {
            return Ok(drivers_dynamo_rs::analyze_dynamodb(
                &region,
                &schema_name,
                &env,
            )?);
        }
        _ => return decline("data source not ported yet"),
    }
    Ok(s)
}

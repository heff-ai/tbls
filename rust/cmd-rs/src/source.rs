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
    let url = &c.dsn.url;
    // `Analyze` checks dsn.tls first (datasource-rs); dsn.headers only reach http(s)://.
    if c.dsn.tls.is_none() && (url.starts_with("https://") || url.starts_with("http://")) {
        return Ok(datasource_http_rs::analyze_http_resource(
            url,
            &c.dsn.headers,
        )?);
    }
    if c.dsn.tls.is_none() && url.starts_with("github://") {
        return Ok(datasource_github_rs::analyze_github_content(url)?);
    }
    let dsn = datasource_rs::Dsn {
        url: url.clone(),
        headers: c.dsn.headers.clone(),
        tls: c.dsn.tls.as_ref().map(|t| datasource_rs::Tls {
            ca: t.ca.clone(),
            cert: t.cert.clone(),
            key: t.key.clone(),
            verify: t.verify.clone(),
        }),
    };
    let mut s = Schema::default();
    // registerMySQLTLS: dsn.tls files are loaded and the config registered with the driver.
    let register = |t: &datasource_rs::Tls, identity: bool| {
        drivers_mysql_rs::register_dsn_tls(&t.ca, &t.cert, &t.key, identity).map_err(|e| match e {
            schema_rs::Error::Go(m) => datasource_rs::Error::Go(m),
            schema_rs::Error::Unsupported(r) => datasource_rs::Error::Unsupported(r),
        })
    };
    let analysis = datasource_rs::analyze_with_mysql_tls(&dsn, &register)?;
    if let Some(t) = drivers_databricks_rs::Target::from_analysis(&analysis) {
        // ADR-019: databricks-sql-go's usage telemetry is not reproduced: no upload, and no
        // feature-flag GET (its only use is deciding the upload).
        let opts = drivers_databricks_rs::Options {
            telemetry: drivers_databricks_rs::TelemetryPolicy::Off,
        };
        let env = std::sync::Arc::new(drivers_databricks_rs::SystemEnv);
        return Ok(drivers_databricks_rs::analyze_databricks_with(
            &t, env, opts,
        )?);
    }
    match analysis {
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
                    // `fedauth=` (the azuresql driver) reads AZURE_* through os.Getenv.
                    drivers_mssql_rs::Mssql::open_sql_env(
                        &t.sql_driver,
                        &t.driver_dsn,
                        go_getenv(),
                    )?
                    .analyze(&mut s)?
                }
                DriverKind::Clickhouse => {
                    drivers_clickhouse_rs::ClickHouse::open_target(&t)?.analyze(&mut s)?
                }
                // ADR-019: the driver sends no client telemetry and runs no cloud platform
                // detection (the login says `"PLATFORM":["disabled"]`).
                DriverKind::Snowflake => {
                    drivers_snowflake_rs::Snowflake::open_target(&t)?.analyze(&mut s)?
                }
            }
        }
        Analysis::Mongodb {
            uri,
            db_name,
            sample_size,
            multiple_field_type,
        } => {
            // MONGODB-AWS reads AWS_* through os.Getenv: what earlier DSNs set is visible.
            let env = drivers_mongodb_rs::Env::process(&setenv(Vec::new()));
            return Ok(drivers_mongodb_rs::analyze_mongodb_env(
                &uri,
                &db_name,
                sample_size,
                multiple_field_type,
                env,
            )?);
        }
        Analysis::Dynamodb {
            region,
            schema_name,
            env,
        } => {
            let env = setenv(env);
            return Ok(drivers_dynamo_rs::analyze_dynamodb(
                &region,
                &schema_name,
                &env,
            )?);
        }
        Analysis::Bigquery {
            project_id,
            dataset_id,
            schema_name,
            env,
        } => {
            let env = setenv(env);
            return Ok(drivers_bq_rs::analyze_bigquery(
                &project_id,
                &dataset_id,
                &schema_name,
                &env,
            )?);
        }
        Analysis::Spanner { db, env, .. } => {
            let env = setenv(env);
            return Ok(drivers_spanner_rs::analyze_spanner(&db, &env)?);
        }
        Analysis::ExtDriver { bin, url } => {
            // tbls-driver-<scheme>: sees what earlier DSNs set with os.Setenv.
            return crate::extdriver::analyze(&bin, &url, &setenv(Vec::new()));
        }
        Analysis::AzureSql { url, schema_name } => {
            // datasource.AnalyzeAzureSQL: go-mssqldb's azuread connector (Azure AD tokens
            // from crates/azidentity; az/azd CLI and browser sign-in decline, ADR-020).
            s.name = schema_name;
            drivers_mssql_rs::Mssql::open_azuresql_env(&url, go_getenv())?.analyze(&mut s)?;
        }
        _ => return decline("data source not ported yet"),
    }
    Ok(s)
}

/// Go's `os.Getenv` as drivers see it: what earlier DSNs set with `os.Setenv`, then the
/// process environment.
fn go_getenv() -> drivers_mssql_rs::GoEnv {
    let set = setenv(Vec::new());
    Box::new(move |k: &str| {
        set.iter()
            .rev()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
            .or_else(|| std::env::var(k).ok())
    })
}

/// Go's `os.Setenv` calls in `datasource` last for the whole process: the second DSN of
/// `tbls diff` still sees what the first one set. Keeps that overlay and returns all of it.
fn setenv(env: Vec<(String, String)>) -> Vec<(String, String)> {
    static ENV: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());
    let mut all = ENV
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (k, v) in env {
        all.retain(|(key, _)| *key != k);
        all.push((k, v));
    }
    all.clone()
}

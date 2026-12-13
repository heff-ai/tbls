//! `cmd/cmd.go` `getSchemaFromJSONorDSN` and `datasource.Analyze`: every data source (JSON
//! files and URLs, GitHub, the SQL and cloud drivers, external `tbls-driver-*` programs).

use config_rs::Config;
use datasource_rs::{Analysis, DriverKind};
use drivers_sqlite_rs::Sqlite;
use schema_rs::Schema;

use crate::answer::{Fail, decline};

pub fn schema_from_json_or_dsn(c: &mut Config) -> Result<Schema, Fail> {
    if c.escaped() && config_rs::argbytes::has_escapes(&c.doc_path) {
        return schema_from_escaped_doc_path(c);
    }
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
    if c.escaped()
        && config_rs::argbytes::has_escapes(&c.dsn.url)
        && c.dsn.url.starts_with("json://")
    {
        return analyze_escaped_json(c);
    }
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
        // databricks.go appends both from nil (`var tables`, `var relations`).
        return Ok(drivers_databricks_rs::analyze_databricks_with(
            &t, env, opts,
        )?);
    }
    match analysis {
        Analysis::Schema(json) => return Ok(*json),
        Analysis::Sql(t) => {
            s.name.clone_from(&t.schema_name);
            match t.kind {
                // A file name holding bytes that are not UTF-8 (an escaped run's argument,
                // or `%FF` in the DSN) is carried as escapes: drivers-sqlite-rs opens
                // exactly Go's bytes (`gostr::unescape(name)`).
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
                    let db = drivers_snowflake_rs::Snowflake::open_target(&t)?;
                    if let Some(msg) = &t.panic_after_ping {
                        // `s.Name = splitted[2]` panics after the ping; the deferred
                        // `db.Close()` runs while it unwinds (ADR-024).
                        db.close();
                        return decline(godiag::crash::panic(msg.clone()));
                    }
                    db.analyze(&mut s)?
                }
            }
            // `tables := []*schema.Table{}` / `relations := []*schema.Relation{}` in
            // postgres.go (Redshift too), mysql.go (MariaDB too), sqlite.go and mssql.go;
            // snowflake.go builds only `Tables` so; clickhouse.go appends both from nil.
            // A schema name taken from a DSN that decodes to bytes that are not UTF-8
            // (`sq:/tmp/a%FF.db`): Go's bytes in every output (ADR-018).
            if schema_rs::gostr::has_escapes(&s.name) {
                s.set_holds_go_bytes(true);
            }
            s = match t.kind {
                DriverKind::Clickhouse => s,
                DriverKind::Snowflake => with_slices(s, true, false),
                _ => with_slices(s, true, true),
            };
        }
        Analysis::Mongodb {
            uri,
            db_name,
            sample_size,
            multiple_field_type,
        } => {
            // MONGODB-AWS reads AWS_* through os.Getenv: what earlier DSNs set is visible.
            let env = drivers_mongodb_rs::Env::process(&setenv(Vec::new()));
            let s = drivers_mongodb_rs::analyze_mongodb_env(
                &uri,
                &db_name,
                sample_size,
                multiple_field_type,
                env,
            )?;
            return Ok(with_slices(s, true, false));
        }
        Analysis::Dynamodb {
            region,
            schema_name,
            env,
        } => {
            let env = setenv(env);
            let s = drivers_dynamo_rs::analyze_dynamodb(&region, &schema_name, &env)?;
            return Ok(with_slices(s, true, false));
        }
        Analysis::Bigquery {
            project_id,
            dataset_id,
            schema_name,
            env,
        } => {
            let env = setenv(env);
            let s =
                drivers_bq_rs::analyze_bigquery(&project_id, &dataset_id, &schema_name, &env)?;
            return Ok(with_slices(s, true, false));
        }
        Analysis::Spanner { db, env, .. } => {
            let env = setenv(env);
            let s = drivers_spanner_rs::analyze_spanner(&db, &env)?;
            return Ok(with_slices(s, true, true));
        }
        Analysis::ExtDriver { bin, url } => {
            // tbls-driver-<scheme>: sees what earlier DSNs set with os.Setenv.
            return crate::extdriver::analyze(&bin, &url, &setenv(Vec::new()), c.escaped());
        }
        Analysis::AzureSql { url, schema_name } => {
            // datasource.AnalyzeAzureSQL: go-mssqldb's azuread connector (Azure AD tokens
            // from crates/azidentity, every `fedauth=` flow, ADR-020).
            s.name = schema_name;
            drivers_mssql_rs::Mssql::open_azuresql_env(&url, go_getenv())?.analyze(&mut s)?;
            s = with_slices(s, true, true);
        }
        // `Analysis` has no other variant that reaches here: `Analysis::Databricks` was
        // taken by `Target::from_analysis` above.
        _ => unreachable!("every data source of datasource::Analysis is matched"),
    }
    Ok(s)
}

/// Go's `os.Getenv` as drivers see it: what earlier DSNs set with `os.Setenv`, then the
/// process environment. The SQL Server driver and its Azure AD flows take text: a value
/// that is not UTF-8 is read with each invalid sequence as U+FFFD (such a value is not a
/// valid tenant, client id or secret in either implementation).
fn go_getenv() -> drivers_mssql_rs::GoEnv {
    let set = setenv(Vec::new());
    Box::new(move |k: &str| {
        set.iter()
            .rev()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
            .or_else(|| std::env::var_os(k).map(|v| v.to_string_lossy().into_owned()))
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

/// `datasource.Analyze` for a `json://` DSN of an escaped run that is not UTF-8
/// (`config_rs::argbytes`): the file at Go's bytes of the path (`dsn.tls` plays no part for
/// `json://`). Other DSNs go through [`analyze`]'s drivers with their escapes.
fn analyze_escaped_json(c: &Config) -> Result<Schema, Fail> {
    let url = &c.dsn.url;
    // strings.Split(urlstr, "json://")[1]
    let path = url.split("json://").nth(1).unwrap_or_default();
    // The open/stat/read errors are `op <path>: <errno text>`: every escape in them is a
    // byte of the path.
    let b =
        datasource_rs::read_go_file_at(path, &config_rs::argbytes::os_path(path)).map_err(|e| {
            match e {
                datasource_rs::Error::Go(m) => Fail::GoBytes(config_rs::argbytes::unescape(&m)),
                e => e.into(),
            }
        })?;
    // Decoding errors come from the file's contents, never from the path.
    Ok(Schema::load_json(&b)?)
}

/// `getSchemaFromJSONorDSN` when the doc path of an escaped run is not UTF-8: `os.Stat` and
/// the read of `<docPath>/schema.json` use Go's bytes.
fn schema_from_escaped_doc_path(c: &mut Config) -> Result<Schema, Fail> {
    use config_rs::argbytes::{os_path, unescape};
    let path = c.schema_file_path();
    if std::fs::metadata(os_path(&path)).is_err() {
        let mut s = analyze(c)?;
        c.modify_schema(&mut s)?;
        return Ok(s);
    }
    // AnalyzeJSONStringOrFile: a path starting with `{` is JSON text (Go's bytes of it),
    // else os.Open(filepath.Clean(path)).
    let b = if path.starts_with('{') {
        unescape(&path)
    } else {
        let clean = gosys::filepath::clean(&path);
        datasource_rs::read_go_file_at(&clean, &os_path(&clean)).map_err(|e| match e {
            datasource_rs::Error::Go(m) => Fail::GoBytes(unescape(&m)),
            e => e.into(),
        })?
    };
    let mut s = Schema::load_json(&b)?;
    c.filter_tables(&mut s)?;
    Ok(s)
}

/// `s` with the slices its Go driver builds as `[]*T{}` marked non-nil
/// (`schema_rs::NonNilSlices`; templates tell an empty slice from nil).
fn with_slices(mut s: Schema, tables: bool, relations: bool) -> Schema {
    let n = s.non_nil_slices();
    s.set_non_nil_slices(schema_rs::NonNilSlices {
        tables: n.tables || tables,
        relations: n.relations || relations,
        column_relations: n.column_relations,
    });
    s
}

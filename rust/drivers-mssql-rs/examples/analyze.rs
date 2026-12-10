//! `cargo run --example analyze -- <tbls dsn> [--inline]`: run the DSN layer
//! (`datasource_rs::analyze`) and this driver, print the JSON (or the error).

use datasource_rs::{Analysis, Dsn};
use drivers_mssql_rs::{Error, Mssql};
use schema_rs::Schema;

fn run(url: &str) -> Result<Schema, Error> {
    let a = datasource_rs::analyze(&Dsn::new(url)).map_err(|e| match e {
        datasource_rs::Error::Go(m) => Error::Go(m),
        datasource_rs::Error::Unsupported(m) => Error::Unsupported(m),
    })?;
    match a {
        Analysis::Sql(t) => {
            let driver = Mssql::open_sql(&t.sql_driver, &t.driver_dsn)?;
            let mut s = Schema::new();
            s.name = t.schema_name.clone();
            driver.analyze(&mut s)?;
            Ok(s)
        }
        Analysis::AzureSql { url, schema_name } => {
            let driver = Mssql::open_azuresql(&url)?;
            let mut s = Schema::new();
            s.name = schema_name;
            driver.analyze(&mut s)?;
            Ok(s)
        }
        other => Err(Error::Unsupported(format!(
            "not a SQL Server DSN: {other:?}"
        ))),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(url) = args.first() else {
        eprintln!("usage: analyze <dsn> [--inline]");
        std::process::exit(2);
    };
    let inline = args.iter().any(|a| a == "--inline");
    match run(url) {
        Ok(s) => print!("{}", String::from_utf8_lossy(&s.to_json_output(inline))),
        Err(Error::Go(m)) => print!("ERR:{m}"),
        Err(e) => {
            print!("{e}");
            std::process::exit(1);
        }
    }
}

//! The Rust side of the differential probe: for each DSN, what the Go probe
//! (`tests/fixtures/generator/main.go.txt`, mode `analyze`) prints, as a JSON array of
//! `{"dsn", "error", "json", "json_inline", "extra"}` (`error` is `UNSUPPORTED: ...` when the
//! port declines).
//!
//!     cargo run --example probe -- <dsn> [<dsn> ...]

use datasource_rs::{Analysis, Dsn};
use schema_rs::{Error, Schema};

fn extra(s: &Schema) -> String {
    let mut out = String::new();
    for (tid, t) in s.iter_tables() {
        for (_, c) in s.table_columns(tid) {
            let occ = c
                .occurrences
                .map_or_else(|| "-".to_string(), |o| o.to_string());
            let pct = c
                .percents
                .map_or_else(|| "-".to_string(), |p| format!("{:016x}", p.to_bits()));
            let row = serde_json::to_string(&[t.name.clone(), c.name.clone(), occ, pct])
                .unwrap_or_default();
            out.push_str(&row);
            out.push('\n');
        }
    }
    out
}

fn analyze(dsn: &str) -> Result<Schema, Error> {
    let analysis = datasource_rs::analyze(&Dsn::new(dsn)).map_err(|e| match e {
        datasource_rs::Error::Go(m) => Error::Go(m),
        datasource_rs::Error::Unsupported(m) => Error::Unsupported(m),
    })?;
    match analysis {
        Analysis::Mongodb {
            uri,
            db_name,
            sample_size,
            multiple_field_type,
        } => drivers_mongodb_rs::analyze_mongodb(&uri, &db_name, sample_size, multiple_field_type),
        _ => Err(Error::Unsupported("not a MongoDB DSN".into())),
    }
}

fn main() {
    let mut out = Vec::new();
    for dsn in std::env::args().skip(1) {
        let mut m = serde_json::Map::new();
        m.insert("dsn".into(), dsn.clone().into());
        match analyze(&dsn) {
            Err(Error::Go(e)) => {
                m.insert("error".into(), e.into());
            }
            Err(Error::Unsupported(e)) => {
                m.insert("error".into(), format!("UNSUPPORTED: {e}").into());
            }
            Ok(s) => {
                m.insert("error".into(), serde_json::Value::Null);
                m.insert(
                    "json".into(),
                    String::from_utf8_lossy(&s.to_json_output(false))
                        .into_owned()
                        .into(),
                );
                m.insert(
                    "json_inline".into(),
                    String::from_utf8_lossy(&s.to_json_output(true))
                        .into_owned()
                        .into(),
                );
                m.insert("extra".into(), extra(&s).into());
            }
        }
        out.push(serde_json::Value::Object(m));
    }
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
}

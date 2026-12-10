//! `cargo run --example analyze -- <dsn>...`: what tbls' datasource.Analyze + output/json give
//! for each Spanner DSN, as a JSON array of {"dsn","error","json","json_inline"} (the same
//! shape as the Go probe), or {"dsn","unsupported"} when this crate declines.

use std::collections::BTreeMap;

use datasource_rs::{Analysis, Dsn};
use serde_json::{Map, Value};

fn main() {
    let mut out = Vec::new();
    for dsn in std::env::args().skip(1) {
        let mut m = Map::new();
        m.insert("dsn".into(), Value::String(dsn.clone()));
        let d = Dsn {
            url: dsn.clone(),
            headers: BTreeMap::new(),
            tls: None,
        };
        let r = match datasource_rs::analyze(&d) {
            Ok(Analysis::Spanner { db, env, .. }) => drivers_spanner_rs::analyze_spanner(&db, &env),
            Ok(_) => Err(schema_rs::Error::Unsupported("not a spanner DSN".into())),
            Err(datasource_rs::Error::Go(t)) => Err(schema_rs::Error::Go(t)),
            Err(e) => Err(schema_rs::Error::Unsupported(format!("{e:?}"))),
        };
        match r {
            Ok(s) => {
                m.insert("error".into(), Value::Null);
                m.insert(
                    "json".into(),
                    Value::String(String::from_utf8_lossy(&s.to_json_output(false)).into_owned()),
                );
                m.insert(
                    "json_inline".into(),
                    Value::String(String::from_utf8_lossy(&s.to_json_output(true)).into_owned()),
                );
            }
            Err(schema_rs::Error::Go(t)) => {
                m.insert("error".into(), Value::String(t));
            }
            Err(schema_rs::Error::Unsupported(u)) => {
                m.insert("unsupported".into(), Value::String(u));
            }
        }
        out.push(Value::Object(m));
    }
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
}

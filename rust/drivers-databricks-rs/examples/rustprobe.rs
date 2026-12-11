//! The Rust side of a differential probe: what the Go probe does, through the plain-HTTP
//! test transport to a running mock server.
//!
//!     cargo run --example rustprobe -- <mock-addr> <dsn> [<env.json>]
//!
//! Prints `{"dsn", "error", "json"}` like the Go probe (`error` is "UNSUPPORTED: ..." for
//! Unsupported).

#[path = "../tests/mock/testenv.rs"]
mod testenv;

use std::collections::BTreeMap;
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let vars: BTreeMap<String, String> = match args.get(3).filter(|_| args[2] != "rows") {
        Some(p) => serde_json::from_slice(&std::fs::read(p).expect("env")).expect("json"),
        None => BTreeMap::new(),
    };
    let mut env = testenv::TestEnv::new(&args[1], vars);
    env.echo_logs = true;
    let env = Arc::new(env);
    if args[2] == "rows" {
        println!(
            "{}",
            serde_json::to_string(&rows(&args[3], &args[4], env)).expect("ser")
        );
        return;
    }
    let res = run(&args[2], env);
    println!("{}", serde_json::to_string(&res).expect("ser"));
}

fn run(dsn: &str, env: Arc<testenv::TestEnv>) -> serde_json::Value {
    let a = match datasource_rs::analyze_with_path(&datasource_rs::Dsn::new(dsn), "") {
        Ok(a) => a,
        Err(e) => return serde_json::json!({"dsn": dsn, "error": format!("{e}")}),
    };
    let Some(t) = drivers_databricks_rs::Target::from_analysis(&a) else {
        return serde_json::json!({"dsn": dsn, "error": "not a databricks target"});
    };
    match drivers_databricks_rs::analyze_databricks_with(&t, env, Default::default()) {
        Ok(s) => {
            serde_json::json!({"dsn": dsn, "error": null, "json": String::from_utf8_lossy(&s.to_json_output(false))})
        }
        Err(drivers_databricks_rs::Error::Go(m)) => serde_json::json!({"dsn": dsn, "error": m}),
        Err(drivers_databricks_rs::Error::Unsupported(m)) => {
            serde_json::json!({"dsn": dsn, "error": format!("UNSUPPORTED: {m}")})
        }
    }
}

/// `rows <dsn> <query>`: db.Query + Scan of every column into sql.NullString.
fn rows(dsn: &str, query: &str, env: Arc<testenv::TestEnv>) -> serde_json::Value {
    use drivers_databricks_rs::{sqldb, sqlgo};
    let cfg = match sqlgo::parse_dsn(dsn) {
        Ok(c) => c,
        Err(e) => return serde_json::json!({"error": format!("{e}")}),
    };
    let connector = match sqlgo::Connector::new(cfg, env, sqlgo::TelemetryPolicy::Skip) {
        Ok(c) => c,
        Err(e) => return serde_json::json!({"error": format!("{e}")}),
    };
    let mut db = sqldb::Db::new(connector);
    let mut r = match db.query(query, &[]) {
        Ok(r) => r,
        Err(e) => {
            let _ = db.close();
            return serde_json::json!({"error": format!("{e}")});
        }
    };
    let mut out = Vec::new();
    loop {
        match r.next(&mut db) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                let _ = db.close();
                return serde_json::json!({"rows": out, "error": format!("{e}")});
            }
        }
        let n = r.column_names().len();
        let mut row = Vec::new();
        for i in 0..n {
            row.push(match r.scan_null_string(i) {
                Ok(Some(s)) => serde_json::Value::String(s),
                Ok(None) => serde_json::Value::Null,
                Err(drivers_databricks_rs::Error::Unsupported(_)) => {
                    serde_json::Value::String("<UNSUPPORTED>".into())
                }
                Err(e) => serde_json::Value::String(format!("<ERR {e}>")),
            });
        }
        out.push(serde_json::Value::Array(row));
    }
    let err = r.err().map(|e| format!("{e}"));
    let _ = db.close();
    serde_json::json!({"rows": out, "error": err})
}

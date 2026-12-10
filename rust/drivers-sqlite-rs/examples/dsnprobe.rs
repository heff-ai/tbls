//! The Rust side of the open/DSN differential (`tests/fixtures/open/`): for each DSN, what
//! `datasource.Analyze` does with go-sqlite3 (open, ping, analyze, `output/json`), printed as
//! one JSON line `{"dsn", "error", "json"}` like the Go probe, or `{"unsupported": why}`.
//!
//!     cargo run --example dsnprobe -- analyze <dsn> [<dsn> ...]

use drivers_sqlite_rs::{Error, Sqlite};

fn main() {
    let args: Vec<String> = std::env::args().skip(2).collect();
    for dsn in args {
        let mut out = serde_json::Map::new();
        out.insert("dsn".into(), dsn.clone().into());
        let r = Sqlite::open(&dsn).and_then(|db| {
            let mut s = schema_rs::Schema::new();
            s.name = "x".into();
            db.analyze(&mut s)?;
            Ok(s)
        });
        match r {
            Ok(s) => {
                out.insert("error".into(), serde_json::Value::Null);
                out.insert(
                    "json".into(),
                    String::from_utf8_lossy(&s.to_json_output(false))
                        .into_owned()
                        .into(),
                );
            }
            Err(Error::Go(m)) => {
                out.insert("error".into(), m.into());
            }
            Err(Error::Unsupported(m)) => {
                out.insert("unsupported".into(), m.into());
            }
        }
        println!("{}", serde_json::Value::Object(out));
    }
}

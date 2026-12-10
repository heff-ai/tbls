//! Byte-for-byte comparison with the Go driver against the live compose databases
//! (PostgreSQL 9.5 on 55432, 15 on 55413, 18 on 55418). Gated: runs only with
//! `TBLS_LIVE_DB=1`.
//!
//! For every setup in `tests/fixtures/cases.json` the database is dropped, created and
//! loaded with its scripts (one simple-protocol Query per script, as the generator does with
//! `psql -c`); every case's DSN then goes through `datasource_rs::analyze`,
//! `Postgres::open_target` and `analyze`, and `to_json_output(false/true)` must equal
//! `expected/<case>.golden` / `.inline.golden`, or the error must equal `expected/<case>.error`
//! (`Error::Go`), or be `Error::Unsupported` for cases marked `unsupported`. The setup
//! databases are dropped at the end. `testdb` is only read.

use std::fs;
use std::path::{Path, PathBuf};

use drivers_postgres_rs::{Conn, Error, Postgres};
use schema_rs::Schema;
use serde_json::Value;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn live() -> bool {
    std::env::var("TBLS_LIVE_DB").is_ok_and(|v| v == "1")
}

fn admin(port: u64, db: &str) -> Conn {
    Conn::open(&format!(
        "host=localhost port={port} user=postgres password=pgpass dbname={db} sslmode=disable"
    ))
    .unwrap_or_else(|e| panic!("connect {port}/{db}: {e}"))
}

fn exec(c: &mut Conn, sql: &str) {
    c.query(sql, &[])
        .unwrap_or_else(|e| panic!("{sql:.80}: {e}"));
}

fn analyze(dsn: &str) -> Result<Schema, Error> {
    let target = match datasource_rs::analyze(&datasource_rs::Dsn::new(dsn)) {
        Ok(datasource_rs::Analysis::Sql(t)) => t,
        Ok(other) => panic!("{dsn}: not a SQL target: {other:?}"),
        Err(datasource_rs::Error::Go(m)) => return Err(Error::Go(m)),
        Err(datasource_rs::Error::Unsupported(m)) => return Err(Error::Unsupported(m)),
    };
    let driver = Postgres::open_target(&target)?;
    let mut s = Schema::new();
    s.name = target.schema_name.clone();
    driver.analyze(&mut s)?;
    Ok(s)
}

#[test]
fn live_databases_match_go() {
    if !live() {
        eprintln!("skipped: set TBLS_LIVE_DB=1 to compare with the live databases");
        return;
    }
    let spec: Value = serde_json::from_str(
        &fs::read_to_string(fixtures().join("cases.json")).expect("cases.json"),
    )
    .expect("parse cases.json");
    let servers = &spec["servers"];
    let setups = spec["setups"].as_object().expect("setups");
    for (_, s) in setups {
        let port = servers[s["server"].as_str().expect("server")]
            .as_u64()
            .expect("port");
        let db = s["db"].as_str().expect("db");
        let mut c = admin(port, "postgres");
        exec(&mut c, &format!("DROP DATABASE IF EXISTS \"{db}\""));
        for sql in s["admin"].as_array().into_iter().flatten() {
            exec(&mut c, sql.as_str().expect("admin sql"));
        }
        exec(
            &mut c,
            &format!(
                "CREATE DATABASE \"{db}\" {}",
                s["create"].as_str().unwrap_or("")
            ),
        );
        drop(c);
        let mut c = admin(port, db);
        for f in s["sql"].as_array().expect("sql") {
            let sql = fs::read_to_string(fixtures().join("sql").join(f.as_str().expect("file")))
                .expect("read sql");
            exec(&mut c, &sql);
        }
    }

    let exp = fixtures().join("expected");
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("actual");
    let _ = fs::create_dir_all(&out);
    let (mut checks, mut bad, mut per_server) = (0, Vec::new(), std::collections::BTreeMap::new());
    for case in spec["cases"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("name");
        let dsn = case["dsn"].as_str().expect("dsn");
        let server = name.split("__").next().unwrap_or("");
        *per_server.entry(server.to_string()).or_insert(0) += 1;
        let result = analyze(dsn);
        if case["unsupported"].as_bool() == Some(true) {
            checks += 1;
            if !matches!(result, Err(Error::Unsupported(_))) {
                bad.push(format!("{name}: expected Unsupported, got {result:?}"));
            }
            continue;
        }
        let err_file = exp.join(format!("{name}.error"));
        if err_file.exists() {
            checks += 1;
            let want = fs::read_to_string(&err_file).expect("read error");
            match result {
                Err(Error::Go(got)) if got == want => {}
                other => bad.push(format!("{name}: expected Go error {want:?}, got {other:?}")),
            }
            continue;
        }
        let s = match result {
            Ok(s) => s,
            Err(e) => {
                bad.push(format!("{name}: unexpected error {e:?}"));
                continue;
            }
        };
        for (suffix, inline) in [("golden", false), ("inline.golden", true)] {
            let want = fs::read(exp.join(format!("{name}.{suffix}"))).expect("read golden");
            checks += 1;
            let got = s.to_json_output(inline);
            if got != want {
                let _ = fs::write(out.join(format!("{name}.{suffix}")), &got);
                bad.push(format!(
                    "{name}.{suffix}: output differs (actual in {})",
                    out.display()
                ));
            }
        }
    }

    for (_, s) in setups {
        let port = servers[s["server"].as_str().expect("server")]
            .as_u64()
            .expect("port");
        let mut c = admin(port, "postgres");
        exec(
            &mut c,
            &format!(
                "DROP DATABASE IF EXISTS \"{}\"",
                s["db"].as_str().expect("db")
            ),
        );
        for sql in s["cleanup"].as_array().into_iter().flatten() {
            exec(&mut c, sql.as_str().expect("cleanup sql"));
        }
    }
    eprintln!(
        "{} cases ({per_server:?}), {checks} checks, {} mismatches",
        spec["cases"].as_array().map_or(0, Vec::len),
        bad.len()
    );
    assert!(bad.is_empty(), "mismatches:\n{}", bad.join("\n"));
}

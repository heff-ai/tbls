//! Redshift mode (`drivers/redshift`), offline: the scripted Redshift-like server of
//! `fake_redshift/server.rs` answers like Amazon Redshift (PostgreSQL 8.0.2 version string,
//! `$user, public` search path, no indexes, no `prokind`, NULL constraint column lists). The
//! expected outputs are what the Go probe printed for the same server
//! (`tests/fixtures/fake_redshift_cases.json`, `expected/fake__*`). Runs always.

use std::fs;
use std::path::{Path, PathBuf};

use drivers_postgres_rs::{Error, Postgres};
use schema_rs::Schema;
use serde_json::Value;

#[path = "fake_redshift/server.rs"]
#[allow(dead_code)]
mod server;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn analyze(dsn: &str) -> Result<(Schema, bool), Error> {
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
    Ok((s, driver.rs_mode()))
}

#[test]
fn redshift_mode_matches_go_on_a_redshift_like_server() {
    let port = server::start(0).expect("start fake server");
    let cases: Value = serde_json::from_str(
        &fs::read_to_string(fixtures().join("fake_redshift_cases.json")).expect("cases"),
    )
    .expect("parse");
    let exp = fixtures().join("expected");
    let mut bad = Vec::new();
    let mut checks = 0;
    for c in cases.as_array().expect("array") {
        let name = c["name"].as_str().expect("name");
        let dsn = c["dsn"]
            .as_str()
            .expect("dsn")
            .replace("{port}", &port.to_string());
        let result = analyze(&dsn);
        let err_file = exp.join(format!("{name}.error"));
        if err_file.exists() {
            checks += 1;
            let want = fs::read_to_string(&err_file).expect("read");
            match result {
                Err(Error::Go(got)) if got == want => {}
                other => bad.push(format!("{name}: expected {want:?}, got {other:?}")),
            }
            continue;
        }
        let (s, rs) = match result {
            Ok(v) => v,
            Err(e) => {
                bad.push(format!("{name}: unexpected error {e:?}"));
                continue;
            }
        };
        assert!(rs, "{name}: Redshift mode not enabled");
        for (suffix, inline) in [("golden", false), ("inline.golden", true)] {
            checks += 1;
            let want = fs::read(exp.join(format!("{name}.{suffix}"))).expect("golden");
            if s.to_json_output(inline) != want {
                bad.push(format!(
                    "{name}.{suffix}: differs:\n{}",
                    String::from_utf8_lossy(&s.to_json_output(inline))
                ));
            }
        }
    }
    eprintln!("{checks} checks, {} mismatches", bad.len());
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

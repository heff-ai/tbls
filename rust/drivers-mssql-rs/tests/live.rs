//! Byte-for-byte comparison with the Go driver on the live SQL Server of `compose.yml`
//! (needs `make db` and `TBLS_LIVE_DB=1`; `TBLS_LIVE_CASE=<prefix>` filters the cases).
//!
//! For every case of `tests/fixtures/cases.json`: run its server statements on master,
//! create its database from `tests/fixtures/sql/<setup>` (with this crate's own client),
//! run the real DSN layer (`datasource_rs::analyze`) and this driver for each URL, and
//! compare `to_json_output(false/true)` with what the Go probe printed
//! (`expected/<case><suffix>.golden` / `.inline.golden`), or the exact Go error
//! (`.error`), or expect `Unsupported` for URLs flagged "unsupported"; then drop the
//! database and run the cleanup statements.

use std::fs;
use std::path::{Path, PathBuf};

use datasource_rs::{Analysis, Dsn};
use drivers_mssql_rs::{Error, Mssql, Negotiated};
use schema_rs::Schema;
use serde_json::Value;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn spec() -> Value {
    let text = fs::read_to_string(fixtures().join("cases.json")).expect("read cases.json");
    serde_json::from_str(&text).expect("parse cases.json")
}

fn ds_err(e: datasource_rs::Error) -> Error {
    match e {
        datasource_rs::Error::Go(m) => Error::Go(m),
        datasource_rs::Error::Unsupported(m) => Error::Unsupported(m),
    }
}

/// What `datasource.Analyze` does for a SQL Server DSN, with this driver.
fn analyze(url: &str) -> Result<Schema, Error> {
    match datasource_rs::analyze(&Dsn::new(url)).map_err(ds_err)? {
        Analysis::Sql(t) => {
            let driver = Mssql::open_sql(&t.sql_driver, &t.driver_dsn)?;
            let mut s = Schema::new();
            s.name = t.schema_name.clone();
            driver.analyze(&mut s)?;
            Ok(s)
        }
        Analysis::AzureSql { url, .. } => Mssql::open_azuresql(&url).map(|_| Schema::new()),
        other => panic!("{url}: not a SQL Server DSN: {other:?}"),
    }
}

fn open_admin(url: &str) -> Mssql {
    match datasource_rs::analyze(&Dsn::new(url)).expect("admin dsn") {
        Analysis::Sql(t) => Mssql::open(&t.driver_dsn).expect("connect"),
        other => panic!("{other:?}"),
    }
}

/// sqlcmd batches: a line that is `GO` ends a batch (as the Go probe splits them).
fn batches(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    let flush = |cur: &mut Vec<&str>, out: &mut Vec<String>| {
        let b = cur.join("\n");
        let only_comments = b
            .lines()
            .all(|l| l.trim().is_empty() || l.trim().starts_with("--"));
        if !b.trim().is_empty() && !only_comments {
            out.push(b);
        }
        cur.clear();
    };
    for line in script.split('\n') {
        if line.trim().eq_ignore_ascii_case("GO") {
            flush(&mut cur, &mut out);
            continue;
        }
        cur.push(line);
    }
    flush(&mut cur, &mut out);
    out
}

fn exec_all(url: &str, stmts: &[String], check: bool) {
    if stmts.is_empty() {
        return;
    }
    let m = open_admin(url);
    let mut db = m.connection().expect("connection");
    for s in stmts {
        let r = db.exec(s);
        if check {
            r.unwrap_or_else(|e| panic!("{s}: {e:?}"));
        }
    }
}

fn drop_db(admin: &str, db: &str) {
    exec_all(
        admin,
        &[
            format!(
                "IF DB_ID(N'{db}') IS NOT NULL ALTER DATABASE [{db}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE"
            ),
            format!("IF DB_ID(N'{db}') IS NOT NULL DROP DATABASE [{db}]"),
        ],
        true,
    );
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn compare(stem: &str, flags: &[String], result: Result<Schema, Error>) -> (usize, Vec<String>) {
    let exp = fixtures().join("expected");
    let mut bad = Vec::new();
    if flags.iter().any(|f| f == "unsupported") {
        match result {
            Err(Error::Unsupported(_)) => {}
            other => bad.push(format!("{stem}: expected Unsupported, got {other:?}")),
        }
        return (1, bad);
    }
    let error_file = exp.join(format!("{stem}.error"));
    if error_file.exists() {
        let want = fs::read_to_string(&error_file).expect("read error");
        match result {
            Err(Error::Go(got)) if got == want => {}
            other => bad.push(format!("{stem}: expected Go error {want:?}, got {other:?}")),
        }
        return (1, bad);
    }
    let s = match result {
        Ok(s) => s,
        Err(e) => {
            bad.push(format!("{stem}: unexpected error {e:?}"));
            return (1, bad);
        }
    };
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("actual");
    let _ = fs::create_dir_all(&out);
    let mut checks = 0;
    for (suffix, inline) in [("golden", false), ("inline.golden", true)] {
        checks += 1;
        let want = fs::read(exp.join(format!("{stem}.{suffix}"))).expect("read golden");
        let got = s.to_json_output(inline);
        if got != want {
            let _ = fs::write(out.join(format!("{stem}.{suffix}")), &got);
            bad.push(format!(
                "{stem}.{suffix}: output differs (actual written to {})",
                out.display()
            ));
        }
    }
    (checks, bad)
}

#[test]
fn every_url_has_an_expected_output() {
    let spec = spec();
    let exp = fixtures().join("expected");
    let mut stems = Vec::new();
    for c in spec["cases"].as_array().expect("cases") {
        let name = c["name"].as_str().expect("name");
        if let Some(setup) = c["setup"].as_str() {
            assert!(fixtures().join("sql").join(setup).exists(), "{setup}");
        }
        for u in c["urls"].as_array().expect("urls") {
            let u = strings(u);
            let stem = format!("{name}{}", u[0]);
            if u.iter().any(|f| f == "no-go") {
                continue;
            }
            let found = ["golden", "error"]
                .iter()
                .any(|s| exp.join(format!("{stem}.{s}")).exists());
            assert!(found, "no expected output for {stem}");
            stems.push(stem);
        }
    }
    for e in fs::read_dir(&exp).expect("expected dir") {
        let f = e.expect("entry").file_name().to_string_lossy().into_owned();
        let stem = f
            .trim_end_matches(".inline.golden")
            .trim_end_matches(".golden")
            .trim_end_matches(".error");
        assert!(stems.iter().any(|s| s == stem), "stale expected file {f}");
    }
}

#[test]
fn script_batches_split_like_the_probe() {
    assert_eq!(
        batches("-- c\nGO\nA\n go \nB\nC\nGO\n"),
        vec!["A".to_string(), "B\nC".to_string()]
    );
}

/// The TLS modes go-mssqldb negotiates with the compose server are the ones this client
/// negotiates (rustls + RustCrypto for the login packet, or for the whole session).
#[test]
fn live_tls_modes() {
    if std::env::var("TBLS_LIVE_DB").ok().as_deref() != Some("1") {
        eprintln!("skipped: set TBLS_LIVE_DB=1");
        return;
    }
    let base = "sqlserver://SA:MSSQLServer-Passw0rd@localhost:11433/testdb?database=testdb";
    for (q, want) in [
        ("", Negotiated::LoginOnly),
        ("&TrustServerCertificate=true", Negotiated::LoginOnly),
        ("&encrypt=disable", Negotiated::None),
        (
            "&encrypt=true&TrustServerCertificate=true",
            Negotiated::Full,
        ),
        (
            "&encrypt=true&TrustServerCertificate=true&packet+size=32767",
            Negotiated::Full,
        ),
    ] {
        let m = Mssql::open(&format!("{base}{q}")).expect("connect");
        let got = m.connection().expect("connection").negotiated();
        assert_eq!(got, want, "{q}");
        let d = m.info().expect("info");
        assert!(d.database_version.starts_with("Microsoft SQL Server"));
    }
}

#[test]
fn live() {
    if std::env::var("TBLS_LIVE_DB").ok().as_deref() != Some("1") {
        eprintln!("skipped: set TBLS_LIVE_DB=1 (needs the compose SQL Server loaded by make db)");
        return;
    }
    let filter = std::env::var("TBLS_LIVE_CASE").unwrap_or_default();
    let spec = spec();
    let admin = spec["admin_url"].as_str().expect("admin_url").to_string();
    let mut checks = 0;
    let mut bad = Vec::new();
    for c in spec["cases"].as_array().expect("cases") {
        let name = c["name"].as_str().expect("name");
        if !name.starts_with(&filter) {
            continue;
        }
        let db = c["database"].as_str();
        let cleanup = strings(&c["cleanup"]);
        if let Some(db) = db {
            drop_db(&admin, db);
            exec_all(&admin, &cleanup, false);
            exec_all(&admin, &strings(&c["server_setup"]), true);
            let create = c["create"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| format!("CREATE DATABASE [{db}]"));
            exec_all(&admin, &[create], true);
            let script = fs::read_to_string(
                fixtures()
                    .join("sql")
                    .join(c["setup"].as_str().expect("setup")),
            )
            .expect("read setup");
            let base = format!("{}/{db}", admin.rsplit_once('/').expect("admin url").0);
            exec_all(&base, &batches(&script), true);
        }
        let outcome = std::panic::catch_unwind(|| {
            let mut checks = 0;
            let mut bad = Vec::new();
            for u in c["urls"].as_array().expect("urls") {
                let u = strings(u);
                let stem = format!("{name}{}", u[0]);
                let (n, b) = compare(&stem, &u[2..], analyze(&u[1]));
                checks += n;
                bad.extend(b);
            }
            (checks, bad)
        });
        if let Some(db) = db {
            drop_db(&admin, db);
            exec_all(&admin, &cleanup, false);
        }
        match outcome {
            Ok((n, b)) => {
                checks += n;
                bad.extend(b);
            }
            Err(p) => std::panic::resume_unwind(p),
        }
    }
    eprintln!("{checks} checks, {} mismatches", bad.len());
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

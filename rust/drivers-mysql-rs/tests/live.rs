//! Byte-for-byte comparison with the Go driver against the live compose databases (MySQL 5.6
//! on 33306, MySQL 8 on 33308, MariaDB 10.5 on 33309). Runs only with `TBLS_LIVE_DB=1`.
//!
//! For every case of `tests/fixtures/cases.json`: run the setup script (`tests/fixtures/sql`)
//! on an admin connection, then for each URL do what `datasource.Analyze` does
//! (`datasource_rs::analyze` -> driver DSN, schema name and auto-increment options ->
//! `Mysql::open` / `Mysql::open_mariadb` -> `analyze`) and compare `output/json` (indented
//! and inline) or the Go error text with `tests/fixtures/expected`, then drop the case's
//! databases. URLs marked `"unsupported"` must answer `Error::Unsupported` (the caller falls
//! back to Go; Go's output is recorded anyway). Every URL is analyzed with fresh support flags (one Go process per URL in the
//! probe); `sequences` share them (one Go process for the whole sequence).

use std::fs;
use std::path::{Path, PathBuf};

use datasource_rs::{Analysis, DriverKind, Dsn};
use drivers_mysql_rs::{Conn, Error, Mysql, Options, Support, dsn::parse_dsn};
use schema_rs::Schema;
use serde_json::Value;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// The live tests share the servers (and the functions query reads every database), so they
/// run one at a time.
static LIVE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn live() -> bool {
    if std::env::var("TBLS_LIVE_DB").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set TBLS_LIVE_DB=1 to compare against the live compose databases");
    false
}

/// Split a script like the mysql client (and the Go probe): `DELIMITER x` lines change the
/// delimiter, a statement ends at a line whose right-trimmed text ends with the delimiter.
fn split(script: &str) -> Vec<String> {
    let mut delim = ";".to_string();
    let mut stmts = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    for line in script.split('\n') {
        if let Some(d) = line.strip_prefix("DELIMITER ") {
            delim = d.trim().to_string();
            continue;
        }
        let t = line.trim_end_matches([' ', '\t', '\r']);
        if let Some(body) = t.strip_suffix(delim.as_str()) {
            cur.push(body.to_string());
            let stmt = cur.join("\n").trim().to_string();
            if !stmt.is_empty() {
                stmts.push(stmt);
            }
            cur.clear();
            continue;
        }
        cur.push(line.to_string());
    }
    let rest = cur.join("\n");
    if rest.lines().any(|l| {
        let l = l.trim();
        !l.is_empty() && !l.starts_with("--")
    }) {
        stmts.push(rest.trim().to_string());
    }
    stmts
}

fn admin(dsn: &str) -> Conn {
    let cfg = parse_dsn(dsn).unwrap_or_else(|e| panic!("admin dsn {dsn}: {e}"));
    Conn::connect(&cfg).unwrap_or_else(|e| panic!("admin connect {dsn}: {e}"))
}

/// Drops the case's databases when it goes out of scope (also on panic).
struct Teardown {
    dsn: String,
    dbs: Vec<String>,
    users: Vec<String>,
}

impl Drop for Teardown {
    fn drop(&mut self) {
        if self.dbs.is_empty() && self.users.is_empty() {
            return;
        }
        let mut c = admin(&self.dsn);
        for d in &self.dbs {
            if let Err(e) = c.exec(&format!("DROP DATABASE IF EXISTS `{d}`")) {
                eprintln!("drop {d}: {e}");
            }
        }
        for u in &self.users {
            if let Err(e) = c.exec(&format!("DROP USER IF EXISTS '{u}'@'%'")) {
                eprintln!("drop user {u}: {e}");
            }
        }
    }
}

/// `datasource.Analyze` for a MySQL-protocol URL, with explicit support flags.
fn analyze(url: &str, support: &mut Support) -> Result<Schema, Error> {
    let analysis = datasource_rs::analyze(&Dsn::new(url))
        .unwrap_or_else(|e| panic!("datasource_rs::analyze({url}): {e:?}"));
    let Analysis::Sql(t) = analysis else {
        panic!("{url}: not a SQL target");
    };
    let opts = Options {
        show_auto_increment: t.show_auto_increment,
        hide_auto_increment: t.hide_auto_increment,
    };
    let driver = match t.kind {
        DriverKind::Mysql => Mysql::open(&t.driver_dsn, opts)?,
        DriverKind::Mariadb => Mysql::open_mariadb(&t.driver_dsn, opts)?,
        k => panic!("{url}: driver {k:?}"),
    };
    let mut s = Schema::new();
    s.name = t.schema_name.clone();
    driver.analyze_with_support(&mut s, support)?;
    Ok(s)
}

/// Compare one analysis with `expected/<stem>.*`. Returns (checks, mismatches).
fn compare(stem: &str, result: Result<Schema, Error>) -> (usize, Vec<String>) {
    let exp = fixtures().join("expected");
    let error_file = exp.join(format!("{stem}.error"));
    if error_file.exists() {
        let want = fs::read_to_string(&error_file).unwrap_or_default();
        return match result {
            Err(Error::Go(got)) if got == want => (1, vec![]),
            other => (
                1,
                vec![format!("{stem}: expected Go error {want:?}, got {other:?}")],
            ),
        };
    }
    let s = match result {
        Ok(s) => s,
        Err(e) => return (1, vec![format!("{stem}: unexpected error {e:?}")]),
    };
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("actual");
    let _ = fs::create_dir_all(&out);
    let mut bad = Vec::new();
    let mut checks = 0;
    for (suffix, inline) in [("golden", false), ("inline.golden", true)] {
        let want = fs::read(exp.join(format!("{stem}.{suffix}")))
            .unwrap_or_else(|e| panic!("{stem}.{suffix}: {e}"));
        checks += 1;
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

fn spec() -> Value {
    serde_json::from_str(
        &fs::read_to_string(fixtures().join("cases.json")).unwrap_or_else(|e| panic!("{e}")),
    )
    .unwrap_or_else(|e| panic!("cases.json: {e}"))
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Every case and sequence of `cases.json`, one after the other (the databases are shared
/// with other users of the compose servers; edge-case databases exist only while their
/// case runs).
#[test]
fn every_case_matches_go() {
    if !live() {
        return;
    }
    let _serial = LIVE.lock().unwrap_or_else(|e| e.into_inner());
    let spec = spec();
    let filter = std::env::var("TBLS_LIVE_CASE").unwrap_or_default();
    let (mut checks, mut bad) = (0, Vec::new());
    for c in spec["cases"].as_array().into_iter().flatten() {
        let name = c["name"].as_str().unwrap_or_default();
        if !name.starts_with(filter.as_str()) {
            continue;
        }
        let admin_dsn = c["admin_dsn"].as_str().unwrap_or_default();
        let _teardown = Teardown {
            dsn: admin_dsn.to_string(),
            dbs: strs(&c["drop"]),
            users: strs(&c["drop_users"]),
        };
        if let Some(setup) = c["setup"].as_str() {
            let script = fs::read_to_string(fixtures().join("sql").join(setup))
                .unwrap_or_else(|e| panic!("{setup}: {e}"));
            let mut conn = admin(admin_dsn);
            for stmt in split(&script) {
                conn.exec(&stmt)
                    .unwrap_or_else(|e| panic!("{name}: setup failed: {e}\n{stmt}"));
            }
        }
        for u in c["urls"].as_array().into_iter().flatten() {
            let suffix = u[0].as_str().unwrap_or_default();
            let url = u[1].as_str().unwrap_or_default();
            let result = analyze(url, &mut Support::default());
            if u[2].as_str() == Some("unsupported") {
                // Text that is not UTF-8: only answered when the command prints Go's bytes
                // (ADR-018, `allow_go_bytes`); then the output must be Go's.
                checks += 1;
                if !matches!(result, Err(Error::Unsupported(_))) {
                    bad.push(format!(
                        "{name}{suffix}: expected Unsupported, got {result:?}"
                    ));
                }
                schema_rs::gostr::allow_go_bytes(true);
                let result = analyze(url, &mut Support::default());
                schema_rs::gostr::allow_go_bytes(false);
                let (n, b) = compare(&format!("{name}{suffix}"), result);
                checks += n;
                bad.extend(b);
                continue;
            }
            let (n, b) = compare(&format!("{name}{suffix}"), result);
            checks += n;
            bad.extend(b);
        }
    }
    for s in spec["sequences"].as_array().into_iter().flatten() {
        let name = s["name"].as_str().unwrap_or_default();
        if !name.starts_with(filter.as_str()) {
            continue;
        }
        let mut support = Support::default();
        for (i, url) in strs(&s["urls"]).iter().enumerate() {
            let (n, b) = compare(&format!("{name}-{i}"), analyze(url, &mut support));
            checks += n;
            bad.extend(b);
        }
    }
    eprintln!("{checks} checks, {} mismatches", bad.len());
    assert!(checks > 0 || !filter.is_empty(), "no case ran");
    assert!(bad.is_empty(), "mismatches:\n{}", bad.join("\n"));
}

/// `Mysql::analyze` uses process-wide flags like Go's package variables: after a MySQL 5.6
/// analysis, a MySQL 8 analysis skips generated columns and CHECK constraints. This is the
/// only test in this binary that touches them.
#[test]
fn global_support_flags_leak_like_go() {
    if !live() {
        return;
    }
    let _serial = LIVE.lock().unwrap_or_else(|e| e.into_inner());
    let mut bad = Vec::new();
    for (i, url) in [
        "my://root:mypass@localhost:33306/testdb",
        "my://root:mypass@localhost:33308/testdb",
    ]
    .iter()
    .enumerate()
    {
        let t = match datasource_rs::analyze(&Dsn::new(*url)) {
            Ok(Analysis::Sql(t)) => t,
            other => panic!("{other:?}"),
        };
        let result = Mysql::open(&t.driver_dsn, Options::default()).and_then(|d| {
            let mut s = Schema::new();
            s.name = t.schema_name.clone();
            d.analyze(&mut s).map(|()| s)
        });
        bad.extend(compare(&format!("seq_my56_then_my8-{i}"), result).1);
    }
    assert_eq!(
        drivers_mysql_rs::support().ok(),
        Some(Support {
            generated_column: false,
            check_constraint: false
        })
    );
    assert!(bad.is_empty(), "mismatches:\n{}", bad.join("\n"));
}

/// Offline: the splitter and the fixture index are consistent.
#[test]
fn fixtures_are_complete() {
    assert_eq!(
        split(
            "-- c\nCREATE TABLE a (x INT);\nDELIMITER //\nCREATE TRIGGER t BEFORE INSERT ON a FOR EACH ROW\nBEGIN\n  SET NEW.x = 1;\nEND//\nDELIMITER ;\n"
        ),
        [
            "-- c\nCREATE TABLE a (x INT)",
            "CREATE TRIGGER t BEFORE INSERT ON a FOR EACH ROW\nBEGIN\n  SET NEW.x = 1;\nEND"
        ]
    );
    let spec = spec();
    let exp = fixtures().join("expected");
    let has = |stem: &str| {
        exp.join(format!("{stem}.error")).exists()
            || (exp.join(format!("{stem}.golden")).exists()
                && exp.join(format!("{stem}.inline.golden")).exists())
    };
    let mut n = 0;
    for c in spec["cases"].as_array().into_iter().flatten() {
        let name = c["name"].as_str().unwrap_or_default();
        if let Some(setup) = c["setup"].as_str() {
            assert!(fixtures().join("sql").join(setup).exists(), "{setup}");
        }
        for u in c["urls"].as_array().into_iter().flatten() {
            let stem = format!("{name}{}", u[0].as_str().unwrap_or_default());
            assert!(has(&stem), "missing expected output for {stem}");
            n += 1;
        }
    }
    for s in spec["sequences"].as_array().into_iter().flatten() {
        let name = s["name"].as_str().unwrap_or_default();
        for i in 0..strs(&s["urls"]).len() {
            assert!(has(&format!("{name}-{i}")), "{name}-{i}");
            n += 1;
        }
    }
    assert!(n >= 60, "only {n} expected outputs");
}

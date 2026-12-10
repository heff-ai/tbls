//! Byte-for-byte comparison with the Go driver on the live compose ClickHouse (24.4,
//! `localhost:9000`). Runs only with `TBLS_LIVE_DB=1`.
//!
//! For each `tests/fixtures/sql/<case>.sql`: drop every `tblsch*` database and function,
//! run the script over this crate's native connection, analyze each `-- dsn:` URL the way
//! `datasource.Analyze` does, compare with `expected/<case>.<i>.*` (what the Go probe
//! printed), and drop everything again. The cases never touch `testdb`.

mod common;

use std::fs;

use common::{analyze, compare, dsns, fixtures, statements, unsupported_cases};
use drivers_clickhouse_rs::{Conn, dsn};

/// `TBLS_CH_PORT`: run against a throwaway server of the same version on another native
/// port (the `-- dsn:` URLs are rewritten from `localhost:9000` to it) instead of the
/// compose one, which must not be modified while other work uses it.
fn port() -> String {
    std::env::var("TBLS_CH_PORT").unwrap_or_else(|_| "9000".into())
}

fn rewrite(url: &str) -> String {
    let p = port();
    url.replace("@localhost:9000/", &format!("@localhost:{p}/"))
        .replace("@localhost/", &format!("@localhost:{p}/"))
}

fn admin() -> Conn {
    let addr = format!("localhost:{}", port());
    let opt = dsn::parse(&format!("clickhouse://default@{addr}/default")).expect("dsn");
    Conn::open(&opt, &addr, 1).expect("connect to the ClickHouse server")
}

fn quote_ident(n: &str) -> String {
    format!("`{}`", n.replace('\\', "\\\\").replace('`', "\\`"))
}

fn teardown(c: &mut Conn) {
    let dbs = c
        .query(
            "SELECT name FROM system.databases WHERE startsWith(name, 'tblsch')",
            &[],
        )
        .and_then(|r| r.string_column(0))
        .expect("list databases");
    for d in dbs {
        c.exec(&format!("DROP DATABASE {} SYNC", quote_ident(&d)))
            .expect("drop database");
    }
    let fns = c
        .query(
            "SELECT name FROM system.functions WHERE startsWith(name, 'tblsch')",
            &[],
        )
        .and_then(|r| r.string_column(0))
        .expect("list functions");
    for f in fns {
        c.exec(&format!("DROP FUNCTION {}", quote_ident(&f)))
            .expect("drop function");
    }
}

#[test]
fn live_cases_match_go() {
    if std::env::var("TBLS_LIVE_DB").as_deref() != Ok("1") {
        eprintln!("skipped: set TBLS_LIVE_DB=1 (needs the compose ClickHouse on localhost:9000)");
        return;
    }
    let only: Vec<String> = std::env::var("TBLS_CASES")
        .map(|v| v.split(',').map(str::to_string).collect())
        .unwrap_or_default();
    let unsupported = unsupported_cases();
    let mut cases: Vec<String> = fs::read_dir(fixtures().join("sql"))
        .expect("sql dir")
        .filter_map(|e| {
            let n = e.ok()?.file_name().to_string_lossy().into_owned();
            n.strip_suffix(".sql").map(str::to_string)
        })
        .filter(|c| only.is_empty() || only.contains(c))
        .collect();
    cases.sort();
    let mut c = admin();
    let (mut checks, mut bad) = (0, Vec::new());
    for case in &cases {
        let script = fs::read_to_string(fixtures().join("sql").join(format!("{case}.sql")))
            .expect("read script");
        teardown(&mut c);
        for st in statements(&script) {
            c.exec(&st)
                .unwrap_or_else(|e| panic!("{case}: setup failed: {st}: {e:?}"));
        }
        for (i, url) in dsns(&script).iter().enumerate() {
            let (n, b) = compare(&format!("{case}.{i}"), analyze(&rewrite(url)), &unsupported);
            checks += n;
            bad.extend(b);
        }
        teardown(&mut c);
    }
    eprintln!(
        "{} cases, {checks} checks, {} mismatches",
        cases.len(),
        bad.len()
    );
    assert!(bad.is_empty(), "mismatches:\n{}", bad.join("\n"));
}

#[test]
fn results_of_several_blocks_are_read_in_order() {
    if std::env::var("TBLS_LIVE_DB").as_deref() != Ok("1") {
        return;
    }
    // The driver's own results fit in one block (ClickHouse merges sorted results); this
    // checks the client reads a streamed multi-block result completely and in order.
    let mut c = admin();
    let r = c
        .query(
            "SELECT toString(number), [toString(number)] FROM system.numbers LIMIT 200000",
            &[],
        )
        .expect("query");
    assert!(r.block_rows().len() > 1, "{:?}", r.block_rows());
    let v = r.string_column(0).expect("strings");
    assert_eq!(v.len(), 200_000);
    assert!(v.iter().enumerate().all(|(i, s)| *s == i.to_string()));
}

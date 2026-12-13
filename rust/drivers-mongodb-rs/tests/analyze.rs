//! Byte-for-byte comparison with the Go driver on the live compose MongoDB (mongo:4.4.18).
//!
//! Gated by `TBLS_LIVE_DB=1`: every `tests/fixtures/js/<case>.js` is run with the legacy
//! `mongo` shell in the compose container (`docker exec -i tbls-mongo-1 mongo ...`), each
//! `// dsn:` URL is taken through datasource-rs (`Analysis::Mongodb`) and analyzed, and the
//! result must equal what the Go probe wrote: `expected/<case>.<i>.golden` and
//! `.inline.golden` (`output/json`), `.extra` (occurrences and percents bits, which
//! `output/json` does not print) or `.error` (Go's `err.Error()`). Cases listed in
//! `unsupported.txt` (empty: nothing is declined) must answer `Error::Unsupported`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use datasource_rs::{Analysis, Dsn};
use schema_rs::{Error, Schema};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn live() -> bool {
    std::env::var("TBLS_LIVE_DB").as_deref() == Ok("1")
}

/// Drop every `tblsm_*` database and the users the cases define (same as `gen.py`).
const TEARDOWN: &str = r#"
db.adminCommand({listDatabases: 1, nameOnly: true}).databases.forEach(function (x) {
  if (x.name.indexOf('tblsm_') === 0) { db.getSiblingDB(x.name).dropDatabase(); }
});
['tblsm_auth'].forEach(function (n) {
  db.getSiblingDB(n).runCommand({dropAllUsersFromDatabase: 1});
});
"#;

fn shell(script: &str) {
    mongo_shell(script);
}

fn mongo_shell(script: &str) -> String {
    use std::io::Write as _;
    let mut child = Command::new("docker")
        .args([
            "exec",
            "-i",
            "tbls-mongo-1",
            "mongo",
            "--quiet",
            "-u",
            "mongoadmin",
            "-p",
            "secret",
            "--authenticationDatabase",
            "admin",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("docker exec mongo");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(script.as_bytes())
        .expect("write script");
    let out = child.wait_with_output().expect("mongo shell");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success()
            && out.stderr.is_empty()
            && !stdout.contains("uncaught exception")
            && !stdout.contains("\"ok\" : 0"),
        "mongo shell failed: {stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout.into_owned()
}

/// The probe's `.extra` rows: `[table, column, occurrences or "-", percents bits or "-"]`
/// (one JSON array per line in the file).
type Extra = Vec<[String; 4]>;

fn extra(s: &Schema) -> Extra {
    let mut rows = Vec::new();
    for (tid, t) in s.iter_tables() {
        for (_, c) in s.table_columns(tid) {
            let occ = c
                .occurrences
                .map_or_else(|| "-".to_string(), |o| o.to_string());
            let pct = c
                .percents
                .map_or_else(|| "-".to_string(), |p| format!("{:016x}", p.to_bits()));
            rows.push([t.name.clone(), c.name.clone(), occ, pct]);
        }
    }
    rows
}

fn parse_extra(text: &str) -> Extra {
    text.lines()
        .map(|l| serde_json::from_str(l).expect("extra row"))
        .collect()
}

/// The collection order of the database as the server lists it now (`listCollections`,
/// asked through the mongo shell, not through the port). MongoDB 4.4 lists collections in
/// the catalog's order, which is the order of their random UUIDs: it changes every time a
/// case's database is created again, so the expected output's tables are put in this order
/// before comparing (the reordering goes through schema-rs, after checking that schema-rs
/// writes the Go file back byte for byte).
fn server_order(db: &str) -> Vec<String> {
    let script = format!(
        "var d = db.getSiblingDB({db:?});\nprint(JSON.stringify(new DBCommandCursor(d, d.runCommand({{listCollections: 1, filter: {{}}, cursor: {{}}}})).toArray().map(function (c) {{ return c.name; }})));\n"
    );
    let out = mongo_shell(&script);
    let names: Vec<String> = serde_json::from_str(out.trim()).expect("collection names");
    names.into_iter().map(|n| format!("{db}.{n}")).collect()
}

/// The expected outputs with their tables in `order`.
fn reorder(stem: &str, golden: &[u8], extra: &str, order: &[String]) -> (Vec<u8>, Vec<u8>, Extra) {
    let mut s = Schema::decode_json(golden).expect("decode golden");
    assert_eq!(
        s.to_json_output(false),
        golden,
        "{stem}: schema-rs does not write the golden file back unchanged"
    );
    let mut tables = Vec::new();
    for name in order {
        let id = s
            .tables
            .iter()
            .copied()
            .find(|id| s.table(*id).name == *name)
            .unwrap_or_else(|| panic!("{stem}: server lists {name}, Go did not"));
        tables.push(id);
    }
    assert_eq!(tables.len(), s.tables.len(), "{stem}: table count");
    s.tables = tables;
    let rows = parse_extra(extra);
    let mut ex = Extra::new();
    for name in order {
        ex.extend(rows.iter().filter(|r| r[0] == *name).cloned());
    }
    assert_eq!(ex.len(), rows.len(), "{stem}: extra rows");
    (s.to_json_output(false), s.to_json_output(true), ex)
}

fn db_name(dsn: &str) -> String {
    match datasource_rs::analyze(&Dsn::new(dsn)) {
        Ok(Analysis::Mongodb { db_name, .. }) => db_name,
        other => panic!("{dsn}: {other:?}"),
    }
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
        other => panic!("{dsn}: not a MongoDB analysis: {other:?}"),
    }
}

#[test]
fn live_mongodb_matches_go() {
    if !live() {
        eprintln!("skipped: set TBLS_LIVE_DB=1 with the compose MongoDB running");
        return;
    }
    let unsupported: Vec<String> = fs::read_to_string(fixtures().join("unsupported.txt"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    let mut cases: Vec<PathBuf> = fs::read_dir(fixtures().join("js"))
        .expect("js dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    cases.sort();
    let exp = fixtures().join("expected");
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("actual");
    let _ = fs::create_dir_all(&out);
    let (mut checks, mut bad, mut reordered) = (0, Vec::new(), 0);
    for path in cases {
        let case = path.file_stem().unwrap().to_string_lossy().into_owned();
        let script = fs::read_to_string(&path).expect("read case");
        let dsns: Vec<String> = script
            .lines()
            .filter_map(|l| l.strip_prefix("// dsn:"))
            .map(|l| l.trim().to_string())
            .collect();
        shell(TEARDOWN);
        shell(&script);
        for (i, dsn) in dsns.iter().enumerate() {
            let stem = format!("{case}.{i}");
            let result = analyze(dsn);
            checks += 1;
            if unsupported.contains(&stem) {
                if !matches!(result, Err(Error::Unsupported(_))) {
                    bad.push(format!("{stem}: expected Unsupported, got {result:?}"));
                }
                continue;
            }
            let err_file = exp.join(format!("{stem}.error"));
            if err_file.exists() {
                let want = fs::read_to_string(&err_file).unwrap();
                // Server errors echo the command with its random session id (printed as
                // received, D9): compared with the UUID masked.
                match result {
                    Err(Error::Go(got)) if mask_uuid(&got) == mask_uuid(&want) => {}
                    other => bad.push(format!("{stem}: expected Go error {want:?}, got {other:?}")),
                }
                continue;
            }
            let s = match result {
                Ok(s) => s,
                Err(e) => {
                    bad.push(format!("{stem}: unexpected error {e:?}"));
                    continue;
                }
            };
            let golden = fs::read(exp.join(format!("{stem}.golden"))).expect("golden");
            let golden_extra =
                fs::read_to_string(exp.join(format!("{stem}.extra"))).expect("extra");
            let db = db_name(dsn);
            let (want_json, want_inline, want_extra) =
                reorder(&stem, &golden, &golden_extra, &server_order(&db));
            if want_json != golden {
                reordered += 1;
            }
            let got_extra = extra(&s);
            if got_extra != want_extra {
                bad.push(format!(
                    "{stem}.extra: occurrences/percents differ: {got_extra:?} != {want_extra:?}"
                ));
            }
            for (suffix, got, want) in [
                ("golden", s.to_json_output(false), want_json),
                ("inline.golden", s.to_json_output(true), want_inline),
            ] {
                if got != want {
                    let _ = fs::write(out.join(format!("{stem}.{suffix}")), &got);
                    bad.push(format!(
                        "{stem}.{suffix}: differs (actual in {})",
                        out.display()
                    ));
                }
            }
        }
        shell(TEARDOWN);
    }
    assert!(
        bad.is_empty(),
        "{} of {checks} cases differ:\n{}",
        bad.len(),
        bad.join("\n")
    );
    eprintln!(
        "{checks} cases match Go ({reordered} after putting Go's tables in today's server order)"
    );
}

/// Offline: every expected file belongs to a `// dsn:` line, and each dsn has exactly one outcome.
#[test]
fn fixtures_are_consistent() {
    let exp = fixtures().join("expected");
    let unsupported = fs::read_to_string(fixtures().join("unsupported.txt")).unwrap_or_default();
    let mut stems = Vec::new();
    for e in fs::read_dir(fixtures().join("js")).expect("js dir") {
        let path = e.expect("entry").path();
        let case = path.file_stem().unwrap().to_string_lossy().into_owned();
        let n = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .filter(|l| l.starts_with("// dsn:"))
            .count();
        for i in 0..n {
            let stem = format!("{case}.{i}");
            let golden = exp.join(format!("{stem}.golden")).exists();
            let error = exp.join(format!("{stem}.error")).exists();
            assert!(
                golden ^ error,
                "{stem}: needs exactly one of .golden/.error"
            );
            if golden {
                for s in ["inline.golden", "extra"] {
                    assert!(
                        exp.join(format!("{stem}.{s}")).exists(),
                        "{stem}.{s} missing"
                    );
                }
            }
            stems.push(stem);
        }
    }
    for e in fs::read_dir(&exp).expect("expected dir") {
        let name = e.expect("entry").file_name().to_string_lossy().into_owned();
        let stem: String = name.splitn(3, '.').take(2).collect::<Vec<_>>().join(".");
        assert!(stems.contains(&stem), "stray expected file {name}");
    }
    for u in unsupported.lines() {
        assert!(
            stems.iter().any(|s| s == u),
            "unsupported.txt names unknown case {u}"
        );
    }
}

/// Offline: errors decided before any server answers.
#[test]
fn offline_errors() {
    let go = |uri: &str| match drivers_mongodb_rs::analyze_mongodb(uri, "test", 1000, false) {
        Err(Error::Go(m)) => m,
        other => panic!("{uri}: {other:?}"),
    };
    // From expected/01_errors.0.error.
    assert_eq!(
        go("mongo://mongoadmin:secret@localhost:27017/test?authSource=admin"),
        r#"error parsing uri: scheme must be "mongodb" or "mongodb+srv""#
    );
    // Nothing listens on port 1 (Go 1.27.3 / mongo-go-driver v1.17.10 printed this).
    assert_eq!(
        go("mongodb://127.0.0.1:1/test?serverSelectionTimeoutMS=300"),
        "server selection error: server selection timeout, current topology: { Type: Unknown, Servers: [{ Addr: 127.0.0.1:1, Type: Unknown, Last error: dial tcp 127.0.0.1:1: connect: connection refused }, ] }"
    );
    // TLS to a server that is not there: the same dial error first.
    assert_eq!(
        go("mongodb://127.0.0.1:1/test?tls=true&serverSelectionTimeoutMS=300"),
        "server selection error: server selection timeout, current topology: { Type: Unknown, Servers: [{ Addr: 127.0.0.1:1, Type: Unknown, Last error: dial tcp 127.0.0.1:1: connect: connection refused }, ] }"
    );
}

/// `UUID("...")` with its 36 characters replaced.
fn mask_uuid(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("UUID(\"") {
        out.push_str(&rest[..i + 6]);
        out.push_str("<uuid>");
        rest = rest.get(i + 6 + 36..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

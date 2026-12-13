//! Differential test against the Go probe (`tests/fixtures/generator/`): for every DSN in
//! `dsn_corpus.jsonl`, `net/url.Parse`, `dburl.Parse` (with tbls' scheme registrations)
//! and `datasource.Analyze` up to the connection must give byte-identical results.
//!
//! The test changes the working directory to `tests/fixtures/fs` (relative DSNs resolve
//! against it, as the probe ran there), so this file holds a single test.

mod common;

use std::collections::BTreeSet;
use std::process::Command;

use common::*;
use datasource_rs::neturl;
use datasource_rs::{Analysis, DriverKind, Dsn, Error, Tls, analyze_with_path};
use serde_json::{Map, Value, json};

fn kind_name(k: DriverKind) -> &'static str {
    match k {
        DriverKind::Postgres => "postgres",
        DriverKind::Redshift => "redshift",
        DriverKind::Mysql => "mysql",
        DriverKind::Mariadb => "mariadb",
        DriverKind::Sqlite => "sqlite",
        DriverKind::Mssql => "mssql",
        DriverKind::Snowflake => "snowflake",
        DriverKind::Clickhouse => "clickhouse",
    }
}

/// Insert like a Go struct field tagged `omitempty`.
fn put(m: &mut Map<String, Value>, k: &str, v: &str) {
    if !v.is_empty() {
        m.insert(k.into(), json!(v));
    }
}

/// The probe's `DryResult` for a Rust [`Analysis`].
fn dry_of(a: &Analysis) -> Value {
    let mut m = Map::new();
    m.insert("err".into(), Value::Null);
    let mut params = Map::new();
    let kind = match a {
        Analysis::Schema(_) => "json",
        Analysis::Sql(t) => {
            put(&mut m, "url", &t.url);
            put(&mut m, "sql_driver", &t.sql_driver);
            put(&mut m, "driver_dsn", &t.driver_dsn);
            put(&mut m, "driver", kind_name(t.kind));
            put(&mut m, "schema_name", &t.schema_name);
            let mut opts = Vec::new();
            if t.hide_auto_increment {
                opts.push("hide_auto_increment");
            }
            if t.show_auto_increment {
                opts.push("show_auto_increment");
            }
            if !opts.is_empty() {
                m.insert("opts".into(), json!(opts));
            }
            "sql"
        }
        Analysis::AzureSql { url, schema_name } => {
            put(&mut m, "url", url);
            put(&mut m, "schema_name", schema_name);
            put(&mut m, "sql_driver", "azuresql");
            "azuresql"
        }
        Analysis::Mongodb {
            uri,
            db_name,
            sample_size,
            multiple_field_type,
        } => {
            put(&mut m, "url", uri);
            params.insert("db_name".into(), json!(db_name));
            params.insert("sample_size".into(), json!(sample_size.to_string()));
            params.insert(
                "multiple_field_type".into(),
                json!(multiple_field_type.to_string()),
            );
            "mongodb"
        }
        Analysis::Dynamodb {
            region,
            schema_name,
            env,
        } => {
            put(&mut m, "schema_name", schema_name);
            params.insert("region".into(), json!(region));
            params.insert("aws_keys".into(), json!(env.len().to_string()));
            for (k, v) in env {
                params.insert(format!("env:{k}"), json!(v));
            }
            "dynamodb"
        }
        Analysis::Bigquery {
            project_id,
            dataset_id,
            schema_name,
            env,
        } => {
            put(&mut m, "schema_name", schema_name);
            params.insert("project_id".into(), json!(project_id));
            params.insert("dataset_id".into(), json!(dataset_id));
            for (k, v) in env {
                params.insert(k.clone(), json!(v));
            }
            "bigquery"
        }
        Analysis::Spanner {
            project_id,
            instance_id,
            database_id,
            db,
            env,
        } => {
            put(&mut m, "schema_name", db);
            params.insert("project_id".into(), json!(project_id));
            params.insert("instance_id".into(), json!(instance_id));
            params.insert("database_id".into(), json!(database_id));
            for (k, v) in env {
                params.insert(k.clone(), json!(v));
            }
            "spanner"
        }
        Analysis::Databricks {
            workspace_url,
            dsn,
            catalog,
            schema,
            token,
            client_id,
            client_secret,
            schema_name,
        } => {
            put(&mut m, "schema_name", schema_name);
            put(&mut m, "driver_dsn", dsn);
            for (k, v) in [
                ("workspace_url", workspace_url),
                ("catalog", catalog),
                ("schema", schema),
                ("token", token),
                ("client_id", client_id),
                ("client_secret", client_secret),
            ] {
                params.insert(k.into(), json!(v));
            }
            "databricks"
        }
        Analysis::HttpResource { .. } => "http",
        Analysis::GitHubContent { .. } => "github",
        Analysis::ExtDriver { bin, url } => {
            let scheme = neturl::parse(url).map(|u| u.scheme).unwrap_or_default();
            params.insert("bin".into(), json!(bin));
            params.insert("scheme".into(), json!(scheme));
            "ext"
        }
    };
    m.insert("kind".into(), json!(kind));
    if !params.is_empty() {
        m.insert("params".into(), Value::Object(params));
    }
    Value::Object(m)
}

fn tls_of(v: &Value) -> Option<Tls> {
    let o = v.as_object()?;
    let g = |k: &str| o.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    Some(Tls {
        ca: g("CA"),
        cert: g("Cert"),
        key: g("Key"),
        verify: g("Verify"),
    })
}

#[derive(Default)]
struct Tally {
    checks: usize,
    mismatches: Vec<String>,
    unsupported: BTreeSet<String>,
}

impl Tally {
    fn check(&mut self, what: &str, input: &str, want: &Value, got: &Value) {
        self.checks += 1;
        if let Some(d) = diff(what, want, got) {
            self.mismatches.push(format!("{input:?}: {d}"));
        }
    }

    fn mismatch(&mut self, input: &str, msg: String) {
        self.checks += 1;
        self.mismatches.push(format!("{input:?}: {msg}"));
    }

    fn unsupported(&mut self, what: &str, input: &str, tls: &Value) {
        self.checks += 1;
        self.unsupported.insert(format!("{what}\t{input:?}\t{tls}"));
    }
}

/// Run an external driver as `AnalyzeWithExtDriver` does and return what Go returns.
fn run_ext(bin: &str, url: &str) -> Result<Value, Error> {
    let out = Command::new(bin)
        .env("TBLS_DSN", url)
        .output()
        .map_err(|e| Error::Unsupported(e.to_string()))?;
    if !out.status.success() {
        return Ok(json!({ "real_err": datasource_rs::go_exit_status_message(out.status)? }));
    }
    match datasource_rs::decode_ext_driver_output(&out.stdout) {
        Ok(s) => Ok(json!({ "real_schema": String::from_utf8_lossy(&s.marshal_json()) })),
        Err(Error::Go(m)) => Ok(json!({ "real_err": m })),
        Err(e) => Err(e),
    }
}

fn real_of(rec: &Value) -> Value {
    let mut m = Map::new();
    for k in ["real_err", "real_schema"] {
        if let Some(v) = rec.get(k) {
            m.insert(k.into(), v.clone());
        }
    }
    Value::Object(m)
}

#[test]
fn dsn_corpus_matches_go() {
    let fs = fs_dir();
    std::env::set_current_dir(&fs).expect("chdir");
    // the probe ran with a Unix socket here (git cannot hold one)
    let sock = format!("{fs}/run/mysqld/mysqld.sock");
    let _ = std::fs::remove_file(&sock);
    let listener = std::os::unix::net::UnixListener::bind(&sock).expect("socket");
    let path_env = format!("{fs}/bin:");

    let expected = read_jsonl("dsn_expected.jsonl");
    // ADR-033 (deliberate deviation): where Go's analyze error echoes a password, the port
    // prints it masked. `dsn_adr033_expected.jsonl` (generated from the Go probe: `net/url`
    // texts with the quoted URL masked; `invalid DSN` texts are Go's own output for the
    // masked URL) replaces Go's text for exactly those inputs, and every entry must be used.
    let adr033: std::collections::BTreeMap<(String, String), String> =
        read_jsonl("dsn_adr033_expected.jsonl")
            .into_iter()
            .map(|r| {
                let k = (
                    r["url"].as_str().expect("url").to_string(),
                    r["tls"].to_string(),
                );
                (k, r["err"].as_str().expect("err").to_string())
            })
            .collect();
    let mut adr033_used = BTreeSet::new();
    let mut t = Tally::default();
    for rec in &expected {
        let input = rec["in"]["url"].as_str().expect("url");
        let tls_v = &rec["in"]["tls"];
        // net/url.Parse
        match neturl_record(input) {
            Ok(v) => t.check("url", input, &rec["url"], &v),
            Err(Error::Unsupported(_)) => t.unsupported("url", input, tls_v),
            Err(e) => t.mismatch(input, format!("url: {e}")),
        }
        // dburl.Parse
        let mut want = rec["dburl"].clone();
        if let Some(o) = want.as_object_mut()
            && o.get("user").is_some_and(|u| !u.is_null())
        {
            o.remove("gosyntax");
        }
        match dburl_record(input) {
            Ok(v) => t.check("dburl", input, &want, &v),
            Err(Error::Unsupported(_)) => t.unsupported("dburl", input, tls_v),
            Err(e) => t.mismatch(input, format!("dburl: {e}")),
        }
        // datasource.Analyze (up to the connection)
        let dry = &rec["dry"];
        let panics = dry.get("panic").and_then(Value::as_bool).unwrap_or(false);
        let kind = dry["kind"].as_str().unwrap_or("");
        let dsn = Dsn {
            url: input.to_string(),
            headers: Default::default(),
            tls: tls_of(tls_v),
        };
        let _ = godiag::crash::take();
        let analysis = analyze_with_path(&dsn, &path_env);
        // ADR-024: where Go panics, the port records the crash (bq/spanner before connecting,
        // snowflake after the ping).
        let crashed = godiag::crash::take().is_some();
        if panics {
            match &analysis {
                Err(Error::Unsupported(_)) if crashed => {
                    t.checks += 1;
                    continue;
                }
                Ok(Analysis::Sql(sql)) if sql.panic_after_ping.is_some() => {
                    t.checks += 1;
                    continue;
                }
                _ => {}
            }
        }
        // D8 (ADR-026): Go sets the first `aws_*` key of its random map order; the port the
        // first in the URL. The probe lists every key, so check the one the port set.
        if let Ok(Analysis::Dynamodb { env, .. }) = &analysis
            && dry["params"]["aws_keys"]
                .as_str()
                .is_some_and(|n| n != "0" && n != "1")
        {
            let first = input
                .split_once('?')
                .map(|(_, q)| q)
                .unwrap_or("")
                .split('&')
                .filter_map(|kv| kv.split('=').next())
                .find(|k| k.starts_with("aws_"))
                .map(str::to_ascii_uppercase);
            match (env.as_slice(), first) {
                ([(k, v)], Some(f)) if *k == f && dry["params"][format!("env:{k}")] == json!(v) => {
                    t.checks += 1;
                }
                _ => t.mismatch(input, format!("aws_*: got {env:?}")),
            }
            continue;
        }
        match analysis {
            Err(Error::Unsupported(_)) => t.unsupported("analyze", input, tls_v),
            // A library call without the MySQL driver's `dsn.tls` registration (the front door
            // always passes it, cmd-rs `source.rs`): an internal error, pinned with the
            // inputs that reach it (`dsn_unsupported.txt`).
            Err(Error::Go(m)) if m.starts_with("internal error: dsn.tls for mysql") => {
                t.unsupported("analyze", input, tls_v)
            }
            Err(Error::Go(m)) => {
                // %#v of a *url.Userinfo: Go prints a heap address (the probe recorded it as
                // PTR), the port a fixed placeholder.
                let m = m.replace(
                    &format!("(*url.Userinfo)({})", datasource_rs::dburl::USERINFO_ADDR),
                    "(*url.Userinfo)(PTR)",
                );
                let key = (input.to_string(), tls_v.to_string());
                let want = if panics {
                    None
                } else if let Some(w) = adr033.get(&key) {
                    adr033_used.insert(key.clone());
                    Some(w.as_str())
                } else if !dry["err"].is_null() {
                    dry["err"].as_str()
                } else {
                    rec.get("real_err").and_then(Value::as_str)
                };
                match want {
                    Some(w) if w == m => t.checks += 1,
                    // D8 (ADR-026): with several colliding SQL Server keys Go names one in
                    // random map order (the probe recorded one run); the port names the
                    // colliding key that comes later in the URL.
                    Some(w) if same_collision(w, &m) => t.checks += 1,
                    Some(w) => t.mismatch(input, format!("analyze: want err {w:?} got {m:?}")),
                    None => t.mismatch(input, format!("analyze: unexpected err {m:?} (Go: {dry})")),
                }
            }
            Ok(a) => {
                if panics || !dry["err"].is_null() {
                    t.mismatch(input, format!("analyze: want {dry} got Ok"));
                    continue;
                }
                t.check("dry", input, dry, &dry_of(&a));
                match (&a, kind) {
                    (Analysis::Schema(s), "json") => {
                        let got =
                            json!({ "real_schema": String::from_utf8_lossy(&s.marshal_json()) });
                        t.check("json", input, &real_of(rec), &got);
                    }
                    (Analysis::ExtDriver { bin, url }, "ext") => match run_ext(bin, url) {
                        Ok(got) => t.check("ext", input, &real_of(rec), &got),
                        Err(Error::Unsupported(_)) => t.unsupported("ext-run", input, tls_v),
                        Err(e) => t.mismatch(input, format!("ext: {e}")),
                    },
                    _ => {}
                }
            }
        }
    }
    drop(listener);
    let _ = std::fs::remove_file(&sock);

    assert_eq!(
        adr033_used.len(),
        adr033.len(),
        "unused dsn_adr033_expected.jsonl entries"
    );
    // Every masked text holds no password of its input: the mask replaced it.
    for ((url, _), err) in &adr033 {
        assert!(err.contains("***"), "{url}: {err}");
    }

    let pinned_path = fixtures().join("dsn_unsupported.txt");
    let got_unsupported: Vec<String> = t.unsupported.iter().cloned().collect();
    let got_text = got_unsupported.join("\n") + "\n";
    if std::env::var_os("UPDATE_UNSUPPORTED").is_some() {
        std::fs::write(&pinned_path, &got_text).expect("write pinned list");
    }
    for m in t.mismatches.iter().take(40) {
        eprintln!("MISMATCH {m}");
    }
    eprintln!(
        "dsn corpus: {} records, {} checks, {} mismatches, {} unsupported",
        expected.len(),
        t.checks,
        t.mismatches.len(),
        t.unsupported.len()
    );
    assert!(t.mismatches.is_empty(), "{} mismatches", t.mismatches.len());
    let pinned = std::fs::read_to_string(&pinned_path).unwrap_or_default();
    assert_eq!(
        pinned, got_text,
        "the set of Unsupported inputs changed (dsn_unsupported.txt)"
    );
}

/// Two `canonicalizeSQLServerKeys` errors naming keys that differ only in case.
fn same_collision(want: &str, got: &str) -> bool {
    let key = |s: &str| {
        s.strip_prefix("connection string key \"")
            .and_then(|r| r.strip_suffix("\" provided more than once (keys are case-insensitive)"))
            .map(str::to_lowercase)
    };
    key(want).is_some() && key(want) == key(got)
}

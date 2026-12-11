//! `tbls lint` (config/lint.go + cmd/lint.go) against the Go original, without Go:
//!
//! - `fixtures/lint/app_cases.json`: the recorded CLI cases `rust/app-cases/lint-*`
//!   (stdout and exit status as recorded), rendered from the raw schema the probe dumped from
//!   the same database (`datasource.Analyze` + `json.Marshal`) and the case's config.
//! - `fixtures/lint/cases.json`: every testdata config and generated lint configs over every
//!   schema fixture, as the Go probe ran them (`config.New` + `Load` + `datasource.Analyze`
//!   of `json://` + `ModifySchema` + the rule loop of `cmd/lint.go`).
//! - `fixtures/lint/bq.json`: `checkLabelStyleBigQuery`.
//!
//! See `fixtures/lint/README.md` for how they were generated.

use config_rs::{Config, Error, LintReport, check_label_style_big_query, lint_report};
use schema_rs::Schema;
use serde_json::Value;
use std::path::{Path, PathBuf};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn read_json(name: &str) -> Value {
    let p = fixtures().join(name);
    let b = std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
    serde_json::from_slice(&b).unwrap_or_else(|e| panic!("parse {}: {e}", p.display()))
}

fn work_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("config-rs-lint-{}", std::process::id()));
    std::fs::create_dir_all(&d).expect("create work dir");
    d
}

fn no_env(_: &str) -> config_rs::Result<Option<String>> {
    Ok(None)
}

/// `cmd/lint.go` from `c.Load` on: load the config file, analyze `json://schema`, modify, lint.
fn run(schema: &Path, config: &Path, color: bool) -> config_rs::Result<LintReport> {
    let mut c = Config::new()?;
    let p = config.to_str().expect("utf-8 path");
    c.load_with_env(p, &[], &no_env)?;
    let b = std::fs::read(schema).expect("read schema");
    let mut s = Schema::load_json(&b)?;
    c.modify_schema(&mut s)?;
    lint_report(&c, &s, color)
}

#[test]
fn recorded_app_cases() {
    let cases = read_json("lint/app_cases.json");
    let mut n = 0;
    for c in cases.as_array().expect("cases") {
        let id = c["id"].as_str().expect("id");
        let schema = fixtures().join(c["schema_path"].as_str().expect("schema_path"));
        let config = fixtures()
            .join("lint/configs")
            .join(c["config"].as_str().expect("config"));
        let r = run(&schema, &config, false).unwrap_or_else(|e| panic!("{id}: {e:?}"));
        assert_eq!(
            r.stdout,
            c["stdout"].as_str().expect("stdout"),
            "{id}: stdout"
        );
        assert_eq!(
            i64::from(r.exit_code),
            c["code"].as_i64().expect("code"),
            "{id}: exit"
        );
        n += 1;
    }
    assert_eq!(n, 22);
}

#[test]
fn go_probe_cases() {
    let cases = read_json("lint/cases.json");
    let order = read_json("lint/unrelated_order.json");
    let dir = work_dir();
    let dir_prefix = format!("{}/", dir.display());
    let mut mismatches = Vec::new();
    let (mut ok, mut err, mut unsup, mut config_fallback) = (0, 0, 0, 0);
    for c in cases.as_array().expect("cases") {
        let id = c["id"].as_str().expect("id");
        let schema = fixtures().join(c["schema"].as_str().expect("schema"));
        let yaml = match (c["yaml"].as_str(), c["config"].as_str()) {
            (Some(y), _) => y.to_string(),
            (None, Some(f)) => std::fs::read_to_string(fixtures().join("lint/configs").join(f))
                .expect("read config"),
            _ => panic!("{id}: no config"),
        };
        let config = dir.join(format!("{id}.yml"));
        std::fs::write(&config, yaml).expect("write config");
        let plain = run(&schema, &config, false);
        if c["unsupported"].as_bool() == Some(true) {
            // D8 (ADR-026): Go lists two or more unrelated tables in random map order. The
            // port's fixed order must be one of the answers Go gave
            // (tests/probes/lint_unrelated_order.py, recorded in unrelated_order.json).
            unsup += 1;
            let seen = &order["cases"][id];
            match &plain {
                Ok(p)
                    if seen.as_array().is_some_and(|v| {
                        v.iter().any(|g| {
                            g["stdout"].as_str() == Some(p.stdout.as_str())
                                && g["code"].as_i64() == Some(i64::from(p.exit_code))
                        })
                    }) => {}
                _ => mismatches.push(format!("{id}: not among Go's answers: {plain:?}")),
            }
            continue;
        }
        if let Some(want) = c["err"].as_str() {
            err += 1;
            match plain {
                Err(Error::Go(m)) => {
                    let m = m.replace(&dir_prefix, "<DIR>/");
                    if m != want {
                        mismatches.push(format!("{id}: error\n got {m:?}\nwant {want:?}"));
                    }
                }
                // config-rs declines some YAML / ModifySchema error paths (its README).
                Err(Error::Unsupported(_)) => config_fallback += 1,
                Ok(r) => mismatches.push(format!("{id}: want error {want:?}, got {r:?}")),
            }
            continue;
        }
        ok += 1;
        // The tty rendering (gommon colors enabled) is recorded for every 8th case.
        let colored = match c["colored"].as_str() {
            Some(want) => match run(&schema, &config, true) {
                Ok(col) => col.stdout == want,
                Err(_) => false,
            },
            None => true,
        };
        match plain {
            Ok(p) => {
                if p.stdout != c["stdout"].as_str().unwrap_or_default()
                    || !colored
                    || i64::from(p.exit_code) != c["code"].as_i64().unwrap_or(-1)
                {
                    mismatches.push(format!(
                        "{id}:\n got {:?}\nwant {:?}",
                        p.stdout,
                        c["stdout"].as_str().unwrap_or_default()
                    ));
                }
            }
            p => mismatches.push(format!("{id}: want output, got {p:?}")),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!(
        "lint cases: {ok} outputs, {err} errors ({config_fallback} declined by config-rs), {unsup} in random map order in Go (port's answer among Go's)"
    );
    assert!(
        mismatches.is_empty(),
        "{} mismatches:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
    assert!(ok > 1500, "too few output cases: {ok}");
}

#[test]
fn big_query_label_style() {
    let cases = read_json("lint/bq.json");
    let mut n = 0;
    for c in cases.as_array().expect("cases") {
        let label = c[0].as_str().expect("label");
        let want = c[1].as_bool().expect("ok");
        assert_eq!(check_label_style_big_query(label), want, "{label:?}");
        n += 1;
    }
    assert!(n > 400);
}

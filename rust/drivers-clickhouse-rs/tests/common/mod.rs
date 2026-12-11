//! Helpers shared by the integration tests.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use drivers_clickhouse_rs::{ClickHouse, Error};
use schema_rs::Schema;

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// The `-- dsn:` URLs of a case script.
pub fn dsns(script: &str) -> Vec<String> {
    script
        .lines()
        .filter_map(|l| l.strip_prefix("-- dsn:").map(|d| d.trim().to_string()))
        .collect()
}

/// The statements of a case script: chunks of lines, each ended by a line whose last
/// non-space character is `;` (what the Go probe's `exec` mode runs).
pub fn statements(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    for line in script.split('\n') {
        cur.push(line);
        if line.trim_end_matches([' ', '\t', '\r']).ends_with(';') {
            let stmt = cur.join("\n");
            let stmt = stmt.trim();
            let stmt = stmt.strip_suffix(';').unwrap_or(stmt).trim();
            let only_comments = stmt
                .lines()
                .all(|l| l.trim().is_empty() || l.trim().starts_with("--"));
            if !only_comments {
                out.push(stmt.to_string());
            }
            cur.clear();
        }
    }
    out
}

pub fn unsupported_cases() -> Vec<String> {
    fs::read_to_string(fixtures().join("unsupported.txt"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split_whitespace().next().unwrap_or("").to_string())
        .collect()
}

/// What `datasource.Analyze` does for a clickhouse URL, through the port.
pub fn analyze(url: &str) -> Result<Schema, Error> {
    let target = match datasource_rs::analyze(&datasource_rs::Dsn::new(url)) {
        Ok(datasource_rs::Analysis::Sql(t)) => t,
        other => panic!("{url}: not a SQL target: {other:?}"),
    };
    let driver = ClickHouse::open_target(&target)?;
    let mut s = Schema::new();
    s.name = target.schema_name.clone();
    driver.analyze(&mut s)?;
    Ok(s)
}

/// Compare one result with `expected/<stem>.*`; returns (checks, mismatches).
pub fn compare(
    stem: &str,
    result: Result<Schema, Error>,
    unsupported: &[String],
) -> (usize, Vec<String>) {
    let exp = fixtures().join("expected");
    let mut bad = Vec::new();
    if unsupported.iter().any(|u| u == stem) {
        // Go's output is one of several here (unsupported.txt): the port must answer with
        // one of them, never hand the run back (no `Unsupported`).
        return match result {
            Ok(_) | Err(Error::Go(_)) => (1, bad),
            other => {
                bad.push(format!(
                    "{stem}: expected one of Go's outputs, got {other:?}"
                ));
                (1, bad)
            }
        };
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
        let Ok(want) = fs::read(exp.join(format!("{stem}.{suffix}"))) else {
            bad.push(format!("{stem}.{suffix}: missing"));
            continue;
        };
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

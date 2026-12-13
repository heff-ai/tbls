//! The recorded CLI cases `rust/app-cases/*coverage*.toml`, reproduced through the
//! `cmd/coverage.go` pipeline (see `tests/e2e.rs`). The database cases (`coverage-sqlite`,
//! `-postgres`, `-mysql`, default and json) read the same databases' recorded
//! `out -t json` schemas (`out-<db>-json.stdout`, recorded with the same config) as `json://`
//! sources instead of the live DSN; the error cases run as recorded. `--when` cases belong to
//! the glue (cmdutil) and are skipped. One test only: it changes the working directory to the
//! repo root, which mirrors the recording sandbox (`sample/`, `testdata/`).

use config_rs::Config;
use coverage_rs::{Output, Style, load_args, output};
use datasource_rs::Analysis;
use schema_rs::Schema;

fn go(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn schema_from_json_or_dsn(c: &mut Config) -> Result<Schema, String> {
    let path = c.schema_file_path();
    if !path.is_empty() && std::fs::metadata(&path).is_ok() {
        let mut s = datasource_rs::analyze_json_string_or_file(&path).map_err(go)?;
        c.filter_tables(&mut s).map_err(go)?;
        return Ok(s);
    }
    let mut s =
        match datasource_rs::analyze(&datasource_rs::Dsn::new(c.dsn.url.clone())).map_err(go)? {
            Analysis::Schema(s) => *s,
            _ => return Err("live database: not in this test".into()),
        };
    c.modify_schema(&mut s).map_err(go)?;
    Ok(s)
}

struct Args {
    pos: Vec<String>,
    dsn: String,
    config: String,
    format: String,
    when: bool,
}

fn parse(args: &[String]) -> Args {
    let mut a = Args {
        pos: Vec::new(),
        dsn: String::new(),
        config: String::new(),
        format: String::new(),
        when: false,
    };
    let mut it = args.iter().skip(1);
    while let Some(w) = it.next() {
        let mut value = || it.next().cloned().unwrap_or_default();
        match w.as_str() {
            "--dsn" => a.dsn = value(),
            "-c" | "--config" => a.config = value(),
            "-t" | "--format" => a.format = value(),
            "--when" => {
                a.when = true;
                value();
            }
            _ => a.pos.push(w.clone()),
        }
    }
    a
}

fn run(a: &Args) -> Result<Output, String> {
    let mut c = Config::new().map_err(go)?;
    let options = load_args(&a.pos, &a.dsn)?;
    c.load_with_env(&a.config, &options, &|_| Ok(None))
        .map_err(go)?;
    let mut s = schema_from_json_or_dsn(&mut c)?;
    c.modify_schema(&mut s).map_err(go)?;
    Ok(output(&s, &a.format, Style::default()))
}

#[test]
fn recorded_coverage_cases() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::env::set_current_dir(&root).expect("chdir to the repo root");
    let cwd = std::env::current_dir()
        .expect("cwd")
        .to_string_lossy()
        .into_owned();
    let mut names: Vec<String> = std::fs::read_dir("rust/app-cases")
        .expect("app-cases")
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        // `route-eq-*` spell flags as `--flag=value` (pflag), which this harness's small
        // parser does not take; the front door replays them (rust-anything app replay).
        .filter(|n| n.ends_with(".toml") && n.contains("coverage") && !n.starts_with("route-eq-"))
        .collect();
    names.sort();
    let (mut checked, mut skipped) = (0, Vec::new());
    for name in &names {
        let stem = name.trim_end_matches(".toml");
        let toml = std::fs::read_to_string(format!("rust/app-cases/{name}")).expect("case");
        let line = |key: &str| {
            toml.lines()
                .find_map(|l| l.strip_prefix(key))
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        let args: Vec<String> = serde_json::from_str(&line("args = ")).expect("args");
        let code: u8 = line("status.code = ").parse().expect("status");
        let want = std::fs::read_to_string(format!("rust/app-cases/{stem}.stdout")).expect("out");
        let stderr = std::fs::read_to_string(format!("rust/app-cases/{stem}.stderr"));
        assert_eq!(stderr.ok().as_deref(), Some(""), "{stem}");
        let mut a = parse(&args);
        if a.when {
            skipped.push(stem.to_string());
            continue;
        }
        if let Some(db) = stem.strip_prefix("coverage-") {
            let db = db.trim_end_matches("-json");
            a.pos.clear();
            a.dsn = format!("json://rust/app-cases/out-{db}-json.stdout");
        }
        let (got, got_code) = match run(&a) {
            Ok(o) => (String::from_utf8(o.stdout).expect("utf-8"), o.code),
            Err(m) => (format!("{m}\n"), 1),
        };
        assert_eq!(
            (got.replace(&cwd, "[CWD]").as_str(), got_code),
            (want.as_str(), code),
            "{stem}"
        );
        checked += 1;
    }
    assert_eq!(skipped, ["coverage-when-false", "trap-232-coverage"]);
    assert_eq!(checked, 13);
}

//! `tbls coverage` end to end against the reference Go binary (`./tbls` at the repo root, run
//! there with only `PATH` and `HOME` set; `RUNEWIDTH_EASTASIAN=1` where `ea`):
//! `tests/fixtures/e2e.json` holds every `out -t json` recording, `sample/*/schema.json` and
//! the crafted schemas as `json://` DSNs, times no config, `testdata/*.yml` and the crafted
//! configs, times the default and `-t json` formats, plus argument and format variants.
//! The pipeline below is the RunE of `cmd/coverage.go` the glue reproduces: `config.New`,
//! `loadCoverageArgs`, `Load`, `getSchemaFromJSONorDSN` (which runs `ModifySchema` on the DSN
//! path), `ModifySchema` once more, then [`coverage_rs::output`].
//! One test only: it changes the working directory to the repo root, as the recording did.

use config_rs::Config;
use coverage_rs::{Output, Style, load_args, output};
use datasource_rs::Analysis;
use schema_rs::Schema;
use serde_json::Value;

enum Fail {
    Go(String),
    Internal(String),
}

impl From<schema_rs::Error> for Fail {
    fn from(e: schema_rs::Error) -> Self {
        match e {
            schema_rs::Error::Go(m) => Fail::Go(m),
            schema_rs::Error::Unsupported(r) => Fail::Internal(r),
        }
    }
}

impl From<datasource_rs::Error> for Fail {
    fn from(e: datasource_rs::Error) -> Self {
        match e {
            datasource_rs::Error::Go(m) => Fail::Go(m),
            datasource_rs::Error::Unsupported(r) => Fail::Internal(r),
        }
    }
}

/// `getSchemaFromJSONorDSN`, for the `json://` sources the cases use.
fn schema_from_json_or_dsn(c: &mut Config) -> Result<Schema, Fail> {
    let path = c.schema_file_path();
    if !path.is_empty() && std::fs::metadata(&path).is_ok() {
        let mut s = datasource_rs::analyze_json_string_or_file(&path)?;
        c.filter_tables(&mut s)?;
        return Ok(s);
    }
    let mut s = match datasource_rs::analyze(&datasource_rs::Dsn::new(c.dsn.url.clone()))? {
        Analysis::Schema(s) => *s,
        _ => return Err(Fail::Internal("not a json:// source".into())),
    };
    c.modify_schema(&mut s)?;
    Ok(s)
}

fn coverage(case: &Value) -> Result<Output, Fail> {
    let strings = |k: &str| -> Vec<String> {
        case[k]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let string = |k: &str| case[k].as_str().unwrap_or_default().to_string();
    let mut c = Config::new()?;
    let options = load_args(&strings("pos"), &string("dsn")).map_err(Fail::Go)?;
    // The recording ran with an empty environment (only PATH and HOME).
    c.load_with_env(&string("config"), &options, &|_| Ok(None))?;
    let mut s = schema_from_json_or_dsn(&mut c)?;
    c.modify_schema(&mut s)?;
    let style = Style {
        color: false,
        east_asian: case["ea"].as_bool().unwrap_or(false),
    };
    Ok(output(&s, &string("format"), style))
}

#[test]
fn coverage_like_the_go_binary() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let text = std::fs::read_to_string(fixtures.join("e2e.json")).expect("e2e.json");
    let rec: Value = serde_json::from_str(&text).expect("e2e.json");
    let outputs = rec["outputs"].as_array().expect("outputs");
    let cases = rec["cases"].as_array().expect("cases");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::env::set_current_dir(&root).expect("chdir to the repo root");
    let cwd = std::env::current_dir().expect("cwd");
    let cwd = cwd.to_string_lossy();
    let (mut ok, mut failed, mut declined) = (0, 0, Vec::new());
    for case in cases {
        let idx = usize::try_from(case["out"].as_u64().expect("out")).expect("out");
        let want = outputs[idx].as_str().expect("output");
        let code = case["code"].as_u64().expect("code");
        let (got, got_code) = match coverage(case) {
            Ok(o) => (
                String::from_utf8(o.stdout).expect("utf-8"),
                u64::from(o.code),
            ),
            // printError: fmt.Println(err), exit 1.
            Err(Fail::Go(m)) => (format!("{m}\n"), 1),
            Err(Fail::Internal(r)) => {
                declined.push(format!("{case}: {r}"));
                continue;
            }
        };
        let got = got.replace(cwd.as_ref(), "[CWD]");
        assert_eq!((got.as_str(), got_code), (want, code), "{case}");
        if code == 0 {
            ok += 1;
        } else {
            failed += 1;
        }
    }
    // config-rs declines go-yaml's duplicate-key message (testdata/spanner_tbls.yml); the
    // front door sends those to the original.
    assert!(
        declined.iter().all(|d| d.contains("spanner_tbls.yml")
            && d.ends_with(
                "YAML decode error (go-yaml message not reproduced): duplicate map key"
            )),
        "declined: {declined:#?}"
    );
    assert_eq!((ok, failed, declined.len()), (1213, 1295, 88));
}

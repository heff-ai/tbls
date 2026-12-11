//! The recorded CLI cases of `rust/app-cases` and the committed `sample/*` documents,
//! rendered by this crate from the schema JSON written by the same run, compared byte for
//! byte (fixtures in `tests/fixtures/recorded`, built by
//! `tests/fixtures/generator/recorded_build.py.txt`):
//!
//! - `doc-*`: every `.md` file of the output directory, and the `.md` paths printed;
//! - `sample/*` (`make doc`, proven current by the empty recorded `diff-*` cases): every
//!   `.md` file;
//! - `out-<db>-md`, `out-postgres-md-table`, `out-viewpoints-md-0`: stdout;
//! - `diff-*`: stdout of `tbls diff` against the sample documents.
//!
//! The schema JSON does not carry everything `ModifySchema` derived on the live schema;
//! `replay` rebuilds it (see its comment). That is test scaffolding, not crate code.

mod common;

use common::*;
use config_rs::{Config, ConfigOption};
use output_md_rs::{ErImageWriter, Error, GoEnv, Md, diff_schema_and_docs, doc, output};
use schema_rs::{Schema, TableViewpoint};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

fn blob(h: &str) -> Vec<u8> {
    read(&format!("recorded/blobs/{h}"))
}

fn manifest() -> Vec<Value> {
    serde_json::from_slice(&read("recorded/manifest.json")).expect("manifest")
}

fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "recorded-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

/// Config `testdata/<cfg>` (or none) loaded with the CLI options.
fn config(cfg: &str, opts: Vec<ConfigOption>) -> Config {
    if cfg.is_empty() {
        let mut c = Config::new().expect("config");
        c.load_with_env("", &opts, &no_env).expect("load");
        c
    } else {
        load_config_with(&format!("configs/{cfg}"), &opts).expect("load")
    }
}

/// What `ModifySchema` gave the live schema that its JSON does not carry:
/// - the driver's dictionary merged into `MergedDict`;
/// - each table's `Viewpoints` (the viewpoints listing it);
/// - `Column.PK` / `FK` (`detectPKFK` ran before the config's relations were added, so only
///   non-virtual relations make a column FK) and `HideForER` (`detectShowColumnsForER`),
///   which only the Mermaid ER diagram reads.
fn replay(c: &mut Config, s: &mut Schema) {
    if let Some(d) = s
        .driver
        .as_ref()
        .and_then(|d| d.meta.as_ref())
        .and_then(|m| m.dict.as_ref())
    {
        let pairs: Vec<(String, String)> = d.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        c.merged_dict.merge(pairs);
    }
    for vi in 0..s.viewpoints.len() {
        let v = &s.viewpoints[vi];
        let tv = TableViewpoint {
            index: vi as i64,
            id: v.id.clone(),
            name: v.name.clone(),
            desc: v.desc.clone(),
        };
        for name in v.tables.clone() {
            for t in s.match_tables_by_name(&name).expect("viewpoint table") {
                s.table_mut(t).viewpoints.push(tv.clone());
            }
        }
    }
    for ti in 0..s.tables.len() {
        let t = s.tables[ti];
        let pk_cols: Vec<String> = s
            .table(t)
            .indexes
            .iter()
            .filter(|i| i.def.contains("PRIMARY"))
            .flat_map(|i| i.columns.clone().unwrap_or_default())
            .collect();
        for name in pk_cols {
            if let Ok(col) = s.find_column_by_name(t, &name) {
                s.column_mut(col).pk = true;
            }
        }
        for col in s.table(t).columns.clone() {
            let fk = !s.column(col).pk
                && s.column(col)
                    .parent_relations
                    .iter()
                    .any(|&r| !s.relation(r).is_virtual);
            if fk {
                s.column_mut(col).fk = true;
            }
        }
    }
    if let Some(sct) = c.er.show_column_types.clone() {
        for ti in 0..s.tables.len() {
            for col in s.table(s.tables[ti]).columns.clone() {
                let cc = s.column(col).clone();
                if sct.related
                    && (!cc.child_relations.is_empty() || !cc.parent_relations.is_empty())
                    || sct.primary && cc.pk
                {
                    s.column_mut(col).hide_for_er = false;
                } else {
                    s.column_mut(col).hide_for_er = true;
                    for r in cc.child_relations.iter().chain(&cc.parent_relations) {
                        s.relation_mut(*r).hide_for_er = true;
                    }
                }
            }
        }
    }
}

/// MongoDB: `Column.Occurrences` / `Percents` are not serialized in the schema JSON; they
/// are restored from the cells of the recorded pages (so these pages check which columns
/// are shown and the layout, not the number formatting: `tests/runewidth.rs` checks Go's
/// `%.1f` on its own).
fn restore_occurrences(s: &mut Schema, pages: &BTreeMap<String, String>) {
    if s.driver.as_ref().map(|d| d.name.as_str()) != Some("mongodb") {
        return;
    }
    for ti in 0..s.tables.len() {
        let t = s.tables[ti];
        let Some(h) = pages.get(&format!("{}.md", s.table(t).name)) else {
            continue;
        };
        let page = String::from_utf8(blob(h)).expect("utf-8");
        let rows: Vec<Vec<&str>> = page
            .lines()
            .filter(|l| l.starts_with("| "))
            .map(|l| l.trim_matches('|').split(" | ").map(str::trim).collect())
            .collect();
        let Some(header) = rows.iter().find(|r| r.contains(&"Occurrences")) else {
            continue;
        };
        let oi = header
            .iter()
            .position(|&x| x == "Occurrences")
            .expect("occ");
        let pi = header.iter().position(|&x| x == "Percents").expect("pct");
        for r in &rows {
            if let Ok(col) = s.find_column_by_name(t, r[0])
                && let (Ok(o), Ok(p)) = (r[oi].parse::<i32>(), r[pi].parse::<f64>())
            {
                let c = s.column_mut(col);
                c.occurrences = Some(o);
                c.percents = Some(p);
            }
        }
    }
}

fn pages_of(e: &Value) -> BTreeMap<String, String> {
    e["files"]
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_str().expect("blob").to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// The schema JSON of a live run, loaded as that run's schema.
fn live_schema(json: &[u8], c: &mut Config) -> Schema {
    let mut s = match Schema::load_json(json) {
        Ok(s) => s,
        Err(Error::Go(e)) if e.contains("not found table 'testdb.users'") => {
            // detect-relations: the live schema has a relation to `testdb.users`, a table of
            // another database the MySQL driver adds as External outside `tables` (Go's own
            // JSON of it does not load). Load it as a table, then take it out of the list.
            let json = String::from_utf8(json.to_vec()).expect("utf-8").replacen(
                "\"tables\": [",
                "\"tables\": [{\"name\": \"testdb.users\", \"type\": \"\", \"comment\": \"\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]},",
                1,
            );
            let mut s = Schema::load_json(json.as_bytes()).expect("load json");
            let ext = s.tables[0];
            s.table_mut(ext).external = true;
            s.tables.retain(|&t| t != ext);
            s
        }
        Err(e) => panic!("load json: {e}"),
    };
    replay(c, &mut s);
    s
}

fn doc_options(opts: &Value, doc_path: &str) -> Vec<ConfigOption> {
    let mut o = vec![
        ConfigOption::DocPath(doc_path.to_string()),
        ConfigOption::Adjust(opts["adjust"].as_bool() == Some(true)),
        ConfigOption::ErFormat(opts["erFormat"].as_str().unwrap_or_default().to_string()),
        ConfigOption::ErSkip(opts["skip"].as_bool() == Some(true)),
        ConfigOption::BaseUrl(opts["baseUrl"].as_str().unwrap_or_default().to_string()),
    ];
    if let Some(i) = opts["include"].as_array() {
        o.push(ConfigOption::Include(
            i.iter()
                .map(|x| x.as_str().expect("include").to_string())
                .collect(),
        ));
    }
    o
}

fn assert_same(what: &str, got: &[u8], want: &[u8]) {
    if got != want {
        panic!(
            "{what} differs\n--- got\n{}\n--- want\n{}",
            String::from_utf8_lossy(got),
            String::from_utf8_lossy(want)
        );
    }
}

/// `tbls doc`'s Markdown: `md.Output` into a scratch directory, every `.md` file and the
/// printed paths compared with the recording.
#[test]
fn doc_outputs_match_recorded() {
    let mut cases = 0;
    let mut files = 0;
    for e in manifest().iter().filter(|e| e["kind"] == "doc") {
        let name = e["name"].as_str().expect("name");
        let doc_path = e["doc_path"].as_str().expect("doc_path");
        let mut c = config(
            e["config"].as_str().unwrap_or_default(),
            doc_options(&e["opts"], doc_path),
        );
        let mut s = live_schema(&blob(e["schema"].as_str().expect("schema")), &mut c);
        restore_occurrences(&mut s, &pages_of(e));
        let cwd = temp_dir("doc");
        let env = GoEnv {
            cwd: Some(cwd.to_str().expect("path").to_string()),
            east_asian: false,
            escaped: false,
        };
        let mut stdout = Vec::new();
        output(&s, &c, true, &env, &mut stdout).unwrap_or_else(|e| panic!("{name}: {e}"));
        let want: BTreeMap<String, String> = e["files"]
            .as_object()
            .expect("files")
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().expect("blob").to_string()))
            .collect();
        let dir = cwd.join(doc_path);
        let mut got_names: Vec<String> = std::fs::read_dir(&dir)
            .expect("doc dir")
            .map(|d| d.expect("entry").file_name().into_string().expect("name"))
            .collect();
        got_names.sort();
        let want_names: Vec<String> = want.keys().cloned().collect();
        assert_eq!(got_names, want_names, "{name}: files");
        for (f, h) in &want {
            let got = std::fs::read(dir.join(f)).expect("file");
            assert_same(&format!("{name}/{f}"), &got, &blob(h));
            files += 1;
        }
        let want_stdout: Vec<&str> = e["stdout_md"]
            .as_array()
            .expect("stdout_md")
            .iter()
            .map(|l| l.as_str().expect("line"))
            .collect();
        if name.starts_with("doc-") {
            let got = String::from_utf8(stdout).expect("utf-8");
            let got: Vec<&str> = got.lines().collect();
            assert_eq!(got, want_stdout, "{name}: stdout");
        }
        cases += 1;
    }
    eprintln!("doc cases {cases}, md files {files}");
    assert_eq!(cases, 53);
    assert!(files > 600);
}

/// `tbls out -t md` (OutputSchema with `er.skip`), `--table`, and `--viewpoint` (the
/// viewpoint document with an inline Mermaid ER diagram).
#[test]
fn out_md_matches_recorded() {
    let mut n = 0;
    for e in manifest().iter().filter(|e| e["kind"] == "out") {
        let name = e["name"].as_str().expect("name");
        if e["status"].as_i64() != Some(0) {
            // out-postgres-md-table: Go fails in ModifySchema (not this package).
            eprintln!("skip {name}: the recorded run failed before the Markdown output");
            continue;
        }
        let opts = &e["opts"];
        let mut o = vec![ConfigOption::Distance(0)];
        if let Some(i) = opts["include"].as_array() {
            o.push(ConfigOption::Include(
                i.iter()
                    .map(|x| x.as_str().expect("include").to_string())
                    .collect(),
            ));
        }
        let mut c = config(e["config"].as_str().unwrap_or_default(), o);
        let mut s = live_schema(&blob(e["schema"].as_str().expect("schema")), &mut c);
        if opts.get("include").is_some() {
            c.filter_tables(&mut s).expect("filter");
        }
        let mut out = Vec::new();
        if let Some(vp) = opts["viewpoint"].as_str() {
            let (v, i) = s.find_viewpoint(vp).expect("viewpoint");
            c.er.skip = false;
            c.er.format = "mermaid".into();
            Md::with_east_asian(&c, false)
                .output_viewpoint(&mut out, i, v)
                .expect("viewpoint");
        } else {
            c.er.skip = true;
            Md::with_east_asian(&c, false)
                .output_schema(&mut out, &s)
                .expect("schema");
        }
        assert_same(name, &out, &blob(e["stdout"].as_str().expect("stdout")));
        n += 1;
    }
    assert_eq!(n, 15);
}

/// The sample documents of `sample/<dir>` written to `<cwd>/sample/<dir>`.
fn materialize_sample(cwd: &Path, dir: &str) {
    let m = manifest();
    let e = m
        .iter()
        .find(|e| e["name"] == format!("sample/{dir}"))
        .unwrap_or_else(|| panic!("no sample {dir}"));
    let d = cwd.join("sample").join(dir);
    std::fs::create_dir_all(&d).expect("mkdir");
    for (f, h) in e["files"].as_object().expect("files") {
        std::fs::write(d.join(f), blob(h.as_str().expect("blob"))).expect("write");
    }
}

/// `tbls diff DSN -c CONFIG [flags] DOC_PATH` against the sample documents, with the live
/// schema taken from the `doc-*` case that read the same database with the same config.
#[test]
fn diff_matches_recorded() {
    // diff case -> doc case whose schema.json is the live schema of that run
    let live: BTreeMap<&str, &str> = [
        ("diff-adjust", "doc-adjust"),
        ("diff-azuresql", "doc-azuresql"),
        ("diff-clickhouse", "doc-clickhouse"),
        ("diff-detect-relations", "doc-detect-relations"),
        (
            "diff-detect-relations-singular",
            "doc-detect-relations-singular",
        ),
        ("diff-dict", "doc-dict"),
        ("diff-dynamodb", "doc-dynamodb"),
        ("diff-env-mysql56", "doc-env-mysql56"),
        ("diff-exclude", "doc-exclude"),
        ("diff-hide", "doc-hide"),
        (
            "diff-hide-not-related-column",
            "doc-hide-not-related-column",
        ),
        ("diff-mariadb", "doc-mariadb"),
        ("diff-missing-docpath", "doc-sqlite"),
        ("diff-mongo", "doc-mongo"),
        ("diff-mssql", "doc-mssql"),
        ("diff-mysql", "doc-mysql"),
        ("diff-mysql-sort", "doc-mysql"),
        ("diff-mysql56", "doc-mysql56"),
        ("diff-number", "doc-number"),
        ("diff-postgres", "doc-postgres"),
        ("diff-postgres95", "doc-postgres95"),
        ("diff-sqlite", "doc-sqlite"),
        ("diff-sqlite-er-format", "doc-sqlite"),
        ("diff-viewpoints", "doc-viewpoints"),
    ]
    .into_iter()
    .collect();
    let m = manifest();
    let mut n = 0;
    for e in m.iter().filter(|e| e["kind"] == "diff") {
        let name = e["name"].as_str().expect("name");
        let args: Vec<&str> = e["args"]
            .as_array()
            .expect("args")
            .iter()
            .map(|a| a.as_str().expect("arg"))
            .collect();
        let mut cfg = "";
        let mut pos: Vec<&str> = Vec::new();
        let mut opts = Vec::new();
        let mut sort = false;
        let mut i = 1;
        while i < args.len() {
            match args[i] {
                "-c" => {
                    cfg = args[i + 1].trim_start_matches("testdata/");
                    i += 1;
                }
                "-j" => opts.push(ConfigOption::Adjust(true)),
                "--sort" => {
                    sort = true;
                    opts.push(ConfigOption::Sort(true));
                }
                "--er-format" | "-t" => {
                    opts.push(ConfigOption::ErFormat(args[i + 1].to_string()));
                    i += 1;
                }
                "--when" => {
                    i += 1;
                    pos.push("--when");
                }
                a => pos.push(a),
            }
            i += 1;
        }
        let env_dsn = e["env"]["TBLS_DSN"].as_str();
        let (dsn, doc_path) = match (pos.as_slice(), env_dsn) {
            ([dsn, doc], _) => (*dsn, *doc),
            ([doc], Some(dsn)) => (dsn, *doc),
            ([], Some(dsn)) => match e["env"]["TBLS_DOC_PATH"].as_str() {
                Some(doc) => (dsn, doc),
                None => continue,
            },
            _ => {
                eprintln!("skip {name} ({pos:?}): not a DSN-vs-docs diff with a recorded schema");
                continue;
            }
        };
        let cwd = temp_dir("diff");
        let cwd_s = cwd.to_str().expect("path").to_string();
        let mut opts2 = opts;
        opts2.push(ConfigOption::DsnUrl(dsn.to_string()));
        let mut c = config(cfg, opts2);
        let s = if dsn.starts_with("json://") {
            // datasource: Decode + Repair, then ModifySchema with the loaded config.
            let mut s = Schema::load_json(&read("recorded/testdb.json")).expect("json");
            c.modify_schema(&mut s).expect("modify");
            s
        } else {
            let Some(doc) = live.get(name) else {
                eprintln!("skip {name}: no recorded live schema");
                continue;
            };
            let d = m.iter().find(|x| x["name"] == *doc).expect("doc case");
            let mut s = live_schema(&blob(d["schema"].as_str().expect("schema")), &mut c);
            restore_occurrences(&mut s, &pages_of(d));
            if sort {
                s.sort().expect("sort");
            }
            s
        };
        if let Some(dir) = doc_path.strip_prefix("sample/")
            && dir != "no_such_dir"
        {
            materialize_sample(&cwd, dir);
        }
        let env = GoEnv {
            cwd: Some(cwd_s.clone()),
            east_asian: false,
            escaped: false,
        };
        let (stdout, status) = match diff_schema_and_docs(doc_path, &s, &c, &env) {
            Ok(d) => {
                let st = if d.is_empty() { 0 } else { 1 };
                (d, st)
            }
            Err(Error::Go(msg)) => (
                format!("{}\n", msg.replace(&cwd_s, "[CWD]")).into_bytes(),
                1,
            ),
            Err(e) => panic!("{name}: {e}"),
        };
        assert_same(name, &stdout, &blob(e["stdout"].as_str().expect("stdout")));
        assert_eq!(Some(status), e["status"].as_i64(), "{name}: status");
        n += 1;
    }
    eprintln!("diff cases compared {n}");
    assert_eq!(n, 25);
}

/// Stands in for gviz: prints the image paths the recorded run printed.
struct RecordedImages(Vec<String>);

impl ErImageWriter for RecordedImages {
    fn output(
        &mut self,
        _s: &Schema,
        _c: &Config,
        _force: bool,
        stdout: &mut dyn std::io::Write,
    ) -> output_md_rs::Result<()> {
        for l in &self.0 {
            writeln!(stdout, "{l}").expect("write");
        }
        Ok(())
    }
}

/// The whole of `tbls doc` after `ModifySchema` (`doc`): `--rm-dist` (the directory is
/// filled with stale files first), the ER image step (a stand-in printing the recorded
/// image paths), the Markdown, then `schema.json`; the full stdout and every `.md` file and
/// `schema.json` compared with the recording.
#[test]
fn doc_command_matches_recorded() {
    let mut n = 0;
    for e in manifest().iter().filter(|e| e["kind"] == "doc") {
        let name = e["name"].as_str().expect("name");
        if !name.starts_with("doc-") {
            continue;
        }
        let doc_path = e["doc_path"].as_str().expect("doc_path");
        let mut c = config(
            e["config"].as_str().unwrap_or_default(),
            doc_options(&e["opts"], doc_path),
        );
        let mut s = live_schema(&blob(e["schema"].as_str().expect("schema")), &mut c);
        restore_occurrences(&mut s, &pages_of(e));
        let want_stdout =
            String::from_utf8(read(&format!("recorded/stdout/{name}"))).expect("utf-8");
        let images: Vec<String> = want_stdout
            .lines()
            .filter(|l| !l.ends_with(".md") && !l.ends_with("schema.json"))
            .map(str::to_string)
            .collect();
        let cwd = temp_dir("cmd");
        let dir = cwd.join(doc_path);
        std::fs::create_dir_all(dir.join("stale")).expect("mkdir");
        std::fs::write(dir.join("stale.md"), "x").expect("write");
        let env = GoEnv {
            cwd: Some(cwd.to_str().expect("path").to_string()),
            east_asian: false,
            escaped: false,
        };
        let mut writer = RecordedImages(images);
        let er: Option<&mut dyn ErImageWriter> = if c.need_to_generate_er_images() {
            Some(&mut writer)
        } else {
            assert!(writer.0.is_empty(), "{name}");
            None
        };
        let mut stdout = Vec::new();
        doc(&s, &c, true, true, er, &env, &mut stdout).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_same(&format!("{name} stdout"), &stdout, want_stdout.as_bytes());
        assert!(!dir.join("stale.md").exists() && !dir.join("stale").exists());
        for (f, h) in pages_of(e) {
            assert_same(
                &format!("{name}/{f}"),
                &std::fs::read(dir.join(&f)).expect("md"),
                &blob(&h),
            );
        }
        assert_same(
            &format!("{name}/schema.json"),
            &std::fs::read(dir.join("schema.json")).expect("schema.json"),
            &blob(e["schema"].as_str().expect("schema")),
        );
        n += 1;
    }
    assert_eq!(n, 30);
}

/// Without an ER image writer (a caller error: `tbls doc` always passes one), `doc` fails
/// before any side effect whenever Go would render images.
#[test]
fn doc_without_image_writer_is_an_error() {
    let mut c = config("test_tbls.yml", vec![ConfigOption::DocPath("out/x".into())]);
    let m = manifest();
    let e = m
        .iter()
        .find(|e| e["name"] == "doc-sqlite")
        .expect("doc-sqlite");
    let s = live_schema(&blob(e["schema"].as_str().expect("schema")), &mut c);
    let cwd = temp_dir("noimg");
    let env = GoEnv {
        cwd: Some(cwd.to_str().expect("path").to_string()),
        east_asian: false,
        escaped: false,
    };
    let mut stdout = Vec::new();
    let r = doc(&s, &c, true, true, None, &env, &mut stdout);
    assert!(matches!(r, Err(Error::Go(_))), "{r:?}");
    assert!(stdout.is_empty());
    assert!(!cwd.join("out").exists());
}

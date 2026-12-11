//! `md.DiffSchemas`, `md.DiffSchemaAndDocs` and `md.Output` against the Go probe
//! (`tests/fixtures/generator/diffgen_main.go.txt`, records in `tests/fixtures/files.jsonl`):
//!
//! - `diffschemas`: every fixture schema against the next one and against itself
//!   modified (renamed, first/last table dropped, comments changed), under four option
//!   variants (also mixed between the two sides); the diff text's SHA-256 and length.
//! - `diffdocs`: every schema against the documents `Output` wrote for the next schema or
//!   for itself (or no documents at all), with and without extra files in the directory
//!   (`extra.md`, `.md`, `notes.txt`, `README.md.bak`).
//! - `output`: the files `Output` writes and the paths it prints, with and without
//!   `force` on an existing directory.
//! - `outputerr`: the doc path is a file, a nested unclean doc path, `README.md` or a
//!   table page is a directory.
//!
//! Absolute paths in Go's error messages are recorded with the working directory as
//! `[CWD]`.

mod common;

use common::*;
use config_rs::{Config, ConfigOption};
use output_md_rs::{Error, GoEnv, diff_schema_and_docs, diff_schemas, output};
use schema_rs::Schema;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const DSN_A: &str = "pg://postgres:pgpass@localhost:55413/testdb?sslmode=disable";
const DSN_B: &str = "my://root:mypass@localhost:33308/testdb";

/// The probe's variants: (adjust, number, er.format, er.skip).
const VARIANTS: [(bool, bool, &str, bool); 4] = [
    (false, false, "", false),
    (true, true, "", false),
    (false, false, "mermaid", false),
    (false, false, "png", true),
];

fn temp_dir() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "files-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

/// The probe's `load`: empty.yml + DSN, variant, JSON schema, ModifySchema.
fn load(sp: &str, v: usize, dsn: &str) -> Result<(Schema, Config), Error> {
    let mut c = load_config_with("configs/empty.yml", &[ConfigOption::DsnUrl(dsn.into())])?;
    let (adjust, number, format, skip) = VARIANTS[v];
    c.format.adjust = adjust;
    c.format.number = number;
    if !format.is_empty() {
        c.er.format = format.into();
    }
    c.er.skip = skip;
    let mut s = Schema::load_json(&read(sp))?;
    c.modify_schema(&mut s)?;
    Ok((s, c))
}

/// The probe's `modify`.
fn modify(s: &mut Schema, m: &str) {
    match m {
        "rename" => s.name.push_str(" (modified)"),
        "droplast" => {
            s.tables.pop();
        }
        "dropfirst" => {
            if !s.tables.is_empty() {
                s.tables.remove(0);
            }
        }
        "comment" => {
            for (i, t) in s.tables.clone().into_iter().enumerate() {
                if i % 2 == 0 {
                    s.table_mut(t).comment.push_str("\nchanged");
                }
                for (j, c) in s.table(t).columns.clone().into_iter().enumerate() {
                    if j % 3 == 1 {
                        s.column_mut(c).comment = "new comment".into();
                    }
                }
            }
        }
        _ => {}
    }
}

/// The probe's `extras`.
fn extras(dir: &Path) {
    std::fs::create_dir_all(dir).expect("mkdir");
    for (n, c) in [
        ("extra.md", "# extra\n\nnot generated\n"),
        ("notes.txt", "ignored\n"),
        (".md", "dot md"),
        ("README.md.bak", "bak"),
    ] {
        std::fs::write(dir.join(n), c).expect("write");
    }
}

/// Every file under `dir` (relative path -> SHA-256 prefix), like the probe's `listFiles`.
fn list_files(dir: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, d: &Path, out: &mut BTreeMap<String, String>) {
        let Ok(rd) = std::fs::read_dir(d) else {
            return;
        };
        for e in rd {
            let p = e.expect("entry").path();
            if p.is_dir() {
                walk(root, &p, out);
            } else {
                let rel = p
                    .strip_prefix(root)
                    .expect("rel")
                    .to_str()
                    .expect("utf-8")
                    .to_string();
                let b = std::fs::read(&p).expect("read");
                out.insert(rel, sha256_hex(&b)[..16].to_string());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// `load`, `None` when an upstream crate declines the input (schema-rs / config-rs
/// `Unsupported`); a Go error is a test failure (Go loaded it).
fn try_load(id: &str, sp: &str, v: usize, dsn: &str) -> Option<(Schema, Config)> {
    match load(sp, v, dsn) {
        Ok(x) => Some(x),
        Err(Error::Unsupported(_)) => None,
        Err(e) => panic!("{id}: load {sp}: {e}"),
    }
}

/// What one probe record observes: diff text, error, stdout, files written.
type Observed = (
    Vec<u8>,
    Option<String>,
    String,
    Option<BTreeMap<String, String>>,
);

fn env_at(cwd: &Path) -> GoEnv {
    GoEnv {
        cwd: Some(cwd.to_str().expect("utf-8").to_string()),
        east_asian: false,
        escaped: false,
    }
}

fn err_text(e: Error, cwd: &Path) -> String {
    match e {
        Error::Go(m) => m.replace(cwd.to_str().expect("utf-8"), "[CWD]"),
        Error::Unsupported(r) => panic!("unsupported: {r}"),
    }
}

#[test]
fn files_and_diffs_match_go() {
    let f = std::fs::File::open(fixture("files.jsonl")).expect("files.jsonl");
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut bad = Vec::new();
    let mut output_cwd: Option<PathBuf> = None;
    let mut skipped = 0usize;
    for line in std::io::BufReader::new(f).lines() {
        let r: Value = serde_json::from_str(&line.expect("line")).expect("json");
        let id = r["id"].as_str().expect("id").to_string();
        let kind = r["kind"].as_str().expect("kind");
        let a = r["a"].as_str().expect("a");
        let v = r["v"].as_u64().expect("v") as usize;
        let want_err = r["err"].as_str().map(str::to_string);
        let (text, err, stdout, files): Observed = match kind {
            "diffschemas" => {
                let (Some((s, c)), Some((mut s2, c2))) = (
                    try_load(&id, a, v, DSN_A),
                    try_load(
                        &id,
                        r["b"].as_str().expect("b"),
                        r["v2"].as_u64().expect("v2") as usize,
                        DSN_B,
                    ),
                ) else {
                    skipped += 1;
                    continue;
                };
                modify(&mut s2, r["mod"].as_str().expect("mod"));
                let env = GoEnv {
                    cwd: None,
                    east_asian: false,
                    escaped: false,
                };
                match diff_schemas(&s, &s2, &c, &c2, &env) {
                    Ok(d) => (d, None, String::new(), None),
                    Err(e) => (
                        Vec::new(),
                        Some(err_text(e, Path::new("/"))),
                        String::new(),
                        None,
                    ),
                }
            }
            "diffdocs" => {
                let cwd = temp_dir();
                let env = env_at(&cwd);
                let m = r["mod"].as_str().expect("mod");
                if !m.starts_with("none") {
                    let Some((ds, mut dc)) = try_load(&id, r["b"].as_str().expect("b"), v, DSN_A)
                    else {
                        skipped += 1;
                        continue;
                    };
                    dc.doc_path = "doc".into();
                    let res = output(&ds, &dc, true, &env, &mut Vec::new());
                    assert_eq!(res.is_err(), m.ends_with("-partial"), "{id}: docs output");
                    if r["extras"].as_bool() == Some(true) {
                        extras(&cwd.join("doc"));
                    }
                }
                let Some((s, c)) = try_load(&id, a, v, DSN_A) else {
                    skipped += 1;
                    continue;
                };
                match diff_schema_and_docs("doc", &s, &c, &env) {
                    Ok(d) => (d, None, String::new(), None),
                    Err(e) => (Vec::new(), Some(err_text(e, &cwd)), String::new(), None),
                }
            }
            "output" => {
                let force = r["force"].as_bool() == Some(true);
                if force {
                    output_cwd = Some(temp_dir());
                }
                let cwd = output_cwd.clone().expect("output cwd");
                let Some((s, mut c)) = try_load(&id, a, v, DSN_A) else {
                    skipped += 1;
                    continue;
                };
                c.doc_path = "out/doc".into();
                let mut stdout = Vec::new();
                let err = output(&s, &c, force, &env_at(&cwd), &mut stdout)
                    .err()
                    .map(|e| err_text(e, &cwd));
                let files = list_files(&cwd.join("out/doc"));
                (
                    Vec::new(),
                    err,
                    String::from_utf8(stdout).expect("utf-8"),
                    Some(files),
                )
            }
            "outputerr" => {
                let cwd = temp_dir();
                let (s, mut c) = load(a, 0, DSN_A).expect("load testutil");
                c.doc_path = "out/doc".into();
                match r["mod"].as_str().expect("mod") {
                    "docpath-file" => {
                        std::fs::create_dir_all(cwd.join("out")).expect("mkdir");
                        std::fs::write(cwd.join("out/doc"), "x").expect("write");
                    }
                    "nested" => c.doc_path = "a/b/c/../d//e/".into(),
                    "readme-dir" => {
                        std::fs::create_dir_all(cwd.join("out/doc/README.md")).expect("mkdir")
                    }
                    "table-dir" => {
                        std::fs::create_dir_all(cwd.join("out/doc/b.md")).expect("mkdir")
                    }
                    k => panic!("{k}"),
                }
                let mut stdout = Vec::new();
                let err = output(&s, &c, true, &env_at(&cwd), &mut stdout)
                    .err()
                    .map(|e| err_text(e, &cwd));
                (
                    Vec::new(),
                    err,
                    String::from_utf8(stdout).expect("utf-8"),
                    Some(list_files(&cwd)),
                )
            }
            k => panic!("kind {k}"),
        };
        *counts.entry(kind.to_string()).or_default() += 1;
        let sha = sha256_hex(&text)[..16].to_string();
        let want_files: Option<BTreeMap<String, String>> = r["files"].as_object().map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_str().expect("sha").to_string()))
                .collect()
        });
        let want_files = match (&files, want_files) {
            (Some(_), None) => Some(BTreeMap::new()),
            (_, w) => w,
        };
        if Some(sha.as_str()) != r["sha"].as_str()
            || Some(text.len() as u64) != r["len"].as_u64()
            || err != want_err
            || stdout != r["stdout"].as_str().unwrap_or_default()
            || files != want_files
        {
            bad.push(format!(
                "{id}: len {} vs {}, err {err:?} vs {want_err:?}, stdout {:?}..., files {:?} vs {:?}",
                text.len(),
                r["len"],
                stdout.lines().next(),
                files.as_ref().map(BTreeMap::len),
                want_files.as_ref().map(BTreeMap::len)
            ));
        }
    }
    eprintln!(
        "records {counts:?}, skipped (upstream Unsupported) {skipped}, mismatches {}",
        bad.len()
    );
    for b in bad.iter().take(30) {
        eprintln!("MISMATCH {b}");
    }
    assert!(bad.is_empty(), "{} mismatches", bad.len());
    assert!(counts.values().sum::<usize>() > 4_000);
}

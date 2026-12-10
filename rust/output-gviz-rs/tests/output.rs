//! `output` (Go `gviz.Output`) end to end, against what Go's real `gviz.Output` did in the
//! same scenarios (`tests/fixtures/errors.jsonl`, recorded by the error probe from a copy of
//! `rust/app-cases/files`): the lines printed, the error returned, the files left behind.
//!
//! The scenarios depend on the working directory (relative doc paths, `er.font` relative to
//! it), so this file holds one test, which changes the process's working directory (each
//! integration test file is its own process).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use config_rs::{Config, ConfigOption};
use output_gviz_rs::output;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

fn listing(dir: &Path) -> BTreeMap<String, u64> {
    let mut m = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let md = std::fs::metadata(e.path()).expect("stat");
            if md.is_dir() {
                m.insert(format!("{name}/"), 0);
            } else {
                m.insert(name, md.len());
            }
        }
    }
    m
}

fn prepare(scenario: &str) {
    let w = |p: &str, b: &[u8]| std::fs::write(p, b).expect("write");
    let d = |p: &str| std::fs::create_dir_all(p).expect("mkdir");
    match scenario {
        "one_exists" => {
            d("e/one");
            w("e/one/posts.svg", b"x");
        }
        "docpath_is_file" => {
            d("e");
            w("e/file", b"x");
        }
        "parent_is_file" => w("e/file2", b"x"),
        "image_is_dir" => d("e/dir/users.svg"),
        "font_bad_ttf" => {
            d("e");
            w("e/bad.ttf", b"not a font");
        }
        "font_otto_ttf" => w(
            "e/otto.ttf",
            b"OTTO\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        ),
        _ => {}
    }
}

#[test]
fn output_matches_go_gviz_output() {
    let scenarios: Vec<Value> = read_str("errors.jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect();
    let root = std::env::temp_dir().join(format!("output-gviz-rs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("testdata")).expect("mkdir");
    std::fs::copy(
        fixture("testdata/test_tbls.yml"),
        root.join("testdata/test_tbls.yml"),
    )
    .expect("config");
    std::fs::copy(
        repo_testdata("mplus-1p-light.ttf"),
        root.join("testdata/mplus-1p-light.ttf"),
    )
    .expect("font");
    std::env::set_current_dir(&root).expect("chdir");
    let root_s = std::env::current_dir()
        .expect("cwd")
        .to_string_lossy()
        .to_string();

    for sc in &scenarios {
        let name = sc["scenario"].as_str().expect("scenario");
        prepare(name);
        let doc_path = sc["doc_path"].as_str().expect("doc_path");
        let format = sc["format"].as_str().expect("format");
        let mut cfg = Config::new().expect("config.New");
        cfg.load_with_env(
            "testdata/test_tbls.yml",
            &[
                ConfigOption::DsnUrl("sq://testdata/testdb.sqlite3".into()),
                ConfigOption::DocPath(doc_path.into()),
                ConfigOption::ErFormat(format.into()),
            ],
            &|_| Ok(None),
        )
        .expect("load");
        cfg.er.font = sc["font"].as_str().expect("font").to_string();
        let mut s = load_analyzed("doc-sqlite");
        cfg.modify_schema(&mut s).expect("modify");

        let mut stdout = Vec::new();
        let r = output(&s, &cfg, sc["force"].as_bool().expect("force"), &mut stdout);
        let got_err = r.err().map(|e| e.to_string()).unwrap_or_default();
        let want_err = sc["error"]
            .as_str()
            .expect("error")
            .replace("{ROOT}", &root_s);
        assert_eq!(got_err, want_err, "{name}: error");
        assert_eq!(
            String::from_utf8(stdout).expect("utf-8"),
            sc["stdout"].as_str().expect("stdout"),
            "{name}: stdout"
        );
        // The same files; the ones Go left empty (created, then failed) or that the
        // scenario wrote are the same size.
        let got = listing(&root.join(doc_path));
        let want: BTreeMap<String, u64> = sc["files"]
            .as_object()
            .expect("files")
            .iter()
            .map(|(k, v)| (k.clone(), v.as_u64().expect("size")))
            .collect();
        assert_eq!(
            got.keys().collect::<Vec<_>>(),
            want.keys().collect::<Vec<_>>(),
            "{name}: files"
        );
        for (k, &size) in &want {
            if size <= 1 {
                assert_eq!(got[k], size, "{name}: {k}");
            } else {
                assert!(got[k] > 1, "{name}: {k} is empty");
            }
        }
        // The SVGs written are the renders of the DOT Go made for the same images.
        if name == "ok_svg" {
            for (k, _) in want {
                let dot = read_str(&format!("dots/doc-sqlite/{k}.dot"));
                let svg = std::fs::read(root.join(doc_path).join(&k)).expect("svg");
                assert_eq!(
                    svg,
                    output_gviz_rs::render::render_svg(&dot)
                        .expect("render")
                        .into_bytes(),
                    "{k}"
                );
            }
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

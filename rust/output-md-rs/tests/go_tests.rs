//! Ports of the Go tests of `output/md` (`md_test.go`, `md_pipe_escape_test.go`,
//! `md_table_comment_escape_test.go`) against copies of their golden files
//! (`tests/fixtures/go-tests`). The Go tests build their schema with
//! `testutil.NewSchema`; `tests/fixtures/schemas/testutil.json` is that schema marshaled
//! by Go (`json.Marshal`), loaded here with Decode + Repair.

mod common;

use common::*;
use config_rs::{Config, ConfigOption};
use output_md_rs::{GoEnv, Md, diff_schema_and_docs, diff_schemas, output};
use schema_rs::{Column, Schema, Table};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

fn testutil_schema() -> Schema {
    Schema::load_json(&read("schemas/testutil.json")).expect("testutil schema")
}

fn env() -> GoEnv {
    GoEnv {
        cwd: None,
        east_asian: false,
        escaped: false,
    }
}

/// A fresh empty directory (Go `t.TempDir()`).
fn temp_dir() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "go_tests-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

struct Case {
    name: &'static str,
    format: &'static str,
    adjust: bool,
    number: bool,
    skip_er: bool,
    sofp: bool,
    table_b_name: &'static str,
    got_file: &'static str,
    want_file: &'static str,
}

const fn case(
    name: &'static str,
    format: &'static str,
    flags: [bool; 4],
    table_b_name: &'static str,
    got_file: &'static str,
    want_file: &'static str,
) -> Case {
    Case {
        name,
        format,
        adjust: flags[0],
        number: flags[1],
        skip_er: flags[2],
        sofp: flags[3],
        table_b_name,
        got_file,
        want_file,
    }
}

const F: bool = false;
const T: bool = true;

const TESTS: [Case; 13] = [
    case(
        "README.md",
        "png",
        [F, F, F, F],
        "b",
        "README.md",
        "md_test_README.md",
    ),
    case("a.md", "png", [F, F, T, F], "b", "a.md", "md_test_a.md"),
    case(
        "--adjust option",
        "png",
        [T, F, T, F],
        "b",
        "README.md",
        "md_test_README.md.adjust",
    ),
    case(
        "number",
        "png",
        [F, T, T, F],
        "b",
        "README.md",
        "md_test_README.md.number",
    ),
    case(
        "spaceInTableName",
        "png",
        [F, F, T, F],
        "a b",
        "README.md",
        "md_test_README.md.space_in_table_name",
    ),
    case(
        "mermaid README.md",
        "mermaid",
        [F, F, F, F],
        "b",
        "README.md",
        "md_test_README.md.mermaid",
    ),
    case(
        "mermaid a.md",
        "mermaid",
        [F, F, F, F],
        "b",
        "a.md",
        "md_test_a.md.mermaid",
    ),
    case(
        "showOnlyFirstParagraph README.md",
        "png",
        [F, F, F, T],
        "b",
        "README.md",
        "md_test_README.md.first_para",
    ),
    case(
        "showOnlyFirstParagraph a.md",
        "png",
        [F, F, F, T],
        "b",
        "a.md",
        "md_test_a.md.first_para",
    ),
    case(
        "view.md",
        "png",
        [F, F, T, F],
        "b",
        "view.md",
        "md_test_view.md",
    ),
    case(
        "viewpoint-1.md",
        "png",
        [F, F, F, F],
        "b",
        "viewpoint-1.md",
        "md_test_viewpoint-1.md",
    ),
    case(
        "viewpoint-2.md",
        "png",
        [F, F, F, F],
        "b",
        "viewpoint-2.md",
        "md_test_viewpoint-2.md",
    ),
    case(
        "viewpoint-1.md",
        "mermaid",
        [F, F, F, F],
        "b",
        "viewpoint-1.md",
        "md_test_viewpoint-1.md.mermaid",
    ),
];

/// The setup of `TestOutput` / `TestDiffSchemaAndDocs`.
fn setup(tt: &Case, rename: bool, config: &str, doc_path: &str) -> (Schema, Config) {
    let mut s = testutil_schema();
    if rename {
        let b = s.find_table_by_name("b").expect("table b");
        s.table_mut(b).name = tt.table_b_name.to_string();
        for v in s.viewpoints.iter_mut() {
            for t in v.tables.iter_mut() {
                if t == "b" {
                    *t = tt.table_b_name.to_string();
                    break;
                }
            }
        }
    }
    let mut c = load_config_with(
        &format!("configs/{config}"),
        &[
            ConfigOption::DocPath(doc_path.to_string()),
            ConfigOption::Adjust(tt.adjust),
            ConfigOption::ErFormat(tt.format.to_string()),
            ConfigOption::ErSkip(tt.skip_er),
        ],
    )
    .expect("load");
    c.format.number = tt.number;
    c.modify_schema(&mut s).expect("modify");
    (s, c)
}

#[test]
fn test_output() {
    for tt in &TESTS {
        let dir = temp_dir();
        let doc_path = dir.to_str().expect("path").to_string();
        let (s, mut c) = setup(tt, true, "out_test_tbls.yml", &doc_path);
        c.format.show_only_first_paragraph = tt.sofp;
        let mut stdout = Vec::new();
        output(&s, &c, true, &env(), &mut stdout).expect("output");
        let got = std::fs::read_to_string(dir.join(tt.got_file)).expect("got file");
        let want = read_str(&format!("go-tests/{}.golden", tt.want_file));
        assert_eq!(got, want, "{}", tt.name);
    }
}

// Port of md_test.go TestOutputTemplate: the user templates of testdata/templates
// (index.md.tmpl, table.md.tmpl) through crates/gotemplate, against Go's goldens.
#[test]
fn test_output_template() {
    let testdata = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    for (name, adjust, number, sofp, got_file, want_file) in [
        (
            "README.md",
            false,
            false,
            false,
            "README.md",
            "md_template_test_README.md",
        ),
        ("a.md", false, false, false, "a.md", "md_template_test_a.md"),
        (
            "view.md",
            false,
            false,
            false,
            "view.md",
            "md_template_test_view.md",
        ),
        (
            "--adjust option",
            true,
            false,
            false,
            "README.md",
            "md_template_test_README.md.adjust",
        ),
        (
            "number",
            false,
            true,
            false,
            "README.md",
            "md_template_test_README.md.number",
        ),
        (
            "showOnlyFirstParagraph",
            false,
            true,
            true,
            "README.md",
            "md_template_test_README.md.first_para",
        ),
    ] {
        let mut s = testutil_schema();
        let dir = temp_dir();
        let mut c = load_config_with(
            "configs/out_templates_test_tbls.yml",
            &[
                ConfigOption::DocPath(dir.to_str().expect("path").to_string()),
                ConfigOption::Adjust(adjust),
                ConfigOption::ErFormat("png".into()),
                ConfigOption::ErSkip(true),
            ],
        )
        .expect("load");
        c.format.number = number;
        let join = |p: &str| testdata.join(p).to_str().expect("path").to_string();
        c.templates.md.table = join(&c.templates.md.table);
        c.templates.md.index = join(&c.templates.md.index);
        c.modify_schema(&mut s).expect("modify");
        c.format.show_only_first_paragraph = sofp;
        let mut stdout = Vec::new();
        output(&s, &c, true, &env(), &mut stdout).expect("output");
        let got = std::fs::read_to_string(dir.join(got_file)).expect("got file");
        let want = read_str(&format!("go-tests/{want_file}.golden"));
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn test_diff_schema_and_docs() {
    for tt in &TESTS {
        let dir = temp_dir();
        let doc_path = dir.to_str().expect("path").to_string();
        // Go's TestDiffSchemaAndDocs does not rename table b.
        let (s, c) = setup(tt, false, "out_test_tbls.yml", &doc_path);
        let mut stdout = Vec::new();
        output(&s, &c, true, &env(), &mut stdout).expect("output");
        let got = diff_schema_and_docs(&doc_path, &s, &c, &env()).expect("diff");
        assert_eq!(String::from_utf8_lossy(&got), "", "{}", tt.name);
    }
}

#[test]
fn test_diff_schemas() {
    let c = Config::new().expect("config");
    let e = env();
    {
        let (s, s2) = (testutil_schema(), testutil_schema());
        assert!(diff_schemas(&s, &s2, &c, &c, &e).expect("diff").is_empty());
    }
    {
        let (s, mut s2) = (testutil_schema(), testutil_schema());
        s2.name = "modified".into();
        assert!(!diff_schemas(&s, &s2, &c, &c, &e).expect("diff").is_empty());
    }
    {
        let (mut s, s2) = (testutil_schema(), testutil_schema());
        s.tables.pop();
        assert!(!diff_schemas(&s, &s2, &c, &c, &e).expect("diff").is_empty());
    }
    {
        let (s, mut s2) = (testutil_schema(), testutil_schema());
        s2.tables.pop();
        assert!(!diff_schemas(&s, &s2, &c, &c, &e).expect("diff").is_empty());
    }
}

/// `countGFMCells` of md_pipe_escape_test.go.
fn count_gfm_cells(row: &str) -> usize {
    let row = row.trim();
    let row = row.strip_prefix('|').unwrap_or(row);
    let row = row.strip_suffix('|').unwrap_or(row);
    let b = row.as_bytes();
    let mut n = 1;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == b'|' {
            n += 1;
        }
        i += 1;
    }
    n
}

#[test]
fn test_output_table_pipe_in_column_cells() {
    let mut s = Schema::new();
    s.name = "s".into();
    let t = s.push_table(Table {
        name: "events".into(),
        ..Table::default()
    });
    s.push_column(
        t,
        Column {
            name: "status".into(),
            r#type: "text".into(),
            default: Some("'a|b'".into()),
            comment: "one | two".into(),
            ..Column::default()
        },
    );
    s.repair().expect("repair");
    let mut c = Config::new().expect("config");
    c.er.skip = true;
    let mut out = Vec::new();
    Md::with_east_asian(&c, false)
        .output_table(&mut out, &s, t)
        .expect("output");
    let out = String::from_utf8(out).expect("utf-8");
    let (mut header, mut data_row) = ("", "");
    for ln in out.split('\n') {
        let l = ln.trim();
        if l.starts_with('|') && l.contains("Nullable") {
            header = l;
        }
        if l.starts_with("| status ") {
            data_row = l;
        }
    }
    assert!(!header.is_empty() && !data_row.is_empty(), "{out}");
    assert_eq!(count_gfm_cells(header), count_gfm_cells(data_row), "{out}");
}

#[test]
fn test_tables_data_escapes_table_comment() {
    let mut s = Schema::new();
    s.push_table(Table {
        name: "users".into(),
        comment: "<img src=x> a|b".into(),
        ..Table::default()
    });
    let c = Config::new().expect("config");
    let readme = Md::with_east_asian(&c, false)
        .render_schema(&s)
        .expect("render");
    assert!(readme.contains("\\<img src=x\\> a\\|b"), "{readme}");
}

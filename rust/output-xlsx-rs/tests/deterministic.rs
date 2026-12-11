//! ADR-028 (D15): the workbook is the same bytes on every run. Go's differ between runs
//! (excl's relationship ids come from the clock and a random number); the port numbers the
//! ids, keeps zero zip header times and a fixed member order, and deflates with
//! miniz_oxide, which is deterministic.

mod common;

use config_rs::Config;
use schema_rs::Schema;

fn schema() -> Schema {
    let p = common::fixtures_dir().join("inputs/schemas/case-out-sqlite-json-086867414c3e.json");
    Schema::load_json(&std::fs::read(p).expect("schema")).expect("load")
}

#[test]
fn two_runs_write_identical_bytes() {
    let c = Config::new().expect("config");
    let s = schema();
    let a = output_xlsx_rs::output_schema(&c, &s).expect("first run");
    // Let the clock move on: Go's ids would change with it.
    std::thread::sleep(std::time::Duration::from_millis(5));
    let b = output_xlsx_rs::output_schema(&c, &s).expect("second run");
    assert_eq!(a, b);
    let tid = s.find_table_by_name("posts").expect("posts");
    let t1 = output_xlsx_rs::output_table(&c, &s, tid).expect("table");
    let t2 = output_xlsx_rs::output_table(&c, &s, tid).expect("table");
    assert_eq!(t1, t2);
}

#[test]
fn ids_are_numbered_and_headers_fixed() {
    let c = Config::new().expect("config");
    let s = schema();
    let bytes = output_xlsx_rs::output_schema(&c, &s).expect("workbook");
    let (shape, parts) = common::read_zip(&bytes);
    // sharedStrings plus one per sheet (the schema sheet and every table).
    assert_eq!(common::rust_ids(&parts), 2 + s.tables.len());
    let wb = parts
        .iter()
        .find(|p| p.name == "xl/workbook.xml")
        .expect("workbook.xml");
    let text = String::from_utf8_lossy(&wb.body);
    for k in 0..=s.tables.len() {
        assert!(
            text.contains(&format!("sheetId=\"{}\" r:id=\"rId{}\"", k + 1, k + 4)),
            "sheet {k}: {text}"
        );
    }
    // Every record: zero DOS time and date, no extra fields (see read_zip's shape).
    for line in shape.lines().skip(1) {
        let f: Vec<&str> = line.split('|').collect();
        assert_eq!((f[5], f[6], f[7]), ("0", "0", "0"), "{line}");
    }
}

/// The bytes are pinned: a change here is a change to every user's workbook (a new
/// miniz_oxide release that deflates differently would show up here first).
#[test]
fn pinned_digest() {
    let c = Config::new().expect("config");
    let bytes = output_xlsx_rs::output_schema(&c, &schema()).expect("workbook");
    assert_eq!(common::fnv(&bytes), PINNED);
}

const PINNED: &str = "c53bf8a371c3a5a3-23762";

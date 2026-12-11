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

/// The comparison renumbers only the id attributes: a sheet named like a numbered id keeps
/// its name in the canonical form (a table named `rId3` made `xlsx_compare` report a
/// difference against Go before; adversarial verification, 2026-12-11).
#[test]
fn canon_keeps_id_shaped_names() {
    let json = r#"{"name":"x","tables":[
        {"name":"rId3","type":"TABLE","comment":"rId4","columns":[{"name":"rId5","type":"int","nullable":false}]},
        {"name":"\"rId4\"","type":"TABLE","columns":[]}],"relations":[],"driver":{"name":"sqlite"}}"#;
    let s = Schema::load_json(json.as_bytes()).expect("load");
    let c = Config::new().expect("config");
    let bytes = output_xlsx_rs::output_schema(&c, &s).expect("workbook");
    let (_, parts) = common::read_zip(&bytes);
    let canon = common::canon(&parts);
    let wb = parts
        .iter()
        .find(|p| p.name == "xl/workbook.xml")
        .expect("workbook.xml");
    let text = String::from_utf8_lossy(&wb.body);
    assert!(
        text.contains(r#"<sheet name="rId3" sheetId="2" r:id="rId5">"#),
        "{text}"
    );
    // The canonical workbook.xml is the part with every id attribute renumbered and the
    // sheet names untouched.
    let want = text
        .replace(r#"r:id="rId4""#, r#"r:id="rId@1""#)
        .replace(r#"r:id="rId5""#, r#"r:id="rId@2""#)
        .replace(r#"r:id="rId6""#, r#"r:id="rId@3""#);
    let entry = canon
        .as_array()
        .and_then(|a| a.iter().find(|e| e[0] == "xl/workbook.xml"))
        .expect("canonical workbook.xml");
    assert_eq!(entry[1], common::fnv(want.as_bytes()));
}

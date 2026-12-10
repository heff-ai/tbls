//! `coverage.Measure` and the `cmd/coverage.go` printing against the Go probe's records
//! (`tests/fixtures/measure.jsonl`: every recorded `out -t json` schema, every
//! `sample/*/schema.json` and the crafted schemas, loaded with `AnalyzeJSONStringOrFile`), in
//! all four styles (colour x East Asian width), and the percent grid (`tests/fixtures/grid.txt`:
//! `total covered %g json` for every 0 <= covered <= total <= 150).

use coverage_rs::{Coverage, Style, TableCoverage, measure, percent, render, to_json, to_table};
use schema_rs::Schema;
use serde_json::Value;

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k} in {v}"))
}

fn usize_of(v: &Value, k: &str) -> usize {
    usize::try_from(v[k].as_u64().unwrap_or_else(|| panic!("{k} in {v}"))).unwrap_or(usize::MAX)
}

fn float_of(v: &Value, k: &str) -> f64 {
    str_of(v, k)
        .parse()
        .unwrap_or_else(|e| panic!("{k} in {v}: {e}"))
}

#[test]
fn measure_and_print_like_go() {
    let mut checked = 0;
    let mut errors = 0;
    for line in fixture("measure.jsonl").lines() {
        let rec: Value = serde_json::from_str(line).expect("probe record");
        let file = str_of(&rec, "file");
        let bytes = std::fs::read(repo_root().join(file)).expect("schema file");
        let s = match Schema::load_json(&bytes) {
            Ok(s) => s,
            Err(e) => {
                assert_eq!(e.to_string(), str_of(&rec, "error"), "{file}");
                errors += 1;
                continue;
            }
        };
        assert!(rec.get("error").is_none(), "{file}: Go failed, Rust loaded");
        let c = measure(&s);
        assert_eq!(c.name, str_of(&rec, "name"), "{file}");
        assert_eq!(c.covered, usize_of(&rec, "covered"), "{file}");
        assert_eq!(c.total, usize_of(&rec, "total"), "{file}");
        assert_eq!(
            c.coverage.to_bits(),
            float_of(&rec, "coverage").to_bits(),
            "{file}"
        );
        let tables = rec["tables"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        assert_eq!(c.tables.len(), tables.len(), "{file}");
        for (t, g) in c.tables.iter().zip(tables) {
            assert_eq!(t.name, str_of(g, "name"), "{file}");
            assert_eq!(t.covered, usize_of(g, "covered"), "{file} {}", t.name);
            assert_eq!(t.total, usize_of(g, "total"), "{file} {}", t.name);
            assert_eq!(
                t.coverage.to_bits(),
                float_of(g, "coverage").to_bits(),
                "{file}"
            );
        }
        for (key, color, east_asian) in [
            ("text", false, false),
            ("text_color", true, false),
            ("text_ea", false, true),
            ("text_color_ea", true, true),
        ] {
            let style = Style { color, east_asian };
            assert_eq!(to_table(&c, style), str_of(&rec, key), "{file} {key}");
            // Every format but `json` prints the table.
            assert_eq!(
                render(&c, "", style),
                str_of(&rec, key).as_bytes(),
                "{file}"
            );
            assert_eq!(render(&c, "JSON", style), str_of(&rec, key).as_bytes());
        }
        assert_eq!(to_json(&c), str_of(&rec, "json"), "{file} json");
        assert_eq!(
            render(&c, "json", Style::default()),
            str_of(&rec, "json").as_bytes()
        );
        checked += 1;
    }
    assert_eq!((checked, errors), (42, 2));
}

#[test]
fn percent_grid_like_go() {
    let mut n = 0;
    for line in fixture("grid.txt").lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let [total, covered, g, json] = f[..] else {
            panic!("grid line {line}")
        };
        let total: usize = total.parse().expect("total");
        let covered: usize = covered.parse().expect("covered");
        let p = percent(covered, total);
        let c = Coverage {
            name: String::new(),
            coverage: p,
            tables: vec![TableCoverage {
                name: "t".into(),
                coverage: p,
                covered,
                total,
            }],
            covered,
            total,
        };
        let text = to_table(&c, Style::default());
        assert_eq!(
            text,
            format!("Table       Coverage\nAll tables  {g}%\n t          {g}%\n"),
            "{line}"
        );
        assert!(
            to_json(&c).contains(&format!("\"coverage\": {json}\n")),
            "{line}"
        );
        n += 1;
    }
    assert_eq!(n, 11475);
}

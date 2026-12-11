//! `er.font` parsing against Go (beta/freetype `truetype.Parse` and `Name(4)`): 413 mutations
//! of the bundled Arimo Regular (random bytes in the table directory and tables,
//! truncations, cmap/name record offsets and lengths, format 12 headers;
//! `tests/fixtures/generator/font_mutations.py.txt`) with Go's answer
//! (`tests/fixtures/generator/fontprobe_main.go.txt`): the same name, the same error text, or
//! the same runtime panic (recorded with godiag, D7) for every one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

#[test]
fn truetype_mutations_match_go() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let base = std::fs::read(dir.join("fonts/Arimo-Regular.ttf")).unwrap();
    let cases =
        std::fs::read_to_string(dir.join("tests/fixtures/go_freetype_mutations.jsonl")).unwrap();
    let (mut n, mut panics) = (0, 0);
    for line in cases.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let len = v["len"].as_u64().unwrap() as usize;
        let mut data = base.clone();
        data.resize(len, 0);
        for p in v["patches"].as_array().unwrap() {
            data[p[0].as_u64().unwrap() as usize] = p[1].as_u64().unwrap() as u8;
        }
        let want = v["go"].as_str().unwrap();
        let got = output_gviz_rs::fonts::probe(&data, false);
        assert_eq!(got, want, "{}", v["case"]);
        n += 1;
        panics += usize::from(want.starts_with("PANIC"));
    }
    assert_eq!(n, 413);
    assert!(panics >= 40, "{panics}");
}

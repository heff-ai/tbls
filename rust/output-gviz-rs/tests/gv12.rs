//! go-graphviz's error after an image (`aglasterr()`), for DOTs of schemas holding bytes that
//! are not UTF-8 and for HTML labels Graphviz 12.1.2 rejects (fixtures and their provenance:
//! `tests/fixtures/gv12/README.md`). The image is written in every case; the error text is
//! Go's byte for byte.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use output_gviz_rs::{ImageFormat, render};
use std::path::Path;

fn cases() -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/gv12");
    let mut v = Vec::new();
    for e in std::fs::read_dir(&dir).expect("fixtures") {
        let p = e.expect("entry").path();
        if p.extension().and_then(|x| x.to_str()) != Some("dot") {
            continue;
        }
        let name = p.file_stem().unwrap().to_string_lossy().into_owned();
        let dot = std::fs::read(&p).unwrap();
        let err = std::fs::read(p.with_extension("err")).unwrap();
        v.push((name, dot, err));
    }
    v.sort();
    v
}

/// What tbls prints after the image: `fmt.Println(err)`.
fn printed(img: &render::Image) -> Vec<u8> {
    match &img.error {
        Some(e) => {
            let mut b = schema_rs::gostr::unescape(&e.to_string()).into_owned();
            b.push(b'\n');
            b
        }
        None => Vec::new(),
    }
}

#[test]
fn svg_errors_are_go_graphviz_last_messages() {
    let cases = cases();
    assert!(cases.len() >= 60, "{}", cases.len());
    let mut failing = 0;
    for (name, dot, want) in &cases {
        let img = render::render_go(dot, ImageFormat::Svg, None).expect(name);
        assert!(
            img.bytes.starts_with(b"<?xml") && img.bytes.ends_with(b"</svg>\n"),
            "{name}: the image is written"
        );
        assert_eq!(
            String::from_utf8_lossy(&printed(&img)),
            String::from_utf8_lossy(want),
            "{name}"
        );
        assert_eq!(printed(&img), *want, "{name} (bytes)");
        failing += usize::from(!want.is_empty());
    }
    assert!(failing >= 50, "{failing}");
}

#[test]
fn raster_formats_report_the_same_error() {
    for (name, dot, want) in cases()
        .iter()
        .filter(|c| ["lone", "e4", "r01", "empty3", "utf16le"].contains(&c.0.as_str()))
    {
        for format in [ImageFormat::Png, ImageFormat::Jpg] {
            let img = render::render_go(dot, format, None).expect(name);
            assert!(!img.bytes.is_empty(), "{name}: the image is written");
            assert_eq!(printed(&img), *want, "{name} {format:?}");
        }
    }
}

#[test]
fn utf8_dots_without_errors_stay_clean() {
    let dot = b"digraph g { a [shape=none, label=<<table><tr><td port=\"x\">a</td></tr></table>>]; b; a:x -> b }";
    let img = render::render_go(dot, ImageFormat::Svg, None).expect("render");
    assert!(img.error.is_none());
}

#[test]
fn a_dot_that_does_not_parse_is_graphviz_s_message_and_writes_nothing() {
    // Go probe (go-graphviz v0.2.10 ParseBytes): these texts.
    for (dot, want) in [
        (
            &b"digraph { a -> }"[..],
            "syntax error in line 1 near '}'\n",
        ),
        (
            b"digraph {\n a -> b\n c [label=\"x\"\n}",
            "syntax error in line 4 near '}'\n",
        ),
    ] {
        match render::render_go(dot, ImageFormat::Svg, None) {
            Err(schema_rs::Error::Go(m)) => assert_eq!(m, want),
            other => panic!("{other:?}"),
        }
    }
    // A malformed HTML label is drawn as text and reported after the image.
    let img = render::render_go(b"digraph { a [label=<<b>x</c>>] }", ImageFormat::Svg, None)
        .expect("render");
    assert_eq!(
        img.error.map(|e| e.to_string()).as_deref(),
        Some("mismatched tag in line 1 \n... x</c> ...\nin label of node a\n")
    );
}

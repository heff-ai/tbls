//! The images of every recorded ER diagram (306, from the DOT Go fed go-graphviz):
//!
//! - with the label fix off, the SVG is exactly `graphviz_pure::render_dot(dot, "dot",
//!   "svg")` (graphviz-pure 1.2.0, byte identical to C Graphviz 16.1.0 on these inputs);
//! - with the fix (what tbls writes), the SVG is the same except for the edge labels the fix
//!   moved: 37 labels in 35 images, every one off the tables' text, and no image has more
//!   labels over a table, over another label or crossed by an edge than before;
//! - the 22 PNG are as large as their page at 96 dpi (Graphviz's rounding); their height is
//!   the height of the PNG go-graphviz wrote (the raster layout measures text with the
//!   drawing fonts, ADR-014, which changes widths but not line heights).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use output_gviz_rs::{ImageFormat, fonts, render};

fn all_dots() -> Vec<(String, String, String)> {
    let mut v = Vec::new();
    for c in cases() {
        for img in images(&c) {
            let rel = img["dot"].as_str().expect("dot").to_string();
            v.push((
                c["case"].as_str().expect("case").to_string(),
                img["file"].as_str().expect("file").to_string(),
                rel,
            ));
        }
    }
    v
}

/// The `<text>` lines of edge labels (font-size 10) that differ between two SVGs; `None`
/// when anything else differs.
fn moved_label_lines(a: &str, b: &str) -> Option<usize> {
    let (la, lb): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    if la.len() != lb.len() {
        return None;
    }
    let mut n = 0;
    for (x, y) in la.iter().zip(&lb) {
        if x == y {
            continue;
        }
        let strip = |s: &str| -> Option<String> {
            if !s.starts_with("<text ") || !s.contains("font-size=\"10.00\"") {
                return None;
            }
            let mut t = s.to_string();
            for k in [" x=\"", " y=\""] {
                let i = t.find(k)? + k.len();
                let j = t[i..].find('"')? + i;
                t.replace_range(i..j, "");
            }
            Some(t)
        };
        if strip(x)? != strip(y)? {
            return None;
        }
        n += 1;
    }
    Some(n)
}

#[test]
fn svg_is_graphviz_pure_render_except_moved_labels() {
    let mut images_moved = 0;
    let mut labels_moved = 0;
    let mut moved_files = Vec::new();
    for (case, file, rel) in all_dots() {
        let dot = read_str(&rel);
        let reference = graphviz_pure::render_dot(&dot, "dot", "svg")
            .expect("graphviz-pure")
            .into_output();
        let plain = render::render_svg_with(&dot, false).expect("render");
        assert_eq!(plain, reference, "{case} {file}: pipeline without the fix");
        let fixed = render::render_svg(&dot).expect("render");
        let moved = render::moved_labels(&dot).expect("moved");
        if fixed == reference {
            // A moved label that draws no text (er.hideDef) changes nothing.
            continue;
        }
        let n = moved_label_lines(&reference, &fixed)
            .unwrap_or_else(|| panic!("{case} {file}: more than edge labels differ"));
        assert!(
            n > 0 && n <= moved,
            "{case} {file}: {n} lines, {moved} moved"
        );
        images_moved += 1;
        labels_moved += n;
        moved_files.push(format!("{case}/{file}"));
    }
    assert_eq!((images_moved, labels_moved), (35, 37), "{moved_files:#?}");
    // The two regressions the review found (ADR-012) are among them.
    for f in [
        "doc-hide-not-related-column/out/hide_not_related_column/comment_stars.svg",
        "doc-dynamodb/out/dynamodb/schema.svg",
    ] {
        assert!(moved_files.iter().any(|m| m == f), "{f} not fixed");
    }
}

#[test]
fn label_fix_makes_no_image_worse() {
    let (mut before, mut after) = ([0usize; 4], [0usize; 4]);
    for (case, file, rel) in all_dots() {
        let dot = read_str(&rel);
        let b = render::label_stats(&dot, false).expect("stats");
        let a = render::label_stats(&dot, true).expect("stats");
        assert_eq!(a.labels, b.labels);
        assert!(a.over_table_text <= b.over_table_text, "{case} {file}");
        assert!(a.over_label_text <= b.over_label_text, "{case} {file}");
        assert!(a.crossed_by_edge <= b.crossed_by_edge, "{case} {file}");
        for (acc, s) in [(&mut before, b), (&mut after, a)] {
            acc[0] += s.labels;
            acc[1] += s.over_table_text;
            acc[2] += s.over_label_text;
            acc[3] += s.crossed_by_edge;
        }
    }
    // labels with text, over a table's text, over another label, crossed by an edge
    assert_eq!(before, [620, 193, 0, 254]);
    assert_eq!(after, [620, 156, 0, 239]);
}

fn png_size(b: &[u8]) -> (u32, u32) {
    assert_eq!(&b[1..4], b"PNG");
    let w = u32::from_be_bytes([b[16], b[17], b[18], b[19]]);
    let h = u32::from_be_bytes([b[20], b[21], b[22], b[23]]);
    (w, h)
}

#[test]
fn png_size_is_the_page_at_96_dpi() {
    let font = fonts::resolve_er_font(
        repo_testdata("mplus-1p-light.ttf")
            .to_str()
            .expect("utf-8 path"),
    )
    .expect("M+ font");
    let mut n = 0;
    for c in cases() {
        if c["er_format"] != "png" {
            continue;
        }
        let f = (c["er_font"] != "").then_some(&font);
        for img in images(&c) {
            let dot = read_str(img["dot"].as_str().expect("dot"));
            let png = render::render(&dot, ImageFormat::Png, f).expect("png");
            let page = render::render_raster_svg(&dot, ImageFormat::Png, f, true)
                .expect("raster svg")
                .page;
            let want = (
                (page.0 * 96.0 / 72.0).round() as u32,
                (page.1 * 96.0 / 72.0).round() as u32,
            );
            assert_eq!(png_size(&png), want, "{}", img["file"]);
            assert_eq!(
                png_size(&png).1,
                img["height"].as_u64().expect("h") as u32,
                "{}: go-graphviz's height",
                img["file"]
            );
            n += 1;
        }
    }
    assert_eq!(n, 22);
}

#[test]
fn jpg_is_a_jpeg_of_the_same_size() {
    let dot = read_str("dots/doc-png/posts.png.dot");
    let png = render::render(&dot, ImageFormat::Png, None).expect("png");
    let jpg = render::render(&dot, ImageFormat::Jpg, None).expect("jpg");
    assert_eq!(&jpg[..3], &[0xFF, 0xD8, 0xFF]);
    // SOF0 marker: height then width.
    let i = jpg
        .windows(2)
        .position(|w| w == [0xFF, 0xC0])
        .expect("SOF0");
    let h = u32::from(u16::from_be_bytes([jpg[i + 5], jpg[i + 6]]));
    let w = u32::from(u16::from_be_bytes([jpg[i + 7], jpg[i + 8]]));
    assert_eq!((w, h), png_size(&png));
}

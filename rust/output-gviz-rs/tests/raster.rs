//! The PNG/JPG layout is measured with the fonts it is drawn with (ADR-014):
//!
//! - every drawn text of the 22 recorded PNG images (and of the same diagrams drawn with
//!   the other font setting) lies inside the box the layout gave it: its table cell, or
//!   its head/tail label; texts on one line of a cell do not run into each other;
//! - with `er.font` every family the DOT names is drawn with that font;
//! - the SVG output is unchanged: the 284 recorded SVG diagrams are byte identical to what
//!   output-gviz-rs wrote with graphviz-pure-core 1.2.0 from crates.io, before the patch
//!   (`tests/fixtures/svg-fnv64.txt`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use output_gviz_rs::fonts::{self, CustomFont};
use output_gviz_rs::textfit::{self, Container};
use output_gviz_rs::{ImageFormat, render};

fn mplus() -> CustomFont {
    fonts::resolve_er_font(
        repo_testdata("mplus-1p-light.ttf")
            .to_str()
            .expect("utf-8 path"),
    )
    .expect("M+ font")
}

/// Every text inside its box, and no two texts of one cell line overlapping. Returns the
/// number of texts checked.
fn assert_fits(name: &str, dot: &str, font: Option<&CustomFont>) -> usize {
    let fits = textfit::check(dot, ImageFormat::Png, font).expect("textfit");
    for f in &fits {
        assert!(
            !matches!(f.container, Container::None),
            "{name}: {:?} has no cell or label",
            f.text
        );
        assert!(
            f.overflow <= 0.02,
            "{name}: {:?} ({}) reaches {:.3} pt out of {:?}: advance {:?}, ink {:?}",
            f.text,
            f.font_family,
            f.overflow,
            f.container,
            f.advance,
            f.ink
        );
    }
    for (i, a) in fits.iter().enumerate() {
        for b in &fits[i + 1..] {
            let same_line = a.container == b.container
                && (a.advance.y1 - a.advance.y0 - (b.advance.y1 - b.advance.y0)).abs() < 1e-3
                && (a.advance.y0 - b.advance.y0).abs() < 1e-3;
            if same_line {
                let overlap = a.advance.x1.min(b.advance.x1) - a.advance.x0.max(b.advance.x0);
                assert!(
                    overlap <= 0.05,
                    "{name}: {:?} and {:?} overlap by {overlap:.3} pt",
                    a.text,
                    b.text
                );
            }
        }
    }
    fits.len()
}

#[test]
fn every_png_text_fits_its_box() {
    let font = mplus();
    let (mut checked, mut texts) = (0, 0);
    for c in cases() {
        if c["er_format"] != "png" {
            continue;
        }
        let recorded = (c["er_font"] != "").then_some(&font);
        let other = if recorded.is_some() {
            None
        } else {
            Some(&font)
        };
        for img in images(&c) {
            let dot = read_str(img["dot"].as_str().expect("dot"));
            let name = img["file"].as_str().expect("file");
            texts += assert_fits(name, &dot, recorded);
            texts += assert_fits(&format!("{name} (other font)"), &dot, other);
            checked += 1;
        }
    }
    assert_eq!(checked, 22);
    assert!(texts > 2000, "{texts}");
}

#[test]
fn er_font_draws_every_family() {
    let font = mplus();
    let d = fonts::drawing(Some(&font));
    assert_eq!(
        d.bold,
        fonts::Bold::Synthetic,
        "M+ 1p Light has no bold face"
    );
    let db = &d.db;
    for fam in ["Arial", fonts::BOLD_FAMILY, "Helvetica", "Times-Roman"] {
        for weight in [400, 700] {
            let q = resvg::usvg::fontdb::Query {
                families: &[resvg::usvg::fontdb::Family::Name(fam)],
                weight: resvg::usvg::fontdb::Weight(weight),
                ..Default::default()
            };
            let face = db.query(&q).and_then(|id| db.face(id)).expect("face");
            assert!(
                face.families.iter().any(|f| f.0 == "M+ 1p"),
                "{fam} {weight}: {:?}",
                face.families
            );
        }
    }
    let q = resvg::usvg::fontdb::Query {
        families: &[resvg::usvg::fontdb::Family::SansSerif],
        ..Default::default()
    };
    let face = db.query(&q).and_then(|id| db.face(id)).expect("face");
    assert!(face.families.iter().any(|f| f.0 == "M+ 1p"));
    // Without er.font: Arimo, bold by weight or by the `Arial Bold` name.
    let d = fonts::drawing(None);
    assert_eq!(d.bold, fonts::Bold::Face);
}

#[test]
fn synthetic_bold_is_drawn_as_measured() {
    let svg = "<text xml:space=\"preserve\" x=\"1\" font-family=\"Arial Bold\" font-size=\"18.00\" fill=\"#000000\">a</text>\n\
               <text xml:space=\"preserve\" x=\"1\" font-family=\"Arial\" font-size=\"14.00\">b</text>";
    let s = fonts::style_text(svg, fonts::Bold::Synthetic);
    assert!(s.contains(
        "<text stroke=\"#000000\" stroke-width=\"0.7500\" stroke-linejoin=\"round\" letter-spacing=\"0.7500\" xml:space"
    ));
    assert_eq!(s.matches("stroke-width").count(), 1);
    let v = fonts::style_text(svg, fonts::Bold::Variable);
    assert_eq!(v.matches("font-weight=\"bold\"").count(), 1);
    assert_eq!(fonts::style_text(svg, fonts::Bold::Face), svg);
}

fn fnv64(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf2_9ce4_8422_2325, |h, &x| {
        (h ^ u64::from(x)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

#[test]
fn svg_is_unchanged_by_the_patch() {
    let want = read_str("svg-fnv64.txt");
    let font = mplus();
    let mut n = 0;
    for c in cases() {
        if c["er_format"] == "png" {
            continue;
        }
        for img in images(&c) {
            let file = img["file"].as_str().expect("file");
            let dot = read_str(img["dot"].as_str().expect("dot"));
            let svg = render::render(&dot, ImageFormat::Svg, None).expect("svg");
            // er.font only affects raster output, as in Go.
            let with_font = render::render(&dot, ImageFormat::Svg, Some(&font)).expect("svg");
            assert!(svg == with_font, "{file}: er.font changed the SVG");
            let line = format!(
                "{} {file} {:016x}",
                c["case"].as_str().expect("case"),
                fnv64(&svg)
            );
            assert!(want.lines().any(|l| l == line), "{line}: the SVG changed");
            n += 1;
        }
    }
    assert_eq!(n, 284);
}

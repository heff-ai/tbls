//! The DOT behind every recorded ER image (306 images of 28 `tbls doc` cases) is what Go's
//! `output/dot` gave go-graphviz, byte for byte, and the files `Output` writes have Go's
//! names and paths. The Go probe recorded the analyzed schema (before `ModifySchema`), the
//! DOT of every image and the path Go wrote it to; it also checked that go-graphviz's render
//! of that DOT is the recorded fixture, byte for byte, for all 306.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use output_gviz_rs::image_files;
use output_rs::{Dot, Output};

#[test]
fn dot_equals_go_for_every_recorded_image() {
    let mut n = 0;
    let mut bad = Vec::new();
    for c in cases() {
        let name = c["case"].as_str().expect("case").to_string();
        let (cfg, s) = load_case(&c);
        let imgs = images(&c);
        // gviz.Output order: schema, tables, viewpoints.
        let mut got: Vec<Vec<u8>> = Vec::new();
        let mut b = Vec::new();
        Dot::new(&cfg)
            .output_schema(&mut b, &s)
            .expect("schema dot");
        got.push(b);
        for &t in &s.tables {
            let mut b = Vec::new();
            Dot::new(&cfg)
                .output_table(&mut b, &s, t)
                .expect("table dot");
            got.push(b);
        }
        for v in s.viewpoints.iter() {
            let mut b = Vec::new();
            Dot::new(&cfg)
                .output_viewpoint(&mut b, v)
                .expect("viewpoint dot");
            got.push(b);
        }
        assert_eq!(got.len(), imgs.len(), "{name}: number of images");
        let files = image_files(&s, &cfg.er.format);
        for ((img, dot), f) in imgs.iter().zip(&got).zip(&files) {
            n += 1;
            let want = read(img["dot"].as_str().expect("dot"));
            if *dot != want {
                bad.push(format!("{name}: {}", img["file"]));
            }
            // filepath.Join(c.DocPath, fn) is what Go printed and wrote.
            let path = config_rs::gopath::join(&cfg.doc_path, &f.name);
            assert_eq!(path, img["file"].as_str().expect("file"), "{name}");
            assert_eq!(img["go_equals_fixture"], true, "{name}: probe check");
        }
    }
    assert!(bad.is_empty(), "DOT differs from Go: {bad:#?}");
    assert_eq!(n, 306);
}

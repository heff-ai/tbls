//! Development tool: the diagnostics graphviz-pure reports for DOT files given as bytes.
//! `cargo run --example gvdiag -- <in.dot>...`
use graphviz_pure_core::charset::Decoded;
use graphviz_pure_core::diag;
use graphviz_pure_layout::{LayoutEngine, LayoutOptions};
use graphviz_pure_render::decoded;

fn main() {
    for p in std::env::args().skip(1) {
        let b = std::fs::read(&p).unwrap_or_default();
        println!("=== {p}");
        graphviz_pure_render::reset_render_state();
        let (r, d) = diag::capture(|| {
            let mut g = decoded::parse_dot(&Decoded::decode(b))?;
            decoded::layout_graph_in_run(&mut g, LayoutEngine::Dot, &mut LayoutOptions::default())?;
            decoded::render_graph_named(&g, graphviz_pure_render::OutputFormat::Svg, "svg")
        });
        println!("ok={}", r.is_ok());
        for x in d {
            println!("{:?}", x);
        }
    }
}

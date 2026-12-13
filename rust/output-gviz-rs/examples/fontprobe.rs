//! Development tool: `cargo run --release --example fontprobe -- <font>...` prints, per file,
//! what Go's freetype (`.ttf`/`.ttc`) or sfnt (`.otf`) parser says (see `fonts::probe`).
fn main() {
    for p in std::env::args().skip(1) {
        let data = std::fs::read(&p).unwrap_or_default();
        println!(
            "{p}\t{}",
            output_gviz_rs::fonts::probe(&data, p.ends_with(".otf"))
        );
    }
}

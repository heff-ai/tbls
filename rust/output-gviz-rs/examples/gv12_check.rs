//! Development tool: for each DOT file (Go's bytes), writes `<file>.rust.err` with the error
//! tbls prints after the image (`Println(err)`: the text and a newline), empty when none.
//! `cargo run --release --example gv12_check -- <svg|png|jpg> <in.dot>...`
use output_gviz_rs::{ImageFormat, render};

fn main() {
    let mut args = std::env::args().skip(1);
    let format = ImageFormat::parse(&args.next().unwrap_or_default()).unwrap_or(ImageFormat::Svg);
    for p in args {
        let dot = std::fs::read(&p).unwrap_or_default();
        let out = match render::render_go(&dot, format, None) {
            Ok(img) => match img.error {
                Some(e) => {
                    let mut b = schema_rs::gostr::unescape(&e.to_string()).into_owned();
                    b.push(b'\n');
                    b
                }
                None => Vec::new(),
            },
            Err(e) => format!("NOT WRITTEN: {e}\n").into_bytes(),
        };
        let _ = std::fs::write(format!("{p}.rust.err"), out);
    }
}

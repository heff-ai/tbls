//! Renders DOT files with this crate's image path (a development tool).
//!
//!   cargo run --release --example render -- <svg|png|jpg> <font-or-""> <in.dot> <out> [<in.dot> <out>]...
//!
//! Prints `<in.dot> moved=<n>` for each input: the labels the label fix moved.

use output_gviz_rs::{ImageFormat, fonts, render};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(fmt), Some(font)) = (args.first(), args.get(1)) else {
        eprintln!("usage: render <svg|png|jpg> <font-or-\"\"> <in.dot> <out>...");
        return ExitCode::FAILURE;
    };
    let Some(format) = ImageFormat::parse(fmt) else {
        eprintln!("unknown format {fmt}");
        return ExitCode::FAILURE;
    };
    let font = if font.is_empty() {
        None
    } else {
        match fonts::resolve_er_font(font) {
            Ok(f) => Some(f),
            Err(e) => {
                eprintln!("font: {e}");
                return ExitCode::FAILURE;
            }
        }
    };
    for pair in args[2..].chunks(2) {
        let [input, out] = pair else {
            eprintln!("missing output for {}", pair[0]);
            return ExitCode::FAILURE;
        };
        let dot = match std::fs::read_to_string(input) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("{input}: {e}");
                return ExitCode::FAILURE;
            }
        };
        let moved = render::moved_labels(&dot).unwrap_or(0);
        if std::env::var_os("LABEL_STATS").is_some() {
            let b = render::label_stats(&dot, false);
            let a = render::label_stats(&dot, true);
            if let (Ok(b), Ok(a)) = (b, a) {
                println!(
                    "STATS {input} labels={} before=({},{},{}) after=({},{},{})",
                    b.labels,
                    b.over_table_text,
                    b.over_label_text,
                    b.crossed_by_edge,
                    a.over_table_text,
                    a.over_label_text,
                    a.crossed_by_edge
                );
            }
        }
        let fix = std::env::var_os("NO_LABEL_FIX").is_none();
        let r = match format {
            ImageFormat::Svg => render::render_svg_with(&dot, fix).map(String::into_bytes),
            _ => render::render_raster_with(&dot, format, font.as_ref(), fix),
        };
        match r {
            Ok(b) => {
                if let Err(e) = std::fs::write(out, b) {
                    eprintln!("{out}: {e}");
                    return ExitCode::FAILURE;
                }
                println!("{input} moved={moved}");
            }
            Err(e) => {
                eprintln!("{input}: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}

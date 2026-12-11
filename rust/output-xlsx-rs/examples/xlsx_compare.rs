//! `cargo run --example xlsx_compare -- <go.xlsx> <rust.xlsx>`: the ADR-015 comparison of a
//! workbook the Go tbls wrote with one the Rust tbls wrote for the same input (ADR-028):
//! every zip record field but sizes and offsets, and every part byte for byte after Go's
//! clock-and-random relationship ids and the port's numbered ids are both renumbered.
//! Exits 0 and prints `same` when they match, else prints the differences and exits 1.

#[path = "../tests/common/mod.rs"]
mod common;

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let (Some(go), Some(rust)) = (args.get(1), args.get(2)) else {
        eprintln!("usage: xlsx_compare <go.xlsx> <rust.xlsx>");
        return std::process::ExitCode::from(2);
    };
    let read = |p: &String| std::fs::read(p).unwrap_or_else(|e| panic!("{p}: {e}"));
    let (go_shape, go_parts) = common::read_zip(&read(go));
    let (rs_shape, rs_parts) = common::read_zip(&read(rust));
    let (go_canon, rs_canon) = (common::canon_go(&go_parts), common::canon(&rs_parts));
    let mut same = true;
    if go_shape != rs_shape {
        same = false;
        println!("zip records differ:\n--- go\n{go_shape}--- rust\n{rs_shape}");
    }
    if go_canon != rs_canon {
        same = false;
        println!("parts differ:\n--- go\n{go_canon}\n--- rust\n{rs_canon}");
    }
    if same {
        println!("same");
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    }
}

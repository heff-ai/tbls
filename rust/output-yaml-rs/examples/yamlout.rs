//! Debug helper: `cargo run --example yamlout -- <schema.json>` prints `tbls out -t yaml`.
use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(path) = args.get(1) else {
        eprintln!("usage: yamlout <schema.json>");
        std::process::exit(2);
    };
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let s = match schema_rs::Schema::load_json(&data) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("load: {e}");
            std::process::exit(2);
        }
    };
    match output_yaml_rs::output_schema(&s) {
        Ok(b) => {
            let _ = std::io::stdout().write_all(&b);
        }
        Err(output_yaml_rs::Error::Go(m)) => {
            println!("{m}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(3);
        }
    }
}

use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dot = std::fs::read_to_string(&args[1]).expect("read dot");
    match graphviz_pure::render_dot(&dot, "dot", "svg") {
        Ok(r) => {
            let svg = r.into_output();
            std::fs::File::create(&args[2]).and_then(|mut f| f.write_all(svg.as_bytes())).expect("write");
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

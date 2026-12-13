//! Development aid: print what the evaluator returns for `SELECT * FROM <view>`.
//!
//!     cargo run --example evalview -- <db> <view>...
//!
//! One line per row: the view name, then each value as `n` (NULL), `i:<int>`, `r:<real>`
//! (Rust's shortest round-trip form), `t:<hex>` or `b:<hex>`; or `!failed` / `!<error>`.
use sqlite_catalog::Value;

fn hex(b: &[u8]) -> String {
    b.iter().map(|c| format!("{c:02x}")).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(path) = args.get(1) else {
        eprintln!("usage: evalview <db> <view>...");
        return;
    };
    let Ok(bytes) = std::fs::read(path) else {
        eprintln!("cannot read {path}");
        return;
    };
    let names: Vec<String> = if args.get(2).map(String::as_str) == Some("-") {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut s);
        s.lines().map(str::to_string).collect()
    } else {
        args.iter().skip(2).cloned().collect()
    };
    let results = match sqlite_catalog::Database::eval_tables(&bytes, &names) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return;
        }
    };
    for (v, r) in names.iter().zip(results) {
        match r {
            Ok(Some((rows, ordered))) => {
                for r in rows {
                    let cells: Vec<String> = r
                        .iter()
                        .map(|x| match x {
                            Value::Null => "n".to_string(),
                            Value::Integer(i) => format!("i:{i}"),
                            Value::Real(f) => format!("r:{f:?}"),
                            Value::Text(t) => {
                                format!("t:{}", hex(&sqlite_catalog::text::to_go_bytes(t)))
                            }
                            Value::Blob(b) => format!("b:{}", hex(b)),
                        })
                        .collect();
                    println!(
                        "{v}\t{}\t{}",
                        cells.join(" "),
                        if ordered { "" } else { "~" }
                    );
                }
            }
            Ok(None) => println!("{v}\t!failed"),
            Err(e) => println!("{v}\t!{e}"),
        }
    }
}

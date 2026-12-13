//! Development aid: print what the evaluator returns for `SELECT * FROM <view>`.
//!
//!     cargo run --example evalview -- <db> <view>...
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
    for v in args.iter().skip(2) {
        match sqlite_catalog::Database::eval_table(&bytes, v) {
            Ok(Some((rows, ordered))) => {
                println!("{v}: ordered={ordered}");
                for r in rows {
                    println!("  {r:?}");
                }
            }
            Ok(None) => println!("{v}: statement failed"),
            Err(e) => println!("{v}: {e}"),
        }
    }
}

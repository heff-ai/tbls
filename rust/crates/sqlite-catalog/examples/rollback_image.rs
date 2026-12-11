//! `cargo run --example rollback_image -- <db> <out>`: write the database file as SQLite's
//! rollback of its hot `-journal` would leave it ([`sqlite_catalog::rolled_back_image`]),
//! computed in memory. Used by `drivers-sqlite-rs/tests/probes/journal_probe.py` (D10).

fn main() -> std::process::ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let (Some(db), Some(out)) = (args.get(1), args.get(2)) else {
        eprintln!("usage: rollback_image <db> <out>");
        return std::process::ExitCode::from(2);
    };
    match sqlite_catalog::rolled_back_image(db) {
        Ok(image) => match std::fs::write(out, image) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                std::process::ExitCode::from(1)
            }
        },
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::from(1)
        }
    }
}

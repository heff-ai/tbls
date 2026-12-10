//! `cargo run --example analyze -- [--maria] [--show|--hide] <driver dsn> <schema name>`:
//! print `output/json` of the analysis (or the error), for comparing with the Go probe.

use drivers_mysql_rs::{Error, Mysql, Options};

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = Options::default();
    let mut maria = false;
    args.retain(|a| match a.as_str() {
        "--maria" => {
            maria = true;
            false
        }
        "--show" => {
            opts.show_auto_increment = true;
            false
        }
        "--hide" => {
            opts.hide_auto_increment = true;
            false
        }
        _ => true,
    });
    let (Some(dsn), Some(name)) = (args.first(), args.get(1)) else {
        eprintln!("usage: analyze [--maria] [--show|--hide] <driver dsn> <schema name>");
        std::process::exit(2);
    };
    let result = if maria {
        Mysql::open_mariadb(dsn, opts)
    } else {
        Mysql::open(dsn, opts)
    }
    .and_then(|d| {
        let mut s = schema_rs::Schema::new();
        s.name = name.clone();
        d.analyze(&mut s).map(|()| s)
    });
    match result {
        Ok(s) => print!("{}", String::from_utf8_lossy(&s.to_json_output(false))),
        Err(Error::Go(m)) => println!("GO ERROR: {m}"),
        Err(e) => println!("UNSUPPORTED: {e}"),
    }
}

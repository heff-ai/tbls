//! Analyze a Snowflake DSN the way `tbls out -t json` reads it (for manual runs and the
//! HTTPS check): `cargo run --example analyze -- '<snowflake:// or sf:// URL>'`.
//! Prints the schema JSON, or `ERROR: <Go text>` / `UNSUPPORTED: <reason>`.

fn main() {
    let Some(url) = std::env::args().nth(1) else {
        eprintln!("usage: analyze <dsn>");
        std::process::exit(2);
    };
    let t = match datasource_rs::analyze(&datasource_rs::Dsn::new(url)) {
        Ok(datasource_rs::Analysis::Sql(t)) if t.kind == datasource_rs::DriverKind::Snowflake => t,
        Ok(_) => {
            eprintln!("not a Snowflake DSN");
            std::process::exit(2);
        }
        Err(e) => {
            println!("ERROR: {e}");
            return;
        }
    };
    match drivers_snowflake_rs::analyze_target(&t) {
        Ok(s) => print!("{}", String::from_utf8_lossy(&s.to_json_output(false))),
        Err(drivers_snowflake_rs::Error::Go(m)) => println!("ERROR: {m}"),
        Err(drivers_snowflake_rs::Error::Unsupported(r)) => println!("UNSUPPORTED: {r}"),
    }
}

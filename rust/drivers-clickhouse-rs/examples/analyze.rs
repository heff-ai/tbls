//! `cargo run --example analyze -- <tbls DSN>`: what `datasource.Analyze` + the driver
//! produce, printed through `output/json` (indented), or the error.
fn main() {
    let url = std::env::args().nth(1).unwrap_or_default();
    let target = match datasource_rs::analyze(&datasource_rs::Dsn::new(url)) {
        Ok(datasource_rs::Analysis::Sql(t)) => t,
        Ok(other) => {
            eprintln!("not a SQL target: {other:?}");
            std::process::exit(2);
        }
        Err(e) => {
            eprintln!("datasource: {e:?}");
            std::process::exit(2);
        }
    };
    let res = drivers_clickhouse_rs::ClickHouse::open_target(&target).and_then(|d| {
        let mut s = schema_rs::Schema::new();
        s.name = target.schema_name.clone();
        d.analyze(&mut s).map(|_| s)
    });
    match res {
        Ok(s) => print!("{}", String::from_utf8_lossy(&s.to_json_output(false))),
        Err(e) => {
            eprintln!("{e:?}");
            std::process::exit(1);
        }
    }
}

//! Debug aid: what the port answers for a tbls PostgreSQL DSN (`pg://...`): the table count,
//! Go's error text, or why it declines.
fn main() {
    let Some(url) = std::env::args().nth(1) else {
        return;
    };
    let t = match datasource_rs::analyze(&datasource_rs::Dsn::new(&url)) {
        Ok(datasource_rs::Analysis::Sql(t)) => t,
        Ok(_) => return println!("not a SQL datasource"),
        Err(e) => return println!("datasource: {e:?}"),
    };
    let r = drivers_postgres_rs::Postgres::open_target(&t).and_then(|p| {
        let mut s = schema_rs::Schema::new();
        p.analyze(&mut s).map(|()| s.tables.len())
    });
    println!("{r:?}");
}

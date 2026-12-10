//! Debug helper: run one query through the lib/pq port and print the raw rows.
//! `cargo run --example rawq -- '<lib/pq dsn>' '<sql>' [arg ...]`
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 3 {
        eprintln!("usage: rawq <dsn> <sql> [args]");
        return;
    }
    let mut c = match drivers_postgres_rs::Conn::open(&a[1]) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("open: {e:?}");
            return;
        }
    };
    let args: Vec<&str> = a[3..].iter().map(String::as_str).collect();
    match c.query(&a[2], &args) {
        Ok(r) => {
            println!("{:?}", r.columns);
            for row in &r.rows {
                let v: Vec<String> = row
                    .iter()
                    .map(|c| {
                        c.as_ref()
                            .map_or("NULL".into(), |b| String::from_utf8_lossy(b).into_owned())
                    })
                    .collect();
                println!("{v:?}");
            }
            println!("err: {:?}", r.err);
        }
        Err(e) => println!("query error: {e:?}"),
    }
}

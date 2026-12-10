fn main() {
    for a in std::env::args().skip(1) {
        println!("{a}\n  {:#?}", datasource_rs::analyze(&datasource_rs::Dsn::new(a.clone())));
    }
}

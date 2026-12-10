//! Run the scripted Redshift-like server of `tests/fake_redshift/server.rs` so the Go probe
//! can analyze it: `cargo run --example fake_redshift -- 55499`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../tests/fake_redshift/server.rs"]
mod server;

fn main() {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|p| p.parse().ok())
        .unwrap_or(55499);
    let port = server::start(port).expect("listen");
    eprintln!("fake redshift on 127.0.0.1:{port}");
    loop {
        std::thread::park();
    }
}

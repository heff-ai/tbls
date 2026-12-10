//! Serve the scripted DNS zone of `tests/support/dns.rs` on an address until killed (for the
//! Go probe, run where `/etc/resolv.conf` names that server):
//!
//!     cargo run --example mockdns -- 127.0.0.1:53

#[path = "../tests/support/dns.rs"]
mod dns;

fn main() {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:53".into());
    let local = dns::start(&addr, dns::zone());
    eprintln!("mockdns on {local}");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

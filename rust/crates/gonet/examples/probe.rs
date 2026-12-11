//! Differential probe (same interface as the Go probe used to prove this crate):
//! `probe dial <network> <address> [timeout-ms]` or `probe lookupip <host>`. Prints
//! `OK <remote>` / `OK [ips]`, Go's error text, or `UNSUPPORTED: <why>`. By default it
//! behaves as tbls' released Linux binaries (`netgo`); with `GONET_CGO=1` as a cgo build
//! without `netgo` (`System::cgo_resolver`, non-default).

use std::time::Duration;

/// The running system, as a cgo build without `netgo` when `GONET_CGO=1`.
fn system() -> Option<gonet::conf::System> {
    if std::env::var_os("GONET_CGO").is_some_and(|v| v == "1") {
        let mut s = gonet::conf::System::load();
        s.cgo_resolver = true;
        Some(s)
    } else {
        None
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |i: usize| args.get(i).cloned().unwrap_or_default();
    let out = match arg(1).as_str() {
        "dial" => {
            let d = gonet::Dialer {
                timeout: args
                    .get(4)
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(Duration::from_millis),
                system: system(),
                ..gonet::Dialer::default()
            };
            match d.dial(&arg(2), &arg(3)) {
                Ok(s) => match s.peer_addr() {
                    Ok(a) => format!("OK {}", gonet::ip::sockaddr_string(&a)),
                    Err(e) => format!("OK ? {e}"),
                },
                Err(gonet::Error::Go(t)) => t,
                Err(gonet::Error::Unsupported(t)) => format!("UNSUPPORTED: {t}"),
            }
        }
        "lookupip" => match (gonet::Dialer {
            system: system(),
            ..gonet::Dialer::default()
        })
        .lookup_ip(&arg(2))
        {
            Ok(ips) => format!(
                "OK [{}]",
                ips.iter()
                    .map(|i| i.go_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            Err(gonet::Error::Go(t)) => t,
            Err(gonet::Error::Unsupported(t)) => format!("UNSUPPORTED: {t}"),
        },
        _ => "usage: probe dial <network> <address> [timeout-ms] | probe lookupip <host>".into(),
    };
    println!("{out}");
}

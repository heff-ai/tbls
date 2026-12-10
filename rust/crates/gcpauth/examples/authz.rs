//! Prints what gcpauth resolves for a service with the real environment and network:
//! `cargo run --features gohttp --example authz -- bigquery|spanner`.
//! The token itself is never printed (only its first characters).
use std::sync::Arc;

use gcpauth::gohttp_transport::GoHttpTransport;
use gcpauth::{Ctx, Error, ProcessEnv, ProcessState, Service, SystemClock};

fn main() {
    let svc = std::env::args().nth(1).unwrap_or_default();
    let service = if svc == "spanner" {
        Service::Spanner
    } else {
        Service::Bigquery
    };
    let ctx = Ctx {
        http: Arc::new(GoHttpTransport::new()),
        env: Arc::new(ProcessEnv::default()),
        clock: Arc::new(SystemClock),
        process: ProcessState::global(),
    };
    let show = |e: Error| match e {
        Error::Go(t) => println!("error: {t}"),
        Error::Unsupported(u) => println!("unsupported: {u}"),
    };
    match gcpauth::client_auth(service, &ctx) {
        Err(e) => show(e),
        Ok(a) => match a.authorization_ex() {
            Ok(Some(h)) => println!(
                "ok: {}... quota={:?}",
                h.chars().take(12).collect::<String>(),
                a.quota_project()
            ),
            Ok(None) => println!("ok: no authentication"),
            Err(e) => {
                println!("bigquery-retryable: {}", e.retryable_for_bigquery());
                show(e.err)
            }
        },
    }
}

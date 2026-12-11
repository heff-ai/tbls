//! Offline `mongodb+srv://` tests: the scripted DNS server (`tests/support/dns.rs`) answers
//! the SRV, TXT and A questions through gonet's resolver (configured with
//! `nameserver 127.0.0.1`, the server mapped to a local port), the scripted MongoDB servers
//! (`tests/support/mock.rs`, scenario "srv") answer the rest. `tests/fixtures/srv/expected`
//! holds what Go gave for the same zone and servers (datasource.AnalyzeMongodb's body in a
//! mount namespace whose /etc/resolv.conf names the scripted DNS server): the error, the
//! output and the requests. Cases marked "random" pick a random mongos (`srvMaxHosts`), as
//! Go does: their requests are not compared.

#[path = "support/dns.rs"]
mod dns;
#[path = "support/mock.rs"]
mod mock;

use std::fs;
use std::path::Path;

use drivers_mongodb_rs::client::Client;
use drivers_mongodb_rs::srv::Resolver;
use drivers_mongodb_rs::{Error, Mongodb};
use gonet::conf::System;
use gonet::dns::Transport;
use schema_rs::Schema;

fn analyze(dsn: &str, dns: &Resolver) -> Result<Schema, Error> {
    // datasource.AnalyzeMongodb: the database is the URL path's only segment.
    let rest = dsn.split_once("://").unwrap().1;
    let path = rest.split_once('/').map_or("", |(_, p)| p);
    let db = path.split('?').next().unwrap();
    let client = Client::connect_with(dsn, dns)?;
    let m = Mongodb::open_client(client, db, 1000, false)?;
    let mut s = Schema::new();
    let r = m.analyze(&mut s);
    m.close();
    r.map(|()| s)
}

fn norm_rtt(e: &str) -> String {
    let mut out = String::new();
    let mut rest = e;
    while let Some(i) = rest.find("Average RTT: ") {
        out.push_str(&rest[..i + 13]);
        rest = &rest[i + 13..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        out.push_str("<rtt>");
        rest = &rest[digits..];
    }
    out.push_str(rest);
    out
}

#[test]
fn srv_matches_go() {
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/srv");
    let dns_addr = dns::start("127.0.0.1:0", dns::zone());
    let sys = System::with_files(
        "nameserver 127.0.0.1\n",
        "hosts: files dns\n",
        "127.0.0.1 localhost\n",
    );
    let t = Transport {
        server_map: vec![("127.0.0.1:53".to_string(), dns_addr)],
    };
    let resolver = Resolver::Custom(Box::new((sys, t)));
    let m = mock::start(mock::scenario("srv").unwrap());
    let cases: Vec<String> = fs::read_to_string(fx.join("cases.txt"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| l.split_whitespace().next().unwrap().to_string())
        .collect();
    let mut same = 0;
    for (n, dsn) in cases.iter().enumerate() {
        let exp: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(fx.join(format!("expected/{n:02}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(exp["dsn"].as_str(), Some(dsn.as_str()));
        m.clear();
        match (analyze(dsn, &resolver), exp["error"].as_str()) {
            (Err(Error::Go(e)), Some(want)) => assert_eq!(norm_rtt(&e), want, "case {n} {dsn}"),
            (Ok(s), None) => {
                let json = String::from_utf8(s.to_json_output(false)).unwrap();
                assert_eq!(Some(json.as_str()), exp["json"].as_str(), "case {n} {dsn}");
            }
            other => panic!("case {n} {dsn}: {other:?}"),
        }
        if exp["random"] != serde_json::Value::Bool(true) {
            // ADR-019: the handshake fields the port does not send are removed from Go's log.
            assert_eq!(
                m.log(),
                mock::adr019_go_log(exp["requests"].as_str().unwrap()),
                "case {n} {dsn}: requests"
            );
        }
        same += 1;
    }
    assert_eq!(same, cases.len());
    eprintln!("{same} mongodb+srv cases identical to Go");
}

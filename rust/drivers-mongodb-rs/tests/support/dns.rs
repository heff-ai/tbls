//! A scripted DNS server (UDP and TCP) for the `mongodb+srv://` tests: it answers SRV, TXT and
//! A questions from a fixed table (RFC 1035 / RFC 2782 message layout), NXDOMAIN otherwise.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;

/// One answer record.
#[derive(Clone, Debug)]
pub enum Rr {
    /// SRV priority, weight, port, target.
    Srv(u16, u16, u16, String),
    /// TXT character-strings.
    Txt(Vec<String>),
    A([u8; 4]),
}

/// The zone: (lower-case name with trailing dot, records).
pub type Zone = Vec<(String, Vec<Rr>)>;

fn name_bytes(n: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for l in n.trim_end_matches('.').split('.') {
        out.push(u8::try_from(l.len()).unwrap_or(0));
        out.extend_from_slice(l.as_bytes());
    }
    out.push(0);
    out
}

fn question(q: &[u8]) -> Option<(String, u16, usize)> {
    let mut off = 12;
    let mut labels = Vec::new();
    loop {
        let l = usize::from(*q.get(off)?);
        if l == 0 {
            break;
        }
        labels.push(String::from_utf8_lossy(q.get(off + 1..off + 1 + l)?).to_lowercase());
        off += 1 + l;
    }
    off += 1;
    let qt = u16::from_be_bytes([*q.get(off)?, *q.get(off + 1)?]);
    Some((format!("{}.", labels.join(".")), qt, off + 4))
}

/// The answer to a query.
pub fn answer(zone: &Zone, q: &[u8]) -> Option<Vec<u8>> {
    let (name, qt, qend) = question(q)?;
    let found = zone.iter().find(|(n, _)| *n == name);
    let mut answers = Vec::new();
    let mut an = 0u16;
    if let Some((_, rrs)) = found {
        for rr in rrs {
            let (t, data) = match (rr, qt) {
                (Rr::Srv(p, w, port, target), 33) => {
                    let mut d = Vec::new();
                    d.extend_from_slice(&p.to_be_bytes());
                    d.extend_from_slice(&w.to_be_bytes());
                    d.extend_from_slice(&port.to_be_bytes());
                    d.extend_from_slice(&name_bytes(target));
                    (33u16, d)
                }
                (Rr::Txt(parts), 16) => {
                    let mut d = Vec::new();
                    for p in parts {
                        d.push(u8::try_from(p.len()).unwrap_or(0));
                        d.extend_from_slice(p.as_bytes());
                    }
                    (16, d)
                }
                (Rr::A(a), 1) => (1, a.to_vec()),
                _ => continue,
            };
            answers.extend_from_slice(&[0xc0, 0x0c]);
            answers.extend_from_slice(&t.to_be_bytes());
            answers.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            answers.extend_from_slice(&u16::try_from(data.len()).unwrap_or(0).to_be_bytes());
            answers.extend_from_slice(&data);
            an += 1;
        }
    }
    let rcode: u16 = if found.is_some() { 0 } else { 3 };
    let flags: u16 = 0x8000 | 0x0400 | 0x0100 | 0x0080 | rcode;
    let mut m = Vec::new();
    m.extend_from_slice(q.get(..2)?);
    m.extend_from_slice(&flags.to_be_bytes());
    for c in [1u16, an, 0, 0] {
        m.extend_from_slice(&c.to_be_bytes());
    }
    m.extend_from_slice(q.get(12..qend)?);
    m.extend_from_slice(&answers);
    Some(m)
}

/// Serve `zone` on `addr` (UDP and TCP); returns the bound address.
pub fn start(addr: &str, zone: Zone) -> SocketAddr {
    let udp = UdpSocket::bind(addr).expect("bind DNS UDP");
    let local = udp.local_addr().expect("DNS addr");
    let tcp = TcpListener::bind(local).expect("bind DNS TCP");
    let zone = Arc::new(zone);
    let z = zone.clone();
    std::thread::spawn(move || {
        let mut b = [0u8; 1500];
        while let Ok((n, peer)) = udp.recv_from(&mut b) {
            if let Some(r) = b.get(..n).and_then(|q| answer(&z, q)) {
                let _ = udp.send_to(&r, peer);
            }
        }
    });
    std::thread::spawn(move || {
        for s in tcp.incoming() {
            let Ok(mut s) = s else { continue };
            let mut l = [0u8; 2];
            if s.read_exact(&mut l).is_err() {
                continue;
            }
            let mut q = vec![0u8; usize::from(u16::from_be_bytes(l))];
            if s.read_exact(&mut q).is_err() {
                continue;
            }
            if let Some(r) = answer(&zone, &q) {
                let mut out = u16::try_from(r.len()).unwrap_or(0).to_be_bytes().to_vec();
                out.extend_from_slice(&r);
                let _ = s.write_all(&out);
            }
        }
    });
    local
}

fn srv(p: u16, w: u16, port: u16, t: &str) -> Rr {
    Rr::Srv(p, w, port, t.to_string())
}

/// The zone of the SRV tests (`*.mock.test`, targets at 127.0.0.1).
pub fn zone() -> Zone {
    let a = |n: &str| (n.to_string(), vec![Rr::A([127, 0, 0, 1])]);
    vec![
        // A replica set seed list plus its TXT options.
        (
            "_mongodb._tcp.rs.mock.test.".into(),
            vec![
                srv(0, 0, 37102, "s1.mock.test."),
                srv(0, 0, 37101, "s2.mock.test."),
            ],
        ),
        (
            "rs.mock.test.".into(),
            vec![Rr::Txt(vec![
                "replicaSet=rs0&authSource=".into(),
                "admin".into(),
            ])],
        ),
        // A custom service name.
        (
            "_custom._tcp.rs.mock.test.".into(),
            vec![srv(0, 0, 37101, "s2.mock.test.")],
        ),
        // Mongos routers, ordered by priority.
        (
            "_mongodb._tcp.sh.mock.test.".into(),
            vec![
                srv(5, 0, 37112, "s4.mock.test."),
                srv(1, 0, 37111, "s3.mock.test."),
            ],
        ),
        // A target outside the domain.
        (
            "_mongodb._tcp.evil.mock.test.".into(),
            vec![srv(0, 0, 37101, "s1.example.org.")],
        ),
        // A TXT record with an option TXT may not set.
        (
            "_mongodb._tcp.badtxt.mock.test.".into(),
            vec![srv(0, 0, 37101, "s2.mock.test.")],
        ),
        (
            "badtxt.mock.test.".into(),
            vec![Rr::Txt(vec!["ssl=false".into()])],
        ),
        // Two TXT records.
        (
            "_mongodb._tcp.twotxt.mock.test.".into(),
            vec![srv(0, 0, 37101, "s2.mock.test.")],
        ),
        (
            "twotxt.mock.test.".into(),
            vec![
                Rr::Txt(vec!["replicaSet=rs0".into()]),
                Rr::Txt(vec!["authSource=admin".into()]),
            ],
        ),
        // A TXT record without "=".
        (
            "_mongodb._tcp.oddtxt.mock.test.".into(),
            vec![srv(0, 0, 37101, "s2.mock.test.")],
        ),
        (
            "oddtxt.mock.test.".into(),
            vec![Rr::Txt(vec!["replicaSet".into()])],
        ),
        // An empty answer for the SRV name.
        (
            "_mongodb._tcp.empty.mock.test.".into(),
            vec![Rr::A([127, 0, 0, 1])],
        ),
        a("s1.mock.test."),
        a("s2.mock.test."),
        a("s3.mock.test."),
        a("s4.mock.test."),
    ]
}

//! Go's error texts, reproduced with given resolver files and a scripted DNS server.
//!
//! Every expected text below is what Go 1.27.3's `net` (a cgo-enabled build, like tbls)
//! printed for the same `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf` and DNS
//! answers: the differential run that proved this crate used mount namespaces to give a Go
//! probe and the Rust probe (`examples/probe.rs`) the same files and DNS servers. Here the
//! files are given as text and the configured servers are mapped to a local test server, so
//! the tests run on any machine.
#![cfg(target_os = "linux")]

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use gonet::conf::System;
use gonet::dns::Transport;
use gonet::{Dialer, Error};

/// What the scripted server answers.
#[derive(Clone, Default)]
struct Reply {
    rcode: u16,
    no_ra: bool,
    aa: bool,
    a: Vec<[u8; 4]>,
    aaaa: Vec<[u8; 16]>,
    cname_first: bool,
    tc_udp: bool,
    drop: bool,
    qd2: bool,
    wrong_id_first: bool,
    opt_rcode: Option<u8>,
    tcp_close: bool,
}

fn nx() -> Reply {
    Reply {
        rcode: 3,
        ..Reply::default()
    }
}

type Script = Arc<dyn Fn(&str, u16) -> Reply + Send + Sync>;

fn name_at(m: &[u8]) -> Option<(String, u16, usize)> {
    let mut off = 12;
    let mut labels = Vec::new();
    loop {
        let l = usize::from(*m.get(off)?);
        if l == 0 {
            break;
        }
        labels.push(String::from_utf8_lossy(m.get(off + 1..off + 1 + l)?).into_owned());
        off += 1 + l;
    }
    off += 1;
    let qt = u16::from_be_bytes([*m.get(off)?, *m.get(off + 1)?]);
    Some((format!("{}.", labels.join(".")), qt, off + 4))
}

fn build(q: &[u8], r: &Reply, tcp: bool) -> Vec<Vec<u8>> {
    let Some((_, _, qend)) = name_at(q) else {
        return Vec::new();
    };
    let question = q.get(12..qend).unwrap_or_default();
    let mut flags: u16 = 0x8000 | 0x0100 | (r.rcode & 0xF);
    if !r.no_ra {
        flags |= 0x0080;
    }
    if r.aa {
        flags |= 0x0400;
    }
    let mut answers = Vec::new();
    let mut an = 0u16;
    if r.tc_udp && !tcp {
        flags |= 0x0200;
    } else {
        let mut rr = |t: u16, data: &[u8]| {
            answers.extend_from_slice(&[0xc0, 0x0c]);
            answers.extend_from_slice(&t.to_be_bytes());
            answers.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            answers.extend_from_slice(&u16::try_from(data.len()).unwrap_or(0).to_be_bytes());
            answers.extend_from_slice(data);
            an += 1;
        };
        if r.cname_first {
            rr(5, b"\x04real\x07example\x00");
        }
        for a in &r.a {
            rr(1, a);
        }
        for a in &r.aaaa {
            rr(28, a);
        }
    }
    let qd: u16 = if r.qd2 { 2 } else { 1 };
    let ar: u16 = u16::from(r.opt_rcode.is_some());
    let mut m = Vec::new();
    m.extend_from_slice(q.get(..2).unwrap_or_default());
    m.extend_from_slice(&flags.to_be_bytes());
    for c in [qd, an, 0, ar] {
        m.extend_from_slice(&c.to_be_bytes());
    }
    for _ in 0..qd {
        m.extend_from_slice(question);
    }
    m.extend_from_slice(&answers);
    if let Some(x) = r.opt_rcode {
        m.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, x, 0, 0, 0, 0, 0]);
    }
    let mut out = Vec::new();
    if r.wrong_id_first {
        let mut w = m.clone();
        if let Some(b) = w.get_mut(1) {
            *b = b.wrapping_add(1);
        }
        out.push(w);
    }
    out.push(m);
    out
}

/// A scripted DNS server on 127.0.0.1 (UDP and TCP on one port).
fn server(script: Script) -> SocketAddr {
    let (tcp, udp) = loop {
        let Ok(t) = TcpListener::bind("127.0.0.1:0") else {
            continue;
        };
        let Ok(a) = t.local_addr() else {
            continue;
        };
        if let Ok(u) = UdpSocket::bind(a) {
            break (t, u);
        }
    };
    let addr = tcp
        .local_addr()
        .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 0)));
    let s2 = Arc::clone(&script);
    std::thread::spawn(move || {
        let mut b = [0u8; 2048];
        while let Ok((n, from)) = udp.recv_from(&mut b) {
            let q = b.get(..n).unwrap_or_default();
            let Some((name, qt, _)) = name_at(q) else {
                continue;
            };
            let r = s2(&name, qt);
            if r.drop {
                continue;
            }
            for m in build(q, &r, false) {
                let _ = udp.send_to(&m, from);
            }
        }
    });
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for c in tcp.incoming() {
            let Ok(mut c) = c else { continue };
            let script = Arc::clone(&script);
            std::thread::spawn(move || {
                let mut l = [0u8; 2];
                if c.read_exact(&mut l).is_err() {
                    return;
                }
                let mut q = vec![0u8; usize::from(u16::from_be_bytes(l))];
                if c.read_exact(&mut q).is_err() {
                    return;
                }
                let Some((name, qt, _)) = name_at(&q) else {
                    return;
                };
                let r = script(&name, qt);
                if r.tcp_close {
                    return;
                }
                if let Some(m) = build(&q, &r, true).pop() {
                    let mut out = u16::try_from(m.len()).unwrap_or(0).to_be_bytes().to_vec();
                    out.extend_from_slice(&m);
                    let _ = c.write_all(&out);
                }
            });
        }
    });
    addr
}

/// A dialer on the given files whose configured servers all go to `script`.
fn dialer(resolv: &str, nss: &str, hosts: &str, script: Script) -> Dialer {
    let addr = server(script);
    let sys = System::with_files(resolv, nss, hosts);
    let servers = gonet::conf::dns_read_config(&sys.resolv_conf, None).servers;
    Dialer {
        system: Some(sys),
        transport: Transport {
            server_map: servers.into_iter().map(|s| (s, addr)).collect(),
        },
        ..Dialer::default()
    }
}

fn text(r: gonet::Result<std::net::TcpStream>) -> String {
    match r {
        Ok(s) => format!(
            "OK {}",
            s.peer_addr()
                .map(|a| gonet::ip::sockaddr_string(&a))
                .unwrap_or_default()
        ),
        Err(Error::Go(t)) => t,
        Err(Error::Unsupported(t)) => format!("UNSUPPORTED: {t}"),
    }
}

fn lookup(d: &Dialer, host: &str) -> String {
    match d.lookup_ip(host) {
        Ok(ips) => format!(
            "OK [{}]",
            ips.iter()
                .map(|i| i.go_string())
                .collect::<Vec<_>>()
                .join(" ")
        ),
        Err(Error::Go(t)) => t,
        Err(Error::Unsupported(t)) => format!("UNSUPPORTED: {t}"),
    }
}

/// A port on 127.0.0.1 with no listener.
fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0");
    l.and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(1)
}

/// A port on 127.0.0.1 that accepts.
fn open_port() -> u16 {
    let Ok(l) = TcpListener::bind("127.0.0.1:0") else {
        return 1;
    };
    let p = l.local_addr().map(|a| a.port()).unwrap_or(1);
    std::thread::spawn(move || for _ in l.incoming() {});
    p
}

const MACHINE_RESOLV: &str =
    "nameserver 203.0.113.53\nnameserver 10.255.255.53\noptions timeout:2 attempts:3\n";
const MACHINE_HOSTS: &str = "127.0.0.1 localhost\n127.0.0.1 runsc\n127.0.0.1 vm\n";
const MACHINE_NSS: &str =
    "passwd:         files\nhosts:          files dns\nnetworks:       files\n";
const NS2: &str = "nameserver 127.0.0.2\n";
const NSS: &str = "hosts: files dns\n";
const HOSTS: &str = "127.0.0.1 localhost\n";

/// The recorded tbls cases (`example-001-doc`, `example-004-diff`, `example-020-doc`,
/// `trap-238-diff`, `trap-250-doc`): DNS failures and a refused connection.
#[test]
fn recorded_cases() {
    let d = dialer(
        MACHINE_RESOLV,
        MACHINE_NSS,
        MACHINE_HOSTS,
        Arc::new(|_, _| nx()),
    );
    for h in ["hostname", "local", "production"] {
        assert_eq!(
            text(d.dial("tcp", &format!("{h}:5432"))),
            format!("dial tcp: lookup {h} on 203.0.113.53:53: no such host")
        );
    }
    let p = closed_port();
    assert_eq!(
        text(d.dial("tcp", &format!("localhost:{p}"))),
        format!("dial tcp 127.0.0.1:{p}: connect: connection refused")
    );
    assert_eq!(
        lookup(&d, "nohost"),
        "lookup nohost on 203.0.113.53:53: no such host"
    );
}

#[test]
fn rcodes() {
    let cases: Vec<(Reply, &str)> = vec![
        (nx(), "no such host"),
        (
            Reply {
                rcode: 2,
                ..Reply::default()
            },
            "server misbehaving",
        ),
        (
            Reply {
                rcode: 5,
                ..Reply::default()
            },
            "server misbehaving",
        ),
        (
            Reply {
                rcode: 4,
                ..Reply::default()
            },
            "server misbehaving",
        ),
        (
            Reply {
                no_ra: true,
                ..Reply::default()
            },
            "lame referral",
        ),
        (
            Reply {
                no_ra: true,
                aa: true,
                ..Reply::default()
            },
            "no such host",
        ),
        (Reply::default(), "no such host"),
        (
            Reply {
                opt_rcode: Some(1),
                ..Reply::default()
            },
            "server misbehaving",
        ),
        (
            Reply {
                opt_rcode: Some(0),
                ..nx()
            },
            "no such host",
        ),
        (
            Reply {
                wrong_id_first: true,
                ..nx()
            },
            "no such host",
        ),
        (Reply { qd2: true, ..nx() }, "invalid DNS response"),
        (
            Reply {
                tc_udp: true,
                tcp_close: true,
                ..nx()
            },
            "EOF",
        ),
    ];
    for (reply, err) in cases {
        let d = dialer(
            &format!("{NS2}options timeout:1 attempts:1\n"),
            NSS,
            HOSTS,
            Arc::new(move |_, _| reply.clone()),
        );
        for (net, host) in [
            ("tcp", "db"),
            ("tcp4", "db"),
            ("tcp6", "db"),
            ("tcp", "db.example.com"),
        ] {
            assert_eq!(
                text(d.dial(net, &format!("{host}:5432"))),
                format!("dial {net}: lookup {host} on 127.0.0.2:53: {err}")
            );
        }
        assert_eq!(
            lookup(&d, "db"),
            format!("lookup db on 127.0.0.2:53: {err}")
        );
    }
}

#[test]
fn answers_and_dials() {
    let (open, closed) = (open_port(), closed_port());
    let d = dialer(
        NS2,
        NSS,
        HOSTS,
        Arc::new(|name, qt| match (name, qt) {
            ("db.", 1) => Reply {
                a: vec![[127, 0, 0, 1]],
                ..Reply::default()
            },
            ("v6.", 28) => Reply {
                aaaa: vec![ipv6("2001:db8::1")],
                ..Reply::default()
            },
            ("dual.", 1) => Reply {
                a: vec![[127, 0, 0, 1]],
                ..Reply::default()
            },
            ("dual.", 28) => Reply {
                aaaa: vec![ipv6("2001:db8::1"), ipv6("::1")],
                ..Reply::default()
            },
            ("multi.", 1) => Reply {
                a: vec![
                    [127, 0, 0, 3],
                    [127, 0, 0, 1],
                    [10, 1, 2, 3],
                    [169, 254, 1, 1],
                ],
                ..Reply::default()
            },
            ("mapped.", 28) => Reply {
                aaaa: vec![ipv6("::ffff:127.0.0.1")],
                ..Reply::default()
            },
            ("cname.", 1) => Reply {
                cname_first: true,
                a: vec![[127, 0, 0, 1]],
                ..Reply::default()
            },
            ("tc.", 1) => Reply {
                tc_udp: true,
                a: vec![[127, 0, 0, 1]],
                ..Reply::default()
            },
            (_, _) => Reply::default(),
        }),
    );
    assert_eq!(
        text(d.dial("tcp", &format!("db:{open}"))),
        format!("OK 127.0.0.1:{open}")
    );
    assert_eq!(
        text(d.dial("tcp", &format!("db:{closed}"))),
        format!("dial tcp 127.0.0.1:{closed}: connect: connection refused")
    );
    assert_eq!(lookup(&d, "db"), "OK [127.0.0.1]");
    assert_eq!(
        text(d.dial("tcp6", &format!("db:{open}"))),
        format!("dial tcp6: lookup db on 127.0.0.2:53: no such host")
    );
    assert_eq!(
        text(d.dial("tcp4", &format!("v6:{open}"))),
        "dial tcp4: lookup v6 on 127.0.0.2:53: no such host"
    );
    assert_eq!(
        text(d.dial("tcp", &format!("dual:{open}"))),
        format!("OK 127.0.0.1:{open}")
    );
    assert_eq!(
        text(d.dial("tcp", &format!("dual:{closed}"))),
        format!("dial tcp 127.0.0.1:{closed}: connect: connection refused")
    );
    assert_eq!(
        text(d.dial("tcp", &format!("multi:{closed}"))),
        format!("dial tcp 127.0.0.3:{closed}: connect: connection refused")
    );
    assert_eq!(
        lookup(&d, "multi"),
        "OK [127.0.0.3 127.0.0.1 10.1.2.3 169.254.1.1]"
    );
    assert_eq!(
        text(d.dial("tcp", &format!("mapped:{closed}"))),
        format!("dial tcp 127.0.0.1:{closed}: connect: connection refused")
    );
    assert_eq!(
        text(d.dial("tcp", &format!("cname:{open}"))),
        format!("OK 127.0.0.1:{open}")
    );
    assert_eq!(
        text(d.dial("tcp", &format!("tc:{open}"))),
        format!("OK 127.0.0.1:{open}")
    );
}

fn ipv6(s: &str) -> [u8; 16] {
    s.parse::<std::net::Ipv6Addr>()
        .map(|a| a.octets())
        .unwrap_or([0; 16])
}

#[test]
fn search_lists_and_files() {
    let open = open_port();
    let script: Script = Arc::new(|name, qt| match (name, qt) {
        ("db.corp.internal.", 1) => Reply {
            a: vec![[127, 0, 0, 1]],
            ..Reply::default()
        },
        ("db.corp.internal.", 28) => Reply::default(),
        ("db2.example.com.", _) => Reply {
            rcode: 2,
            ..Reply::default()
        },
        _ => nx(),
    });
    let d = dialer(
        "nameserver 127.0.0.2\nsearch example.com corp.internal .\n",
        NSS,
        HOSTS,
        Arc::clone(&script),
    );
    assert_eq!(
        text(d.dial("tcp", &format!("db:{open}"))),
        format!("OK 127.0.0.1:{open}")
    );
    // The error of the name as given wins over the search names' errors.
    assert_eq!(
        text(d.dial("tcp", "db2:5432")),
        "dial tcp: lookup db2 on 127.0.0.2:53: no such host"
    );
    let d = dialer(
        "nameserver 127.0.0.2\nsearch example.com\noptions ndots:2\n",
        NSS,
        HOSTS,
        Arc::new(|name, _| match name {
            "db.x." => Reply {
                rcode: 2,
                ..Reply::default()
            },
            "db.example.com." => Reply {
                rcode: 5,
                ..Reply::default()
            },
            _ => nx(),
        }),
    );
    assert_eq!(lookup(&d, "db"), "lookup db on 127.0.0.2:53: no such host");
    assert_eq!(
        lookup(&d, "db.x"),
        "lookup db.x on 127.0.0.2:53: server misbehaving"
    );
    // /etc/hosts and nsswitch.conf.
    let hosts =
        "127.0.0.1 localhost\n127.0.0.1 dbhost alias.example.com # c\n::1 v6host\n0127.0.0.1 bad\n";
    let d = dialer(NS2, NSS, hosts, Arc::new(|_, _| nx()));
    assert_eq!(
        text(d.dial("tcp", &format!("DBHOST:{open}"))),
        format!("OK 127.0.0.1:{open}")
    );
    assert_eq!(lookup(&d, "alias.example.com."), "OK [127.0.0.1]");
    assert_eq!(
        lookup(&d, "bad"),
        "lookup bad on 127.0.0.2:53: no such host"
    );
    let d = dialer(
        NS2,
        "hosts: dns files\n",
        "127.0.0.1 dbhost\n",
        Arc::new(|_, _| nx()),
    );
    assert_eq!(
        text(d.dial("tcp", &format!("dbhost:{open}"))),
        format!("OK 127.0.0.1:{open}")
    );
    let d = dialer(
        NS2,
        "hosts: files\n",
        "127.0.0.1 dbhost\n",
        Arc::new(|_, _| nx()),
    );
    assert_eq!(
        text(d.dial("tcp", "nope:1")),
        "dial tcp: lookup nope: no such host"
    );
    let d = dialer(
        NS2,
        "hosts: dns\n",
        "127.0.0.1 dbhost\n",
        Arc::new(|_, _| nx()),
    );
    assert_eq!(
        text(d.dial("tcp", "dbhost:1")),
        "dial tcp: lookup dbhost on 127.0.0.2:53: no such host"
    );
}

#[test]
fn addresses_and_names() {
    let d = dialer(NS2, NSS, HOSTS, Arc::new(|_, _| nx()));
    let open = open_port();
    let cases = [
        (
            "foo",
            "dial tcp: address foo: missing port in address".to_string(),
        ),
        (
            "foo:99999",
            "dial tcp: address 99999: invalid port".to_string(),
        ),
        (
            "127.0.0.1:-1",
            "dial tcp: address -1: invalid port".to_string(),
        ),
        ("", "dial tcp: missing address".to_string()),
        (
            "[::1:1",
            "dial tcp: address [::1:1: missing ']' in address".to_string(),
        ),
        (
            "a]:1",
            "dial tcp: address a]:1: unexpected ']' in address".to_string(),
        ),
        (
            "a:b:1",
            "dial tcp: address a:b:1: too many colons in address".to_string(),
        ),
        (
            "héllo:5432",
            "dial tcp: lookup héllo: no such host".to_string(),
        ),
        ("a..b:1", "dial tcp: lookup a..b: no such host".to_string()),
        ("123:1", "dial tcp: lookup 123: no such host".to_string()),
        (
            "1.2.3.4.5:1",
            "dial tcp: lookup 1.2.3.4.5: no such host".to_string(),
        ),
        (
            "127.0.0.01:1",
            "dial tcp: lookup 127.0.0.01: no such host".to_string(),
        ),
        (
            "x.onion:1",
            "dial tcp: address x.onion: no suitable address found".to_string(),
        ),
        (
            "under_score:1",
            "dial tcp: lookup under_score on 127.0.0.2:53: no such host".to_string(),
        ),
        (
            "db.:1",
            "dial tcp: lookup db. on 127.0.0.2:53: no such host".to_string(),
        ),
        (
            &*format!("[::ffff:127.0.0.1]:{open}"),
            format!("OK 127.0.0.1:{open}"),
        ),
        (
            &*format!("127.0.0.1:+{open}"),
            format!("OK 127.0.0.1:{open}"),
        ),
    ];
    for (addr, want) in cases {
        assert_eq!(text(d.dial("tcp", addr)), want, "{addr}");
    }
    assert_eq!(
        text(d.dial("tcp4", "[::1]:5")),
        "dial tcp4: address ::1: no suitable address found"
    );
}

/// A dialer whose system has extra settings (environment, module availability).
fn dialer_with(
    resolv: &str,
    nss: &str,
    hosts: &str,
    script: Script,
    f: impl FnOnce(&mut System),
) -> Dialer {
    let mut d = dialer(resolv, nss, hosts, script);
    if let Some(s) = d.system.as_mut() {
        f(s);
    }
    d
}

/// The cgo resolver (glibc's `getaddrinfo`, reproduced) of a cgo build without `netgo`
/// (the non-default `System::cgo_resolver`): Go's texts from the differential run against
/// such a build (`netdns=cgo`, unknown resolv.conf options, nsswitch sources Go leaves to
/// libc).
#[test]
fn cgo_resolver() {
    // `GODEBUG=netdns=cgo` is no longer read (D6); `LOCALDOMAIN` defined for Go but not
    // for glibc (`System::env`) sends every lookup to the cgo resolver in the same way.
    let cgo = |s: &mut System| {
        s.cgo_resolver = true;
        s.localdomain_defined = true;
    };
    // NXDOMAIN, SERVFAIL, no server: glibc's errors carry no server.
    let d = dialer_with(NS2, NSS, HOSTS, Arc::new(|_, _| nx()), cgo);
    assert_eq!(
        text(d.dial("tcp", "db:1")),
        "dial tcp: lookup db: no such host"
    );
    let d = dialer_with(
        &format!("{NS2}options timeout:1 attempts:1\n"),
        NSS,
        HOSTS,
        Arc::new(|_, _| Reply {
            rcode: 2,
            ..Reply::default()
        }),
        cgo,
    );
    assert_eq!(
        text(d.dial("tcp", "db:1")),
        "dial tcp: lookup db: Temporary failure in name resolution"
    );
    // Unknown options send Go to libc, which ignores them.
    let d = dialer_with(
        "nameserver 127.0.0.2\noptions inet6\n",
        NSS,
        HOSTS,
        Arc::new(|n, t| {
            if n == "db." && t == 1 {
                Reply {
                    a: vec![[127, 0, 0, 1]],
                    ..Reply::default()
                }
            } else {
                Reply::default()
            }
        }),
        cgo,
    );
    assert_eq!(lookup(&d, "db"), "OK [127.0.0.1]");
    // inet_aton forms glibc accepts and Go does not parse.
    let d = dialer_with(NS2, NSS, HOSTS, Arc::new(|_, _| nx()), cgo);
    assert_eq!(lookup(&d, "127.1"), "OK [127.0.0.1]");
    assert_eq!(lookup(&d, "0x7f000001"), "OK [127.0.0.1]");
    assert_eq!(lookup(&d, "1.2.3.04"), "OK [1.2.3.4]");
    assert_eq!(
        text(d.dial("tcp6", "127.1:1")),
        "dial tcp6: address 127.1: no suitable address found"
    );
    assert_eq!(
        text(d.dial("tcp4", "[fe80::1%]:1")),
        "dial tcp4: lookup fe80::1%: Address family for hostname not supported"
    );
    // A module dlopen cannot find, last in the list: EAI_SYSTEM with EBUSY.
    let absent = |s: &mut System| {
        cgo(s);
        s.module_override = vec![(b"foo".to_vec(), gonet::glibc::conf::Module::Absent)];
    };
    let d = dialer_with(
        NS2,
        "hosts: files dns foo\n",
        HOSTS,
        Arc::new(|_, _| nx()),
        absent,
    );
    assert_eq!(
        text(d.dial("tcp", "nope:1")),
        "dial tcp: lookup nope: device or resource busy"
    );
    // ... and first: dns answers.
    let d = dialer_with(
        NS2,
        "hosts: foo files dns\n",
        HOSTS,
        Arc::new(|_, _| nx()),
        absent,
    );
    assert_eq!(
        text(d.dial("tcp", "nope:1")),
        "dial tcp: lookup nope: no such host"
    );
    // mdns4_minimal (absent) before dns: Go goes to libc only for .local names.
    let d = dialer_with(
        NS2,
        "hosts: files mdns4_minimal [NOTFOUND=return] dns\n",
        HOSTS,
        Arc::new(|_, _| nx()),
        |s| {
            s.cgo_resolver = true;
            s.module_override = vec![(
                b"mdns4_minimal".to_vec(),
                gonet::glibc::conf::Module::Absent,
            )]
        },
    );
    assert_eq!(
        text(d.dial("tcp", "x.local:1")),
        "dial tcp: lookup x.local: no such host"
    );
    // Named ports: libc's /etc/services, then Go's own table.
    let d = dialer_with(NS2, NSS, HOSTS, Arc::new(|_, _| nx()), |s| {
        s.cgo_resolver = true;
        s.services = gonet::conf::FileState::text("mydb 1/tcp\nhex 0x10/tcp\n");
    });
    assert_eq!(
        text(d.dial("tcp", "127.0.0.1:nope")),
        "dial tcp: lookup tcp/nope: unknown port"
    );
    assert_eq!(
        text(d.dial("tcp4", "127.0.0.1:nope")),
        "dial tcp4: lookup tcp4/nope: unknown port"
    );
    let p = closed_port();
    let d = dialer_with(NS2, NSS, HOSTS, Arc::new(|_, _| nx()), |s| {
        s.cgo_resolver = true;
        s.services = gonet::conf::FileState::text(&format!("mydb {p}/tcp\n"));
    });
    assert_eq!(
        text(d.dial("tcp", "127.0.0.1:MYDB")),
        format!("dial tcp 127.0.0.1:{p}: connect: connection refused")
    );
}

/// tbls' released Linux binaries (`netgo`, the default): what the cgo build left to glibc
/// is Go's own resolver's (texts from the differential run against a `netgo` build of tbls,
/// `tests/probes/netgo_probe.py`).
#[test]
fn netgo_build() {
    // Unknown resolv.conf options, nsswitch sources other than files/dns, names with `%`:
    // Go's resolver, its texts name the server.
    let d = dialer(
        "nameserver 127.0.0.2\noptions inet6\n",
        NSS,
        HOSTS,
        Arc::new(|_, _| nx()),
    );
    assert_eq!(
        text(d.dial("tcp", "db:1")),
        "dial tcp: lookup db on 127.0.0.2:53: no such host"
    );
    for nss in [
        "hosts: files resolve [!UNAVAIL=return] dns\n",
        "hosts: files mdns4_minimal [NOTFOUND=return] dns myhostname\n",
        "hosts: files dns [!UNAVAIL=return]\n",
        "hosts files dns\n",
    ] {
        let d = dialer(NS2, nss, HOSTS, Arc::new(|_, _| nx()));
        assert_eq!(
            text(d.dial("tcp", "x.local:1")),
            "dial tcp: lookup x.local on 127.0.0.2:53: no such host",
            "{nss}"
        );
    }
    // glibc's inet_aton forms are all-numeric names to Go (`isDomainName` is false).
    let d = dialer(NS2, NSS, HOSTS, Arc::new(|_, _| nx()));
    assert_eq!(lookup(&d, "127.1"), "lookup 127.1: no such host");
    assert_eq!(
        text(d.dial("tcp", "a%b:1")),
        "dial tcp: lookup a%b: no such host"
    );
    // LOCALDOMAIN, RES_OPTIONS and HOSTALIASES are glibc's: Go's resolver ignores them.
    let d = dialer_with(NS2, NSS, HOSTS, Arc::new(|_, _| nx()), |s| {
        s.localdomain_defined = true;
        s.res_options = "ndots:5 attempts:9".into();
        s.hostaliases = "/nonexistent".into();
        s.env = vec![
            ("LOCALDOMAIN".into(), b"example.com".to_vec()),
            ("RES_OPTIONS".into(), b"ndots:5 attempts:9".to_vec()),
            ("HOSTALIASES".into(), b"/nonexistent".to_vec()),
        ];
    });
    assert_eq!(
        text(d.dial("tcp", "db:1")),
        "dial tcp: lookup db on 127.0.0.2:53: no such host"
    );
    // Named ports: Go's own table and /etc/services only.
    let p = closed_port();
    let d = dialer_with(NS2, NSS, HOSTS, Arc::new(|_, _| nx()), |s| {
        s.services = gonet::conf::FileState::text(&format!("mydb {p}/tcp\n"));
    });
    assert_eq!(
        text(d.dial("tcp", "127.0.0.1:nope")),
        "dial tcp: lookup tcp/nope: unknown port"
    );
    // `lookupPortMap` lower-cases the service.
    for svc in ["mydb", "MYDB"] {
        assert_eq!(
            text(d.dial("tcp", &format!("127.0.0.1:{svc}"))),
            format!("dial tcp 127.0.0.1:{p}: connect: connection refused")
        );
    }
}

/// `rotate` in Go's resolver: the AAAA goroutine starts first and draws the first server.
#[test]
fn rotate() {
    let d = dialer(
        "nameserver 127.0.0.2\nnameserver 127.0.0.3\noptions rotate\n",
        NSS,
        HOSTS,
        Arc::new(|_, _| nx()),
    );
    let t = text(d.dial("tcp", "db:1"));
    assert!(
        t == "dial tcp: lookup db on 127.0.0.3:53: no such host"
            || t == "dial tcp: lookup db on 127.0.0.2:53: no such host",
        "{t}"
    );
}

#[test]
fn timeouts() {
    let d = dialer(
        &format!("{NS2}options timeout:1 attempts:1\n"),
        NSS,
        HOSTS,
        Arc::new(|_, _| Reply {
            drop: true,
            ..Reply::default()
        }),
    );
    let t = text(d.dial("tcp", "db:5432"));
    // Go: `dial tcp: lookup db on 127.0.0.2:53: read udp 127.0.0.1:<port>-><server>: i/o timeout`
    // (the peer is the socket's: here the test server).
    assert!(
        t.starts_with("dial tcp: lookup db on 127.0.0.2:53: read udp 127.0.0.1:"),
        "{t}"
    );
    assert!(t.ends_with(": i/o timeout"), "{t}");
    // With a dial deadline shorter than the resolver's timeout, the lookup is cut short.
    let d = dialer(
        &format!("{NS2}options timeout:5\n"),
        NSS,
        HOSTS,
        Arc::new(|_, _| Reply {
            drop: true,
            ..Reply::default()
        }),
    );
    let d = Dialer {
        timeout: Some(Duration::from_millis(500)),
        ..d
    };
    assert_eq!(
        text(d.dial("tcp", "db:5432")),
        "dial tcp: lookup db: i/o timeout"
    );
}

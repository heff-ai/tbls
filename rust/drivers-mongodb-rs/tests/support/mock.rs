//! A scripted MongoDB server for differential tests: it answers the legacy `OP_QUERY` hello
//! and `OP_MSG` commands from fixed data (written from the MongoDB wire protocol and command
//! documentation and from what mongod 4.4 answers), and records what each application
//! connection sends, normalized (random session ids, nonces and cursor ids replaced), so the
//! Go driver (through the Go probe) and the port can be run against the same servers and
//! their requests compared. Used by `tests/mock.rs` and `examples/mockmongo.rs`.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use drivers_mongodb_rs::bson::{Bson, Document, decode_document_prefix, encode_document};

/// How a server authenticates.
#[derive(Clone, Debug)]
pub enum Auth {
    None,
    /// PLAIN on `$external` with this user and password.
    Plain(String, String),
    /// MONGODB-AWS: answers the first message with the client nonce + 32 fixed bytes and this
    /// STS host, then accepts any final message (it is recorded).
    Aws(String),
}

/// One collection: name, documents, index specifications.
#[derive(Clone, Debug)]
pub struct Coll {
    pub name: String,
    pub docs: Vec<Document>,
    pub indexes: Vec<Document>,
}

/// A command failure injected for one command name.
#[derive(Clone, Debug, Default)]
pub struct Fail {
    pub command: String,
    pub code: i32,
    pub code_name: String,
    pub errmsg: String,
    /// How many times it fails (shared by every connection; reset by `Mock::clear`) and the
    /// initial count; `None`: always.
    pub times: Option<(Arc<AtomicUsize>, usize)>,
    /// `errorLabels` of the reply.
    pub labels: Vec<&'static str>,
    /// The reply carries a `topologyVersion` (processId + counter).
    pub topology_version: bool,
}

impl Fail {
    fn new(command: &str, code: i32, code_name: &str, errmsg: &str) -> Fail {
        Fail {
            command: command.into(),
            code,
            code_name: code_name.into(),
            errmsg: errmsg.into(),
            ..Fail::default()
        }
    }

    fn times(mut self, n: usize) -> Fail {
        self.times = Some((Arc::new(AtomicUsize::new(n)), n));
        self
    }

    /// Whether this request fails (and counts it).
    fn fires(&self) -> bool {
        match &self.times {
            None => true,
            Some((n, _)) => n
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                .is_ok(),
        }
    }
}

/// TLS on a scripted server: the certificate-and-key PEM file (under
/// `tests/fixtures/tls`) and whether a client certificate is requested.
#[derive(Clone, Debug)]
pub struct Tls {
    pub cert_key: String,
    pub request_client_cert: bool,
    /// A DER OCSP response (file under `tests/fixtures/tls`) stapled to the certificate.
    pub staple: Option<String>,
}

/// One scripted server.
#[derive(Clone, Debug)]
pub struct Server {
    pub port: u16,
    pub tls: Option<Tls>,
    pub hello: Document,
    pub auth: Auth,
    pub colls: Vec<Coll>,
    pub fails: Vec<Fail>,
    /// Close every connection right after accepting it.
    pub refuse: bool,
    /// Wire compressors the server supports (mongod's `networkMessageCompressors`): its
    /// hello lists the ones the client asked for, and it answers compressed requests
    /// compressed with the same compressor.
    pub compressors: Vec<&'static str>,
    /// Not a MongoDB server: the scripted OCSP responder (HTTP; `POST /<name>` answers
    /// `tests/fixtures/tls/ocsp/<name>.ocsp`, `/notfound` 404, `/garbage` junk). Its requests
    /// are recorded as `OCSP POST /<name>`.
    pub ocsp_responder: bool,
    /// Also reachable on this Unix domain socket (a path relative to the working directory;
    /// each connection is relayed to the TCP port).
    pub unix: Option<&'static str>,
}

/// One recorded application message: (connection number on its server, normalized command).
pub type Record = (u16, usize, String);

/// MONGODB-AWS final payloads (raw BSON) and the server nonces sent.
pub type AwsLog = Arc<Mutex<Vec<(Vec<u8>, Vec<u8>)>>>;

pub fn s(v: &str) -> Bson {
    Bson::String(v.as_bytes().to_vec())
}

pub fn d(pairs: Vec<(&str, Bson)>) -> Document {
    let mut x = Document::new();
    for (k, v) in pairs {
        x.push(k, v);
    }
    x
}

pub fn arr(v: Vec<Bson>) -> Bson {
    let mut a = Document::new();
    for (i, x) in v.into_iter().enumerate() {
        a.push(&i.to_string(), x);
    }
    Bson::Array(a)
}

/// The cluster time every server reports (one value, so gossip is deterministic).
pub fn cluster_time() -> Bson {
    Bson::Document(d(vec![
        ("clusterTime", Bson::Timestamp(1_700_000_000, 1)),
        (
            "signature",
            Bson::Document(d(vec![
                ("hash", Bson::Binary(0, vec![0; 20])),
                ("keyId", Bson::Int64(0)),
            ])),
        ),
    ]))
}

/// Extended-JSON-like text of a value for the request log (types kept visible).
fn text(v: &Bson) -> String {
    match v {
        Bson::Double(f) => format!("{f:?}"),
        Bson::String(x) => format!("{:?}", String::from_utf8_lossy(x)),
        Bson::Document(x) => doc_text(x),
        Bson::Array(x) => {
            let items: Vec<String> = x.values().map(text).collect();
            format!("[{}]", items.join(", "))
        }
        Bson::Binary(t, b) => format!("Binary({t}, {})", hex(b)),
        Bson::ObjectId(o) => format!("ObjectId({})", hex(o)),
        Bson::Boolean(b) => b.to_string(),
        Bson::DateTime(ms) => format!("Date({ms})"),
        Bson::Null => "null".into(),
        Bson::Int32(i) => format!("{i}"),
        Bson::Int64(i) => format!("NumberLong({i})"),
        Bson::Timestamp(t, i) => format!("Timestamp({t}, {i})"),
        other => format!("{other:?}"),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn doc_text(x: &Document) -> String {
    let items: Vec<String> =
        x.0.iter()
            .map(|(k, v)| format!("{}: {}", String::from_utf8_lossy(k), text(v)))
            .collect();
    format!("{{{}}}", items.join(", "))
}

/// Replace the values that are random on every run.
fn normalize(cmd: &Document) -> Document {
    let mut out = Document::new();
    for (k, v) in &cmd.0 {
        let key = String::from_utf8_lossy(k).into_owned();
        let v = match (key.as_str(), v) {
            ("lsid", _) => Bson::String(b"<lsid>".to_vec()),
            ("endSessions", _) => Bson::String(b"[<lsid>]".to_vec()),
            ("getMore", _) => Bson::String(b"<cursor id>".to_vec()),
            ("payload", Bson::Binary(_, p)) if cmd.get("mechanism") != Some(&s("PLAIN")) => {
                Bson::String(format!("<{} bytes>", p.len()).into_bytes())
            }
            ("speculativeAuthenticate", Bson::Document(sd)) => Bson::Document(normalize(sd)),
            _ => v.clone(),
        };
        out.push(&key, v);
    }
    out
}

/// A running set of servers.
pub struct Mock {
    pub records: Arc<Mutex<Vec<Record>>>,
    /// AWS final payloads (raw BSON) and the server nonces sent.
    pub aws: AwsLog,
    stop: Arc<AtomicBool>,
    unix_paths: Vec<&'static str>,
    /// The fail counters and their initial counts.
    counters: Vec<(Arc<AtomicUsize>, usize)>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for p in &self.unix_paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Relay the connections of a Unix domain socket at `path` to 127.0.0.1:`port`.
fn unix_relay(path: &'static str, port: u16, stop: Arc<AtomicBool>) {
    use std::os::unix::net::UnixListener;
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path).unwrap_or_else(|e| panic!("mock unix socket {path}: {e}"));
    let _ = l.set_nonblocking(true);
    std::thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            match l.accept() {
                Ok((u, _)) => {
                    let _ = u.set_nonblocking(false);
                    let Ok(t) = TcpStream::connect(("127.0.0.1", port)) else {
                        continue;
                    };
                    let (Ok(mut u2), Ok(mut t2)) = (u.try_clone(), t.try_clone()) else {
                        continue;
                    };
                    let (mut u, mut t) = (u, t);
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut u, &mut t);
                        let _ = t.shutdown(std::net::Shutdown::Write);
                    });
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut t2, &mut u2);
                        let _ = u2.shutdown(std::net::Shutdown::Write);
                    });
                }
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    });
}

/// A connection: plain TCP or TLS.
pub trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

fn read_msg(s: &mut dyn Stream) -> Option<(i32, i32, Vec<u8>)> {
    let mut h = [0u8; 16];
    s.read_exact(&mut h).ok()?;
    let len = usize::try_from(i32::from_le_bytes([h[0], h[1], h[2], h[3]])).ok()?;
    let rid = i32::from_le_bytes([h[4], h[5], h[6], h[7]]);
    let op = i32::from_le_bytes([h[12], h[13], h[14], h[15]]);
    let mut body = vec![0u8; len.checked_sub(16)?];
    s.read_exact(&mut body).ok()?;
    Some((rid, op, body))
}

fn reply_op_reply(s: &mut dyn Stream, to: i32, doc: &Document) -> Option<()> {
    let b = encode_document(doc).ok()?;
    let mut m = Vec::new();
    m.extend_from_slice(&i32::try_from(16 + 20 + b.len()).ok()?.to_le_bytes());
    m.extend_from_slice(&0i32.to_le_bytes());
    m.extend_from_slice(&to.to_le_bytes());
    m.extend_from_slice(&1i32.to_le_bytes());
    m.extend_from_slice(&8i32.to_le_bytes()); // AwaitCapable
    m.extend_from_slice(&0i64.to_le_bytes());
    m.extend_from_slice(&0i32.to_le_bytes());
    m.extend_from_slice(&1i32.to_le_bytes());
    m.extend_from_slice(&b);
    s.write_all(&m).ok()
}

fn reply_msg(s: &mut dyn Stream, to: i32, doc: &Document) -> Option<()> {
    let b = encode_document(doc).ok()?;
    let mut m = Vec::new();
    m.extend_from_slice(&i32::try_from(16 + 5 + b.len()).ok()?.to_le_bytes());
    m.extend_from_slice(&0i32.to_le_bytes());
    m.extend_from_slice(&to.to_le_bytes());
    m.extend_from_slice(&2013i32.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    m.push(0);
    m.extend_from_slice(&b);
    s.write_all(&m).ok()
}

/// An `OP_MSG` reply wrapped in `OP_COMPRESSED` with compressor `id`.
fn reply_compressed(s: &mut dyn Stream, to: i32, doc: &Document, id: u8) -> Option<()> {
    use drivers_mongodb_rs::compress::{Compressor, compress};
    let b = encode_document(doc).ok()?;
    let mut plain = 0u32.to_le_bytes().to_vec();
    plain.push(0);
    plain.extend_from_slice(&b);
    let c = match id {
        1 => Compressor::Snappy,
        2 => Compressor::Zlib(6),
        _ => Compressor::Zstd,
    };
    let z = compress(c, &plain).ok()?;
    let mut m = Vec::new();
    m.extend_from_slice(&i32::try_from(16 + 9 + z.len()).ok()?.to_le_bytes());
    m.extend_from_slice(&0i32.to_le_bytes());
    m.extend_from_slice(&to.to_le_bytes());
    m.extend_from_slice(&2012i32.to_le_bytes());
    m.extend_from_slice(&2013i32.to_le_bytes());
    m.extend_from_slice(&i32::try_from(plain.len()).ok()?.to_le_bytes());
    m.push(id);
    m.extend_from_slice(&z);
    s.write_all(&m).ok()
}

fn ok(mut x: Document) -> Document {
    x.push("ok", Bson::Double(1.0));
    x
}

fn cursor(ns: &str, batch: &str, id: i64, docs: Vec<Document>) -> Document {
    ok(d(vec![(
        "cursor",
        Bson::Document(d(vec![
            ("id", Bson::Int64(id)),
            ("ns", s(ns)),
            (batch, arr(docs.into_iter().map(Bson::Document).collect())),
        ])),
    )]))
}

struct ConnState {
    rest: Vec<Document>,
    aws_nonce: Vec<u8>,
    /// A client certificate was presented (TLS).
    client_cert: bool,
}

/// The X.509 user of the test client certificates (`client.pem`, `clientec.pem`).
const X509_USER: &str = "CN=tblsuser,OU=Clients,O=TblsTest,L=NYC,ST=NY,C=US";

fn answer(
    srv: &Server,
    cmd: &Document,
    st: &mut ConnState,
    aws: &Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
) -> Document {
    let name = cmd
        .0
        .first()
        .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
        .unwrap_or_default();
    let db = match cmd.get("$db") {
        Some(Bson::String(x)) => String::from_utf8_lossy(x).into_owned(),
        _ => String::new(),
    };
    if let Some(f) = srv.fails.iter().find(|f| f.command == name)
        && f.fires()
    {
        let mut r = d(vec![("ok", Bson::Double(0.0)), ("errmsg", s(&f.errmsg))]);
        if f.code != 0 {
            r.push("code", Bson::Int32(f.code));
        }
        if !f.code_name.is_empty() {
            r.push("codeName", s(&f.code_name));
        }
        if !f.labels.is_empty() {
            r.push("errorLabels", arr(f.labels.iter().map(|l| s(l)).collect()));
        }
        if f.topology_version {
            r.push(
                "topologyVersion",
                Bson::Document(d(vec![
                    ("processId", Bson::ObjectId([7; 12])),
                    ("counter", Bson::Int64(5)),
                ])),
            );
        }
        return r;
    }
    let coll_name = |k: &str| match cmd.get(k) {
        Some(Bson::String(x)) => String::from_utf8_lossy(x).into_owned(),
        _ => String::new(),
    };
    let find = |n: &str| srv.colls.iter().find(|c| c.name == n);
    match name.as_str() {
        "hello" | "isMaster" | "ismaster" => {
            let mut h = srv.hello.clone();
            if let Some(Bson::Array(asked)) = cmd.get("compression")
                && !srv.compressors.is_empty()
            {
                let both: Vec<Bson> = asked
                    .values()
                    .filter(|v| matches!(v, Bson::String(x) if srv.compressors.iter().any(|c| c.as_bytes() == x.as_slice())))
                    .cloned()
                    .collect();
                if !both.is_empty() {
                    h.push("compression", arr(both));
                }
            }
            if let Some(Bson::Document(spec)) = cmd.get("speculativeAuthenticate")
                && spec.get("mechanism") == Some(&s("MONGODB-X509"))
                && st.client_cert
            {
                h.push(
                    "speculativeAuthenticate",
                    Bson::Document(d(vec![("dbname", s("$external")), ("user", s(X509_USER))])),
                );
            }
            h
        }
        "authenticate" if cmd.get("mechanism") == Some(&s("MONGODB-X509")) => {
            if st.client_cert {
                ok(d(vec![("dbname", s("$external")), ("user", s(X509_USER))]))
            } else {
                d(vec![
                    ("ok", Bson::Double(0.0)),
                    (
                        "errmsg",
                        s("No verified subject name available from client"),
                    ),
                    ("code", Bson::Int32(18)),
                    ("codeName", s("AuthenticationFailed")),
                ])
            }
        }
        "ping" | "endSessions" => ok(Document::new()),
        "listCollections" => {
            let specs = srv
                .colls
                .iter()
                .map(|c| {
                    d(vec![
                        ("name", s(&c.name)),
                        ("type", s("collection")),
                        ("options", Bson::Document(Document::new())),
                        (
                            "info",
                            Bson::Document(d(vec![("readOnly", Bson::Boolean(false))])),
                        ),
                    ])
                })
                .collect();
            cursor(
                &format!("{db}.$cmd.listCollections"),
                "firstBatch",
                0,
                specs,
            )
        }
        "listIndexes" => {
            let c = coll_name("listIndexes");
            match find(&c) {
                Some(c) => cursor(
                    &format!("{db}.{}", c.name),
                    "firstBatch",
                    0,
                    c.indexes.clone(),
                ),
                None => d(vec![
                    ("ok", Bson::Double(0.0)),
                    ("errmsg", s("ns does not exist")),
                    ("code", Bson::Int32(26)),
                    ("codeName", s("NamespaceNotFound")),
                ]),
            }
        }
        "count" => {
            let c = coll_name("count");
            let n = find(&c).map_or(0, |c| c.docs.len());
            ok(d(vec![("n", Bson::Int32(i32::try_from(n).unwrap_or(0)))]))
        }
        "aggregate" => {
            let c = coll_name("aggregate");
            let docs = find(&c).map(|c| c.docs.clone()).unwrap_or_default();
            // First batch holds one document; the rest comes with getMore.
            let mut it = docs.into_iter();
            let first: Vec<Document> = it.by_ref().take(1).collect();
            st.rest = it.collect();
            let id = if st.rest.is_empty() { 0 } else { 4_242_424_242 };
            cursor(&format!("{db}.{c}"), "firstBatch", id, first)
        }
        "getMore" => {
            let c = coll_name("collection");
            cursor(
                &format!("{db}.{c}"),
                "nextBatch",
                0,
                std::mem::take(&mut st.rest),
            )
        }
        "saslStart" => {
            let mech = coll_name("mechanism");
            let payload = match cmd.get("payload") {
                Some(Bson::Binary(_, p)) => p.clone(),
                _ => Vec::new(),
            };
            match (&srv.auth, mech.as_str()) {
                (Auth::Plain(u, p), "PLAIN") => {
                    if payload == format!("\0{u}\0{p}").into_bytes() {
                        ok(d(vec![
                            ("conversationId", Bson::Int32(1)),
                            ("done", Bson::Boolean(true)),
                            ("payload", Bson::Binary(0, Vec::new())),
                        ]))
                    } else {
                        d(vec![
                            ("ok", Bson::Double(0.0)),
                            ("errmsg", s("Authentication failed.")),
                            ("code", Bson::Int32(18)),
                            ("codeName", s("AuthenticationFailed")),
                        ])
                    }
                }
                (Auth::Aws(host), "MONGODB-AWS") => {
                    let first = decode_document_prefix(&payload)
                        .map(|x| x.0)
                        .unwrap_or_default();
                    let mut nonce = match first.get("r") {
                        Some(Bson::Binary(_, r)) => r.clone(),
                        _ => Vec::new(),
                    };
                    nonce.extend((0u8..32).map(|i| i.wrapping_mul(7)));
                    st.aws_nonce = nonce.clone();
                    let sm = d(vec![("s", Bson::Binary(0, nonce)), ("h", s(host))]);
                    ok(d(vec![
                        ("conversationId", Bson::Int32(1)),
                        ("done", Bson::Boolean(false)),
                        (
                            "payload",
                            Bson::Binary(0, encode_document(&sm).unwrap_or_default()),
                        ),
                    ]))
                }
                _ => d(vec![
                    ("ok", Bson::Double(0.0)),
                    (
                        "errmsg",
                        s(&format!(
                            "Received authentication for mechanism {mech} which is unknown or not enabled"
                        )),
                    ),
                    ("code", Bson::Int32(334)),
                    ("codeName", s("MechanismUnavailable")),
                ]),
            }
        }
        "saslContinue" => {
            let payload = match cmd.get("payload") {
                Some(Bson::Binary(_, p)) => p.clone(),
                _ => Vec::new(),
            };
            if let Ok(mut a) = aws.lock() {
                a.push((payload, st.aws_nonce.clone()));
            }
            ok(d(vec![
                ("conversationId", Bson::Int32(1)),
                ("done", Bson::Boolean(true)),
                ("payload", Bson::Binary(0, Vec::new())),
            ]))
        }
        _ => d(vec![
            ("ok", Bson::Double(0.0)),
            ("errmsg", s(&format!("no such command: '{name}'"))),
            ("code", Bson::Int32(59)),
            ("codeName", s("CommandNotFound")),
        ]),
    }
}

fn serve_conn(
    sock: TcpStream,
    srv: Server,
    conn_no: usize,
    records: Arc<Mutex<Vec<Record>>>,
    aws: AwsLog,
) {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(60)));
    let mut st = ConnState {
        rest: Vec::new(),
        aws_nonce: Vec::new(),
        client_cert: false,
    };
    let mut sock: Box<dyn Stream> = match &srv.tls {
        None => Box::new(sock),
        Some(t) => {
            let Some(cfg) = tls::server_config(t) else {
                return;
            };
            let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                return;
            };
            let mut tls = rustls::StreamOwned::new(conn, sock);
            // Complete the handshake to learn whether a client certificate came.
            while tls.conn.is_handshaking() {
                if tls.conn.complete_io(&mut tls.sock).is_err() {
                    return;
                }
            }
            st.client_cert = tls.conn.peer_certificates().is_some_and(|c| !c.is_empty());
            Box::new(tls)
        }
    };
    let mut app = false;
    let mut pending: Vec<String> = Vec::new();
    while let Some((rid, op, body)) = read_msg(sock.as_mut()) {
        // OP_COMPRESSED: decompressed, logged with the compressor's name, answered with the
        // same compressor.
        let (op, body, zid) = if op == 2012 {
            let Some((orig, size, id, payload)) = body.get(9..).map(|p| {
                (
                    i32::from_le_bytes([body[0], body[1], body[2], body[3]]),
                    i32::from_le_bytes([body[4], body[5], body[6], body[7]]),
                    body[8],
                    p,
                )
            }) else {
                return;
            };
            let Ok(plain) = drivers_mongodb_rs::compress::decompress(id, size, payload) else {
                return;
            };
            (orig, plain, Some(id))
        } else {
            (op, body, None)
        };
        let cmd = match op {
            2004 => {
                // flags, "admin.$cmd\0", skip, return, query
                let Some(z) = body.iter().skip(4).position(|&b| b == 0) else {
                    return;
                };
                let Some(q) = body.get(4 + z + 1 + 8..) else {
                    return;
                };
                match decode_document_prefix(q) {
                    Ok((x, _)) => x,
                    Err(_) => return,
                }
            }
            2013 => match body.get(5..).map(decode_document_prefix) {
                Some(Ok((x, _))) => x,
                _ => return,
            },
            _ => return,
        };
        let first = cmd.0.first().map(|(k, _)| k.clone()).unwrap_or_default();
        let is_hello = first == b"isMaster" || first == b"hello" || first == b"ismaster";
        let line = format!(
            "{}{} {}",
            if op == 2004 { "QUERY" } else { "MSG" },
            match zid {
                None => "",
                Some(1) => "[snappy]",
                Some(2) => "[zlib]",
                Some(3) => "[zstd]",
                Some(_) => "[?]",
            },
            doc_text(&normalize(&cmd))
        );
        if !is_hello
            || cmd.get("speculativeAuthenticate").is_some()
            || cmd.get("saslSupportedMechs").is_some()
        {
            app = true;
        }
        pending.push(line);
        // Monitors only ever send hellos; application connections are recorded.
        if app
            && !(is_hello && op == 2013)
            && let Ok(mut r) = records.lock()
        {
            for l in pending.drain(..) {
                r.push((srv.port, conn_no, l));
            }
        }
        if !is_hello {
            // Application commands are answered after a short delay so that the monitors'
            // checks (hellos only) always finish first: topology texts then do not depend
            // on thread timing (in Go or in the port).
            std::thread::sleep(Duration::from_millis(15));
        }
        let mut reply = answer(&srv, &cmd, &mut st, &aws);
        // Replica set members and mongos routers gossip the cluster time in every reply,
        // standalones only in command replies here (as the scripted auth steps need).
        if !is_hello || srv.hello.get("setName").is_some() || srv.hello.get("msg").is_some() {
            reply.push("$clusterTime", cluster_time());
        }
        let r = if op == 2004 {
            reply_op_reply(sock.as_mut(), rid, &reply)
        } else if let Some(id) = zid {
            reply_compressed(sock.as_mut(), rid, &reply, id)
        } else {
            reply_msg(sock.as_mut(), rid, &reply)
        };
        if r.is_none() {
            return;
        }
    }
}

/// The scripted OCSP responder: one HTTP/1.1 request per connection.
fn serve_ocsp(sock: TcpStream, port: u16, records: Arc<Mutex<Vec<Record>>>) {
    use std::io::BufRead;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
    let Ok(mut w) = sock.try_clone() else { return };
    let mut r = std::io::BufReader::new(sock);
    let mut line = String::new();
    if r.read_line(&mut line).is_err() {
        return;
    }
    let mut parts = line.split_whitespace();
    let (method, path) = (
        parts.next().unwrap_or_default().to_string(),
        parts.next().unwrap_or_default().to_string(),
    );
    let mut len = 0usize;
    let mut ctype = String::new();
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).is_err() || h.trim().is_empty() {
            break;
        }
        let lower = h.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
        if let Some(v) = lower.strip_prefix("content-type:") {
            ctype = v.trim().to_string();
        }
    }
    let mut body = vec![0u8; len];
    if r.read_exact(&mut body).is_err() {
        return;
    }
    if let Ok(mut rec) = records.lock() {
        rec.push((
            port,
            0,
            format!(
                "OCSP {method} {path} content-type={ctype:?} {} bytes",
                body.len()
            ),
        ));
    }
    let name = path.trim_start_matches('/');
    let (status, payload): (&str, Vec<u8>) = match name {
        "notfound" => ("404 Not Found", b"not found".to_vec()),
        "garbage" => ("200 OK", b"garbage".to_vec()),
        _ => {
            let f = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/tls/ocsp")
                .join(format!("{name}.ocsp"));
            match std::fs::read(f) {
                Ok(b) => ("200 OK", b),
                Err(_) => ("404 Not Found", Vec::new()),
            }
        }
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = w.write_all(head.as_bytes());
    let _ = w.write_all(&payload);
}

/// Start the servers (each on 127.0.0.1:<port>).
pub fn start(servers: Vec<Server>) -> Mock {
    let records = Arc::new(Mutex::new(Vec::new()));
    let aws = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut unix_paths = Vec::new();
    let counters: Vec<(Arc<AtomicUsize>, usize)> = servers
        .iter()
        .flat_map(|s| s.fails.iter().filter_map(|f| f.times.clone()))
        .collect();
    for srv in servers {
        // The fixed ports lie in Linux's ephemeral range: an outgoing connection (of an earlier
        // case, or another process) may hold one as its source port, in TIME_WAIT for up to
        // 60 s (a client socket without SO_REUSEADDR blocks the bind that long).
        let t0 = std::time::Instant::now();
        let l = loop {
            match TcpListener::bind(("127.0.0.1", srv.port)) {
                Ok(l) => break l,
                Err(e)
                    if e.kind() == std::io::ErrorKind::AddrInUse
                        && t0.elapsed() < Duration::from_secs(75) =>
                {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => panic!("mock server port {}: {e}", srv.port),
            }
        };
        let _ = l.set_nonblocking(true);
        if let Some(path) = srv.unix {
            unix_relay(path, srv.port, stop.clone());
            unix_paths.push(path);
        }
        let (records, aws, stop) = (records.clone(), aws.clone(), stop.clone());
        let counter = Arc::new(AtomicUsize::new(0));
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match l.accept() {
                    Ok((sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        if srv.refuse {
                            drop(sock);
                            continue;
                        }
                        let n = counter.fetch_add(1, Ordering::SeqCst);
                        let (srv, records, aws) = (srv.clone(), records.clone(), aws.clone());
                        if srv.ocsp_responder {
                            std::thread::spawn(move || serve_ocsp(sock, srv.port, records));
                            continue;
                        }
                        std::thread::spawn(move || serve_conn(sock, srv, n, records, aws));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
    }
    Mock {
        records,
        aws,
        stop,
        unix_paths,
        counters,
    }
}

impl Mock {
    /// The recorded application messages, grouped per server in arrival order (connection
    /// numbers dropped: Go and the port may open monitor connections in another order).
    pub fn log(&self) -> String {
        let r = self.records.lock().map(|r| r.clone()).unwrap_or_default();
        let mut ports: Vec<u16> = r.iter().map(|x| x.0).collect();
        ports.sort_unstable();
        ports.dedup();
        let mut out = String::new();
        for p in ports {
            out.push_str(&format!("== server {p}\n"));
            for (_, _, l) in r.iter().filter(|x| x.0 == p) {
                out.push_str(l);
                out.push('\n');
            }
        }
        out
    }

    pub fn clear(&self) {
        if let Ok(mut r) = self.records.lock() {
            r.clear();
        }
        if let Ok(mut a) = self.aws.lock() {
            a.clear();
        }
        for (c, n) in &self.counters {
            c.store(*n, Ordering::SeqCst);
        }
    }
}

mod tls {
    use std::sync::Arc;

    use rustls::DigitallySignedStruct;
    use rustls::client::danger::HandshakeSignatureValid;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
    use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
    use rustls::{DistinguishedName, SignatureScheme};

    /// Asks for a client certificate (no acceptable-CA list) and takes any it gets.
    #[derive(Debug)]
    struct AnyClient;

    impl ClientCertVerifier for AnyClient {
        fn offer_client_auth(&self) -> bool {
            true
        }
        fn client_auth_mandatory(&self) -> bool {
            false
        }
        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            &[]
        }
        fn verify_client_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: UnixTime,
        ) -> Result<ClientCertVerified, rustls::Error> {
            Ok(ClientCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                m,
                c,
                d,
                &rustls_rustcrypto::provider().signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                m,
                c,
                d,
                &rustls_rustcrypto::provider().signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls_rustcrypto::provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// The server configuration for `t` (certificate chain and key from its PEM file).
    pub fn server_config(t: &super::Tls) -> Option<Arc<rustls::ServerConfig>> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/tls")
            .join(&t.cert_key);
        let data = std::fs::read(path).ok()?;
        let mut certs = Vec::new();
        let mut key: Option<PrivateKeyDer<'static>> = None;
        let mut rest: &[u8] = &data;
        loop {
            let (b, r) = gohttp::pem::decode(rest);
            rest = r;
            let Some(b) = b else { break };
            match b.type_.as_str() {
                "CERTIFICATE" => certs.push(CertificateDer::from(b.bytes)),
                "RSA PRIVATE KEY" => key = Some(PrivateKeyDer::Pkcs1(b.bytes.into())),
                "PRIVATE KEY" => key = Some(PrivateKeyDer::Pkcs8(b.bytes.into())),
                "EC PRIVATE KEY" => key = Some(PrivateKeyDer::Sec1(b.bytes.into())),
                _ => {}
            }
        }
        let provider = Arc::new(rustls_rustcrypto::provider());
        let builder = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?;
        let builder = if t.request_client_cert {
            builder.with_client_cert_verifier(Arc::new(AnyClient))
        } else {
            builder.with_no_client_auth()
        };
        match &t.staple {
            None => builder.with_single_cert(certs, key?).ok().map(Arc::new),
            Some(f) => {
                let ocsp = std::fs::read(
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("tests/fixtures/tls")
                        .join(f),
                )
                .ok()?;
                builder
                    .with_single_cert_with_ocsp(certs, key?, ocsp)
                    .ok()
                    .map(Arc::new)
            }
        }
    }
}

// ---- scenarios --------------------------------------------------------------------------

fn idx(name: &str, key: Document, unique: bool) -> Document {
    let mut x = d(vec![("v", Bson::Int32(2)), ("key", Bson::Document(key))]);
    x.push("name", s(name));
    if unique {
        x.push("unique", Bson::Boolean(true));
    }
    x
}

/// The data every data-bearing mock server holds (database `mockdb`).
pub fn data() -> Vec<Coll> {
    vec![
        Coll {
            name: "users".into(),
            docs: vec![
                d(vec![
                    ("_id", Bson::Int32(1)),
                    ("name", s("alice")),
                    ("age", Bson::Int64(30)),
                ]),
                d(vec![
                    ("_id", Bson::Int32(2)),
                    ("name", s("bob")),
                    ("tags", arr(vec![s("a")])),
                ]),
                d(vec![("_id", Bson::Int32(3)), ("name", Bson::Null)]),
            ],
            indexes: vec![
                idx("_id_", d(vec![("_id", Bson::Int32(1))]), false),
                idx("name_1", d(vec![("name", Bson::Double(1.0))]), true),
            ],
        },
        Coll {
            name: "empty".into(),
            docs: vec![],
            indexes: vec![idx("_id_", d(vec![("_id", Bson::Int32(1))]), false)],
        },
    ]
}

fn base_hello(extra: Vec<(&str, Bson)>) -> Document {
    let mut h = d(extra);
    for (k, v) in [
        ("maxBsonObjectSize", Bson::Int32(16_777_216)),
        ("maxMessageSizeBytes", Bson::Int32(48_000_000)),
        ("maxWriteBatchSize", Bson::Int32(100_000)),
        ("localTime", Bson::DateTime(1_700_000_000_000)),
        ("logicalSessionTimeoutMinutes", Bson::Int32(30)),
        ("connectionId", Bson::Int32(1)),
        ("minWireVersion", Bson::Int32(0)),
        ("maxWireVersion", Bson::Int32(9)),
        ("readOnly", Bson::Boolean(false)),
        ("ok", Bson::Double(1.0)),
    ] {
        if h.get(k).is_none() {
            h.push(k, v);
        }
    }
    h
}

fn rs_hello(me: u16, kind: &str, tags: Option<(&str, &str)>, set: &str) -> Document {
    let mut v = vec![
        ("topologyVersion", Bson::Null),
        (
            "hosts",
            arr(vec![s("localhost:37101"), s("localhost:37102")]),
        ),
        ("arbiters", arr(vec![s("localhost:37103")])),
        ("setName", s(set)),
        ("setVersion", Bson::Int32(1)),
        ("ismaster", Bson::Boolean(kind == "primary")),
        ("secondary", Bson::Boolean(kind == "secondary")),
        ("primary", s("localhost:37101")),
    ];
    v.retain(|(k, _)| *k != "topologyVersion");
    if kind == "arbiter" {
        v.push(("arbiterOnly", Bson::Boolean(true)));
    }
    if let Some((k, val)) = tags {
        v.push(("tags", Bson::Document(d(vec![(k, s(val))]))));
    }
    v.push(("me", s(&format!("localhost:{me}"))));
    if kind == "primary" {
        v.push((
            "electionId",
            Bson::ObjectId([0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 1]),
        ));
    }
    v.push((
        "lastWrite",
        Bson::Document(d(vec![(
            "lastWriteDate",
            Bson::DateTime(1_700_000_000_000),
        )])),
    ));
    base_hello(v)
}

/// A named scenario: its servers.
pub fn scenario(name: &str) -> Option<Vec<Server>> {
    let srv = |port: u16, hello: Document, data: bool| Server {
        port,
        tls: None,
        hello,
        auth: Auth::None,
        colls: if data { self::data() } else { Vec::new() },
        fails: Vec::new(),
        refuse: false,
        compressors: Vec::new(),
        ocsp_responder: false,
        unix: None,
    };
    Some(match name {
        // A three-member replica set: primary (dc=east), secondary (dc=west), arbiter.
        "rs" => vec![
            srv(
                37101,
                rs_hello(37101, "primary", Some(("dc", "east")), "rs0"),
                true,
            ),
            srv(
                37102,
                rs_hello(37102, "secondary", Some(("dc", "west")), "rs0"),
                true,
            ),
            srv(37103, rs_hello(37103, "arbiter", None, "rs0"), false),
        ],
        // Two mongos routers.
        "sharded" => vec![
            srv(
                37111,
                base_hello(vec![
                    ("ismaster", Bson::Boolean(true)),
                    ("msg", s("isdbgrid")),
                ]),
                true,
            ),
            srv(
                37112,
                base_hello(vec![
                    ("ismaster", Bson::Boolean(true)),
                    ("msg", s("isdbgrid")),
                ]),
                true,
            ),
        ],
        // A standalone too old for the driver, and one with PLAIN, one with MONGODB-AWS,
        // one failing commands.
        "standalones" => {
            let mut old = srv(
                37121,
                base_hello(vec![("ismaster", Bson::Boolean(true))]),
                true,
            );
            old.hello = {
                let mut h = Document::new();
                for (k, v) in old.hello.0 {
                    let v = if k == b"maxWireVersion" {
                        Bson::Int32(5)
                    } else {
                        v
                    };
                    h.0.push((k, v));
                }
                h
            };
            let mut plain = srv(
                37122,
                base_hello(vec![("ismaster", Bson::Boolean(true))]),
                true,
            );
            plain.auth = Auth::Plain("ldapuser".into(), "ldappass".into());
            let mut aws = srv(
                37123,
                base_hello(vec![("ismaster", Bson::Boolean(true))]),
                true,
            );
            aws.auth = Auth::Aws("sts.us-west-2.amazonaws.com".into());
            let mut failing = srv(
                37124,
                base_hello(vec![("ismaster", Bson::Boolean(true))]),
                true,
            );
            failing.fails = vec![Fail::new(
                "count",
                13,
                "Unauthorized",
                "not authorized on mockdb to execute command count",
            )];
            let mut retry = srv(
                37125,
                base_hello(vec![("ismaster", Bson::Boolean(true))]),
                true,
            );
            retry.fails = vec![Fail::new(
                "listIndexes",
                10107,
                "NotWritablePrimary",
                "not primary",
            )];
            let mut refuse = srv(
                37126,
                base_hello(vec![("ismaster", Bson::Boolean(true))]),
                true,
            );
            refuse.refuse = true;
            vec![old, plain, aws, failing, retry, refuse]
        }
        // TLS standalones: the CA-signed localhost certificate (client certificates asked
        // for, so X.509 authentication works), a certificate for another host name, and one
        // naming an OCSP responder.
        "tls" => {
            let tls = |cert: &str, ask: bool| Tls {
                cert_key: cert.into(),
                request_client_cert: ask,
                staple: None,
            };
            let mut a = srv(
                37131,
                base_hello(vec![("ismaster", Bson::Boolean(true))]),
                true,
            );
            a.tls = Some(tls("server.pem", true));
            let mut b = srv(
                37132,
                base_hello(vec![("ismaster", Bson::Boolean(true))]),
                true,
            );
            b.tls = Some(tls("wrong.pem", false));
            let mut c = srv(
                37133,
                base_hello(vec![("ismaster", Bson::Boolean(true))]),
                true,
            );
            c.tls = Some(tls("ocsp.pem", false));
            vec![a, b, c]
        }
        // Standalones with wire compression: all three compressors, snappy only (PLAIN
        // authentication: its saslStart is never compressed), zstd and zlib.
        "compress" => {
            let mk = |port: u16, comps: Vec<&'static str>| {
                let mut x = srv(
                    port,
                    base_hello(vec![("ismaster", Bson::Boolean(true))]),
                    true,
                );
                x.compressors = comps;
                x
            };
            let mut plain = mk(37142, vec!["snappy"]);
            plain.auth = Auth::Plain("ldapuser".into(), "ldappass".into());
            vec![
                mk(37141, vec!["snappy", "zlib", "zstd"]),
                plain,
                mk(37143, vec!["zstd", "zlib"]),
            ]
        }
        // TLS standalones whose certificates (tests/fixtures/tls/ocsp, test CA `ocsp/ca.pem`)
        // name the scripted OCSP responder on 37190, with and without stapled responses.
        "ocsp" => {
            let mk = |port: u16, cert: &str, staple: Option<&str>| {
                let mut x = srv(
                    port,
                    base_hello(vec![("ismaster", Bson::Boolean(true))]),
                    true,
                );
                x.tls = Some(Tls {
                    cert_key: format!("ocsp/{cert}.pem"),
                    request_client_cert: false,
                    staple: staple.map(|s| format!("ocsp/{s}.ocsp")),
                });
                x
            };
            let mut responder = srv(37190, Document::new(), false);
            responder.ocsp_responder = true;
            vec![
                responder,
                mk(37151, "good", None),
                mk(37152, "revoked", None),
                mk(37153, "unknown", None),
                mk(37154, "nonext", None),
                mk(37155, "notfound", None),
                mk(37156, "garbage", None),
                mk(37157, "delegate", None),
                mk(37158, "muststaple", None),
                mk(37159, "muststaple", Some("muststaple")),
                mk(37160, "good", Some("good-revoked")),
                mk(37161, "good", Some("garbage")),
                mk(37162, "good", Some("good-delegate-noeku")),
                mk(37163, "good", Some("revoked")),
                mk(37164, "tworesponders", None),
                mk(37165, "good", Some("good-future")),
                mk(37166, "noaia", None),
                mk(37167, "byhash", None),
                mk(37168, "good", Some("good-delegate-eku")),
                mk(37169, "future", None),
            ]
        }
        // Standalones failing reads with retryable and SDAM-relevant errors (retryReads):
        // once then fine, always, old wire versions, labels, a topologyVersion, ping.
        "retry" => {
            let mk = |port: u16, fails: Vec<Fail>| {
                let mut x = srv(
                    port,
                    base_hello(vec![("ismaster", Bson::Boolean(true))]),
                    true,
                );
                x.fails = fails;
                x
            };
            let mut old = mk(
                37173,
                vec![
                    Fail::new(
                        "listCollections",
                        13435,
                        "NotPrimaryNoSecondaryOk",
                        "not primary and secondaryOk=false",
                    )
                    .times(1),
                ],
            );
            for (k, v) in old.hello.0.iter_mut() {
                if k.as_slice() == b"maxWireVersion" {
                    *v = Bson::Int32(7);
                }
            }
            let mut labelled = Fail::new("count", 13, "Unauthorized", "not authorized").times(1);
            labelled.labels = vec!["NetworkError"];
            let mut tv = Fail::new("listIndexes", 10107, "NotWritablePrimary", "not primary");
            tv.topology_version = true;
            vec![
                mk(
                    37171,
                    vec![
                        Fail::new("listIndexes", 10107, "NotWritablePrimary", "not primary")
                            .times(1),
                    ],
                ),
                mk(
                    37172,
                    vec![Fail::new(
                        "count",
                        11600,
                        "InterruptedAtShutdown",
                        "interrupted at shutdown",
                    )],
                ),
                old,
                mk(
                    37174,
                    vec![Fail::new("aggregate", 6, "HostUnreachable", "host unreachable").times(1)],
                ),
                mk(37175, vec![Fail::new("count", 0, "", "not master")]),
                mk(37176, vec![labelled]),
                mk(37177, vec![tv]),
                mk(
                    37178,
                    vec![Fail::new(
                        "ping",
                        10107,
                        "NotWritablePrimary",
                        "not primary",
                    )],
                ),
                mk(
                    37179,
                    vec![
                        Fail::new(
                            "listIndexes",
                            189,
                            "PrimarySteppedDown",
                            "primary stepped down",
                        )
                        .times(2),
                    ],
                ),
            ]
        }
        // Behind a load balancer (loadBalanced=true): mongos routers whose hello carries a
        // serviceId, one without (state mismatch), a replica set primary with one, one
        // failing a read with a retryable error (once), one with SCRAM authentication.
        "lb" => {
            let lb = |port: u16, extra: Vec<(&str, Bson)>| {
                let mut v = vec![("ismaster", Bson::Boolean(true))];
                v.extend(extra);
                srv(port, base_hello(v), true)
            };
            let sid = || {
                (
                    "serviceId",
                    Bson::ObjectId([0x65, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x2a]),
                )
            };
            let mut retry = lb(37188, vec![("msg", s("isdbgrid")), sid()]);
            retry.fails = vec![
                Fail::new("listIndexes", 10107, "NotWritablePrimary", "not primary").times(1),
                Fail::new("count", 91, "ShutdownInProgress", "shutdown in progress").times(1),
            ];
            let mut auth = lb(37189, vec![("msg", s("isdbgrid")), sid()]);
            auth.auth = Auth::Plain("ldapuser".into(), "ldappass".into());
            let mut zstd = lb(37183, vec![("msg", s("isdbgrid")), sid()]);
            zstd.compressors = vec!["zstd", "snappy"];
            vec![
                zstd,
                lb(37182, vec![sid()]),
                lb(37185, vec![("msg", s("isdbgrid")), sid()]),
                lb(37186, vec![("msg", s("isdbgrid"))]),
                lb(
                    37187,
                    vec![
                        ("setName", s("rs0")),
                        ("hosts", arr(vec![s("localhost:37187")])),
                        ("me", s("localhost:37187")),
                        sid(),
                    ],
                ),
                retry,
                auth,
            ]
        }
        // Servers reached over Unix domain sockets (host names ending in "sock": files in
        // the working directory): plain, TLS (server.pem), PLAIN authentication.
        "unix" => {
            let mut plain = srv(
                37194,
                base_hello(vec![("ismaster", Bson::Boolean(true))]),
                true,
            );
            plain.unix = Some("mongomock.sock");
            let mut tls = srv(
                37195,
                base_hello(vec![("ismaster", Bson::Boolean(true))]),
                true,
            );
            tls.tls = Some(Tls {
                cert_key: "server.pem".into(),
                request_client_cert: false,
                staple: None,
            });
            tls.unix = Some("mongomock-tls.sock");
            let mut auth = srv(
                37196,
                base_hello(vec![("ismaster", Bson::Boolean(true))]),
                true,
            );
            auth.auth = Auth::Plain("ldapuser".into(), "ldappass".into());
            auth.unix = Some("mongomocksock");
            vec![plain, tls, auth]
        }
        // The replica set and the mongos routers together (the SRV tests).
        "srv" => {
            let mut v = scenario("rs")?;
            v.extend(scenario("sharded")?);
            v
        }
        _ => return None,
    })
}

/// Every scenario name of `tests/fixtures/mock/cases.txt`.
pub const SCENARIOS: &[&str] = &[
    "rs",
    "sharded",
    "standalones",
    "tls",
    "compress",
    "ocsp",
    "retry",
    "lb",
    "unix",
];

/// Index after the balanced `{...}` starting at `open` (quote-aware).
fn balanced_end(s: &[u8], open: usize) -> usize {
    let (mut depth, mut i, mut in_str) = (0usize, open, false);
    while i < s.len() {
        let c = s[i];
        if in_str {
            if c == b'\\' {
                i += 1;
            } else if c == b'"' {
                in_str = false;
            }
        } else if c == b'"' {
            in_str = true;
        } else if c == b'{' {
            depth += 1;
        } else if c == b'}' {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    s.len()
}

/// Removes `key: <value>` (a string or a document, with its leading `, `) from `doc`.
fn remove_member(doc: &str, key: &str) -> String {
    let pat = format!(", {key}: ");
    let Some(i) = doc.find(&pat) else {
        return doc.to_string();
    };
    let v = i + pat.len();
    let b = doc.as_bytes();
    let end = if b[v] == b'{' {
        balanced_end(b, v)
    } else {
        // A string value.
        let mut j = v + 1;
        while j < b.len() && b[j] != b'"' {
            j += if b[j] == b'\\' { 2 } else { 1 };
        }
        j + 1
    };
    format!("{}{}", &doc[..i], &doc[end..])
}

/// ADR-019: Go's recorded request log with the handshake fields ADR-019 drops removed from every
/// `client: {...}` document (only there).
pub fn adr019_go_log(log: &str) -> String {
    let mut out = String::new();
    let mut rest = log;
    while let Some(i) = rest.find("client: {") {
        let start = i + "client: ".len();
        out.push_str(&rest[..start]);
        let end = balanced_end(rest.as_bytes(), start);
        let mut doc = rest[start..end].to_string();
        doc = remove_member(&doc, "architecture");
        doc = remove_member(&doc, "platform");
        doc = remove_member(&doc, "env");
        out.push_str(&doc);
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

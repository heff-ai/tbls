//! A scripted mock of the Databricks endpoints tbls talks to: the SQL warehouse's Thrift
//! HTTP endpoint (TCLIService over THttpClient, scripted from the TCLIService IDL in
//! databricks-sql-go and its recorded server responses), the connector-service feature
//! flags, host metadata (`/.well-known/databricks-config`), OIDC discovery and token
//! endpoints, CloudFetch file downloads and the Unity Catalog `tables` REST API.
//!
//! Plain HTTP/1.1 with keep-alive. The same server answers the Go probe (behind a TLS
//! terminator) and the Rust driver (through the plain-HTTP test transport). Every request
//! is logged.

#![allow(dead_code)]

pub mod arrowgen;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use drivers_databricks_rs::thrift::{self, TStruct, TValue, ttype};
use serde_json::Value as J;

use arrowgen::{Cell, Ty};

/// One logged request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logged {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Logged {
    /// A normalized JSON form for comparisons: random header values masked, Thrift
    /// bodies decoded.
    pub fn to_json(&self) -> J {
        let mut h = serde_json::Map::new();
        let mut hs = self.headers.clone();
        hs.sort();
        for (k, v) in hs {
            let v = match k.as_str() {
                "Traceparent" => "<random>".to_string(),
                _ => v,
            };
            h.insert(k, J::String(v));
        }
        let body = if self
            .headers
            .iter()
            .any(|(k, v)| k == "Content-Type" && v == "application/x-thrift")
        {
            match thrift::decode_message(&self.body) {
                Ok(m) => J::String(format!(
                    "thrift {} type={} seq={} {}",
                    m.name,
                    m.mtype,
                    m.seq_id,
                    dump(&TValue::Struct(m.body))
                )),
                Err(_) => J::String(format!("undecodable thrift {:?}", self.body)),
            }
        } else {
            J::String(String::from_utf8_lossy(&self.body).into_owned())
        };
        serde_json::json!({"method": self.method, "target": self.target, "headers": h, "body": body})
    }
}

/// A readable Thrift dump.
pub fn dump(v: &TValue) -> String {
    match v {
        TValue::Struct(s) => {
            let f: Vec<String> = s
                .fields
                .iter()
                .map(|(id, v)| format!("{id}:{}", dump(v)))
                .collect();
            format!("{{{}}}", f.join(" "))
        }
        TValue::Binary(b) => match std::str::from_utf8(b) {
            Ok(s) => format!("{s:?}"),
            Err(_) => format!(
                "0x{}",
                b.iter().map(|x| format!("{x:02x}")).collect::<String>()
            ),
        },
        TValue::List(t, items) | TValue::Set(t, items) => format!(
            "[{t}:{}]",
            items.iter().map(dump).collect::<Vec<_>>().join(",")
        ),
        TValue::Map(_, _, e) => format!(
            "map({})",
            e.iter()
                .map(|(k, v)| format!("{}={}", dump(k), dump(v)))
                .collect::<Vec<_>>()
                .join(",")
        ),
        other => format!("{other:?}"),
    }
}

/// A query result script.
#[derive(Debug, Clone)]
struct QueryScript {
    matcher: String,
    columns: Vec<(String, String)>,
    rows: Vec<Vec<J>>,
    format: String,
    mode: String,
    page_size: usize,
    status_error: Option<String>,
    op_error: Option<(String, String)>,
    times: Option<usize>,
    /// A recorded TExecuteStatementResp (hex of the Thrift struct) to send as is.
    raw_exec: Option<String>,
    /// Arrow body compression: "lz4" (LZ4 frames) or "lz4raw" (length -1, plain).
    compress: Option<bool>,
}

/// An operation's state.
struct Op {
    q: QueryScript,
    cursor: usize,
    polls: usize,
    closed: bool,
}

pub struct State {
    pub log: Vec<Logged>,
    scenario: J,
    sessions: usize,
    ops: BTreeMap<Vec<u8>, Op>,
    op_seq: u8,
    used: BTreeMap<usize, usize>,
    http_failures: BTreeMap<String, Vec<u16>>,
    pub self_url: String,
}

pub struct Mock {
    pub addr: String,
    pub state: Arc<Mutex<State>>,
}

impl Mock {
    /// Start a mock on 127.0.0.1 (port 0 = any) serving `scenario`.
    pub fn start(scenario: J, port: u16) -> Mock {
        let l = TcpListener::bind(("127.0.0.1", port)).expect("bind");
        let addr = l.local_addr().expect("addr").to_string();
        let mut http_failures = BTreeMap::new();
        if let Some(J::Object(m)) = scenario.get("http_failures") {
            for (k, v) in m {
                let codes = v
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_u64())
                            .map(|x| x as u16)
                            .collect()
                    })
                    .unwrap_or_default();
                http_failures.insert(k.clone(), codes);
            }
        }
        let state = Arc::new(Mutex::new(State {
            log: Vec::new(),
            scenario,
            sessions: 0,
            ops: BTreeMap::new(),
            op_seq: 0,
            used: BTreeMap::new(),
            http_failures,
            self_url: String::new(),
        }));
        let st = state.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let st = st.clone();
                std::thread::spawn(move || serve(s, st));
            }
        });
        Mock { addr, state }
    }

    pub fn log(&self) -> Vec<Logged> {
        self.state.lock().expect("lock").log.clone()
    }
}

fn serve(s: TcpStream, st: Arc<Mutex<State>>) {
    let mut w = match s.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut r = BufReader::new(s);
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let line = line.trim_end().to_string();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, ' ');
        let method = parts.next().unwrap_or("").to_string();
        let mut target = parts.next().unwrap_or("").to_string();
        // An absolute-form target (a plain-HTTP request through the Go probe's proxy).
        if let Some(rest) = target.strip_prefix("http://") {
            target = match rest.find('/') {
                Some(i) => rest[i..].to_string(),
                None => "/".to_string(),
            };
        }
        let mut headers = Vec::new();
        loop {
            let mut h = String::new();
            if r.read_line(&mut h).unwrap_or(0) == 0 {
                return;
            }
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        let get = |k: &str| {
            headers
                .iter()
                .find(|(hk, _)| hk.eq_ignore_ascii_case(k))
                .map(|(_, v)| v.clone())
        };
        let mut body = Vec::new();
        if get("Transfer-Encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
            loop {
                let mut sz = String::new();
                r.read_line(&mut sz).ok();
                let n = usize::from_str_radix(sz.trim(), 16).unwrap_or(0);
                if n == 0 {
                    let mut t = String::new();
                    r.read_line(&mut t).ok();
                    break;
                }
                let mut c = vec![0; n];
                r.read_exact(&mut c).ok();
                body.extend_from_slice(&c);
                let mut crlf = [0; 2];
                r.read_exact(&mut crlf).ok();
            }
        } else if let Some(cl) = get("Content-Length") {
            let n: usize = cl.parse().unwrap_or(0);
            body = vec![0; n];
            if r.read_exact(&mut body).is_err() {
                return;
            }
        }
        let req = Logged {
            method,
            target,
            headers,
            body,
        };
        let (status, ctype, resp_body) = {
            let mut st = st.lock().expect("lock");
            st.log.push(req.clone());
            st.handle(&req)
        };
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            302 => "Found",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            _ => "Status",
        };
        let mut out = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\n",
            resp_body.len()
        );
        if !ctype.is_empty() {
            out.push_str(&format!("Content-Type: {ctype}\r\n"));
        }
        out.push_str("\r\n");
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&resp_body);
        if w.write_all(&bytes).is_err() {
            return;
        }
    }
}

/// A scripted reply `{"status", "content_type", "body"}` (a `content_type` may carry more
/// header lines after `\r\n`).
fn reply_of(r: &J) -> (u16, String, Vec<u8>) {
    (
        r.get("status").and_then(J::as_u64).unwrap_or(200) as u16,
        r.get("content_type")
            .and_then(J::as_str)
            .unwrap_or("application/json")
            .to_string(),
        r.get("body")
            .map(|b| match b {
                J::String(s) => s.clone().into_bytes(),
                other => other.to_string().into_bytes(),
            })
            .unwrap_or_default(),
    )
}

fn guid(kind: u8, n: u8) -> Vec<u8> {
    let mut g = vec![0u8; 16];
    g[0] = kind;
    g[15] = n;
    g
}

fn status_ok() -> TValue {
    TValue::Struct(TStruct::new().with(1, TValue::I32(0)))
}

fn type_id(t: &str) -> i32 {
    match t {
        "BOOLEAN" => 0,
        "INT" => 3,
        "BIGINT" => 4,
        "STRING" => 7,
        "ARRAY<STRING>" => 10,
        "VOID" => 16,
        _ => 7,
    }
}

fn arrow_ty(t: &str) -> Ty {
    match t {
        "BOOLEAN" => Ty::Bool,
        "INT" => Ty::I32,
        "BIGINT" => Ty::I64,
        "ARRAY<STRING>" => Ty::ListUtf8,
        "VOID" => Ty::Null,
        // Not a Databricks type: an Arrow uint32 column (tests of Go's unhandled types).
        "UINT32" => Ty::U32,
        _ => Ty::Utf8,
    }
}

fn cell(v: &J) -> Cell {
    match v {
        J::Null => Cell::Null,
        J::String(s) => Cell::Str(s.clone()),
        J::Number(n) => Cell::Int(n.as_i64().unwrap_or(0)),
        J::Bool(b) => Cell::Bool(*b),
        J::Array(a) => Cell::List(a.iter().map(|x| x.as_str().map(String::from)).collect()),
        J::Object(_) => Cell::Null,
    }
}

fn table_schema(cols: &[(String, String)]) -> TValue {
    let cs = cols
        .iter()
        .enumerate()
        .map(|(i, (n, t))| {
            let prim = TStruct::new().with(1, TValue::I32(type_id(t)));
            let entry = TStruct::new().with(1, TValue::Struct(prim));
            let td =
                TStruct::new().with(1, TValue::List(ttype::STRUCT, vec![TValue::Struct(entry)]));
            TValue::Struct(
                TStruct::new()
                    .with(1, TValue::str(n))
                    .with(2, TValue::Struct(td))
                    .with(3, TValue::I32(i as i32 + 1))
                    .with(4, TValue::str("")),
            )
        })
        .collect();
    TValue::Struct(TStruct::new().with(1, TValue::List(ttype::STRUCT, cs)))
}

impl State {
    fn queries(&self) -> Vec<QueryScript> {
        let mut out = Vec::new();
        if let Some(J::Array(qs)) = self.scenario.get("queries") {
            for q in qs {
                let columns = q
                    .get("columns")
                    .and_then(J::as_array)
                    .map(|a| {
                        a.iter()
                            .map(|c| {
                                (
                                    c[0].as_str().unwrap_or("").to_string(),
                                    c[1].as_str().unwrap_or("STRING").to_string(),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let rows = q
                    .get("rows")
                    .and_then(J::as_array)
                    .map(|a| {
                        a.iter()
                            .map(|r| r.as_array().cloned().unwrap_or_default())
                            .collect()
                    })
                    .unwrap_or_default();
                out.push(QueryScript {
                    matcher: q["match"].as_str().unwrap_or("").to_string(),
                    columns,
                    rows,
                    format: q
                        .get("format")
                        .and_then(J::as_str)
                        .unwrap_or("arrow")
                        .to_string(),
                    mode: q
                        .get("mode")
                        .and_then(J::as_str)
                        .unwrap_or("direct_closed")
                        .to_string(),
                    page_size: q.get("page_size").and_then(J::as_u64).unwrap_or(1000) as usize,
                    status_error: q.get("status_error").and_then(J::as_str).map(String::from),
                    op_error: q.get("op_error").map(|e| {
                        (
                            e[0].as_str().unwrap_or("ERROR_STATE").to_string(),
                            e[1].as_str().unwrap_or("").to_string(),
                        )
                    }),
                    times: q.get("times").and_then(J::as_u64).map(|x| x as usize),
                    raw_exec: q.get("raw_exec").and_then(J::as_str).map(String::from),
                    compress: match q.get("compress").and_then(J::as_str) {
                        Some("lz4") => Some(true),
                        Some("lz4raw") => Some(false),
                        _ => None,
                    },
                });
            }
        }
        out
    }

    fn reply(&self, key: &str) -> (u16, String, Vec<u8>) {
        match self.scenario.get(key) {
            None => (404, String::new(), Vec::new()),
            Some(r) => reply_of(r),
        }
    }

    fn handle(&mut self, req: &Logged) -> (u16, String, Vec<u8>) {
        let path = req.target.split('?').next().unwrap_or("").to_string();
        // Scripted reply sequences per path ("seq": {path: [reply, ...]}), consumed first.
        if let Some(J::Array(list)) = self.scenario.get_mut("seq").and_then(|s| s.get_mut(&path))
            && !list.is_empty()
        {
            let r = list.remove(0);
            return reply_of(&r);
        }
        if path == "/metadata/identity/oauth2/token" {
            return self.reply("msi_token");
        }
        if path == "/idtoken" {
            return self.reply("github_idtoken");
        }
        if path.contains("/_apis/distributedtask/") {
            return self.reply("ado_idtoken");
        }
        if path == "/metadata-service" {
            return self.reply("metadata_service");
        }
        if path == "/aad/auth" {
            return self.reply("aad_auth");
        }
        if path.starts_with("/oidc/accounts/") && path.ends_with("/v1/token") {
            return self.reply("account_token");
        }
        if path.ends_with("/oauth2/token") {
            return self.reply("aad_token");
        }
        if path == "/.well-known/databricks-config" {
            return self.reply("host_metadata");
        }
        if path.starts_with("/api/2.0/connector-service/feature-flags/") {
            return self.reply("feature_flags");
        }
        if path.ends_with("/.well-known/openid-configuration") {
            return self.reply("openid");
        }
        if path.ends_with("/.well-known/oauth-authorization-server") {
            return self.reply("oauth_server");
        }
        if path == "/oidc/v1/token" {
            if self.scenario.get("token_sdk").is_some()
                && req
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("traceparent"))
            {
                return self.reply("token_sdk");
            }
            return self.reply("token");
        }
        if let Some(name) = path.strip_prefix("/api/2.1/unity-catalog/tables/") {
            let r = self
                .scenario
                .get("tables")
                .and_then(|t| t.get(name))
                .cloned();
            return match r {
                None => (
                    404,
                    "application/json".into(),
                    format!(
                        "{{\"error_code\":\"TABLE_DOES_NOT_EXIST\",\"message\":\"Table '{name}' does not exist.\"}}"
                    )
                    .into_bytes(),
                ),
                Some(r) => (
                    r.get("status").and_then(J::as_u64).unwrap_or(200) as u16,
                    "application/json".into(),
                    match &r["body"] {
                        J::String(s) => s.clone().into_bytes(),
                        other => other.to_string().into_bytes(),
                    },
                ),
            };
        }
        if let Some(id) = path.strip_prefix("/cloudfetch/") {
            return self.cloud_file(id);
        }
        if req.method == "POST" {
            return self.thrift(req);
        }
        (404, String::new(), Vec::new())
    }

    fn cloud_file(&mut self, id: &str) -> (u16, String, Vec<u8>) {
        let Some((op, part)) = id.split_once('-') else {
            return (404, String::new(), Vec::new());
        };
        let key: Vec<u8> = (0..16)
            .map(|i| u8::from_str_radix(&op[i * 2..i * 2 + 2], 16).unwrap_or(0))
            .collect();
        let part: usize = part.parse().unwrap_or(0);
        let Some(o) = self.ops.get(&key) else {
            return (404, String::new(), Vec::new());
        };
        let q = &o.q;
        let cols: Vec<(String, Ty)> = q
            .columns
            .iter()
            .map(|(n, t)| (n.clone(), arrow_ty(t)))
            .collect();
        let size = q.page_size.max(1);
        let rows: Vec<Vec<Cell>> = q
            .rows
            .iter()
            .skip(part * size)
            .take(size)
            .map(|r| r.iter().map(cell).collect())
            .collect();
        let mut out = arrowgen::schema_message(&cols);
        out.extend(arrowgen::batch_message_with(&cols, &rows, q.compress));
        out.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
        (200, "application/octet-stream".into(), out)
    }

    fn row_set(&self, q: &QueryScript, start: usize, end: usize, op: &[u8]) -> TStruct {
        let rows = &q.rows[start.min(q.rows.len())..end.min(q.rows.len())];
        let mut rs = TStruct::new()
            .with(1, TValue::I64(start as i64))
            .with(2, TValue::List(ttype::STRUCT, vec![]));
        if q.format == "columns" {
            let mut cols = Vec::new();
            for (ci, (_, t)) in q.columns.iter().enumerate() {
                let mut nulls = vec![0u8; rows.len().div_ceil(8)];
                let (fid, vals): (i16, Vec<TValue>) = match t.as_str() {
                    "INT" => (
                        4,
                        rows.iter()
                            .map(|r| TValue::I32(r[ci].as_i64().unwrap_or(0) as i32))
                            .collect(),
                    ),
                    "BIGINT" => (
                        5,
                        rows.iter()
                            .map(|r| TValue::I64(r[ci].as_i64().unwrap_or(0)))
                            .collect(),
                    ),
                    "BOOLEAN" => (
                        1,
                        rows.iter()
                            .map(|r| TValue::Bool(r[ci].as_bool().unwrap_or(false)))
                            .collect(),
                    ),
                    _ => (
                        7,
                        rows.iter()
                            .map(|r| match &r[ci] {
                                J::String(s) => TValue::str(s),
                                J::Array(a) => TValue::str(&J::Array(a.clone()).to_string()),
                                _ => TValue::str(""),
                            })
                            .collect(),
                    ),
                };
                for (ri, r) in rows.iter().enumerate() {
                    if r[ci].is_null() {
                        nulls[ri / 8] |= 1 << (ri % 8);
                    }
                }
                let et = vals.first().map(TValue::ttype).unwrap_or(match fid {
                    4 => ttype::I32,
                    5 => ttype::I64,
                    1 => ttype::BOOL,
                    _ => ttype::STRING,
                });
                let tc = TStruct::new()
                    .with(1, TValue::List(et, vals))
                    .with(2, TValue::Binary(nulls));
                cols.push(TValue::Struct(TStruct::new().with(fid, TValue::Struct(tc))));
            }
            rs.push(3, TValue::List(ttype::STRUCT, cols));
        } else if q.format == "cloud" {
            let size = q.page_size.max(1);
            let mut links = Vec::new();
            let opid: String = op.iter().map(|b| format!("{b:02x}")).collect();
            let mut s = start;
            let mut part = start / size;
            while s < end.min(q.rows.len()) {
                let n = size.min(q.rows.len() - s);
                links.push(TValue::Struct(
                    TStruct::new()
                        .with(
                            1,
                            TValue::str(&format!("{}/cloudfetch/{opid}-{part}", self.self_url)),
                        )
                        .with(2, TValue::I64(4_102_444_800))
                        .with(3, TValue::I64(s as i64))
                        .with(4, TValue::I64(n as i64))
                        .with(5, TValue::I64(100))
                        .with(
                            6,
                            TValue::Map(
                                ttype::STRING,
                                ttype::STRING,
                                vec![(TValue::str("x-ms-blob-type"), TValue::str("BlockBlob"))],
                            ),
                        ),
                ));
                s += n;
                part += 1;
            }
            rs.push(1282, TValue::List(ttype::STRUCT, links));
        } else {
            let cols: Vec<(String, Ty)> = q
                .columns
                .iter()
                .map(|(n, t)| (n.clone(), arrow_ty(t)))
                .collect();
            let cells: Vec<Vec<Cell>> = rows.iter().map(|r| r.iter().map(cell).collect()).collect();
            let batch = arrowgen::batch_message_with(&cols, &cells, q.compress);
            rs.push(
                1281,
                TValue::List(
                    ttype::STRUCT,
                    if rows.is_empty() {
                        vec![]
                    } else {
                        vec![TValue::Struct(
                            TStruct::new()
                                .with(1, TValue::Binary(batch))
                                .with(2, TValue::I64(rows.len() as i64)),
                        )]
                    },
                ),
            );
        }
        rs
    }

    fn metadata(&self, q: &QueryScript) -> TStruct {
        let mut md = TStruct::new()
            .with(1, status_ok())
            .with(2, table_schema(&q.columns));
        match q.format.as_str() {
            "columns" => md.push(1281, TValue::I32(1)),
            "cloud" => {
                md.push(1281, TValue::I32(3));
                let cols: Vec<(String, Ty)> = q
                    .columns
                    .iter()
                    .map(|(n, t)| (n.clone(), arrow_ty(t)))
                    .collect();
                md.push(1283, TValue::Binary(arrowgen::schema_message(&cols)));
            }
            _ => {
                md.push(1281, TValue::I32(0));
                md.push(1282, TValue::Bool(false));
                let cols: Vec<(String, Ty)> = q
                    .columns
                    .iter()
                    .map(|(n, t)| (n.clone(), arrow_ty(t)))
                    .collect();
                md.push(1283, TValue::Binary(arrowgen::schema_message(&cols)));
            }
        }
        md
    }

    fn thrift(&mut self, req: &Logged) -> (u16, String, Vec<u8>) {
        let Ok(m) = thrift::decode_message(&req.body) else {
            return (400, String::new(), Vec::new());
        };
        if let Some(codes) = self.http_failures.get_mut(&m.name)
            && !codes.is_empty()
        {
            let c = codes.remove(0);
            if c != 200 {
                let ct = self
                    .scenario
                    .get("failure_content_type")
                    .and_then(J::as_str)
                    .unwrap_or("text/plain")
                    .to_string();
                return (c, ct, b"mock failure".to_vec());
            }
        }
        let Some(args) = m.body.get_struct(1).cloned() else {
            return (400, String::new(), Vec::new());
        };
        let resp = match m.name.as_str() {
            "OpenSession" => {
                self.sessions += 1;
                let os = self
                    .scenario
                    .get("open_session")
                    .cloned()
                    .unwrap_or(J::Null);
                let code = os.get("status_code").and_then(J::as_i64).unwrap_or(0) as i32;
                let mut st = TStruct::new().with(1, TValue::I32(code));
                if let Some(e) = os.get("error_message").and_then(J::as_str) {
                    st.push(5, TValue::str(e));
                }
                if let Some(e) = os.get("sql_state").and_then(J::as_str) {
                    st.push(3, TValue::str(e));
                }
                let proto = os.get("protocol").and_then(J::as_i64).unwrap_or(42248) as i32;
                let handle = TStruct::new().with(
                    1,
                    TValue::Struct(
                        TStruct::new()
                            .with(1, TValue::Binary(guid(0x5e, self.sessions as u8)))
                            .with(2, TValue::Binary(guid(0x5f, self.sessions as u8))),
                    ),
                );
                TStruct::new()
                    .with(1, TValue::Struct(st))
                    .with(2, TValue::I32(proto))
                    .with(3, TValue::Struct(handle))
                    .with(4, TValue::Map(ttype::STRING, ttype::STRING, vec![]))
            }
            "CloseSession" | "CloseOperation" | "CancelOperation" => {
                if m.name == "CloseOperation"
                    && let Some(id) = op_id(&args)
                    && let Some(o) = self.ops.get_mut(&id)
                {
                    o.closed = true;
                }
                TStruct::new().with(1, status_ok())
            }
            "ExecuteStatement" => self.execute(&args),
            "GetOperationStatus" => {
                let id = op_id(&args).unwrap_or_default();
                let mut state = 2;
                let mut err = None;
                if let Some(o) = self.ops.get_mut(&id) {
                    o.polls += 1;
                    if o.polls < 2 {
                        state = 1;
                    } else if let Some((s, msg)) = &o.q.op_error {
                        state = state_num(s);
                        err = Some(msg.clone());
                    }
                }
                let mut r = TStruct::new()
                    .with(1, status_ok())
                    .with(2, TValue::I32(state));
                if let Some(e) = err {
                    r.push(5, TValue::str(&e));
                    r.push(1281, TValue::str(&e));
                }
                r
            }
            "GetResultSetMetadata" => {
                let id = op_id(&args).unwrap_or_default();
                match self.ops.get(&id) {
                    Some(o) => self.metadata(&o.q.clone()),
                    None => TStruct::new()
                        .with(1, TValue::Struct(TStruct::new().with(1, TValue::I32(4)))),
                }
            }
            "FetchResults" => {
                let id = op_id(&args).unwrap_or_default();
                let Some(o) = self.ops.get(&id) else {
                    // A recorded operation: the next recorded FetchResults reply.
                    let next = match self.scenario.get_mut("raw_fetch") {
                        Some(J::Array(a)) if !a.is_empty() => a.remove(0),
                        _ => return (500, String::new(), Vec::new()),
                    };
                    let resp = raw_struct(next.as_str().unwrap_or(""));
                    return (
                        200,
                        "application/x-thrift".into(),
                        thrift::encode_reply(&m.name, m.seq_id, resp),
                    );
                };
                let q = o.q.clone();
                let start = o.cursor;
                let end = (start + q.page_size).min(q.rows.len());
                let rs = self.row_set(&q, start, end, &id);
                if let Some(o) = self.ops.get_mut(&id) {
                    o.cursor = end;
                }
                TStruct::new()
                    .with(1, status_ok())
                    .with(2, TValue::Bool(end < q.rows.len()))
                    .with(3, TValue::Struct(rs))
                    .with(1281, TValue::Struct(self.metadata(&q)))
            }
            _ => TStruct::new().with(1, TValue::Struct(TStruct::new().with(1, TValue::I32(3)))),
        };
        (
            200,
            "application/x-thrift".into(),
            thrift::encode_reply(&m.name, m.seq_id, resp),
        )
    }

    fn execute(&mut self, args: &TStruct) -> TStruct {
        let stmt = args
            .get_binary(2)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        let qs = self.queries();
        let mut found = None;
        for (i, q) in qs.iter().enumerate() {
            if !stmt.contains(&q.matcher) {
                continue;
            }
            let used = self.used.get(&i).copied().unwrap_or(0);
            if let Some(t) = q.times
                && used >= t
            {
                continue;
            }
            self.used.insert(i, used + 1);
            found = Some(q.clone());
            break;
        }
        if let Some(q) = &found
            && let Some(hex) = q.raw_exec.clone()
        {
            return raw_struct(&hex);
        }
        let Some(q) = found else {
            let st = TStruct::new()
                .with(1, TValue::I32(3))
                .with(3, TValue::str("42000"))
                .with(
                    5,
                    TValue::str(&format!(
                        "[PARSE_SYNTAX_ERROR] mock has no script for: {stmt}"
                    )),
                );
            return TStruct::new().with(1, TValue::Struct(st));
        };
        if let Some(e) = &q.status_error {
            let st = TStruct::new()
                .with(1, TValue::I32(3))
                .with(3, TValue::str("42P01"))
                .with(5, TValue::str(e));
            return TStruct::new().with(1, TValue::Struct(st));
        }
        self.op_seq = self.op_seq.wrapping_add(1);
        let id = guid(0x0e, self.op_seq);
        let handle = TStruct::new()
            .with(
                1,
                TValue::Struct(
                    TStruct::new()
                        .with(1, TValue::Binary(id.clone()))
                        .with(2, TValue::Binary(guid(0x0f, self.op_seq))),
                ),
            )
            .with(2, TValue::I32(0))
            .with(3, TValue::Bool(true));
        self.ops.insert(
            id.clone(),
            Op {
                q: q.clone(),
                cursor: 0,
                polls: 0,
                closed: false,
            },
        );
        let mut resp = TStruct::new()
            .with(1, status_ok())
            .with(2, TValue::Struct(handle));
        match q.mode.as_str() {
            "poll" => {}
            mode => {
                let mut os = TStruct::new().with(1, status_ok());
                if let Some((s, msg)) = &q.op_error {
                    os.push(2, TValue::I32(state_num(s)));
                    os.push(5, TValue::str(msg));
                    os.push(1281, TValue::str(msg));
                    let d = TStruct::new().with(1, TValue::Struct(os));
                    resp.push(1281, TValue::Struct(d));
                    return resp;
                }
                os.push(2, TValue::I32(2));
                let mut d = TStruct::new()
                    .with(1, TValue::Struct(os))
                    .with(2, TValue::Struct(self.metadata(&q)));
                let end = if mode == "direct_paged" {
                    q.page_size.min(q.rows.len())
                } else {
                    q.rows.len()
                };
                let rs = self.row_set(&q, 0, end, &id);
                if let Some(o) = self.ops.get_mut(&id) {
                    o.cursor = end;
                }
                let fr = TStruct::new()
                    .with(1, status_ok())
                    .with(2, TValue::Bool(end < q.rows.len()))
                    .with(3, TValue::Struct(rs));
                d.push(3, TValue::Struct(fr));
                if mode == "direct_closed" {
                    d.push(4, TValue::Struct(TStruct::new().with(1, status_ok())));
                }
                resp.push(1281, TValue::Struct(d));
            }
        }
        resp
    }
}

/// Decode a recorded Thrift struct given as hex.
fn raw_struct(hex: &str) -> TStruct {
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect();
    thrift::Reader::new(&bytes)
        .read_struct(0)
        .unwrap_or_default()
}

fn state_num(s: &str) -> i32 {
    match s {
        "CANCELED_STATE" => 3,
        "CLOSED_STATE" => 4,
        "ERROR_STATE" => 5,
        "TIMEDOUT_STATE" => 8,
        "UKNOWN_STATE" => 6,
        _ => 5,
    }
}

fn op_id(args: &TStruct) -> Option<Vec<u8>> {
    args.get_struct(1)?
        .get_struct(1)?
        .get_binary(1)
        .map(<[u8]>::to_vec)
}

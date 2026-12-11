//! A scripted Snowflake REST endpoint for differential tests: the Go probe (gosnowflake)
//! and this crate run against the same scenario and every request either side sends is
//! logged. Run standalone with `cargo run --example mock -- <scenario.json> <port-file>
//! <log-file>`.
//!
//! Scenario (JSON):
//! - `logins`: responses to the n-th `/session/v1/login-request` (the last one repeats);
//!   in bodies, `$TOKEN$`/`$MASTER$` become `token-<n>`/`master-<n>` and the string
//!   `"$SID$"` the number `<n>` (plus `sid_base`).
//! - `queries`: `{sql, bindings (values in order, or null), responses}`; repeated
//!   statements take the next response (the last one repeats). Unknown statements answer a
//!   SQL compilation error.
//! - `gets`: responses by path for GET requests (query results, chunks).
//! - `posts`: responses by path for other POSTs (`/telemetry/send`, `/session`,
//!   `/session/token-request`, `/session/heartbeat`).
//!
//! A response is `{status, body (JSON value) | body_text | body_b64, headers, gzip,
//! content_type, truncate}`; `$BASE$` in texts becomes `http://127.0.0.1:<port>`.
//! `content_type` replaces the default `application/json` (`""`: no Content-Type);
//! `truncate: n` announces `n` more bytes than it sends, then closes the connection (the
//! client's body read fails); `cut: n` sends only the first `n` bytes of the body that way.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use base64::Engine;
use serde_json::{Value, json};

#[derive(Default)]
struct State {
    logins: usize,
    counters: HashMap<String, usize>,
    log: Vec<Value>,
    log_path: Option<std::path::PathBuf>,
}

pub struct Mock {
    pub port: u16,
    state: Arc<Mutex<State>>,
}

fn pick(list: &Value, n: usize) -> Option<&Value> {
    let a = list.as_array()?;
    if a.is_empty() {
        return None;
    }
    a.get(n.min(a.len() - 1))
}

type Rendered = (u16, Vec<(String, String)>, Vec<u8>, usize);

fn render(resp: &Value, base: &str, login: usize, sid_base: i64) -> Rendered {
    let status = resp.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
    let mut body: Vec<u8> = if let Some(b) = resp.get("body") {
        let mut s = serde_json::to_string(b).unwrap_or_default();
        s = s.replace("$TOKEN$", &format!("token-{login}"));
        s = s.replace("$MASTER$", &format!("master-{login}"));
        s = s.replace("\"$SID$\"", &(sid_base + login as i64).to_string());
        s.replace("$BASE$", base).into_bytes()
    } else if let Some(t) = resp.get("body_text").and_then(Value::as_str) {
        t.replace("$BASE$", base).into_bytes()
    } else if let Some(t) = resp.get("body_b64").and_then(Value::as_str) {
        base64::engine::general_purpose::STANDARD
            .decode(t)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut headers = match resp.get("content_type").and_then(Value::as_str) {
        Some("") => Vec::new(),
        Some(ct) => vec![("Content-Type".to_string(), ct.to_string())],
        None => vec![("Content-Type".to_string(), "application/json".to_string())],
    };
    if let Some(Value::Array(hs)) = resp.get("headers") {
        for h in hs {
            if let (Some(k), Some(v)) = (
                h.get(0).and_then(Value::as_str),
                h.get(1).and_then(Value::as_str),
            ) {
                headers.push((k.to_string(), v.to_string()));
            }
        }
    }
    if resp.get("gzip").and_then(Value::as_bool) == Some(true) {
        body = gzip(&body);
        headers.push(("Content-Encoding".to_string(), "gzip".to_string()));
    }
    let mut truncate = resp.get("truncate").and_then(Value::as_u64).unwrap_or(0) as usize;
    if let Some(cut) = resp.get("cut").and_then(Value::as_u64) {
        let cut = (cut as usize).min(body.len());
        truncate += body.len() - cut;
        body.truncate(cut);
    }
    (status, headers, body, truncate)
}

/// A stored gzip member (no compression), enough for clients that inflate.
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    let mut chunks = data.chunks(65535).peekable();
    if chunks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(c) = chunks.next() {
        let last = chunks.peek().is_none();
        out.push(u8::from(last));
        let len = c.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn not_found(sql: &str) -> Value {
    json!({"status": 200, "body": {"data": {"sqlState": "42000", "queryId": "mock-missing"}, "code": "002003",
        "message": format!("mock: no response scripted for {sql}"), "success": false}})
}

fn handle(
    scenario: &Value,
    state: &Arc<Mutex<State>>,
    base: &str,
    method: &str,
    target: &str,
    body: &[u8],
) -> Rendered {
    let path = target.split('?').next().unwrap_or("");
    let sid_base = scenario
        .get("sid_base")
        .and_then(Value::as_i64)
        .unwrap_or(1000);
    let mut st = state.lock().unwrap_or_else(|p| p.into_inner());
    if method == "POST" && path == "/session/v1/login-request" {
        st.logins += 1;
        let n = st.logins;
        let resp = pick(&scenario["logins"], n - 1)
            .cloned()
            .unwrap_or(Value::Null);
        return render(&resp, base, n, sid_base);
    }
    let login = st.logins;
    if method == "POST" && path == "/queries/v1/query-request" {
        let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let sql = req["sqlText"].as_str().unwrap_or("").to_string();
        let mut bindings: Vec<Value> = Vec::new();
        if let Some(b) = req.get("bindings").and_then(Value::as_object) {
            let mut keys: Vec<&String> = b.keys().collect();
            keys.sort_by_key(|k| k.parse::<usize>().unwrap_or(0));
            for k in keys {
                bindings.push(b[k]["value"].clone());
            }
        }
        let key = format!("{sql}\u{0}{}", Value::Array(bindings.clone()));
        let n = *st.counters.entry(key.clone()).or_default();
        st.counters.insert(key, n + 1);
        if let Some(Value::Array(qs)) = scenario.get("queries") {
            for q in qs {
                let want_b = q.get("bindings").cloned().unwrap_or(Value::Null);
                let bind_ok = want_b.is_null() || want_b == Value::Array(bindings.clone());
                if q["sql"].as_str() == Some(sql.as_str()) && bind_ok {
                    let resp = pick(&q["responses"], n).cloned().unwrap_or(Value::Null);
                    return render(&resp, base, login, sid_base);
                }
            }
        }
        return render(&not_found(&sql), base, login, sid_base);
    }
    let table = if method == "GET" { "gets" } else { "posts" };
    if let Some(list) = scenario.get(table).and_then(|t| t.get(path)) {
        let key = format!("{method} {path}");
        let n = *st.counters.entry(key.clone()).or_default();
        st.counters.insert(key, n + 1);
        let resp = pick(list, n).cloned().unwrap_or(Value::Null);
        return render(&resp, base, login, sid_base);
    }
    let resp = match path {
        "/telemetry/send" => {
            json!({"body": {"code": null, "data": "Log Received", "message": null, "success": true}})
        }
        _ => json!({"body": {"code": null, "data": null, "message": null, "success": true}}),
    };
    render(&resp, base, login, sid_base)
}

fn serve_conn(
    stream: TcpStream,
    scenario: Arc<Value>,
    state: Arc<Mutex<State>>,
    base: String,
    conn_id: usize,
) {
    let mut w = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut r = BufReader::new(stream);
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let line = line.trim_end().to_string();
        let mut parts = line.splitn(3, ' ');
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("").to_string();
        let mut headers: Vec<(String, String)> = Vec::new();
        loop {
            let mut h = String::new();
            if r.read_line(&mut h).unwrap_or(0) == 0 {
                return;
            }
            let h = h.trim_end_matches(['\r', '\n']).to_string();
            if h.is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                headers.push((k.to_string(), v.trim_start().to_string()));
            }
        }
        let len: usize = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        if r.read_exact(&mut body).is_err() {
            return;
        }
        {
            let mut st = state.lock().unwrap_or_else(|p| p.into_inner());
            let entry = json!({
                "conn": conn_id,
                "method": method,
                "target": target,
                "headers": headers.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
                "body": String::from_utf8_lossy(&body),
            });
            if let Some(p) = &st.log_path
                && let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)
            {
                let _ = writeln!(f, "{entry}");
            }
            st.log.push(entry);
        }
        let delay = scenario
            .get("delay_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if delay > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
        let (status, hs, out, truncate) =
            handle(&scenario, &state, &base, &method, &target, &body);
        if status == 0 {
            // Close without answering.
            return;
        }
        let mut resp = format!("HTTP/1.1 {status} {}\r\n", reason(status));
        for (k, v) in &hs {
            resp.push_str(&format!("{k}: {v}\r\n"));
        }
        resp.push_str(&format!("Content-Length: {}\r\n\r\n", out.len() + truncate));
        let mut bytes = resp.into_bytes();
        bytes.extend_from_slice(&out);
        if w.write_all(&bytes).is_err() {
            return;
        }
        if truncate > 0 {
            let _ = w.flush();
            let _ = w.shutdown(std::net::Shutdown::Both);
            return;
        }
    }
}

fn reason(s: u16) -> &'static str {
    match s {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

impl Mock {
    pub fn start(scenario: Value) -> Mock {
        Self::start_on(scenario, 0)
    }

    pub fn start_on(scenario: Value, port: u16) -> Mock {
        Self::start_logging(scenario, port, None)
    }

    pub fn start_logging(scenario: Value, port: u16, log_path: Option<std::path::PathBuf>) -> Mock {
        let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind mock");
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        let state = Arc::new(Mutex::new(State {
            log_path,
            ..State::default()
        }));
        let scenario = Arc::new(scenario);
        let st = Arc::clone(&state);
        let base = format!("http://127.0.0.1:{port}");
        std::thread::spawn(move || {
            for (i, s) in listener.incoming().enumerate() {
                let Ok(s) = s else { continue };
                let (sc, st, b) = (Arc::clone(&scenario), Arc::clone(&st), base.clone());
                std::thread::spawn(move || serve_conn(s, sc, st, b, i));
            }
        });
        Mock { port, state }
    }

    /// The requests received so far.
    pub fn log(&self) -> Vec<Value> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .log
            .clone()
    }
}

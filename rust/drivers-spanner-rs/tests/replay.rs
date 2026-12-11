//! Offline proof against the Go original (no Go, no network):
//!
//! - `emulator_replay`: Go's tbls (datasource.Analyze + output/json) was run against the
//!   official Cloud Spanner emulator through a recording gRPC proxy
//!   (`fixtures/probes/proxy.go.txt`). The Rust driver replays the recorded responses and
//!   must send byte-identical requests (method, metadata, protobuf bodies) and produce
//!   Go's JSON or error text.
//! - `scripted_server`: Go's tbls was run against a scripted Spanner gRPC server
//!   (`fixtures/probes/fakespanner.go.txt`, scenarios from `gen_scenarios.py`): status codes,
//!   retries, chunked values, resume tokens, decode errors, analysis errors. The Rust driver
//!   runs the same scripts in process and must match Go's output and requests.
//! - `credentials_before_network`: credential/validation errors Go returns before dialing.
//! - `go_text_corpus`: `strconv.Quote`, `url.QueryEscape` and `validDBPattern` over a corpus.
//!
//! The 16 hex digits of `randIDForProcess` in request ids are random per process in Go and
//! are normalized.
//!
//! ADR-019: Go's calls carry `x-goog-api-client: gl-go/... gccl/... gapic/... gax/... grpc/...
//! pb/...` (client usage metrics); the port does not send it. That key is left out of Go's
//! recorded metadata only (`ADR019_DROPPED`); the port's metadata is compared as sent.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;
use std::io::Read as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use drivers_spanner_rs::client::{Client, Clock, Config};
use drivers_spanner_rs::grpc::{Call, CallError, Reply, Status, Transport};
use drivers_spanner_rs::proto::Writer;
use serde_json::Value;

fn fixture(name: &str) -> Vec<u8> {
    let p = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let mut b = Vec::new();
    std::fs::File::open(&p)
        .and_then(|mut f| f.read_to_end(&mut b))
        .unwrap_or_else(|e| panic!("{p}: {e}"));
    if name.ends_with(".gz") {
        b = gohttp::http::gunzip_bytes(&b).expect("gunzip");
    }
    b
}

fn json_fixture(name: &str) -> Value {
    serde_json::from_slice(&fixture(name)).expect("json")
}

fn b64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .expect("base64")
}

/// Replaces the per-process random part of request ids.
fn norm(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("1.") {
        let (head, tail) = rest.split_at(i);
        out.push_str(head);
        let hex = tail.get(2..18).unwrap_or("");
        if hex.len() == 16
            && hex
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            && tail.as_bytes().get(18) == Some(&b'.')
        {
            out.push_str("1.RAND");
            rest = &tail[18..];
        } else {
            out.push_str("1.");
            rest = &tail[2..];
        }
    }
    out.push_str(rest);
    out
}

/// A clock that only moves when slept.
struct VirtualClock {
    base: Instant,
    offset: Mutex<Duration>,
}

impl VirtualClock {
    fn new() -> Self {
        VirtualClock {
            base: Instant::now(),
            offset: Mutex::new(Duration::ZERO),
        }
    }
}

impl Clock for VirtualClock {
    fn now(&self) -> Instant {
        self.base + *self.offset.lock().expect("lock")
    }
    fn sleep(&self, d: Duration) {
        *self.offset.lock().expect("lock") += d;
    }
}

/// One RPC as sent (metadata as a sorted multimap, request id normalized).
#[derive(Debug, Clone, PartialEq)]
struct Sent {
    method: String,
    md: Vec<(String, String)>,
    body: Vec<u8>,
    deadline: bool,
}

fn sent_of(call: &Call) -> Sent {
    for (k, _) in &call.metadata {
        assert!(
            !ADR019_DROPPED.contains(&k.as_str()),
            "ADR-019: the port sent {k}"
        );
    }
    let mut md: Vec<(String, String)> = call
        .metadata
        .iter()
        .map(|(k, v)| (k.clone(), norm(v)))
        .collect();
    md.sort();
    Sent {
        method: call.method.to_string(),
        md,
        body: call.message.clone(),
        deadline: call.deadline.is_some(),
    }
}

/// The transport-level headers grpc-go adds (checked live, not here).
const TRANSPORT_HEADERS: &[&str] = &[
    ":authority",
    "content-type",
    "user-agent",
    "grpc-accept-encoding",
];

/// Metadata Go sends and the port does not (ADR-019).
const ADR019_DROPPED: &[&str] = &["x-goog-api-client"];

/// A Go wire-log record as `Sent` plus the recorded reply.
fn recorded(rec: &Value) -> (Sent, Reply) {
    let mut md = Vec::new();
    for (k, vs) in rec["md"].as_object().expect("md") {
        if TRANSPORT_HEADERS.contains(&k.as_str()) || ADR019_DROPPED.contains(&k.as_str()) {
            continue;
        }
        for v in vs.as_array().expect("md values") {
            md.push((k.clone(), norm(v.as_str().expect("md value"))));
        }
    }
    md.sort();
    let body = rec["requests"]
        .as_array()
        .and_then(|a| a.first())
        .map(|r| b64(r.as_str().expect("req")))
        .unwrap_or_default();
    let messages = rec["responses"]
        .as_array()
        .map(|a| a.iter().map(|m| b64(m.as_str().expect("resp"))).collect())
        .unwrap_or_default();
    let sent = Sent {
        method: rec["method"].as_str().expect("method").to_string(),
        md,
        body,
        deadline: rec
            .get("has_deadline")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    };
    let reply = Reply {
        messages,
        status: Status {
            code: rec["code"].as_u64().expect("code") as u32,
            message: rec["message"].as_str().unwrap_or("").as_bytes().to_vec(),
            details: Vec::new(),
        },
    };
    (sent, reply)
}

/// Replays a recorded call sequence, checking each request against Go's.
struct WireReplay {
    calls: std::collections::VecDeque<(Sent, Reply)>,
    checked: usize,
}

impl Transport for WireReplay {
    fn connect(&mut self, _: u64, _: Option<Instant>) -> Result<(), CallError> {
        Ok(())
    }
    fn call(&mut self, _channel: u64, call: &Call) -> Result<Reply, CallError> {
        let (want, reply) = self.calls.pop_front().expect("more calls than Go made");
        assert_eq!(
            sent_of(call),
            want,
            "request #{} differs from Go's",
            self.checked
        );
        self.checked += 1;
        Ok(reply)
    }
}

fn rand_of(wire: &[Value]) -> String {
    wire.iter()
        .find_map(|r| r["md"]["x-goog-spanner-request-id"][0].as_str())
        .and_then(|s| s.split('.').nth(1))
        .unwrap_or("0000000000000000")
        .to_string()
}

/// Compares one outcome with Go's record (`error` or `json`/`json_inline`).
fn check(dsn: &str, got: &schema_rs::Result<schema_rs::Schema>, want: &Value) -> bool {
    match got {
        Ok(s) => {
            assert!(
                want["error"].is_null(),
                "{dsn}: Go failed with {}",
                want["error"]
            );
            assert_eq!(
                String::from_utf8_lossy(&s.to_json_output(false)),
                want["json"].as_str().expect("json"),
                "{dsn}: json"
            );
            assert_eq!(
                String::from_utf8_lossy(&s.to_json_output(true)),
                want["json_inline"].as_str().expect("json_inline"),
                "{dsn}: json_inline"
            );
            true
        }
        Err(schema_rs::Error::Go(t)) => {
            assert_eq!(
                norm(t),
                norm(want["error"].as_str().unwrap_or("<success>")),
                "{dsn}: error"
            );
            true
        }
        Err(schema_rs::Error::Unsupported(_)) => false,
    }
}

#[test]
fn emulator_replay() {
    let wire: Vec<Value> = String::from_utf8(fixture("emulator/go_wire.jsonl.gz"))
        .expect("utf8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("wire line"))
        .collect();
    let expected = json_fixture("emulator/expected.json.gz");
    let rand_id = rand_of(&wire);
    let mut replay = WireReplay {
        calls: wire.iter().map(recorded).collect(),
        checked: 0,
    };
    let mut identical = 0;
    for want in expected.as_array().expect("array") {
        let dsn = want["dsn"].as_str().expect("dsn");
        let d = datasource_rs::Dsn {
            url: dsn.to_string(),
            headers: Default::default(),
            tls: None,
        };
        let got = match datasource_rs::analyze(&d) {
            Ok(datasource_rs::Analysis::Spanner { db, .. }) => drivers_spanner_rs::analyze_with(
                &db,
                Config::default(),
                &mut replay,
                None,
                rand_id.clone(),
            ),
            Ok(_) => panic!("{dsn}: not spanner"),
            Err(e) => panic!("{dsn}: datasource: {e:?}"),
        };
        assert!(check(dsn, &got, want), "{dsn}: declined");
        identical += 1;
    }
    assert!(replay.calls.is_empty(), "Go made more calls");
    eprintln!(
        "emulator replay: {identical} databases identical, {} RPCs byte-identical",
        replay.checked
    );
    assert_eq!(identical, 11);
}

/// The scripted server of `fakespanner.go.txt`, in process.
struct Script {
    scenarios: Value,
    attempts: HashMap<String, usize>,
    sent: Vec<Sent>,
}

fn proto_fields(b: &[u8]) -> HashMap<u32, Vec<u8>> {
    let mut m = HashMap::new();
    let mut r = drivers_spanner_rs::proto::Reader::new(b);
    while let Some((f, w)) = r.next_field().expect("proto") {
        if let drivers_spanner_rs::proto::Wire::Bytes(x) = w {
            m.entry(f).or_insert_with(|| x.to_vec());
        }
    }
    m
}

fn status_proto(step: &Value) -> Vec<u8> {
    let mut w = Writer::new();
    w.int_nonzero(1, step["code"].as_i64().unwrap_or(0));
    w.string_nonempty(2, step["message"].as_str().unwrap_or(""));
    for d in step["details"].as_array().into_iter().flatten() {
        let mut a = Writer::new();
        a.string_nonempty(1, d["type_url"].as_str().expect("type_url"));
        a.bytes(2, &b64(d["value"].as_str().expect("value")));
        w.bytes(3, &a.buf);
    }
    w.buf
}

const QUERY_MARKERS: &[(&str, &str)] = &[
    ("tables", "INFORMATION_SCHEMA.TABLES"),
    ("columns", "INFORMATION_SCHEMA.COLUMNS\n"),
    ("options", "INFORMATION_SCHEMA.COLUMN_OPTIONS"),
    ("indexes", "INFORMATION_SCHEMA.INDEX_COLUMNS AS c"),
    ("fks", "REFERENTIAL_CONSTRAINTS"),
];

impl Script {
    fn pick(&mut self, steps: &Value, key: String) -> Option<Value> {
        let a = self.attempts.entry(key).or_insert(0);
        let steps = steps.as_array().filter(|s| !s.is_empty())?;
        let s = steps.get(*a).or(steps.last()).cloned();
        *a += 1;
        s
    }
}

impl Transport for Script {
    fn connect(&mut self, _: u64, _: Option<Instant>) -> Result<(), CallError> {
        Ok(())
    }
    fn call(&mut self, _channel: u64, call: &Call) -> Result<Reply, CallError> {
        self.sent.push(sent_of(call));
        let req = proto_fields(&call.message);
        let mut messages = Vec::new();
        let step = if call.method.ends_with("/CreateSession") {
            let db = String::from_utf8(req[&1].clone()).expect("db");
            let scenario = db.rsplit('/').next().expect("scenario").to_string();
            let steps = self.scenarios[&scenario]["create_session"].clone();
            let step = self.pick(&steps, format!("{scenario}|cs"));
            if step.as_ref().is_none_or(|s| s["code"].as_u64() == Some(0)) {
                let name = format!("{db}/sessions/s1");
                let mut w = Writer::new();
                w.string_nonempty(1, &name);
                messages.push(w.buf);
                serde_json::json!({"code": 0, "message": ""})
            } else {
                step.expect("step")
            }
        } else {
            let sess = String::from_utf8(req[&1].clone()).expect("session");
            let parts: Vec<&str> = sess.split('/').collect();
            let scenario = parts[parts.len() - 3].to_string();
            let sql = String::from_utf8(req[&3].clone()).expect("sql");
            let q = QUERY_MARKERS
                .iter()
                .find(|(_, m)| sql.contains(m))
                .map(|(k, _)| *k)
                .expect("known query");
            let steps = self.scenarios[&scenario]["queries"][q].clone();
            let step = self
                .pick(&steps, format!("{scenario}|{q}"))
                .unwrap_or_else(|| self.scenarios["_default"]["queries"][q][0].clone());
            for m in step["messages"].as_array().into_iter().flatten() {
                messages.push(b64(m.as_str().expect("msg")));
            }
            step
        };
        let code = step["code"].as_u64().unwrap_or(0) as u32;
        Ok(Reply {
            messages,
            status: Status {
                code,
                message: step["message"].as_str().unwrap_or("").as_bytes().to_vec(),
                details: if code == 0 {
                    Vec::new()
                } else {
                    status_proto(&step)
                },
            },
        })
    }
}

/// Scenarios Rust declines (Unsupported), with why.
/// Nothing declines any more (wave 11: `q-wrong-kind`'s `%v` of the Value is printed in
/// protobuf-go's text format and matches Go's recording).
const SCRIPTED_DECLINED: &[(&str, &str)] = &[];

#[test]
fn scripted_server() {
    let scenarios = json_fixture("fake/scenarios.json");
    let expected = json_fixture("fake/expected.json");
    let wire: Vec<Value> = String::from_utf8(fixture("fake/go_wire.jsonl.gz"))
        .expect("utf8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("wire line"))
        .collect();
    // Go's calls per scenario (the log is in server order; each scenario ran alone).
    let mut go_calls: HashMap<String, Vec<Sent>> = HashMap::new();
    for rec in &wire {
        let (sent, _) = recorded(rec);
        let f = proto_fields(&sent.body);
        let path = String::from_utf8(f[&1].clone()).expect("path");
        let parts: Vec<&str> = path.split('/').collect();
        let scenario = if sent.method.ends_with("/CreateSession") {
            parts[parts.len() - 1]
        } else {
            parts[parts.len() - 3]
        };
        go_calls.entry(scenario.to_string()).or_default().push(sent);
    }
    let (mut identical, mut declined, mut rpcs) = (0, 0, 0);
    for want in expected.as_array().expect("array") {
        let dsn = want["dsn"].as_str().expect("dsn");
        let scenario = dsn.rsplit('/').next().expect("scenario");
        let db = format!("projects/p/instances/i/databases/{scenario}");
        let mut t = Script {
            scenarios: scenarios.clone(),
            attempts: HashMap::new(),
            sent: Vec::new(),
        };
        let got = {
            let mut c = Client::new(
                &db,
                Config::default(),
                &mut t,
                None,
                "0123456789abcdef".into(),
            );
            c.set_clock(Box::new(VirtualClock::new()));
            let mut s = schema_rs::Schema::new();
            s.name = db.clone();
            drivers_spanner_rs::spanner::analyze(&mut c, &mut s).map(|()| s)
        };
        if check(dsn, &got, want) {
            identical += 1;
            let go = go_calls.get(scenario).cloned().unwrap_or_default();
            // A CreateSession that Go retried until its deadline ran a timing-dependent
            // number of attempts; compare the first ones.
            if scenario == "cs-unavail-forever" {
                let n = go.len().min(t.sent.len());
                assert_eq!(
                    t.sent[..n].to_vec(),
                    go[..n].to_vec(),
                    "{scenario}: requests"
                );
            } else {
                assert_eq!(t.sent, go, "{scenario}: requests differ from Go's");
            }
            rpcs += t.sent.len();
        } else {
            assert!(
                SCRIPTED_DECLINED.iter().any(|(s, _)| *s == scenario),
                "{scenario}: unexpected decline: {got:?}"
            );
            declined += 1;
        }
    }
    eprintln!("scripted server: {identical} identical, {declined} declined, {rpcs} RPCs identical");
    assert_eq!(
        identical + declined,
        expected.as_array().map_or(0, Vec::len)
    );
    assert_eq!(declined, SCRIPTED_DECLINED.len());
}

#[test]
fn credentials_before_network() {
    let cases = json_fixture("creds.json");
    let mut n = 0;
    for c in cases.as_array().expect("array") {
        let want = c["error"].as_str().expect("error");
        if want.starts_with("spanner: code") {
            continue; // needs the network (live test)
        }
        let dsn = c["dsn"].as_str().expect("dsn");
        let d = datasource_rs::Dsn {
            url: dsn.to_string(),
            headers: Default::default(),
            tls: None,
        };
        let Ok(datasource_rs::Analysis::Spanner { db, env, .. }) = datasource_rs::analyze(&d)
        else {
            panic!("{dsn}: datasource");
        };
        let mut vars: Vec<(String, String)> = vec![("HOME".into(), "/nonexistent-home".into())];
        for (k, v) in c["env"].as_object().expect("env") {
            vars.push((k.clone(), v.as_str().expect("v").to_string()));
        }
        vars.extend(env);
        let ctx = gcpauth::Ctx {
            http: Arc::new(gcpauth::gohttp_transport::GoHttpTransport::new()),
            env: Arc::new(gcpauth::MapEnv(vars)),
            clock: Arc::new(gcpauth::SystemClock),
            process: Arc::new(gcpauth::ProcessState::new()),
        };
        match drivers_spanner_rs::analyze_spanner_ctx(&db, &ctx) {
            Err(schema_rs::Error::Go(t)) => assert_eq!(t, want, "{} {dsn}", c["name"]),
            other => panic!("{} {dsn}: {other:?}", c["name"]),
        }
        n += 1;
    }
    eprintln!("credentials: {n} identical");
    assert!(n >= 18, "{n}");
}

#[test]
fn go_text_corpus() {
    let cases = json_fixture("units.json.gz");
    let mut n = 0;
    for c in cases.as_array().expect("array") {
        let input = b64(c["in"].as_str().expect("in"));
        assert_eq!(
            drivers_spanner_rs::goerr::quote(&input).expect("quote"),
            c["quote"].as_str().expect("quote"),
            "quote {input:?}"
        );
        if let Ok(s) = std::str::from_utf8(&input) {
            assert_eq!(
                drivers_spanner_rs::goerr::query_escape(s),
                c["qescape"].as_str().expect("qescape"),
                "QueryEscape {s:?}"
            );
            assert_eq!(
                drivers_spanner_rs::valid_database_name(s),
                c["valid_db"].as_bool().expect("valid_db"),
                "validDBPattern {s:?}"
            );
        }
        n += 1;
    }
    eprintln!("Go text corpus: {n} strings identical");
    assert!(n > 6000);
}

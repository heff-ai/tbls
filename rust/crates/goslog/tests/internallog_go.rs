//! `internallog.HTTPRequest` / `HTTPResponse` lines against Go (gax-go v2.27.0, Go 1.27.3):
//! `tests/fixtures/corpus.jsonl` (from `tests/probes/gen_corpus.py 7 1500`) and Go's lines
//! `tests/fixtures/go.out` (`GOOGLE_SDK_GO_LOGGING_LEVEL=debug slogprobe < corpus.jsonl
//! 2> go.out`, `tests/probes/slogprobe.go.txt`). Go's timestamps are checked for the
//! RFC 3339 shape, then the lines must be byte-identical.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use base64::Engine;
use goslog::internallog::{Logger, group_headers, http_request, http_response};
use goslog::slogjson::Attr;
use goslog::{Sink, Value};

fn rfc3339_shape(t: &str) -> bool {
    let b = t.as_bytes();
    let digits = |r: std::ops::Range<usize>| {
        r.into_iter()
            .all(|i| b.get(i).is_some_and(u8::is_ascii_digit))
    };
    b.len() >= 20
        && digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && b[10] == b'T'
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19)
        && (t.len() == 20 && b[19] == b'Z' || t.len() == 25 && matches!(b[19], b'+' | b'-'))
}

#[test]
fn corpus_matches_go() {
    let corpus = include_str!("fixtures/corpus.jsonl");
    let go = include_bytes!("fixtures/go.out");
    let go_lines: Vec<&[u8]> = go.split_inclusive(|&b| b == b'\n').collect();
    let (sink, buf) = Sink::capture();
    let logger = Logger::new("DeBuG", sink, Arc::new(|| "TS".to_string()));
    let mut n = 0;
    let mut bad = 0;
    for (i, l) in corpus.lines().enumerate() {
        let c: serde_json::Value = serde_json::from_str(l).unwrap();
        let hs: Vec<(String, String)> = c["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|kv| {
                (
                    kv[0].as_str().unwrap().to_string(),
                    kv[1].as_str().unwrap().to_string(),
                )
            })
            .collect();
        let headers = group_headers(hs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        let payload = c["payload"]
            .as_str()
            .map(|p| base64::engine::general_purpose::STANDARD.decode(p).unwrap());
        let msg = c["msg"].as_str().unwrap();
        buf.lock().unwrap().clear();
        if c["kind"] == "req" {
            let v = http_request(
                c["method"].as_str().unwrap(),
                c["url"].as_str().unwrap(),
                &headers,
                payload.as_deref(),
            );
            logger.debug(
                msg,
                &[
                    Attr::str("serviceName", "svc"),
                    Attr {
                        key: "request".into(),
                        value: v,
                    },
                ],
            );
        } else {
            let v: Value = http_response(
                c["status"].as_u64().unwrap() as u16,
                &headers,
                payload.as_deref(),
            );
            logger.debug(
                msg,
                &[Attr {
                    key: "response".into(),
                    value: v,
                }],
            );
        }
        let ours = buf.lock().unwrap().clone();
        let g = go_lines[i];
        let prefix = b"{\"timestamp\":\"";
        assert!(g.starts_with(prefix), "line {i}");
        let end = prefix.len() + g[prefix.len()..].iter().position(|&b| b == b'"').unwrap();
        let ts = std::str::from_utf8(&g[prefix.len()..end]).unwrap();
        assert!(rfc3339_shape(ts), "timestamp {ts:?}");
        let mut want = prefix.to_vec();
        want.extend_from_slice(b"TS");
        want.extend_from_slice(&g[end..]);
        n += 1;
        if ours != want {
            bad += 1;
            if bad < 10 {
                eprintln!(
                    "#{i} {l}\n go: {}\n rs: {}",
                    String::from_utf8_lossy(&want),
                    String::from_utf8_lossy(&ours)
                );
            }
        }
    }
    assert_eq!(go_lines.len(), n);
    assert_eq!(bad, 0, "{bad} of {n} lines differ");
}

#[test]
fn levels() {
    let (sink, buf) = Sink::capture();
    for (v, debug, warn) in [
        ("debug", true, true),
        ("WARN", false, true),
        ("error", false, false),
        ("", false, false),
        ("trace", false, false),
    ] {
        let l = Logger::new(v, sink.clone(), Arc::new(|| "T".into()));
        assert_eq!(l.enabled(goslog::Level::Debug), debug, "{v}");
        assert_eq!(l.enabled(goslog::Level::Warn), warn, "{v}");
    }
    let l = Logger::new("info", sink, Arc::new(|| "T".into()));
    l.log(goslog::Level::Warn, "w", &[]);
    assert_eq!(
        String::from_utf8(buf.lock().unwrap().clone()).unwrap(),
        "{\"timestamp\":\"T\",\"severity\":\"WARN\",\"message\":\"w\"}\n"
    );
}

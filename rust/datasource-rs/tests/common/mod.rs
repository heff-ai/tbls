#![allow(dead_code)]

use std::path::PathBuf;

use datasource_rs::dburl::{self, Parsed};
use datasource_rs::neturl::{self, Url, Values};
use datasource_rs::{Error, Result};
use serde_json::{Map, Value, json};

pub fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn fs_dir() -> String {
    fixtures().join("fs").to_string_lossy().into_owned()
}

pub fn repo_dir() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Replace the placeholders the generator wrote (`@FS@`, `@REPO@`).
pub fn sub(s: &str) -> String {
    s.replace("@FS@", &fs_dir()).replace("@REPO@", &repo_dir())
}

pub fn read_jsonl(name: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(fixtures().join(name)).expect("fixture");
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(&sub(l)).expect("json line"))
        .collect()
}

pub fn values_json(v: &Values) -> Value {
    let mut m = Map::new();
    for (k, vs) in v {
        m.insert(k.clone(), json!(vs));
    }
    Value::Object(m)
}

pub fn url_info(u: &Url) -> Result<Value> {
    let q = u.query()?;
    let user = match &u.user {
        None => Value::Null,
        Some(ui) => json!({
            "username": ui.username, "password": ui.password,
            "password_set": ui.password_set, "string": ui.string(),
        }),
    };
    Ok(json!({
        "scheme": u.scheme, "opaque": u.opaque, "host": u.host, "path": u.path,
        "raw_path": u.raw_path, "fragment": u.fragment, "raw_fragment": u.raw_fragment,
        "raw_query": u.raw_query, "force_query": u.force_query, "omit_host": u.omit_host,
        "string": u.string(), "hostname": u.hostname(), "port": u.port(),
        "escaped_path": u.escaped_path(), "query": values_json(&q),
        "encode": neturl::values_encode(&q), "user": user,
    }))
}

/// Rust counterpart of the probe's `urlInfo` over `net/url.Parse`.
pub fn neturl_record(input: &str) -> Result<Value> {
    match neturl::parse(input) {
        Ok(u) => url_info(&u),
        Err(Error::Go(m)) => Ok(json!({ "err": m })),
        Err(e) => Err(e),
    }
}

/// Rust counterpart of the probe's `dburlInfo`. `gosyntax` is only produced without
/// userinfo (Go prints a heap pointer otherwise).
pub fn dburl_record(input: &str) -> Result<Value> {
    match dburl::parse(input) {
        Err(Error::Go(m)) => Ok(json!({ "err": m })),
        Err(e) => Err(e),
        Ok(Parsed::Foreign(n)) => Ok(json!({ "foreign": n })),
        Ok(Parsed::Url(u)) => {
            let mut v = url_info(&u.url)?;
            let m = v
                .as_object_mut()
                .ok_or_else(|| Error::Go("not an object".into()))?;
            m.insert("original_scheme".into(), json!(u.original_scheme));
            m.insert("transport".into(), json!(u.transport));
            m.insert("scheme_name".into(), json!(u.scheme_name));
            m.insert("driver".into(), json!(u.driver));
            m.insert("dialect".into(), json!(u.dialect));
            m.insert("dsn".into(), json!(u.dsn));
            m.insert("short".into(), json!(u.short()));
            m.insert("dburl_string".into(), json!(u.string()));
            m.insert("host_port_db".into(), json!(u.host_port_db));
            if u.url.user.is_none() {
                m.insert("gosyntax".into(), json!(u.go_syntax()?));
            }
            Ok(v)
        }
    }
}

/// What Go's `json.Marshal` writes for a string whose Go bytes are `s`'s
/// (`datasource_rs::gobytes` escapes): each byte that is not UTF-8 is U+FFFD.
pub fn go_json_text(s: &str) -> String {
    if !datasource_rs::gobytes::has_escapes(s) {
        return s.to_string();
    }
    let b = datasource_rs::gobytes::unescape(s);
    let mut out = String::new();
    let mut i = 0;
    while let Some(rest) = b.get(i..).filter(|r| !r.is_empty()) {
        let (c, w) = gojson::decode_rune(rest);
        out.push(c);
        i += w.max(1);
    }
    out
}

/// `got` as Go's JSON shows it (strings and object keys through [`go_json_text`]).
pub fn go_json(got: &Value) -> Value {
    match got {
        Value::String(s) => Value::String(go_json_text(s)),
        Value::Array(a) => Value::Array(a.iter().map(go_json).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| (go_json_text(k), go_json(v)))
                .collect(),
        ),
        v => v.clone(),
    }
}

/// Compare two JSON values and describe the first difference (`got` as Go's JSON shows
/// it, [`go_json`]).
pub fn diff(path: &str, want: &Value, got: &Value) -> Option<String> {
    diff_go(path, want, &go_json(got))
}

fn diff_go(path: &str, want: &Value, got: &Value) -> Option<String> {
    match (want, got) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, va) in a {
                match b.get(k) {
                    None => return Some(format!("{path}.{k}: missing (want {va})")),
                    Some(vb) => {
                        if let Some(d) = diff_go(&format!("{path}.{k}"), va, vb) {
                            return Some(d);
                        }
                    }
                }
            }
            for k in b.keys() {
                if !a.contains_key(k) {
                    return Some(format!("{path}.{k}: unexpected {}", b[k]));
                }
            }
            None
        }
        _ if want == got => None,
        _ => Some(format!("{path}: want {want} got {got}")),
    }
}

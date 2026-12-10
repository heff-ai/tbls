//! Go 1.27.3 `log/slog` `JSONHandler` lines (`json_handler.go`, `handler.go`): the built-in
//! attributes (time, level, message; their keys as a `ReplaceAttr` renamed them), then the
//! record's attributes in order, groups as nested objects (an empty group is left out),
//! strings with slog's own escaping (`appendEscapedJSONString`: `\n \r \t`, other controls
//! `\u00xx`, `"` and `\\`, U+2028/U+2029 escaped, invalid UTF-8 as a raw U+FFFD with
//! GOEXPERIMENT=jsonv2, no HTML escaping), `any` values through `json.Encoder`.

/// One slog value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    /// An already encoded JSON value (`slog.Any` of a value `json.Marshal` handles).
    Json(String),
    /// `slog.GroupValue`.
    Group(Vec<Attr>),
}

/// `slog.Attr`.
#[derive(Debug, Clone, PartialEq)]
pub struct Attr {
    pub key: String,
    pub value: Value,
}

impl Attr {
    pub fn str(key: &str, v: impl Into<String>) -> Attr {
        Attr {
            key: key.to_string(),
            value: Value::Str(v.into()),
        }
    }

    pub fn int(key: &str, v: i64) -> Attr {
        Attr {
            key: key.to_string(),
            value: Value::Int(v),
        }
    }

    pub fn group(key: &str, attrs: Vec<Attr>) -> Attr {
        Attr {
            key: key.to_string(),
            value: Value::Group(attrs),
        }
    }

    pub fn json(key: &str, encoded: String) -> Attr {
        Attr {
            key: key.to_string(),
            value: Value::Json(encoded),
        }
    }
}

/// The keys of the built-in attributes after `ReplaceAttr` (slog's defaults: `time`,
/// `level`, `msg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keys {
    pub time: &'static str,
    pub level: &'static str,
    pub msg: &'static str,
}

impl Keys {
    pub const SLOG: Keys = Keys {
        time: "time",
        level: "level",
        msg: "msg",
    };
}

/// `slog.Level.String()` for the four named levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }
}

/// One `JSONHandler` line (with its newline). `time` is the already formatted time value
/// (a JSON string's contents), `None` when the handler omits it.
pub fn line(keys: Keys, time: Option<&str>, level: Level, msg: &str, attrs: &[Attr]) -> String {
    let mut out = String::from("{");
    let mut first = true;
    if let Some(t) = time {
        push_key(&mut out, &mut first, keys.time);
        escape_into(&mut out, t.as_bytes());
        out.push('"');
    }
    push_key(&mut out, &mut first, keys.level);
    out.push_str(level.name());
    out.push('"');
    push_key(&mut out, &mut first, keys.msg);
    escape_into(&mut out, msg.as_bytes());
    out.push('"');
    for a in attrs {
        attr_into(&mut out, &mut first, a);
    }
    out.push_str("}\n");
    out
}

/// `"key":"` (the opening quote of a string value included).
fn push_key(out: &mut String, first: &mut bool, key: &str) {
    if !*first {
        out.push(',');
    }
    *first = false;
    out.push('"');
    escape_into(out, key.as_bytes());
    out.push_str("\":\"");
}

fn attr_into(out: &mut String, first: &mut bool, a: &Attr) {
    if let Value::Group(g) = &a.value {
        if g.is_empty() {
            return;
        }
        if !*first {
            out.push(',');
        }
        *first = false;
        out.push('"');
        escape_into(out, a.key.as_bytes());
        out.push_str("\":{");
        let mut f = true;
        for x in g {
            attr_into(out, &mut f, x);
        }
        out.push('}');
        return;
    }
    if !*first {
        out.push(',');
    }
    *first = false;
    out.push('"');
    escape_into(out, a.key.as_bytes());
    out.push_str("\":");
    match &a.value {
        Value::Str(s) => {
            out.push('"');
            escape_into(out, s.as_bytes());
            out.push('"');
        }
        Value::Int(i) => out.push_str(&i.to_string()),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Json(j) => out.push_str(j),
        Value::Group(_) => {}
    }
}

/// slog's `appendEscapedJSONString` (Go 1.27.3, GOEXPERIMENT=jsonv2) of the bytes of a Go
/// string.
pub fn escape_into(out: &mut String, s: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut i = 0;
    while i < s.len() {
        let b = s.get(i).copied().unwrap_or(0);
        if b < 0x80 {
            match b {
                b'\\' | b'"' => {
                    out.push('\\');
                    out.push(char::from(b));
                }
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                0..=0x1f => {
                    out.push_str("\\u00");
                    out.push(char::from(*HEX.get(usize::from(b >> 4)).unwrap_or(&b'0')));
                    out.push(char::from(*HEX.get(usize::from(b & 15)).unwrap_or(&b'0')));
                }
                _ => out.push(char::from(b)),
            }
            i += 1;
            continue;
        }
        let (c, n) = gojson::decode_rune(s.get(i..).unwrap_or_default());
        match c {
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
        i += n.max(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let l = line(
            Keys::SLOG,
            Some("2026-12-10T00:00:00Z"),
            Level::Debug,
            "m\"<\u{2028}\u{1}",
            &[
                Attr::str("k", "v<\u{1}\u{7f}"),
                Attr::group("e", vec![]),
                Attr::group("g", vec![Attr::int("n", -3), Attr::json("j", "[1]".into())]),
            ],
        );
        assert_eq!(
            l,
            "{\"time\":\"2026-12-10T00:00:00Z\",\"level\":\"DEBUG\",\"msg\":\"m\\\"<\\u2028\\u0001\",\"k\":\"v<\\u0001\u{7f}\",\"g\":{\"n\":-3,\"j\":[1]}}\n"
        );
        let mut s = String::new();
        escape_into(&mut s, b"x\xff\xe2\x80");
        assert_eq!(s, "x\u{fffd}\u{fffd}\u{fffd}");
    }
}

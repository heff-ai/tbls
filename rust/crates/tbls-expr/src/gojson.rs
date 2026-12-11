//! Port of the parts of Go's `encoding/json` used by `toJSON` (MarshalIndent
//! with two spaces), `ConstantNode.String()` (Marshal) and `fromJSON`
//! (Unmarshal into `interface {}`), with Go's exact error messages.

use crate::gotime::decode_rune;
use crate::value::{Env, MapV, V};
use std::collections::BTreeMap;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// `json.Marshal` (`indent == false`) or `json.MarshalIndent(v, "", "  ")`.
pub fn marshal(v: &V, indent: bool) -> Result<Vec<u8>, String> {
    marshal_env(v, indent, &Env::new())
}

pub fn marshal_env(v: &V, indent: bool, env: &Env) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut path: Vec<Vec<u8>> = Vec::new();
    encode(&mut out, v, env, &mut path)?;
    if indent {
        return Ok(indent_json(&out));
    }
    Ok(out)
}

fn unsupported_type(v: &V) -> String {
    format!("json: unsupported type: {}", v.type_name())
}

/// JSON pointer of the path (`/a~1b/0`), truncated like jsontext.
fn pointer(path: &[Vec<u8>]) -> Vec<u8> {
    let mut p = Vec::new();
    for t in path {
        p.push(b'/');
        for &c in t {
            match c {
                b'~' => p.extend_from_slice(b"~0"),
                b'/' => p.extend_from_slice(b"~1"),
                c => p.push(c),
            }
        }
    }
    p
}

fn non_string_name(out: &[u8], path: &[Vec<u8>]) -> String {
    let mut msg =
        String::from("json: unsupported value: jsontext: object member name must be a string");
    if !path.is_empty() {
        let ptr = truncate_pointer(&pointer(path), 100);
        msg.push_str(" within ");
        msg.push_str(&crate::gofmt::quote_bytes(&ptr));
    }
    msg.push_str(&format!(" after offset {}", out.len() + 1));
    msg
}

/// `jsonwire.TruncatePointer`
fn truncate_pointer(s: &[u8], n: usize) -> Vec<u8> {
    if s.len() <= n {
        return s.to_vec();
    }
    let mut i = n / 2;
    let mut j = s.len() - n / 2;
    if let Some(k) = s[..i].iter().rposition(|c| *c == b'/')
        && k > 0
    {
        i = k;
    }
    if let Some(k) = s[j..].iter().position(|c| *c == b'/') {
        j += k + 1;
    }
    let invalid_last = |x: &[u8]| -> bool {
        let r = std::str::from_utf8(x);
        match r {
            Ok(_) => false,
            Err(e) => {
                e.valid_up_to() + e.error_len().unwrap_or(x.len() - e.valid_up_to()) >= x.len()
            }
        }
    };
    while i > 0 && invalid_last(&s[..i]) {
        i -= 1;
    }
    while j < s.len() && decode_rune(&s[j..]) == (0xFFFD, 1) {
        j += 1;
    }
    let mid = &s[i..j];
    let slashes = mid.iter().filter(|c| **c == b'/').count();
    let mut middle = match slashes {
        0 => "…".to_string(),
        1 => "…/…".to_string(),
        _ => "…/…/…".to_string(),
    };
    if mid.starts_with(b"/") && middle != "…" {
        middle = middle.trim_start_matches('…').to_string();
    }
    if mid.ends_with(b"/") && middle != "…" {
        middle = middle.trim_end_matches('…').to_string();
    }
    let mut r = s[..i].to_vec();
    r.extend_from_slice(middle.as_bytes());
    r.extend_from_slice(&s[j..]);
    r
}

fn time_text(t: &crate::gotime::Time) -> Result<Vec<u8>, String> {
    match t.append_text(Vec::new(), "") {
        Ok(b) => Ok(b),
        Err(e) => Err(format!(
            "json: error calling MarshalJSON for type *time.Time: {e}"
        )),
    }
}

fn encode(out: &mut Vec<u8>, v: &V, env: &Env, path: &mut Vec<Vec<u8>>) -> Result<(), String> {
    match v {
        V::Nil => out.extend_from_slice(b"null"),
        V::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        V::Int(i) | V::Int64(i) | V::Duration(i) | V::Month(i) | V::Weekday(i) => {
            out.extend_from_slice(i.to_string().as_bytes())
        }
        V::U8(u) => out.extend_from_slice(u.to_string().as_bytes()),
        V::Float(f) => encode_float(out, *f)?,
        V::Str(s) => append_string(out, s),
        V::Slice(s) => {
            if s.nil {
                out.extend_from_slice(b"null");
                return Ok(());
            }
            if s.elem == crate::types::Type::Uint8 {
                let bytes: Vec<u8> = s
                    .items
                    .iter()
                    .map(|x| match x {
                        V::U8(b) => *b,
                        _ => 0,
                    })
                    .collect();
                out.push(b'"');
                out.extend_from_slice(crate::builtins::base64_encode(&bytes).as_bytes());
                out.push(b'"');
                return Ok(());
            }
            out.push(b'[');
            for (i, it) in s.items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                path.push(i.to_string().into_bytes());
                let r = encode(out, it, env, path);
                path.pop();
                r?;
            }
            out.push(b']');
        }
        V::Pair(p) => {
            out.push(b'[');
            for i in 0..2 {
                if i > 0 {
                    out.push(b',');
                }
                path.push(i.to_string().into_bytes());
                let r = encode(out, &p[i], env, path);
                path.pop();
                r?;
            }
            out.push(b']');
        }
        V::Map(m) => {
            let members: Vec<(Vec<u8>, V)> = match &**m {
                MapV::StrAny(m) => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                MapV::AnyKey { entries, .. } => {
                    out.push(b'{');
                    let mut ms: Vec<(Vec<u8>, V)> = Vec::with_capacity(entries.len());
                    for (k, val) in entries {
                        let name = match k {
                            V::Str(s) => s.to_vec(),
                            V::Int(i)
                            | V::Int64(i)
                            | V::Duration(i)
                            | V::Month(i)
                            | V::Weekday(i) => i.to_string().into_bytes(),
                            V::U8(u) => u.to_string().into_bytes(),
                            V::Time(t) => time_text(t)?,
                            _ => return Err(non_string_name(out, path)),
                        };
                        ms.push((name, val.clone()));
                    }
                    out.pop();
                    ms.sort_by(|a, b| a.0.cmp(&b.0));
                    ms
                }
                MapV::IntSet(s) => {
                    let mut ms: Vec<(Vec<u8>, V)> = s
                        .iter()
                        .map(|k| (k.to_string().into_bytes(), V::Nil))
                        .collect();
                    ms.sort_by(|a, b| a.0.cmp(&b.0));
                    out.push(b'{');
                    for (i, (k, _)) in ms.iter().enumerate() {
                        if i > 0 {
                            out.push(b',');
                        }
                        append_string(out, k);
                        out.extend_from_slice(b":{}");
                    }
                    out.push(b'}');
                    return Ok(());
                }
                MapV::StrSet(s) => {
                    out.push(b'{');
                    for (i, k) in s.iter().enumerate() {
                        if i > 0 {
                            out.push(b',');
                        }
                        append_string(out, k);
                        out.extend_from_slice(b":{}");
                    }
                    out.push(b'}');
                    return Ok(());
                }
            };
            out.push(b'{');
            for (i, (k, val)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                append_string(out, k);
                out.push(b':');
                path.push(k.clone());
                let r = encode(out, val, env, path);
                path.pop();
                r?;
            }
            out.push(b'}');
        }
        V::EnvMap => encode_env(out, env),
        V::EnvPtr | V::EnvStruct => {
            out.extend_from_slice(b"{\"Env\":");
            encode_env(out, env);
            out.push(b'}');
        }
        V::Time(t) => {
            let b = time_text(t)?;
            out.push(b'"');
            out.extend_from_slice(&b);
            out.push(b'"');
        }
        V::Loc(_) | V::LocStruct(_) => out.extend_from_slice(b"{}"),
        V::Func(_) => return Err(unsupported_type(v)),
    }
    Ok(())
}

fn encode_env(out: &mut Vec<u8>, env: &Env) {
    out.push(b'{');
    for (i, (k, val)) in crate::value::env_sorted(env).iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        append_string(out, k);
        out.push(b':');
        append_string(out, val);
    }
    out.push(b'}');
}

fn encode_float(out: &mut Vec<u8>, f: f64) -> Result<(), String> {
    if f.is_nan() || f.is_infinite() {
        return Err(format!(
            "json: unsupported value: {}",
            crate::gofmt::format_float(f)
        ));
    }
    let abs = f.abs();
    let e_fmt = abs != 0.0 && !(1e-6..1e21).contains(&abs);
    let mut s = if e_fmt {
        crate::gofmt::format_float_e(f)
    } else {
        crate::gofmt::format_float_f(f)
    };
    if e_fmt {
        let b = unsafe_free_bytes(&s);
        let n = b.len();
        if n >= 4 && b[n - 4] == b'e' && b[n - 3] == b'-' && b[n - 2] == b'0' {
            let last = b[n - 1];
            s.truncate(n - 2);
            s.push(char::from(last));
        }
    }
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn unsafe_free_bytes(s: &str) -> &[u8] {
    s.as_bytes()
}

/// `appendString` with `escapeHTML`.
pub fn append_string(dst: &mut Vec<u8>, src: &[u8]) {
    dst.push(b'"');
    let mut start = 0;
    let mut i = 0;
    while i < src.len() {
        let b = src[i];
        if b < 0x80 {
            let html_safe =
                b >= 0x20 && b != b'"' && b != b'\\' && b != b'<' && b != b'>' && b != b'&';
            if html_safe {
                i += 1;
                continue;
            }
            dst.extend_from_slice(&src[start..i]);
            match b {
                b'\\' | b'"' => {
                    dst.push(b'\\');
                    dst.push(b);
                }
                0x08 => dst.extend_from_slice(b"\\b"),
                0x0c => dst.extend_from_slice(b"\\f"),
                b'\n' => dst.extend_from_slice(b"\\n"),
                b'\r' => dst.extend_from_slice(b"\\r"),
                b'\t' => dst.extend_from_slice(b"\\t"),
                _ => {
                    dst.extend_from_slice(b"\\u00");
                    dst.push(HEX[usize::from(b >> 4)]);
                    dst.push(HEX[usize::from(b & 0xF)]);
                }
            }
            i += 1;
            start = i;
            continue;
        }
        let (c, size) = decode_rune(&src[i..]);
        if c == 0xFFFD && size == 1 {
            dst.extend_from_slice(&src[start..i]);
            dst.extend_from_slice("\u{FFFD}".as_bytes());
            i += size;
            start = i;
            continue;
        }
        if c == 0x2028 || c == 0x2029 {
            dst.extend_from_slice(&src[start..i]);
            dst.extend_from_slice(b"\\u202");
            dst.push(HEX[(c & 0xF) as usize]);
            i += size;
            start = i;
            continue;
        }
        i += size;
    }
    dst.extend_from_slice(&src[start..]);
    dst.push(b'"');
}

/// `json.Indent(dst, src, "", "  ")` for compact, valid input.
fn indent_json(src: &[u8]) -> Vec<u8> {
    let mut dst = Vec::with_capacity(src.len() * 2);
    let mut depth = 0usize;
    let mut need_indent = false;
    let mut in_string = false;
    let mut escaped = false;
    let newline = |dst: &mut Vec<u8>, depth: usize| {
        dst.push(b'\n');
        for _ in 0..depth {
            dst.extend_from_slice(b"  ");
        }
    };
    for &c in src {
        if in_string {
            dst.push(c);
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
            continue;
        }
        if need_indent && c != b']' && c != b'}' {
            need_indent = false;
            depth += 1;
            newline(&mut dst, depth);
        }
        match c {
            b'"' => {
                in_string = true;
                dst.push(c);
            }
            b'{' | b'[' => {
                need_indent = true;
                dst.push(c);
            }
            b',' => {
                dst.push(c);
                newline(&mut dst, depth);
            }
            b':' => {
                dst.push(c);
                dst.push(b' ');
            }
            b'}' | b']' => {
                if need_indent {
                    need_indent = false;
                } else {
                    depth = depth.saturating_sub(1);
                    newline(&mut dst, depth);
                }
                dst.push(c);
            }
            _ => dst.push(c),
        }
    }
    dst
}

// ---- Unmarshal ----
//
// Go 1.27 builds `encoding/json` on `encoding/json/v2` (GOEXPERIMENT
// jsonv2 is on by default): `Unmarshal` first validates the whole value
// with `jsontext` (legacy error semantics), then decodes it.

enum JErr {
    Eof,
    MaxDepth,
    /// `jsonwire.InvalidTextError{label, what, where}`
    Text(&'static str, Vec<u8>, String),
}

/// `jsonwire.InvalidTextError.Error()` then `transformSyntacticError`.
fn jerr_message(e: &JErr) -> String {
    let msg = match e {
        JErr::Eof => return "unexpected end of JSON input".into(),
        JErr::MaxDepth => return "exceeded max depth".into(),
        JErr::Text(label, what, where_) => {
            let w = String::from_utf8_lossy(what).into_owned();
            let need_escape = w.chars().any(|r| {
                r == '`'
                    || r == '\u{FFFD}'
                    || crate::unicode::is_space(r)
                    || !crate::unicode::is_print(r)
            }) || std::str::from_utf8(what).is_err();
            let shown = if rune_count_bytes(what) == 1 {
                quote_rune_bytes(what)
            } else if need_escape {
                crate::gofmt::quote_bytes(what)
            } else {
                format!("`{w}`")
            };
            format!("invalid {label} {shown} {where_}")
                .trim_end()
                .to_string()
        }
    };
    let mut msg = msg;
    if let Some(i) = msg.find(" (expecting")
        && !msg.contains(" in literal")
    {
        msg.truncate(i);
    }
    for (from, to) in [
        ("object name", "object key"),
        ("at start of value", "looking for beginning of value"),
        (
            "at start of string",
            "looking for beginning of object key string",
        ),
        ("after object value", "after object key:value pair"),
        ("in number", "in numeric literal"),
    ] {
        if msg.contains(from) {
            msg = msg.replacen(from, to, usize::MAX);
        }
    }
    msg
}

fn rune_count_bytes(b: &[u8]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < b.len() {
        let (_, w) = decode_rune(&b[i..]);
        i += w.max(1);
        n += 1;
    }
    n
}

/// `jsonwire.QuoteRune`
fn quote_rune_bytes(b: &[u8]) -> String {
    let (r, n) = decode_rune(b);
    if r == 0xFFFD && n == 1 {
        return format!("'\\x{:x}'", b[0]);
    }
    let c = char::from_u32(r).unwrap_or('\u{FFFD}');
    crate::gofmt::quote_rune(c)
}

fn invalid_char(b: &[u8], where_: &str) -> JErr {
    let (_, n) = decode_rune(b);
    let n = n.max(1).min(b.len());
    JErr::Text("character", b[..n].to_vec(), where_.to_string())
}

fn invalid_escape(what: &[u8]) -> JErr {
    if what.len() > 6 {
        return JErr::Text("surrogate pair", what.to_vec(), "in string".into());
    }
    JErr::Text("escape sequence", what.to_vec(), "in string".into())
}

fn ws(b: &[u8], mut pos: usize) -> usize {
    while pos < b.len() && matches!(b[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    pos
}

fn consume_literal(b: &[u8], lit: &str) -> Result<usize, JErr> {
    let l = lit.as_bytes();
    for i in 0..b.len().min(l.len()) {
        if b[i] != l[i] {
            return Err(invalid_char(
                &b[i..],
                &format!(
                    "in literal {lit} (expecting {})",
                    crate::gofmt::quote_rune(char::from(l[i]))
                ),
            ));
        }
    }
    if b.len() < l.len() {
        return Err(JErr::Eof);
    }
    Ok(l.len())
}

fn hex4(b: &[u8]) -> Option<u16> {
    if b.len() != 4 {
        return None;
    }
    let mut v: u16 = 0;
    for &c in b {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        v = v * 16 + u16::from(d);
    }
    Some(v)
}

fn has_escaped_utf16_prefix(b: &[u8], lower: bool) -> bool {
    for (i, &c) in b.iter().enumerate() {
        if i == 0 && c != b'\\' {
            return false;
        }
        if i == 1 && c != b'u' {
            return false;
        }
        if i == 2 && lower && c != b'd' && c != b'D' {
            return false;
        }
        if i == 3 && lower && !(b'c'..=b'f').contains(&c) && !(b'C'..=b'F').contains(&c) {
            return false;
        }
        if (2..6).contains(&i) && !c.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// `jsonwire.ConsumeString` with `validateUTF8 == false` (v1 options).
fn consume_string(b: &[u8]) -> Result<usize, JErr> {
    if b.is_empty() {
        return Err(JErr::Eof);
    }
    if b[0] != b'"' {
        return Err(invalid_char(b, "at start of string (expecting '\"')"));
    }
    let mut n = 1usize;
    while n < b.len() {
        let c = b[n];
        if (b' '..0x80).contains(&c) && c != b'\\' && c != b'"' {
            n += 1;
            continue;
        }
        if c == b'"' {
            return Ok(n + 1);
        }
        let (r, rn) = decode_rune(&b[n..]);
        if rn > 1 {
            n += rn;
            continue;
        }
        if r == u32::from(b'\\') {
            if b.len() < n + 2 {
                return Err(JErr::Eof);
            }
            match b[n + 1] {
                b'/' | b'"' | b'\\' | b'b' | b'f' | b'n' | b'r' | b't' => n += 2,
                b'u' => {
                    if b.len() < n + 6 {
                        if has_escaped_utf16_prefix(&b[n..], false) {
                            return Err(JErr::Eof);
                        }
                        return Err(invalid_escape(&b[n..]));
                    }
                    if hex4(&b[n + 2..n + 6]).is_none() {
                        return Err(invalid_escape(&b[n..n + 6]));
                    }
                    n += 6;
                }
                _ => return Err(invalid_escape(&b[n..n + 2])),
            }
            continue;
        }
        if r == 0xFFFD {
            // !utf8.FullRune: a truncated sequence at the end of input.
            if !full_rune(&b[n..]) {
                return Err(JErr::Eof);
            }
            n += 1;
            continue;
        }
        // r < ' '
        return Err(invalid_char(
            &b[n..],
            "in string (expecting non-control character)",
        ));
    }
    Err(JErr::Eof)
}

/// `utf8.FullRune`
fn full_rune(p: &[u8]) -> bool {
    let n = p.len();
    if n == 0 {
        return false;
    }
    let x = p[0];
    let need = if x < 0xC2 {
        1
    } else if x < 0xE0 {
        2
    } else if x < 0xF0 {
        3
    } else if x < 0xF5 {
        4
    } else {
        1
    };
    if n >= need {
        return true;
    }
    // An invalid continuation makes the rune "full" (it decodes as an error).
    let accept_lo_hi = |i: usize, c: u8| -> bool {
        let (lo, hi) = if i == 1 {
            match x {
                0xE0 => (0xA0, 0xBF),
                0xED => (0x80, 0x9F),
                0xF0 => (0x90, 0xBF),
                0xF4 => (0x80, 0x8F),
                _ => (0x80, 0xBF),
            }
        } else {
            (0x80, 0xBF)
        };
        c >= lo && c <= hi
    };
    for (i, &c) in p.iter().enumerate().skip(1) {
        if !accept_lo_hi(i, c) {
            return true;
        }
    }
    false
}

/// `jsonwire.ConsumeNumber`
fn consume_number(b: &[u8]) -> Result<usize, JErr> {
    let mut n = 0usize;
    if b.first() == Some(&b'-') {
        n += 1;
    }
    if n >= b.len() {
        return Err(JErr::Eof);
    }
    if b[n] == b'0' {
        n += 1;
    } else if (b'1'..=b'9').contains(&b[n]) {
        n += 1;
        while n < b.len() && b[n].is_ascii_digit() {
            n += 1;
        }
    } else {
        return Err(invalid_char(&b[n..], "in number (expecting digit)"));
    }
    if n < b.len() && b[n] == b'.' {
        n += 1;
        if n >= b.len() {
            return Err(JErr::Eof);
        }
        if !b[n].is_ascii_digit() {
            return Err(invalid_char(&b[n..], "in number (expecting digit)"));
        }
        while n < b.len() && b[n].is_ascii_digit() {
            n += 1;
        }
    }
    if n < b.len() && (b[n] == b'e' || b[n] == b'E') {
        n += 1;
        if n < b.len() && (b[n] == b'-' || b[n] == b'+') {
            n += 1;
        }
        if n >= b.len() {
            return Err(JErr::Eof);
        }
        if !b[n].is_ascii_digit() {
            return Err(invalid_char(&b[n..], "in number (expecting digit)"));
        }
        while n < b.len() && b[n].is_ascii_digit() {
            n += 1;
        }
    }
    Ok(n)
}

fn consume_value(b: &[u8], pos: usize, depth: usize) -> Result<usize, JErr> {
    let Some(&c) = b.get(pos) else {
        return Err(JErr::Eof);
    };
    match c {
        b'n' => Ok(pos + consume_literal(&b[pos..], "null")?),
        b'f' => Ok(pos + consume_literal(&b[pos..], "false")?),
        b't' => Ok(pos + consume_literal(&b[pos..], "true")?),
        b'"' => Ok(pos + consume_string(&b[pos..])?),
        b'-' | b'0'..=b'9' => Ok(pos + consume_number(&b[pos..])?),
        b'{' => consume_object(b, pos, depth),
        b'[' => consume_array(b, pos, depth),
        _ => Err(invalid_char(&b[pos..], "at start of value")),
    }
}

fn consume_object(b: &[u8], pos: usize, depth: usize) -> Result<usize, JErr> {
    if depth == 10001 {
        return Err(JErr::MaxDepth);
    }
    let mut pos = ws(b, pos + 1);
    if pos >= b.len() {
        return Err(JErr::Eof);
    }
    if b[pos] == b'}' {
        return Ok(pos + 1);
    }
    let depth = depth + 1;
    loop {
        pos = ws(b, pos);
        if pos >= b.len() {
            return Err(JErr::Eof);
        }
        pos += consume_string(&b[pos..])?;
        pos = ws(b, pos);
        if pos >= b.len() {
            return Err(JErr::Eof);
        }
        if b[pos] != b':' {
            return Err(invalid_char(&b[pos..], "after object name (expecting ':')"));
        }
        pos = ws(b, pos + 1);
        if pos >= b.len() {
            return Err(JErr::Eof);
        }
        pos = consume_value(b, pos, depth)?;
        pos = ws(b, pos);
        if pos >= b.len() {
            return Err(JErr::Eof);
        }
        match b[pos] {
            b',' => pos += 1,
            b'}' => return Ok(pos + 1),
            _ => {
                return Err(invalid_char(
                    &b[pos..],
                    "after object value (expecting ',' or '}')",
                ));
            }
        }
    }
}

fn consume_array(b: &[u8], pos: usize, depth: usize) -> Result<usize, JErr> {
    if depth == 10001 {
        return Err(JErr::MaxDepth);
    }
    let mut pos = ws(b, pos + 1);
    if pos >= b.len() {
        return Err(JErr::Eof);
    }
    if b[pos] == b']' {
        return Ok(pos + 1);
    }
    let depth = depth + 1;
    loop {
        pos = ws(b, pos);
        if pos >= b.len() {
            return Err(JErr::Eof);
        }
        pos = consume_value(b, pos, depth)?;
        pos = ws(b, pos);
        if pos >= b.len() {
            return Err(JErr::Eof);
        }
        match b[pos] {
            b',' => pos += 1,
            b']' => return Ok(pos + 1),
            _ => {
                return Err(invalid_char(
                    &b[pos..],
                    "after array element (expecting ',' or ']')",
                ));
            }
        }
    }
}

/// `CheckNextValue(last=true)` at the top level.
fn check_valid(data: &[u8]) -> Result<(), String> {
    let pos = ws(data, 0);
    if pos >= data.len() {
        return Err("unexpected end of JSON input".into());
    }
    if data[pos] == b',' || data[pos] == b':' {
        return Err(jerr_message(&invalid_char(
            &data[pos..],
            "at start of value",
        )));
    }
    let end = consume_value(data, pos, 1).map_err(|e| jerr_message(&e))?;
    let p = ws(data, end);
    if p < data.len() {
        return Err(jerr_message(&invalid_char(
            &data[p..],
            "after top-level value",
        )));
    }
    Ok(())
}

/// `json.Unmarshal(data, &v)` with `v interface {}`.
pub fn unmarshal(data: &[u8]) -> Result<V, String> {
    check_valid(data)?;
    let mut d = Decoder {
        data,
        off: 0,
        err: None,
    };
    let v = d.value();
    if let Some(e) = d.err {
        return Err(e);
    }
    Ok(v)
}

struct Decoder<'a> {
    data: &'a [u8],
    off: usize,
    err: Option<String>,
}

impl Decoder<'_> {
    fn skip_space(&mut self) {
        while self.off < self.data.len()
            && matches!(self.data[self.off], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.off += 1;
        }
    }

    /// Decode one (already validated) value.
    fn value(&mut self) -> V {
        self.skip_space();
        let Some(&c) = self.data.get(self.off) else {
            return V::Nil;
        };
        match c {
            b'{' => {
                self.off += 1;
                let mut m: BTreeMap<Vec<u8>, V> = BTreeMap::new();
                loop {
                    self.skip_space();
                    if self.data.get(self.off) == Some(&b'}') {
                        self.off += 1;
                        break;
                    }
                    let key = self.string();
                    self.skip_space();
                    self.off += 1; // ':'
                    let v = self.value();
                    m.insert(key, v);
                    self.skip_space();
                    match self.data.get(self.off) {
                        Some(b',') => self.off += 1,
                        _ => {
                            self.off += 1;
                            break;
                        }
                    }
                }
                V::Map(std::sync::Arc::new(MapV::StrAny(m)))
            }
            b'[' => {
                self.off += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_space();
                    if self.data.get(self.off) == Some(&b']') {
                        self.off += 1;
                        break;
                    }
                    items.push(self.value());
                    self.skip_space();
                    match self.data.get(self.off) {
                        Some(b',') => self.off += 1,
                        _ => {
                            self.off += 1;
                            break;
                        }
                    }
                }
                V::any_slice(items)
            }
            b'"' => V::b(&self.string()),
            b't' => {
                self.off += 4;
                V::Bool(true)
            }
            b'f' => {
                self.off += 5;
                V::Bool(false)
            }
            b'n' => {
                self.off += 4;
                V::Nil
            }
            _ => {
                let start = self.off;
                while self.off < self.data.len()
                    && matches!(
                        self.data[self.off],
                        b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
                    )
                {
                    self.off += 1;
                }
                let s = String::from_utf8_lossy(&self.data[start..self.off]).into_owned();
                match crate::gofmt::parse_float(&s) {
                    crate::gofmt::FloatParse::Ok(f) => V::Float(f),
                    _ => {
                        if self.err.is_none() {
                            self.err = Some(format!(
                                "json: cannot unmarshal number {s} into Go value of type float64"
                            ));
                        }
                        V::Nil
                    }
                }
            }
        }
    }

    /// A string literal starting at `off` (validated), unquoted like Go.
    fn string(&mut self) -> Vec<u8> {
        let s = self.data;
        let mut r = self.off + 1;
        let mut out = Vec::new();
        while r < s.len() {
            let c = s[r];
            if c == b'"' {
                r += 1;
                break;
            }
            if c == b'\\' {
                r += 1;
                match s.get(r) {
                    Some(b'b') => out.push(0x08),
                    Some(b'f') => out.push(0x0c),
                    Some(b'n') => out.push(b'\n'),
                    Some(b'r') => out.push(b'\r'),
                    Some(b't') => out.push(b'\t'),
                    Some(b'u') => {
                        let mut rr = getu4(&s[r - 1..]);
                        r += 5;
                        if (0xd800..0xe000).contains(&rr) {
                            let rr1 = getu4(&s[r..]);
                            if (0xd800..0xdc00).contains(&rr) && (0xdc00..0xe000).contains(&rr1) {
                                let dec = 0x10000 + ((rr - 0xd800) << 10) + (rr1 - 0xdc00);
                                push_rune(&mut out, dec as u32);
                                r += 6;
                                continue;
                            }
                            rr = 0xFFFD;
                        }
                        push_rune(&mut out, rr as u32);
                        continue;
                    }
                    Some(&x) => out.push(x),
                    None => {}
                }
                r += 1;
                continue;
            }
            if c < 0x80 {
                out.push(c);
                r += 1;
                continue;
            }
            let (rr, size) = decode_rune(&s[r..]);
            if rr == 0xFFFD && size == 1 {
                push_rune(&mut out, 0xFFFD);
            } else {
                out.extend_from_slice(&s[r..r + size]);
            }
            r += size;
        }
        self.off = r;
        out
    }
}

fn getu4(s: &[u8]) -> i64 {
    if s.len() < 6 || s[0] != b'\\' || s[1] != b'u' {
        return -1;
    }
    let mut r: i64 = 0;
    for &c in &s[2..6] {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return -1,
        };
        r = r * 16 + i64::from(v);
    }
    r
}

fn push_rune(out: &mut Vec<u8>, r: u32) {
    let c = char::from_u32(r).unwrap_or('\u{FFFD}');
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

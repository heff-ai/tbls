//! Go 1.27.3 `encoding/json` (v1 API on json/v2) round trips through `any`, as the loggers
//! use them:
//!
//! - [`unmarshal`]: `json.Unmarshal(b, &v)` with `v` a `map[string]any` / `[]any` / `any`
//!   (numbers become `float64`; a number out of `float64` range is an error; duplicate object
//!   names: the last one wins, without merging; strings with Go's `unquote`, invalid UTF-8
//!   as U+FFFD per byte).
//! - [`Any::encode`]: `json.NewEncoder(w)` with `SetEscapeHTML(false)` then `Encode(v)`
//!   (without the trailing newline): map keys sorted, `float64` in encoding/json's format,
//!   strings with jsontext's escapes (`\b \f \n \r \t`, other controls `\u00xx`, `"` and
//!   `\\`, U+2028/U+2029 as `\u2028`/`\u2029`, no HTML escaping).
//! - [`compact`]: `json.Compact` (jsontext `AppendFormat` with `PreserveRawStrings`: only the
//!   whitespace between tokens goes; invalid input is an error).

use std::collections::BTreeMap;

use gojson::{Kind, Node};

/// A decoded `any`.
#[derive(Debug, Clone, PartialEq)]
pub enum Any {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Any>),
    /// `map[string]any`: Go sorts the keys when encoding; a `BTreeMap<String, _>` iterates
    /// in the same (byte-wise) order as `strings.Compare`.
    Obj(BTreeMap<String, Any>),
}

/// `json.Unmarshal(b, &v)`; `None` when Go returns an error (syntax, or a number that does
/// not fit a `float64`).
pub fn unmarshal(b: &[u8]) -> Option<Any> {
    let node = gojson::parse(b).ok()?;
    from_node(&node)
}

fn from_node(n: &Node) -> Option<Any> {
    Some(match &n.kind {
        Kind::Null => Any::Null,
        Kind::Bool(b) => Any::Bool(*b),
        Kind::Number(lit) => {
            let f: f64 = lit.parse().ok()?;
            if f.is_infinite() {
                return None;
            }
            Any::Num(f)
        }
        Kind::String(s) => Any::Str(s.clone()),
        Kind::Array(items) => Any::Arr(items.iter().map(from_node).collect::<Option<_>>()?),
        Kind::Object(members) => {
            let mut m = BTreeMap::new();
            for (k, v) in members {
                m.insert(k.clone(), from_node(v)?);
            }
            Any::Obj(m)
        }
    })
}

impl Any {
    /// `json.Encoder` (`SetEscapeHTML(false)`) output for this value, without the newline.
    pub fn encode(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Any::Null => out.push_str("null"),
            Any::Bool(true) => out.push_str("true"),
            Any::Bool(false) => out.push_str("false"),
            Any::Num(f) => out.push_str(&format_float(*f)),
            Any::Str(s) => quote_into(out, s),
            Any::Arr(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            Any::Obj(m) => {
                out.push('{');
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    quote_into(out, k);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
}

/// jsontext's `AppendQuote` with `EscapeForJS` and without `EscapeForHTML` (the string is
/// valid UTF-8 already).
pub fn quote_into(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                let b = c as u32 as usize;
                out.push_str("\\u00");
                out.push(char::from(*HEX.get(b >> 4).unwrap_or(&b'0')));
                out.push(char::from(*HEX.get(b & 15).unwrap_or(&b'0')));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// encoding/json's `float64` format: `strconv.AppendFloat(f, 'f', -1, 64)`, or `'e'` when
/// `|f| < 1e-6 || |f| >= 1e21` (with `e-07` shortened to `e-7`).
pub fn format_float(f: f64) -> String {
    let abs = f.abs();
    if abs != 0.0 && !(1e-6..1e21).contains(&abs) {
        // Rust's `{:e}` gives the shortest digits as `d.ddde<exp>`; Go writes the exponent
        // with a sign and at least two digits, then encoding/json drops the zero of `e-0d`.
        let s = format!("{f:e}");
        let (mant, exp) = s.split_once('e').unwrap_or((s.as_str(), "0"));
        let (sign, digits) = match exp.strip_prefix('-') {
            Some(d) => ('-', d),
            None => ('+', exp),
        };
        let digits = if digits.len() < 2 && sign == '+' {
            format!("0{digits}")
        } else {
            digits.to_string()
        };
        return format!("{mant}e{sign}{digits}");
    }
    // `{}` of f64 is the shortest round-tripping decimal in positional notation, as Go's
    // 'f' with precision -1 ("-0" for negative zero, like Go).
    format!("{f}")
}

/// `json.Compact`: the input without the whitespace between tokens; `None` when it is not
/// one valid JSON value (strings and numbers are copied as they are, invalid UTF-8 included).
pub fn compact(b: &[u8]) -> Option<Vec<u8>> {
    gojson::check_valid(b).ok()?;
    let mut out = Vec::with_capacity(b.len());
    let mut in_str = false;
    let mut esc = false;
    for &c in b {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b' ' | b'\t' | b'\n' | b'\r' => {}
            b'"' => {
                in_str = true;
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats() {
        for (f, s) in [
            (0.0, "0"),
            (-0.0, "-0"),
            (1.5e-7, "1.5e-7"),
            (1e21, "1e+21"),
            (1e-6, "0.000001"),
            (123456789012345678901.0, "123456789012345680000"),
            (3599.0, "3599"),
            (1.0e100, "1e+100"),
            (-2.5e-300, "-2.5e-300"),
            (0.1, "0.1"),
        ] {
            assert_eq!(format_float(f), s, "{f}");
        }
    }

    #[test]
    fn round_trip() {
        let a = unmarshal(br#"{"b":1,"a":{"x":1},"a":{"y":2},"s":"<>&\u2028\b\u0001"}"#);
        assert_eq!(
            a.map(|a| a.encode()).as_deref(),
            Some(r#"{"a":{"y":2},"b":1,"s":"<>&\u2028\b\u0001"}"#)
        );
        assert_eq!(unmarshal(br#"{"n":1e400}"#), None);
        assert_eq!(
            compact(b" { \"a\" : [1, \"x y\"] } ").as_deref(),
            Some(&br#"{"a":[1,"x y"]}"#[..])
        );
        assert_eq!(compact(b"1 2"), None);
    }
}

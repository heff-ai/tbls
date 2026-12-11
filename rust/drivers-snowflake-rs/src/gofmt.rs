//! Go `fmt` verbs of the values gosnowflake's log lines print.

use datasource_rs::neturl::Values;

/// `%v` of a `time.Duration` (nanoseconds).
pub fn dur(ns: i64) -> String {
    crate::godur::duration_string(ns)
}

/// `%v` of a `std::time::Duration`.
pub fn dur_std(d: std::time::Duration) -> String {
    dur(i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

/// `%v` of a `[]byte`: `[1 2 3]`.
pub fn bytes_v(b: &[u8]) -> String {
    let parts: Vec<String> = b.iter().map(u8::to_string).collect();
    format!("[{}]", parts.join(" "))
}

/// `%v` of a `[]string`: `[a b c]`.
pub fn strings_v(s: &[String]) -> String {
    format!("[{}]", s.join(" "))
}

/// `%v` of a `url.Values` (`map[k:[v1 v2] ...]`, keys sorted).
pub fn values_v(v: &Values) -> String {
    let mut keys: Vec<&String> = v.keys().collect();
    keys.sort();
    let parts: Vec<String> = keys
        .iter()
        .map(|k| {
            format!(
                "{k}:{}",
                strings_v(v.get(*k).map(Vec::as_slice).unwrap_or(&[]))
            )
        })
        .collect();
    format!("map[{}]", parts.join(" "))
}

/// `%v` of a `*url.Values`.
pub fn values_ptr_v(v: &Values) -> String {
    format!("&{}", values_v(v))
}

/// `headerNames(resp.Header)` printed with `%v`: canonical names, sorted.
pub fn header_names(h: &[(String, String)]) -> String {
    let mut names: Vec<String> = Vec::new();
    for (k, _) in h {
        let c = gohttp::http::canonical_header_key(k);
        if !names.contains(&c) {
            names.push(c);
        }
    }
    names.sort();
    strings_v(&names)
}

/// What a pointer prints as (`%v` of a `*T` that is not a struct pointer, `%p`): Go prints
/// the address, which differs between runs; the port prints this fixed one (deterministic
/// output, the rule for Go nondeterminism).
pub const POINTER: &str = "0xc000010000";

/// `%v` / `%#v` of a `float64`: `strconv.FormatFloat(f, 'g', -1, 64)` with `%v`'s exponent
/// threshold (`%e` form when the exponent is < -4 or >= 21).
pub fn float_v(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf" } else { "-Inf" }.into();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0" } else { "0" }.into();
    }
    let s = format!("{f:e}");
    let (mant, exp) = s.split_once('e').unwrap_or((&s, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if (-4..21).contains(&exp) {
        // %f with the shortest digits.
        let neg = mant.starts_with('-');
        let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
        let mut out = String::new();
        if neg {
            out.push('-');
        }
        let dp = exp + 1;
        if dp <= 0 {
            out.push_str("0.");
            for _ in 0..(-dp) {
                out.push('0');
            }
            out.push_str(&digits);
        } else {
            let dp = dp as usize;
            if digits.len() <= dp {
                out.push_str(&digits);
                for _ in digits.len()..dp {
                    out.push('0');
                }
            } else {
                out.push_str(&digits[..dp]);
                out.push('.');
                out.push_str(&digits[dp..]);
            }
        }
        return out;
    }
    crate::gojson::format_float_g(f)
}

/// `%#v` of a decoded JSON value held in an `any`.
pub fn json_sharp_v(v: &serde_json::Value) -> String {
    use serde_json::Value;
    match v {
        Value::Null => "interface {}(nil)".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => float_v(n.as_f64().unwrap_or(0.0)),
        Value::String(s) => gojsonc::quote::quote_str(s),
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(json_sharp_v).collect();
            format!("[]interface {{}}{{{}}}", parts.join(", "))
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        gojsonc::quote::quote_str(k),
                        m.get(*k).map(json_sharp_v).unwrap_or_default()
                    )
                })
                .collect();
            format!("map[string]interface {{}}{{{}}}", parts.join(", "))
        }
    }
}

/// `%v` of a decoded JSON value held in an `any`.
pub fn json_v(v: &serde_json::Value) -> String {
    use serde_json::Value;
    match v {
        Value::Null => "<nil>".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => float_v(n.as_f64().unwrap_or(0.0)),
        Value::String(s) => s.clone(),
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(json_v).collect();
            format!("[{}]", parts.join(" "))
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| format!("{k}:{}", m.get(*k).map(json_v).unwrap_or_default()))
                .collect();
            format!("map[{}]", parts.join(" "))
        }
    }
}

/// `%q` / `strconv.Quote` of a Go string held as an ADR-018 Go-bytes string (raw bytes
/// quoted as `\xNN`).
pub fn q(s: &str) -> String {
    if schema_rs::gostr::has_escapes(s) {
        gojsonc::quote::quote_bytes_str(&schema_rs::gostr::unescape(s))
    } else {
        gojsonc::quote::quote_str(s)
    }
}

/// Go `strings.ToUpper`: per rune `unicode.ToUpper` (simple case mapping).
pub fn to_upper(s: &str) -> String {
    s.chars().map(upper_rune).collect()
}

/// Go `strings.ToLower`: per rune `unicode.ToLower` (simple case mapping).
pub fn to_lower(s: &str) -> String {
    s.chars().map(lower_rune).collect()
}

/// `unicode.ToUpper`: the simple uppercase mapping. Rust's full mapping gives the same rune
/// whenever it is one rune; the runes whose full mapping has several (ß, ŉ, ǰ, ligatures,
/// Greek with ypogegrammeni, ...) map to themselves, except the Greek ones whose simple
/// mapping is the titlecase form.
pub fn upper_rune(c: char) -> char {
    let u = c as u32;
    let simple = match u {
        0x1F80..=0x1F87 | 0x1F90..=0x1F97 | 0x1FA0..=0x1FA7 => Some(u + 8),
        0x1FB3 => Some(0x1FBC),
        0x1FC3 => Some(0x1FCC),
        0x1FF3 => Some(0x1FFC),
        _ => None,
    };
    if let Some(s) = simple.and_then(char::from_u32) {
        return s;
    }
    let mut it = c.to_uppercase();
    match (it.next(), it.next()) {
        (Some(x), None) => x,
        _ => c,
    }
}

/// `unicode.ToLower`: the simple lowercase mapping (U+0130 is `i`).
pub fn lower_rune(c: char) -> char {
    if c == '\u{130}' {
        return 'i';
    }
    let mut it = c.to_lowercase();
    match (it.next(), it.next()) {
        (Some(x), None) => x,
        _ => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_mapping() {
        assert_eq!(to_upper("ᾀßǅa"), "ᾈßǄA");
        assert_eq!(to_lower("İK"), "ik");
    }

    #[test]
    fn floats() {
        assert_eq!(float_v(16.0), "16");
        assert_eq!(float_v(1e21), "1e+21");
        assert_eq!(float_v(1e20), "100000000000000000000");
        assert_eq!(float_v(0.0001), "0.0001");
        assert_eq!(float_v(0.00001), "1e-05");
    }

    #[test]
    fn values() {
        let mut v = Values::new();
        v.insert("schemaName".into(), vec!["S".into()]);
        v.insert("databaseName".into(), vec!["D".into()]);
        assert_eq!(values_ptr_v(&v), "&map[databaseName:[D] schemaName:[S]]");
        assert_eq!(bytes_v(b"{}"), "[123 125]");
    }
}

//! A port of aws-sdk-go-v2 `config/internal/ini` (config v1.33.18): line tokenizer, parser,
//! sections with string / sub-property-map values and per-key source files, and the
//! `Bool`/`Int` accessors (`strconv.ParseInt(s, 0, 64)`).

use std::collections::BTreeMap;

/// A property value: a string, or a map of sub-properties.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Value {
    pub str: String,
    pub map: Option<BTreeMap<String, String>>,
}

impl Value {
    /// `BoolValue`.
    pub fn bool(&self) -> Option<bool> {
        if self.str.eq_ignore_ascii_case("true") {
            Some(true)
        } else if self.str.eq_ignore_ascii_case("false") {
            Some(false)
        } else {
            None
        }
    }

    /// `IntValue`: `strconv.ParseInt(s, 0, 64)`.
    pub fn int(&self) -> Option<i64> {
        parse_int_base0(&self.str)
    }
}

/// `strconv.ParseInt(s, 0, 64)` (sign, `0x`/`0o`/`0b`/leading-0 octal prefixes, `_`
/// separators only after a prefix).
pub fn parse_int_base0(s: &str) -> Option<i64> {
    let (neg, body) = match s.as_bytes().first() {
        Some(b'+') => (false, &s[1..]),
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    if body.is_empty() {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    let (base, digits, prefixed) = if let Some(d) = lower.strip_prefix("0x") {
        (16, d.to_string(), true)
    } else if let Some(d) = lower.strip_prefix("0o") {
        (8, d.to_string(), true)
    } else if let Some(d) = lower.strip_prefix("0b") {
        (2, d.to_string(), true)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (8, lower[1..].to_string(), true)
    } else {
        (10, lower.clone(), false)
    };
    // underscoreOK: only with a base prefix, between digits.
    if digits.contains('_') {
        if !prefixed {
            return None;
        }
        let b = digits.as_bytes();
        if b.first() == Some(&b'_') && base != 8 || b.last() == Some(&b'_') || digits.contains("__")
        {
            return None;
        }
    }
    let clean: String = digits.chars().filter(|c| *c != '_').collect();
    if clean.is_empty() {
        return None;
    }
    let mag = u64::from_str_radix(&clean, base).ok()?;
    if neg {
        if mag > i64::MAX as u64 + 1 {
            return None;
        }
        Some((mag as i128).wrapping_neg() as i64)
    } else {
        i64::try_from(mag).ok()
    }
}

/// `ini.Section`.
#[derive(Debug, Clone, Default)]
pub struct Section {
    pub name: String,
    pub values: BTreeMap<String, Value>,
    pub errors: Vec<String>,
    pub source_file: BTreeMap<String, String>,
}

impl Section {
    pub fn new(name: &str) -> Section {
        Section {
            name: name.to_string(),
            ..Section::default()
        }
    }

    pub fn has(&self, k: &str) -> bool {
        self.values.contains_key(k)
    }

    /// `String(k)`: "" when absent.
    pub fn string(&self, k: &str) -> String {
        self.values
            .get(k)
            .map(|v| v.str.clone())
            .unwrap_or_default()
    }

    pub fn bool(&self, k: &str) -> Option<bool> {
        self.values.get(k).unwrap_or(&Value::default()).bool()
    }

    pub fn int(&self, k: &str) -> Option<i64> {
        self.values.get(k).unwrap_or(&Value::default()).int()
    }

    /// `Map(k)`.
    pub fn map(&self, k: &str) -> Option<BTreeMap<String, String>> {
        self.values.get(k).and_then(|v| v.map.clone())
    }

    /// `List()`: keys, sorted.
    pub fn list(&self) -> Vec<String> {
        self.values.keys().cloned().collect()
    }
}

/// `ini.Sections` (`List()` is sorted).
#[derive(Debug, Clone, Default)]
pub struct Sections {
    pub container: BTreeMap<String, Section>,
}

impl Sections {
    pub fn get(&self, p: &str) -> Option<&Section> {
        self.container.get(p)
    }

    pub fn has(&self, p: &str) -> bool {
        self.container.contains_key(p)
    }

    pub fn set(&mut self, p: &str, s: Section) {
        self.container.insert(p.to_string(), s);
    }

    pub fn delete(&mut self, p: &str) {
        self.container.remove(p);
    }

    pub fn list(&self) -> Vec<String> {
        self.container.keys().cloned().collect()
    }
}

fn is_line_space(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

fn cut<'a>(s: &'a str, sep: &str) -> &'a str {
    s.split_once(sep).map_or(s, |(a, _)| a)
}

fn trim_profile_comment(s: &str) -> &str {
    cut(cut(s, "#"), ";")
}

pub fn trim_property_comment(s: &str) -> &str {
    cut(cut(cut(cut(s, " #"), " ;"), "\t#"), "\t;")
}

fn split_property(s: &str) -> Option<(String, String)> {
    let eq = s.find('=');
    let colon = s.find(':');
    let sep = match (eq, colon) {
        (None, _) => ':',
        (Some(e), Some(c)) if c < e => ':',
        _ => '=',
    };
    let (k, v) = s.split_once(sep)?;
    Some((go_trim_space(k).to_string(), go_trim_space(v).to_string()))
}

/// `strings.TrimSpace` (ASCII and Unicode white space).
pub fn go_trim_space(s: &str) -> &str {
    s.trim_matches(|c: char| {
        matches!(
            c,
            '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{85}' | '\u{a0}'
        ) || (c as u32 > 0xff && c.is_whitespace())
    })
}

fn split_profile(s: &str) -> (String, String) {
    let mut first = 0;
    for (i, c) in s.char_indices() {
        if c == ' ' || c == '\t' {
            if first == 0 {
                first = i;
            }
        } else if first != 0 {
            return (s[..first].to_string(), s[i..].to_string());
        }
    }
    if first == 0 {
        return (String::new(), s.to_string());
    }
    (String::new(), String::new())
}

/// `unquote`; `None` where Go panics (a lone quote: `s[1:0]`).
fn unquote(s: &str) -> Option<String> {
    if s == "'" || s == "\"" {
        return None;
    }
    let q = |c: char| s.starts_with(c) && s.ends_with(c);
    if q('\'') || q('"') {
        Some(s[1..s.len() - 1].to_string())
    } else {
        Some(s.to_string())
    }
}

enum Tok {
    Profile(String, String),
    Property(String, String),
    SubProperty(String, String),
    Continuation(String),
}

fn tokenize(text: &str) -> Option<Vec<Tok>> {
    let mut out = Vec::new();
    for line in text.split('\n') {
        let lb = line.as_bytes();
        let tl = line.trim_start_matches([' ', '\t']);
        if go_trim_space(line).is_empty() || tl.starts_with('#') || tl.starts_with(';') {
            continue;
        }
        // asProfile
        let p = go_trim_space(trim_profile_comment(line));
        if p.starts_with('[') && p.ends_with(']') && p.len() >= 2 {
            let (typ, name) = split_profile(go_trim_space(&p[1..p.len() - 1]));
            out.push(Tok::Profile(typ, name));
            continue;
        }
        let first_space = lb.first().is_some_and(|c| is_line_space(*c));
        if !first_space {
            let t = trim_property_comment(line).trim_end_matches([' ', '\t']);
            if let Some((k, v)) = split_property(t) {
                out.push(Tok::Property(go_to_lower(&k), unquote(&v)?));
            }
            continue;
        }
        let t = line.trim_start_matches([' ', '\t']);
        match split_property(t) {
            Some((k, v)) => out.push(Tok::SubProperty(go_to_lower(&k), unquote(&v)?)),
            None => out.push(Tok::Continuation(t.to_string())),
        }
    }
    Some(out)
}

/// `strings.ToLower` (ASCII fast path; non-ASCII keys are lowered with Unicode rules,
/// which match Go's for the scripts Rust and Go agree on).
fn go_to_lower(s: &str) -> String {
    s.to_lowercase()
}

/// `ini.Parse(text, path)`; `None` where Go panics.
pub fn parse(text: &str, path: &str) -> Option<Sections> {
    let mut sections = Sections::default();
    let mut csection = String::new();
    let mut ckey = String::new();
    let handle_property =
        |sections: &mut Sections, csection: &str, ckey: &mut String, k: String, v: String| {
            if csection.is_empty() {
                return;
            }
            *ckey = k.clone();
            if let Some(s) = sections.container.get_mut(csection) {
                s.values.insert(k.clone(), Value { str: v, map: None });
                s.source_file.insert(k, path.to_string());
            }
        };
    for tok in tokenize(text)? {
        match tok {
            Tok::Profile(typ, name) => {
                let name = if typ.is_empty() {
                    name
                } else {
                    format!("{typ} {name}")
                };
                ckey.clear();
                csection = name.clone();
                sections
                    .container
                    .entry(name.clone())
                    .or_insert_with(|| Section::new(&name));
            }
            Tok::Property(k, v) => handle_property(&mut sections, &csection, &mut ckey, k, v),
            Tok::SubProperty(k, v) => {
                if csection.is_empty() {
                    continue;
                }
                let cur_str = sections
                    .container
                    .get(&csection)
                    .and_then(|s| s.values.get(&ckey))
                    .map(|v| v.str.clone())
                    .unwrap_or_default();
                if ckey.is_empty() || !cur_str.is_empty() {
                    let v = go_trim_space(trim_property_comment(&v)).to_string();
                    handle_property(&mut sections, &csection, &mut ckey, k, v);
                    continue;
                }
                if let Some(s) = sections.container.get_mut(&csection) {
                    let e = s.values.entry(ckey.clone()).or_default();
                    if e.map.is_none() {
                        *e = Value {
                            str: String::new(),
                            map: Some(BTreeMap::new()),
                        };
                    }
                    if let Some(m) = e.map.as_mut() {
                        m.insert(k, v);
                    }
                }
            }
            Tok::Continuation(v) => {
                if ckey.is_empty() {
                    continue;
                }
                if let Some(s) = sections.container.get_mut(&csection) {
                    let e = s.values.entry(ckey.clone()).or_default();
                    if !e.str.is_empty() && e.map.is_none() {
                        e.str = format!("{}\n{v}", e.str);
                    }
                }
            }
        }
    }
    Some(sections)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_values() {
        let text = "[default]\ns3 =\n  payload_signing_enabled = false\nregion = us-east-1 # c\n\n# comment\n[profile dev]\nendpoint_url=http://x\n[ default ] ; c\n  orphan = 1\noutput:json\nrole_arn = \"arn:x\"\nmulti = a\n  b\n";
        let s = parse(text, "f").expect("parse");
        let d = s.get("default").expect("default");
        assert_eq!(d.string("region"), "us-east-1");
        assert_eq!(d.string("orphan"), "1");
        assert_eq!(d.string("output"), "json");
        assert_eq!(d.string("role_arn"), "arn:x");
        assert_eq!(
            d.map("s3")
                .expect("map")
                .get("payload_signing_enabled")
                .map(String::as_str),
            Some("false")
        );
        assert_eq!(
            s.get("profile dev").expect("dev").string("endpoint_url"),
            "http://x"
        );
        assert_eq!(
            s.list(),
            vec!["default".to_string(), "profile dev".to_string()]
        );
    }

    #[test]
    fn lone_quote_panics_in_go() {
        assert!(parse("[default]\nregion = '\n", "f").is_none());
    }

    #[test]
    fn ints() {
        assert_eq!(parse_int_base0("10"), Some(10));
        assert_eq!(parse_int_base0("0x10"), Some(16));
        assert_eq!(parse_int_base0("010"), Some(8));
        assert_eq!(parse_int_base0("-3"), Some(-3));
        assert_eq!(parse_int_base0("1_0"), None);
        assert_eq!(parse_int_base0("0x1_0"), Some(16));
        assert_eq!(parse_int_base0("abc"), None);
        assert_eq!(parse_int_base0(""), None);
    }
}

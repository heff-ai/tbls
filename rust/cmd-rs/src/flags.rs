//! The subset of spf13/pflag that tbls' cobra commands use, for the front door's glue.
//!
//! Every form pflag accepts that this parser does not model (help flags, unknown flags,
//! quoted CSV values, non-decimal integers, flag errors) returns `None`: the glue then hands
//! the command line to the original, which prints cobra's own text.

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    String,
    Bool,
    StringSlice,
    Int,
}

#[derive(Debug, Clone, Copy)]
pub struct Spec {
    pub name: &'static str,
    pub short: Option<char>,
    pub kind: Kind,
}

impl Spec {
    pub const fn new(name: &'static str, short: Option<char>, kind: Kind) -> Self {
        Self { name, short, kind }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    String(String),
    Bool(bool),
    StringSlice(Vec<String>),
    Int(i64),
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Parsed {
    values: BTreeMap<&'static str, Value>,
    pub args: Vec<String>,
    /// An escaped run (`config_rs::argbytes`): string values and arguments hold escapes for
    /// the bytes of words that are not UTF-8.
    pub escaped: bool,
}

impl Parsed {
    /// The flags cobra-rs parsed (only those given, as pflag's `Changed`) and its positionals.
    pub fn from_cobra(p: &cobra_rs::pflag::Parsed) -> Self {
        let mut values = BTreeMap::new();
        for (name, value, given) in p.flags() {
            if !given {
                continue;
            }
            let v = match value {
                cobra_rs::pflag::Value::String(s) => Value::String(s.clone()),
                cobra_rs::pflag::Value::Bool(b) => Value::Bool(*b),
                cobra_rs::pflag::Value::StringSlice(v) => Value::StringSlice(v.clone()),
                cobra_rs::pflag::Value::Int(i) => Value::Int(*i),
            };
            values.insert(name, v);
        }
        Parsed {
            values,
            args: p.args.clone(),
            escaped: p.escaped,
        }
    }

    /// The Go bytes of a string value or argument of this run.
    pub fn bytes(&self, s: &str) -> Vec<u8> {
        if self.escaped {
            config_rs::argbytes::unescape(s)
        } else {
            s.as_bytes().to_vec()
        }
    }

    /// In an escaped run, the given flags and the positional arguments (by index) whose
    /// values are not UTF-8.
    pub fn not_utf8(&self) -> (Vec<&'static str>, Vec<usize>) {
        if !self.escaped {
            return (Vec::new(), Vec::new());
        }
        let esc = config_rs::argbytes::has_escapes;
        let flags = self
            .values
            .iter()
            .filter(|(_, v)| match v {
                Value::String(s) => esc(s),
                Value::StringSlice(v) => v.iter().any(|s| esc(s)),
                _ => false,
            })
            .map(|(k, _)| *k)
            .collect();
        let args = (0..self.args.len())
            .filter(|&i| esc(&self.args[i]))
            .collect();
        (flags, args)
    }

    /// A string flag's value, `""` when not given (pflag's default for tbls' flags).
    pub fn string(&self, name: &str) -> String {
        match self.values.get(name) {
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        }
    }

    pub fn bool(&self, name: &str) -> bool {
        matches!(self.values.get(name), Some(Value::Bool(true)))
    }

    pub fn slice(&self, name: &str) -> Vec<String> {
        match self.values.get(name) {
            Some(Value::StringSlice(v)) => v.clone(),
            _ => Vec::new(),
        }
    }

    pub fn int(&self, name: &str) -> i64 {
        match self.values.get(name) {
            Some(Value::Int(i)) => *i,
            _ => 0,
        }
    }

    pub fn given(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }
}

/// `strconv.ParseBool`.
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// pflag's `readAsCSV` for values without quotes; anything with a quote, or empty, is not
/// modelled.
fn parse_csv(s: &str) -> Option<Vec<String>> {
    if s.is_empty() || s.contains('"') || s.contains('\n') || s.contains('\r') {
        return None;
    }
    Some(s.split(',').map(str::to_string).collect())
}

fn set(parsed: &mut Parsed, spec: &Spec, raw: &str) -> Option<()> {
    let value = match spec.kind {
        Kind::String => Value::String(raw.to_string()),
        Kind::Bool => Value::Bool(parse_bool(raw)?),
        Kind::Int => {
            // strconv.ParseInt(s, 0, 64) also takes 0x, 0o, 0b and underscores: not modelled.
            let digits = raw.strip_prefix('-').unwrap_or(raw);
            if digits.is_empty()
                || !digits.bytes().all(|b| b.is_ascii_digit())
                || (digits.len() > 1 && digits.starts_with('0'))
            {
                return None;
            }
            Value::Int(raw.parse().ok()?)
        }
        Kind::StringSlice => {
            let mut items = parse_csv(raw)?;
            // The first Set replaces the default; later ones append.
            if let Some(Value::StringSlice(prev)) = parsed.values.get(spec.name) {
                let mut all = prev.clone();
                all.append(&mut items);
                items = all;
            }
            Value::StringSlice(items)
        }
    };
    parsed.values.insert(spec.name, value);
    Some(())
}

/// Parses `args` (the words after the command name) against `specs`, as cobra with
/// interspersed flags does. `None` means: let the original handle this command line.
pub fn parse(specs: &[Spec], args: &[String]) -> Option<Parsed> {
    let mut parsed = Parsed::default();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if a == "--" {
            parsed.args.extend(args[i..].iter().cloned());
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (long, None),
            };
            // `---x`, `--=x`: pflag errors; `--help`: cobra help. The original answers both.
            if name.is_empty() || name.starts_with('-') {
                return None;
            }
            let spec = specs.iter().find(|s| s.name == name)?;
            match (spec.kind, inline) {
                (_, Some(v)) => set(&mut parsed, spec, v)?,
                (Kind::Bool, None) => set(&mut parsed, spec, "true")?,
                (_, None) => {
                    let v = args.get(i)?;
                    i += 1;
                    set(&mut parsed, spec, v)?;
                }
            }
            continue;
        }
        if let Some(shorts) = a.strip_prefix('-')
            && !shorts.is_empty()
        {
            // pflag's parseShortArg/parseSingleShortArg, one shorthand at a time.
            let chars: Vec<char> = shorts.chars().collect();
            let mut j = 0;
            while j < chars.len() {
                let spec = specs.iter().find(|s| s.short == Some(chars[j]))?;
                let rest: String = chars[j + 1..].iter().collect();
                if rest.chars().count() > 1 && rest.starts_with('=') {
                    // '-f=arg'
                    set(&mut parsed, spec, &rest[1..])?;
                    break;
                } else if spec.kind == Kind::Bool {
                    // '-f' (NoOptDefVal "true"), and the next shorthands follow.
                    set(&mut parsed, spec, "true")?;
                    j += 1;
                } else if !rest.is_empty() {
                    // '-farg'
                    set(&mut parsed, spec, &rest)?;
                    break;
                } else {
                    // '-f arg'
                    let v = args.get(i)?;
                    i += 1;
                    set(&mut parsed, spec, v)?;
                    break;
                }
            }
            continue;
        }
        parsed.args.push(a.clone());
    }
    Some(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPECS: &[Spec] = &[
        Spec::new("config", Some('c'), Kind::String),
        Spec::new("force", Some('f'), Kind::Bool),
        Spec::new("adjust-table", Some('j'), Kind::Bool),
        Spec::new("table", None, Kind::StringSlice),
        Spec::new("distance", None, Kind::Int),
    ];

    fn p(words: &[&str]) -> Option<Parsed> {
        let args: Vec<String> = words.iter().map(|s| s.to_string()).collect();
        parse(SPECS, &args)
    }

    #[test]
    fn long_short_and_positional() {
        let r = p(&["dsn", "-c", "x.yml", "--force", "out"]).unwrap();
        assert_eq!(r.args, vec!["dsn", "out"]);
        assert_eq!(r.string("config"), "x.yml");
        assert!(r.bool("force"));
        let r = p(&["-cx.yml", "-fj", "--config=y.yml"]).unwrap();
        assert_eq!(r.string("config"), "y.yml");
        assert!(r.bool("force") && r.bool("adjust-table"));
    }

    #[test]
    fn slices_append_and_ints() {
        let r = p(&["--table", "a,b", "--table=c", "--distance", "2"]).unwrap();
        assert_eq!(r.slice("table"), vec!["a", "b", "c"]);
        assert_eq!(r.int("distance"), 2);
        assert!(p(&["--distance", "0x2"]).is_none());
        assert!(p(&["--table", "\"a,b\""]).is_none());
    }

    #[test]
    fn declines_what_it_does_not_model() {
        assert!(p(&["--help"]).is_none());
        assert!(p(&["-h"]).is_none());
        assert!(p(&["--nope"]).is_none());
        assert!(p(&["-c"]).is_none());
        assert!(p(&["--force=maybe"]).is_none());
        let r = p(&["--", "-c", "x"]).unwrap();
        assert_eq!(r.args, vec!["-c", "x"]);
        let r = p(&["-"]).unwrap();
        assert_eq!(r.args, vec!["-"]);
    }
}

//! spf13/pflag v1.0.9 `FlagSet.Parse` (`parseArgs`, `parseLongArg`, `parseSingleShortArg`,
//! `Set`) for the four value types tbls uses, with pflag's error texts.

use std::collections::BTreeMap;

use crate::gostr::{parse_bool, parse_int, quote, quote_rune, read_csv_record};
use crate::model::{Flag, Kind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    String(String),
    Bool(bool),
    StringSlice(Vec<String>),
    Int(i64),
}

impl Value {
    fn default_of(flag: &Flag) -> Value {
        match flag.kind {
            Kind::String => Value::String(flag.def.to_string()),
            Kind::Bool => Value::Bool(flag.def == "true"),
            Kind::StringSlice => Value::StringSlice(Vec::new()),
            Kind::Int => Value::Int(flag.def.parse().unwrap_or(0)),
        }
    }
}

/// A parsed command line: every flag's value (its default when not given), whether it was
/// given (`Flag.Changed`), and the positional arguments (`FlagSet.Args()`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parsed {
    values: BTreeMap<&'static str, (Value, bool)>,
    pub args: Vec<String>,
    /// `ArgsLenAtDash()`: how many positionals preceded `--`, if `--` ended the flags.
    pub args_len_at_dash: Option<usize>,
}

impl Parsed {
    fn new(flags: &[Flag]) -> Parsed {
        Parsed {
            values: flags
                .iter()
                .map(|f| (f.name, (Value::default_of(f), false)))
                .collect(),
            args: Vec::new(),
            args_len_at_dash: None,
        }
    }

    pub fn value(&self, name: &str) -> Option<&Value> {
        self.values.get(name).map(|(v, _)| v)
    }

    /// A string flag's value: what was given, else its default (`out -t` defaults to `json`).
    pub fn string(&self, name: &str) -> String {
        match self.value(name) {
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        }
    }

    pub fn bool(&self, name: &str) -> bool {
        matches!(self.value(name), Some(Value::Bool(true)))
    }

    pub fn slice(&self, name: &str) -> Vec<String> {
        match self.value(name) {
            Some(Value::StringSlice(v)) => v.clone(),
            _ => Vec::new(),
        }
    }

    pub fn int(&self, name: &str) -> i64 {
        match self.value(name) {
            Some(Value::Int(i)) => *i,
            _ => 0,
        }
    }

    /// `Flag.Changed`: the flag was set on the command line.
    pub fn given(&self, name: &str) -> bool {
        self.values.get(name).is_some_and(|(_, c)| *c)
    }

    /// The flags as `(name, value, changed)`, sorted by name.
    pub fn flags(&self) -> impl Iterator<Item = (&'static str, &Value, bool)> + '_ {
        self.values.iter().map(|(k, (v, c))| (*k, v, *c))
    }

    /// `FlagSet.Set`: the error is pflag's `*InvalidValueError` text.
    fn set(&mut self, flag: &Flag, value: &str) -> Result<(), String> {
        let invalid = |cause: String| {
            let name = match flag.short {
                Some(c) => format!("-{}, --{}", char::from(c), flag.name),
                None => format!("--{}", flag.name),
            };
            format!(
                "invalid argument {} for {} flag: {cause}",
                quote(value),
                quote(&name)
            )
        };
        let Some((current, changed)) = self.values.get_mut(flag.name) else {
            return Err(format!("no such flag -{}", flag.name));
        };
        match flag.kind {
            Kind::String => *current = Value::String(value.to_string()),
            Kind::Bool => *current = Value::Bool(parse_bool(value).map_err(invalid)?),
            Kind::Int => *current = Value::Int(parse_int(value).map_err(invalid)?),
            Kind::StringSlice => {
                // readAsCSV: "" is no elements; the first Set replaces the default.
                let v = if value.is_empty() {
                    Vec::new()
                } else {
                    read_csv_record(value).map_err(invalid)?
                };
                match (current, *changed) {
                    (Value::StringSlice(prev), true) => prev.extend(v),
                    (cur, _) => *cur = Value::StringSlice(v),
                }
            }
        }
        *changed = true;
        Ok(())
    }
}

/// `string(c)` for a byte `c` (a rune conversion), then `rune(name[0])`: the rune pflag's
/// unknown-shorthand message quotes.
fn shorthand_rune(c: u8) -> char {
    let as_string = char::from(c).to_string();
    char::from(as_string.as_bytes()[0])
}

/// `FlagSet.Parse` with `ContinueOnError` and interspersed flags. `flags` must hold every
/// flag of the set, the help flag included. The error is the text `printError` prints.
pub fn parse(flags: &[Flag], arguments: &[String]) -> Result<Parsed, String> {
    let mut p = Parsed::new(flags);
    let mut args: &[String] = arguments;
    while let Some((s, rest)) = args.split_first() {
        args = rest;
        let b = s.as_bytes();
        if b.is_empty() || b[0] != b'-' || b.len() == 1 {
            p.args.push(s.clone());
            continue;
        }
        if b[1] == b'-' {
            if b.len() == 2 {
                // "--" terminates the flags
                p.args_len_at_dash = Some(p.args.len());
                p.args.extend(args.iter().cloned());
                break;
            }
            args = parse_long(flags, &mut p, s, args)?;
        } else {
            args = parse_short(flags, &mut p, s, args)?;
        }
    }
    Ok(p)
}

fn parse_long<'a>(
    flags: &[Flag],
    p: &mut Parsed,
    s: &str,
    args: &'a [String],
) -> Result<&'a [String], String> {
    let name = &s[2..];
    if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
        return Err(format!("bad flag syntax: {s}"));
    }
    let (name, inline) = match name.split_once('=') {
        Some((n, v)) => (n, Some(v)),
        None => (name, None),
    };
    let Some(flag) = flags.iter().find(|f| f.name == name) else {
        // `--help` is always defined by cobra, so pflag's ErrHelp branch is unreachable.
        return Err(format!("unknown flag: --{name}"));
    };
    let mut rest = args;
    let value: &str = if let Some(v) = inline {
        v
    } else if !flag.no_opt_def_val().is_empty() {
        flag.no_opt_def_val()
    } else if let Some((v, r)) = args.split_first() {
        rest = r;
        v
    } else {
        return Err(format!("flag needs an argument: --{name}"));
    };
    p.set(flag, value)?;
    Ok(rest)
}

fn parse_short<'a>(
    flags: &[Flag],
    p: &mut Parsed,
    s: &str,
    args: &'a [String],
) -> Result<&'a [String], String> {
    let mut a = args;
    let mut shorthands: &[u8] = &s.as_bytes()[1..];
    while !shorthands.is_empty() {
        let (out_shorts, out_args) = parse_single_short(flags, p, shorthands, args)?;
        shorthands = out_shorts;
        a = out_args;
    }
    Ok(a)
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn parse_single_short<'s, 'a>(
    flags: &[Flag],
    p: &mut Parsed,
    shorthands: &'s [u8],
    args: &'a [String],
) -> Result<(&'s [u8], &'a [String]), String> {
    if shorthands.starts_with(b"test.") {
        // isGotestShorthandFlag: the rest of the word is ignored.
        return Ok((&[], args));
    }
    let mut out_shorts = &shorthands[1..];
    let mut out_args = args;
    let c = shorthands[0];
    let Some(flag) = flags.iter().find(|f| f.short == Some(c)) else {
        // `-h` is always defined by cobra, so pflag's ErrHelp branch is unreachable.
        return Err(format!(
            "unknown shorthand flag: {} in -{}",
            quote_rune(shorthand_rune(c)),
            text(shorthands)
        ));
    };
    let value: String = if shorthands.len() > 2 && shorthands[1] == b'=' {
        out_shorts = &[];
        text(&shorthands[2..])
    } else if !flag.no_opt_def_val().is_empty() {
        flag.no_opt_def_val().to_string()
    } else if shorthands.len() > 1 {
        out_shorts = &[];
        text(&shorthands[1..])
    } else if let Some((v, r)) = args.split_first() {
        out_args = r;
        v.clone()
    } else {
        return Err(format!(
            "flag needs an argument: {} in -{}",
            quote_rune(char::from(c)),
            text(shorthands)
        ));
    };
    p.set(flag, &value)?;
    Ok((out_shorts, out_args))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DOC, LS, flags_with_help};

    fn doc(words: &[&str]) -> Result<Parsed, String> {
        let args: Vec<String> = words.iter().map(|s| s.to_string()).collect();
        parse(&flags_with_help(&DOC), &args)
    }

    #[test]
    fn shapes() {
        let r = doc(&["pos1", "-fjtsvg", "--table", "a,\"b,c\"", "pos2"]).unwrap();
        assert_eq!(r.args, vec!["pos1", "pos2"]);
        assert!(r.bool("force") && r.bool("adjust-table"));
        assert_eq!(r.string("er-format"), "svg");
        assert_eq!(r.slice("table"), vec!["a", "b,c"]);
        let r = doc(&["-tfj"]).unwrap();
        assert_eq!(r.string("er-format"), "fj");
        assert!(!r.bool("force"));
        let r = doc(&["--table", "--"]).unwrap();
        assert_eq!(r.slice("table"), vec!["--"]);
        let r = doc(&["--", "-f", "x"]).unwrap();
        assert_eq!(r.args, vec!["-f", "x"]);
        assert_eq!(r.args_len_at_dash, Some(0));
        let r = doc(&["-test.v", "-ftest.x"]).unwrap();
        assert!(r.bool("force"));
        assert_eq!(r.string("er-format"), "");
    }

    #[test]
    fn errors() {
        assert_eq!(
            doc(&["-fx"]).unwrap_err(),
            "unknown shorthand flag: 'x' in -x"
        );
        assert_eq!(
            doc(&["-é"]).unwrap_err(),
            "unknown shorthand flag: 'Ã' in -é"
        );
        assert_eq!(
            doc(&["-jt"]).unwrap_err(),
            "flag needs an argument: 't' in -t"
        );
        assert_eq!(
            doc(&["--dsn"]).unwrap_err(),
            "flag needs an argument: --dsn"
        );
        assert_eq!(doc(&["---x"]).unwrap_err(), "bad flag syntax: ---x");
        assert_eq!(
            doc(&["--force=maybe"]).unwrap_err(),
            "invalid argument \"maybe\" for \"-f, --force\" flag: strconv.ParseBool: parsing \"maybe\": invalid syntax"
        );
        let args = vec!["--distance".to_string(), "abc".to_string()];
        assert_eq!(
            parse(&flags_with_help(&LS), &args).unwrap_err(),
            "invalid argument \"abc\" for \"--distance\" flag: strconv.ParseInt: parsing \"abc\": invalid syntax"
        );
    }
}

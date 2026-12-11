//! spf13/pflag v1.0.9 `FlagSet.Parse` (`parseArgs`, `parseLongArg`, `parseSingleShortArg`,
//! `Set`) for the four value types tbls uses, with pflag's error texts.

use std::collections::BTreeMap;

use crate::gostr::{
    parse_bool_bytes, parse_int_bytes, quote, quote_bytes, quote_rune, read_csv_record_bytes,
};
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
    /// An escaped run (`config_rs::argbytes`): the command line held words that are not
    /// UTF-8, and the string values and arguments hold escapes for those bytes.
    pub escaped: bool,
}

impl Parsed {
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

    /// The Go bytes of a string value or argument of this run.
    pub fn bytes(&self, s: &str) -> Vec<u8> {
        if self.escaped {
            config_rs::argbytes::unescape(s)
        } else {
            s.as_bytes().to_vec()
        }
    }
}

/// A flag value as pflag holds it: Go strings are bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Raw {
    String(Vec<u8>),
    Bool(bool),
    StringSlice(Vec<Vec<u8>>),
    Int(i64),
}

/// [`Parsed`] with Go's bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RawParsed {
    values: BTreeMap<&'static str, (Raw, bool)>,
    args: Vec<Vec<u8>>,
    args_len_at_dash: Option<usize>,
}

impl RawParsed {
    fn new(flags: &[Flag]) -> RawParsed {
        RawParsed {
            values: flags
                .iter()
                .map(|f| {
                    let v = match Value::default_of(f) {
                        Value::String(s) => Raw::String(s.into_bytes()),
                        Value::Bool(b) => Raw::Bool(b),
                        Value::StringSlice(_) => Raw::StringSlice(Vec::new()),
                        Value::Int(i) => Raw::Int(i),
                    };
                    (f.name, (v, false))
                })
                .collect(),
            args: Vec::new(),
            args_len_at_dash: None,
        }
    }

    /// The [`Parsed`] of this command line: UTF-8 text, or escapes in an escaped run.
    fn finish(self, escaped: bool) -> Parsed {
        let text = |b: Vec<u8>| -> String {
            if escaped {
                config_rs::argbytes::escape(&b)
                    .unwrap_or_else(|| String::from_utf8_lossy(&b).into_owned())
            } else {
                String::from_utf8(b)
                    .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
            }
        };
        Parsed {
            values: self
                .values
                .into_iter()
                .map(|(k, (v, c))| {
                    let v = match v {
                        Raw::String(s) => Value::String(text(s)),
                        Raw::Bool(b) => Value::Bool(b),
                        Raw::StringSlice(v) => {
                            Value::StringSlice(v.into_iter().map(text).collect())
                        }
                        Raw::Int(i) => Value::Int(i),
                    };
                    (k, (v, c))
                })
                .collect(),
            args: self.args.into_iter().map(text).collect(),
            args_len_at_dash: self.args_len_at_dash,
            escaped,
        }
    }

    /// `FlagSet.Set`: the error is pflag's `*InvalidValueError` text.
    fn set(&mut self, flag: &Flag, value: &[u8]) -> Result<(), Vec<u8>> {
        let invalid = |cause: String| {
            let name = match flag.short {
                Some(c) => format!("-{}, --{}", char::from(c), flag.name),
                None => format!("--{}", flag.name),
            };
            format!(
                "invalid argument {} for {} flag: {cause}",
                quote_bytes(value),
                quote(&name)
            )
            .into_bytes()
        };
        let Some((current, changed)) = self.values.get_mut(flag.name) else {
            return Err(format!("no such flag -{}", flag.name).into_bytes());
        };
        match flag.kind {
            Kind::String => *current = Raw::String(value.to_vec()),
            Kind::Bool => *current = Raw::Bool(parse_bool_bytes(value).map_err(invalid)?),
            Kind::Int => *current = Raw::Int(parse_int_bytes(value).map_err(invalid)?),
            Kind::StringSlice => {
                // readAsCSV: "" is no elements; the first Set replaces the default.
                let v = if value.is_empty() {
                    Vec::new()
                } else {
                    read_csv_record_bytes(value).map_err(invalid)?
                };
                match (current, *changed) {
                    (Raw::StringSlice(prev), true) => prev.extend(v),
                    (cur, _) => *cur = Raw::StringSlice(v),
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
    let words: Vec<&[u8]> = arguments.iter().map(|a| a.as_bytes()).collect();
    match parse_raw(flags, &words) {
        Ok(p) => Ok(p.finish(false)),
        Err(e) => Err(String::from_utf8_lossy(&e).into_owned()),
    }
}

/// [`parse`] of Go strings (bytes): the error keeps the bytes Go prints. With `escaped`, the
/// [`Parsed`] holds escapes for the bytes that are not UTF-8 (an escaped run).
pub fn parse_bytes(flags: &[Flag], arguments: &[&[u8]], escaped: bool) -> Result<Parsed, Vec<u8>> {
    parse_raw(flags, arguments).map(|p| p.finish(escaped))
}

fn parse_raw(flags: &[Flag], arguments: &[&[u8]]) -> Result<RawParsed, Vec<u8>> {
    let mut p = RawParsed::new(flags);
    let mut args: &[&[u8]] = arguments;
    while let Some((&b, rest)) = args.split_first() {
        args = rest;
        if b.is_empty() || b[0] != b'-' || b.len() == 1 {
            p.args.push(b.to_vec());
            continue;
        }
        if b[1] == b'-' {
            if b.len() == 2 {
                // "--" terminates the flags
                p.args_len_at_dash = Some(p.args.len());
                p.args.extend(args.iter().map(|a| a.to_vec()));
                break;
            }
            args = parse_long(flags, &mut p, b, args)?;
        } else {
            args = parse_short(flags, &mut p, b, args)?;
        }
    }
    Ok(p)
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn parse_long<'a>(
    flags: &[Flag],
    p: &mut RawParsed,
    s: &[u8],
    args: &'a [&'a [u8]],
) -> Result<&'a [&'a [u8]], Vec<u8>> {
    let name = &s[2..];
    if name.is_empty() || name[0] == b'-' || name[0] == b'=' {
        return Err(cat(&[b"bad flag syntax: ", s]));
    }
    let (name, inline) = match name.iter().position(|&c| c == b'=') {
        Some(i) => (&name[..i], Some(&name[i + 1..])),
        None => (name, None),
    };
    let Some(flag) = flags.iter().find(|f| f.name.as_bytes() == name) else {
        // `--help` is always defined by cobra, so pflag's ErrHelp branch is unreachable.
        return Err(cat(&[b"unknown flag: --", name]));
    };
    let mut rest = args;
    let value: &[u8] = if let Some(v) = inline {
        v
    } else if !flag.no_opt_def_val().is_empty() {
        flag.no_opt_def_val().as_bytes()
    } else if let Some((v, r)) = args.split_first() {
        rest = r;
        v
    } else {
        return Err(cat(&[b"flag needs an argument: --", name]));
    };
    p.set(flag, value)?;
    Ok(rest)
}

fn parse_short<'a>(
    flags: &[Flag],
    p: &mut RawParsed,
    s: &[u8],
    args: &'a [&'a [u8]],
) -> Result<&'a [&'a [u8]], Vec<u8>> {
    let mut a = args;
    let mut shorthands: &[u8] = &s[1..];
    while !shorthands.is_empty() {
        let (out_shorts, out_args) = parse_single_short(flags, p, shorthands, args)?;
        shorthands = out_shorts;
        a = out_args;
    }
    Ok(a)
}

/// What `parseSingleShortArg` returns: the shorthands left and the arguments left.
type ShortRest<'s, 'a> = (&'s [u8], &'a [&'a [u8]]);

fn parse_single_short<'s, 'a>(
    flags: &[Flag],
    p: &mut RawParsed,
    shorthands: &'s [u8],
    args: &'a [&'a [u8]],
) -> Result<ShortRest<'s, 'a>, Vec<u8>> {
    if shorthands.starts_with(b"test.") {
        // isGotestShorthandFlag: the rest of the word is ignored.
        return Ok((&[], args));
    }
    let mut out_shorts = &shorthands[1..];
    let mut out_args = args;
    let c = shorthands[0];
    let Some(flag) = flags.iter().find(|f| f.short == Some(c)) else {
        // `-h` is always defined by cobra, so pflag's ErrHelp branch is unreachable.
        let head = format!(
            "unknown shorthand flag: {} in -",
            quote_rune(shorthand_rune(c))
        );
        return Err(cat(&[head.as_bytes(), shorthands]));
    };
    let value: &[u8] = if shorthands.len() > 2 && shorthands[1] == b'=' {
        out_shorts = &[];
        &shorthands[2..]
    } else if !flag.no_opt_def_val().is_empty() {
        flag.no_opt_def_val().as_bytes()
    } else if shorthands.len() > 1 {
        out_shorts = &[];
        &shorthands[1..]
    } else if let Some((v, r)) = args.split_first() {
        out_args = r;
        v
    } else {
        let head = format!("flag needs an argument: {} in -", quote_rune(char::from(c)));
        return Err(cat(&[head.as_bytes(), shorthands]));
    };
    p.set(flag, value)?;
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

    #[test]
    fn bytes_that_are_not_utf8() {
        let flags = flags_with_help(&DOC);
        let p = |w: &[&[u8]]| parse_bytes(&flags, w, true);
        // Values and arguments keep their bytes (escaped in the Parsed).
        let r = p(&[b"-c", b"c\xff.yml", b"pos\x80", b"-t\xc0\xaf"]).unwrap();
        assert!(r.escaped);
        assert_eq!(r.bytes(&r.string("config")), b"c\xff.yml");
        assert_eq!(r.bytes(&r.args[0]), b"pos\x80");
        assert_eq!(r.bytes(&r.string("er-format")), b"\xc0\xaf");
        let r = p(&[b"--table", b"a\xff,\"b,\xfe\""]).unwrap();
        let t: Vec<Vec<u8>> = r.slice("table").iter().map(|s| r.bytes(s)).collect();
        assert_eq!(t, vec![b"a\xff".to_vec(), b"b,\xfe".to_vec()]);
        // Errors hold Go's bytes; %q escapes them.
        assert_eq!(
            p(&[b"--bogus\xff"]).unwrap_err(),
            b"unknown flag: --bogus\xff"
        );
        // string(byte 0xff) is "\u{ff}" (C3 BF); pflag quotes its first byte as a rune: 'Ã'.
        assert_eq!(
            p(&[b"-\xff"]).unwrap_err(),
            b"unknown shorthand flag: '\xc3\x83' in -\xff"
        );
        assert_eq!(
            p(&[b"--force=\xed\xa0\x80"]).unwrap_err(),
            br#"invalid argument "\xed\xa0\x80" for "-f, --force" flag: strconv.ParseBool: parsing "\xed\xa0\x80": invalid syntax"#
        );
        assert_eq!(
            p(&[b"--table", b"a\"\xff"]).unwrap_err(),
            br#"invalid argument "a\"\xff" for "--table" flag: parse error on line 1, column 2: bare " in non-quoted-field"#
        );
    }
}

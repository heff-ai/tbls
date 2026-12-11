//! Port of `k1LoW/expand` v0.16.7 `InterpolateRepFn` on top of `buildkite/interpolate`
//! v0.1.5 (`Parse` + `Expand`), applied by `ReplaceYAML` to each line of a value token.
//!
//! Only `${...}` forms are expanded (a bare `$` not followed by `{` is protected by expand's
//! `__NOT_INTERPOLATE_START__` replacer), and nothing happens at all unless the line matches
//! `\${.+}`. An interpolation error (bad brace expansion, `${VAR?}` on an unset variable,
//! a substring offset that is not a number) is [`Rep::Failed`]: `ReplaceYAML` then returns
//! an error and Go's `ExpandYAML` yields an empty document.
//!
//! `unicode.IsLetter` / `unicode.IsNumber` use tables generated from Go 1.27.3
//! ([`super::unicode_tables`]).

use super::unicode_tables::{LETTER, NUMBER};
use crate::error::Result;
use crate::gostr::go_trim_space;

const NOT_REP: &str = "__NOT_INTERPOLATE_START__";

/// Environment lookup (`os.LookupEnv`): Go's value in the escape convention of
/// [`crate::argbytes`] (plain UTF-8 without U+10FF80..=U+10FFFF is unchanged by it).
pub type EnvLookup<'a> = &'a dyn Fn(&str) -> Result<Option<String>>;

/// The result of the rep function on one line.
pub(crate) enum Rep {
    Text(String),
    /// `interpolate.Interpolate` returned an error.
    Failed,
}

/// expand's `envPlaceholderRe` = `\${.+}`: "${", at least one non-newline char, then "}"
/// somewhere after it on the same line.
fn has_placeholder(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'$' && b[i + 1] == b'{' {
            let mut j = i + 2;
            let mut count = 0;
            while j < b.len() && b[j] != b'\n' {
                if b[j] == b'}' && count >= 1 {
                    return true;
                }
                count += 1;
                j += 1;
            }
        }
        i += 1;
    }
    false
}

/// expand's `InterpolateRepFn(os.LookupEnv)` applied to one line.
pub(crate) fn interpolate_line(input: &str, env: EnvLookup<'_>) -> Result<Rep> {
    if !has_placeholder(input) {
        return Ok(Rep::Text(input.to_string()));
    }
    // strings.NewReplacer("${", "${", "$", notRep)
    let mut replaced = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('$') {
        replaced.push_str(&rest[..pos]);
        if rest[pos..].starts_with("${") {
            replaced.push_str("${");
            rest = &rest[pos + 2..];
        } else {
            replaced.push_str(NOT_REP);
            rest = &rest[pos + 1..];
        }
    }
    replaced.push_str(rest);
    let mut p = Parser {
        input: &replaced,
        pos: 0,
    };
    let expr = match p.parse_expression(&[])? {
        Some(e) => e,
        None => return Ok(Rep::Failed),
    };
    match expand(&expr, env)? {
        Some(out) => Ok(Rep::Text(out.replace(NOT_REP, "$"))),
        None => Ok(Rep::Failed),
    }
}

enum Item {
    Text(String),
    Var(String),
    EmptyValue(String, Vec<Item>),
    UnsetValue(String, Vec<Item>),
    Escaped,
    Substring {
        id: String,
        offset: i64,
        length: Option<i64>,
    },
    Required(String, Vec<Item>),
}

/// `Expression.Expand`; `None` is an expansion error.
fn expand(items: &[Item], env: EnvLookup<'_>) -> Result<Option<String>> {
    let mut buf = String::new();
    for it in items {
        match it {
            Item::Text(t) => buf.push_str(t),
            Item::Var(id) => buf.push_str(&env(id)?.unwrap_or_default()),
            Item::EmptyValue(id, content) => {
                let v = env(id)?.unwrap_or_default();
                if v.is_empty() {
                    match expand(content, env)? {
                        Some(s) => buf.push_str(&s),
                        None => return Ok(None),
                    }
                } else {
                    buf.push_str(&v);
                }
            }
            Item::UnsetValue(id, content) => match env(id)? {
                Some(v) => buf.push_str(&v),
                None => match expand(content, env)? {
                    Some(s) => buf.push_str(&s),
                    None => return Ok(None),
                },
            },
            Item::Escaped => buf.push('$'),
            Item::Substring { id, offset, length } => {
                // `val[from:to]` slices Go's bytes (the value is in the escape convention of
                // `crate::argbytes`; a cut through a character leaves bytes that are not
                // UTF-8, as in Go).
                let val = crate::argbytes::unescape(&env(id)?.unwrap_or_default());
                let len = val.len() as i64;
                let mut from = *offset;
                if from < 0 {
                    from += len;
                }
                from = from.clamp(0, len);
                let to = match length {
                    None => len,
                    Some(l) => {
                        let mut to = *l;
                        if to >= 0 {
                            // Go's int addition wraps.
                            to = to.wrapping_add(from);
                        } else {
                            to += len;
                            if to < from {
                                to = from;
                            }
                        }
                        to.min(len)
                    }
                };
                if to < from {
                    // `from + length` wrapped to a negative int: `val[from:to]` panics with
                    // the negative bound alone (Go's boundsNegErrorFmt), ADR-024.
                    return Err(crate::Error::Unsupported(godiag::crash::slice_bounds(
                        format!("[:{to}]"),
                    )));
                }
                let cut = val.get(from as usize..to as usize).unwrap_or_default();
                buf.push_str(&crate::argbytes::escape_bytes(cut));
            }
            Item::Required(id, msg) => match env(id)? {
                Some(v) => buf.push_str(&v),
                None => {
                    // The message is expanded first; any outcome is an error.
                    let _ = expand(msg, env)?;
                    return Ok(None);
                }
            },
        }
    }
    Ok(Some(buf))
}

struct Parser<'a> {
    input: &'a str,
    pos: usize,
}

fn in_table(t: &[(u32, u32)], c: char) -> bool {
    let c = c as u32;
    t.binary_search_by(|&(lo, hi)| {
        if hi < c {
            std::cmp::Ordering::Less
        } else if lo > c {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    })
    .is_ok()
}

/// Go `unicode.IsLetter` (tables generated from Go).
fn go_is_letter(c: char) -> bool {
    in_table(LETTER, c)
}

/// `unicode.IsLetter` of a peeked rune (`eof` is not a letter).
fn is_letter(c: Option<char>) -> Result<bool> {
    Ok(c.is_some_and(go_is_letter))
}

/// `!(unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_')`.
fn not_identifier_char(c: char) -> Result<bool> {
    Ok(!(go_is_letter(c) || in_table(NUMBER, c) || c == '_'))
}

impl Parser<'_> {
    fn rest(&self) -> &str {
        &self.input[self.pos..]
    }
    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }
    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    /// Go `scanUntil`: stops at `f` or at U+FFFD (`utf8.RuneError`).
    fn scan_until(&mut self, f: impl Fn(char) -> Result<bool>) -> Result<String> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == '\u{FFFD}' || f(c)? {
                break;
            }
            self.pos += c.len_utf8();
        }
        Ok(self.input[start..self.pos].to_string())
    }

    /// `None` is a parse error.
    fn parse_expression(&mut self, stop: &[char]) -> Result<Option<Vec<Item>>> {
        let mut expr = Vec::new();
        loop {
            let c = match self.peek() {
                None => break,
                Some(c) if stop.contains(&c) => break,
                Some(c) => c,
            };
            if self.rest().starts_with("\\\\") {
                self.pos += 2;
                expr.push(Item::Text("\\\\".into()));
                continue;
            }
            if self.rest().starts_with("\\$") || self.rest().starts_with("$$") {
                self.pos += 2;
                self.parse_escaped_expansion()?;
                expr.push(Item::Escaped);
                continue;
            }
            if self.rest().starts_with("$(") {
                self.pos += 2;
                expr.push(Item::Text("$(".into()));
                continue;
            }
            if c == '$' && self.pos < self.input.len() - 1 {
                match self.parse_expansion()? {
                    Some(it) => expr.push(it),
                    None => return Ok(None),
                }
                continue;
            }
            let mut text = String::new();
            if let Some(c) = self.next() {
                text.push(c);
            }
            text.push_str(&self.scan_until(|r| Ok(r == '$' || r == '\\' || stop.contains(&r)))?);
            expr.push(Item::Text(text));
        }
        Ok(Some(expr))
    }

    /// Go only peeks (the position is restored) and always yields a literal `$`; the
    /// look-ahead can still meet a character this port cannot classify.
    fn parse_escaped_expansion(&mut self) -> Result<()> {
        let start = self.pos;
        let r = if self.peek() == Some('{') {
            self.parse_brace_expansion().map(|_| ())
        } else if is_letter(self.peek())? {
            self.scan_identifier().map(|_| ())
        } else {
            Ok(())
        };
        self.pos = start;
        r
    }

    fn parse_expansion(&mut self) -> Result<Option<Item>> {
        self.next(); // '$'
        let c = self.peek();
        if c == Some('{') {
            return self.parse_brace_expansion();
        }
        if !is_letter(c)? {
            return Ok(Some(Item::Text("$".into())));
        }
        Ok(self.scan_identifier()?.map(Item::Var))
    }

    fn scan_identifier(&mut self) -> Result<Option<String>> {
        if !is_letter(self.peek())? {
            return Ok(None);
        }
        Ok(Some(self.scan_until(not_identifier_char)?))
    }

    fn parse_brace_expansion(&mut self) -> Result<Option<Item>> {
        if self.next() != Some('{') {
            return Ok(None);
        }
        let Some(ident) = self.scan_identifier()? else {
            return Ok(None);
        };
        if self.peek() == Some('}') {
            self.next();
            return Ok(Some(Item::Var(ident)));
        }
        let item = match self.next() {
            Some(':') if self.peek() == Some('-') => {
                self.next();
                match self.parse_expression(&['}'])? {
                    Some(e) => Item::EmptyValue(ident, e),
                    None => return Ok(None),
                }
            }
            Some(':') => {
                let offset = self.scan_until(|r| Ok(r == ':' || r == '}'))?;
                let Some(offset) = atoi(go_trim_space(&offset)) else {
                    return Ok(None);
                };
                if self.peek() == Some('}') {
                    Item::Substring {
                        id: ident,
                        offset,
                        length: None,
                    }
                } else {
                    self.next();
                    let length = self.scan_until(|r| Ok(r == '}'))?;
                    let Some(length) = atoi(go_trim_space(&length)) else {
                        return Ok(None);
                    };
                    Item::Substring {
                        id: ident,
                        offset,
                        length: Some(length),
                    }
                }
            }
            Some('-') => match self.parse_expression(&['}'])? {
                Some(e) => Item::UnsetValue(ident, e),
                None => return Ok(None),
            },
            Some('?') => match self.parse_expression(&['}'])? {
                Some(e) => Item::Required(ident, e),
                None => return Ok(None),
            },
            _ => return Ok(None),
        };
        if self.next() != Some('}') {
            return Ok(None);
        }
        Ok(Some(item))
    }
}

/// Go `strconv.Atoi` (`None` on any error).
fn atoi(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let (neg, digits) = match b.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut v: i64 = 0;
    for c in digits.bytes() {
        v = v.checked_mul(10)?;
        let d = i64::from(c - b'0');
        v = if neg {
            v.checked_sub(d)?
        } else {
            v.checked_add(d)?
        };
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpolates() {
        let env = |k: &str| match k {
            "A" => Ok(Some("x".to_string())),
            "E" => Ok(Some(String::new())),
            "L" => Ok(Some("hello".to_string())),
            _ => Ok(None),
        };
        let f = |s: &str| match interpolate_line(s, &env).unwrap() {
            Rep::Text(t) => t,
            Rep::Failed => "<failed>".into(),
        };
        assert_eq!(f("a${A}b"), "axb");
        assert_eq!(f("$A ${A}"), "$A x");
        assert_eq!(f("${B:-def}"), "def");
        assert_eq!(f("${E:-def}"), "def");
        assert_eq!(f("${E-def}"), "");
        assert_eq!(f("${B-d}"), "d");
        assert_eq!(f("\\${A}"), "${A}");
        assert_eq!(f("no placeholder $A"), "no placeholder $A");
        assert_eq!(f("$${A}"), "$x");
        assert_eq!(f("${L:1:3}"), "ell");
        assert_eq!(f("${L:-2}"), "hello");
        assert_eq!(f("${L: -2}"), "lo");
        assert_eq!(f("${B?oops}"), "<failed>");
        assert_eq!(f("${1}"), "<failed>");
    }
}

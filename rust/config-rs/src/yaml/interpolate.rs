//! Port of `k1LoW/expand` `InterpolateRepFn` on top of `buildkite/interpolate` v0.1.5.
//!
//! Only `${...}` forms are expanded (a bare `$` not followed by `{` is protected by expand's
//! `__NOT_INTERPOLATE_START__` replacer), and nothing happens at all unless the input matches
//! `\${.+}`. Identifier characters outside ASCII (Go `unicode.IsLetter`/`IsNumber`) and every
//! interpolation error (which makes Go's `ExpandYAML` return an empty document) are
//! `Unsupported`.

use crate::error::{Result, unsupported};

const NOT_REP: &str = "__NOT_INTERPOLATE_START__";

/// Environment lookup (`os.LookupEnv`).
pub type EnvLookup<'a> = &'a dyn Fn(&str) -> Result<Option<String>>;

/// expand's `envPlaceholderRe` = `\${.+}`: "${", at least one non-newline char, then "}"
/// somewhere after it on the same line.
fn has_placeholder(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'$' && b[i + 1] == b'{' {
            // need ".+}" : at least one char (not '\n') then a '}' (greedy, any later '}'
            // with no newline in between)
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
pub(crate) fn interpolate_line(input: &str, env: EnvLookup<'_>) -> Result<String> {
    if !has_placeholder(input) {
        return Ok(input.to_string());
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
    if replaced.contains('\u{FFFD}') {
        return Err(unsupported("interpolation over U+FFFD is not reproduced"));
    }
    let mut p = Parser {
        input: &replaced,
        pos: 0,
    };
    let expr = p.parse_expression(&[])?;
    let out = expand(&expr, env)?;
    Ok(out.replace(NOT_REP, "$"))
}

enum Item {
    Text(String),
    Var(String),
    EmptyValue(String, Vec<Item>),
    UnsetValue(String, Vec<Item>),
    Escaped,
    /// `${VAR:offset[:length]}` (never reproduced).
    Substring,
    /// `${VAR?message}`.
    Required(String),
}

fn expand(items: &[Item], env: EnvLookup<'_>) -> Result<String> {
    let mut buf = String::new();
    for it in items {
        match it {
            Item::Text(t) => buf.push_str(t),
            Item::Var(id) => buf.push_str(&env(id)?.unwrap_or_default()),
            Item::EmptyValue(id, content) => {
                let v = env(id)?.unwrap_or_default();
                if v.is_empty() {
                    buf.push_str(&expand(content, env)?);
                } else {
                    buf.push_str(&v);
                }
            }
            Item::UnsetValue(id, content) => match env(id)? {
                Some(v) => buf.push_str(&v),
                None => buf.push_str(&expand(content, env)?),
            },
            Item::Escaped => buf.push('$'),
            Item::Substring => {
                return Err(unsupported("${VAR:offset} substring expansion"));
            }
            Item::Required(id) => match env(id)? {
                Some(v) => buf.push_str(&v),
                None => {
                    return Err(unsupported(
                        "${VAR?} on an unset variable (Go's ExpandYAML yields an empty document)",
                    ));
                }
            },
        }
    }
    Ok(buf)
}

struct Parser<'a> {
    input: &'a str,
    pos: usize,
}

fn is_letter(c: Option<char>) -> Result<bool> {
    match c {
        Some(c) if c.is_ascii() => Ok(c.is_ascii_alphabetic()),
        Some(_) => Err(unsupported(
            "non-ASCII character in an interpolation identifier position",
        )),
        None => Ok(false),
    }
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

    fn parse_expression(&mut self, stop: &[char]) -> Result<Vec<Item>> {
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
                expr.push(self.parse_expansion()?);
                continue;
            }
            let mut text = String::new();
            if let Some(c) = self.next() {
                text.push(c);
            }
            while let Some(r) = self.peek() {
                if r == '$' || r == '\\' || stop.contains(&r) {
                    break;
                }
                text.push(r);
                self.pos += r.len_utf8();
            }
            expr.push(Item::Text(text));
        }
        Ok(expr)
    }

    /// Validates like Go (which only peeks and resets the position); the result is
    /// always a literal `$`.
    fn parse_escaped_expansion(&mut self) -> Result<()> {
        let start = self.pos;
        if self.peek() == Some('{') {
            let _ = self.parse_brace_expansion();
        } else {
            let _ = is_letter(self.peek())?;
        }
        self.pos = start;
        Ok(())
    }

    fn parse_expansion(&mut self) -> Result<Item> {
        self.next(); // '$'
        let c = self.peek();
        if c == Some('{') {
            return self.parse_brace_expansion();
        }
        if !is_letter(c)? {
            return Ok(Item::Text("$".into()));
        }
        Ok(Item::Var(self.scan_identifier()?))
    }

    fn scan_identifier(&mut self) -> Result<String> {
        if !is_letter(self.peek())? {
            return Err(unsupported("interpolation error: expected identifier"));
        }
        let mut id = String::new();
        while let Some(r) = self.peek() {
            if !r.is_ascii() {
                return Err(unsupported("non-ASCII character after an identifier"));
            }
            if r.is_ascii_alphanumeric() || r == '_' {
                id.push(r);
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(id)
    }

    fn parse_brace_expansion(&mut self) -> Result<Item> {
        if self.next() != Some('{') {
            return Err(unsupported("interpolation error"));
        }
        let ident = self.scan_identifier()?;
        if self.peek() == Some('}') {
            self.next();
            return Ok(Item::Var(ident));
        }
        let item = match self.next() {
            Some(':') => {
                if self.peek() == Some('-') {
                    self.next();
                    Item::EmptyValue(ident, self.parse_expression(&['}'])?)
                } else {
                    // substring
                    while let Some(c) = self.peek() {
                        if c == '}' {
                            break;
                        }
                        self.next();
                    }
                    Item::Substring
                }
            }
            Some('-') => Item::UnsetValue(ident, self.parse_expression(&['}'])?),
            Some('?') => {
                self.parse_expression(&['}'])?;
                Item::Required(ident)
            }
            _ => return Err(unsupported("interpolation error: expected an operator")),
        };
        if self.next() != Some('}') {
            return Err(unsupported(
                "interpolation error: brace expansion not closed",
            ));
        }
        Ok(item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpolates() {
        let env = |k: &str| match k {
            "A" => Ok(Some("x".to_string())),
            "E" => Ok(Some(String::new())),
            _ => Ok(None),
        };
        let f = |s: &str| interpolate_line(s, &env).unwrap();
        assert_eq!(f("a${A}b"), "axb");
        assert_eq!(f("$A ${A}"), "$A x");
        assert_eq!(f("${B:-def}"), "def");
        assert_eq!(f("${E:-def}"), "def");
        assert_eq!(f("${E-def}"), "");
        assert_eq!(f("${B-d}"), "d");
        assert_eq!(f("\\${A}"), "${A}");
        assert_eq!(f("no placeholder $A"), "no placeholder $A");
        assert_eq!(f("$${A}"), "$x");
    }
}

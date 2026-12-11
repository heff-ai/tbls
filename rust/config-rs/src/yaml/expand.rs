//! Port of `k1LoW/expand` v0.16.7 `ExpandenvYAMLBytes` (`ReplaceYAML` with
//! `InterpolateRepFn`), the pre-pass tbls runs over every config file before decoding it.
//!
//! Go tokenizes the file with go-yaml's lexer (the [`goyaml`] scanner port) and rebuilds
//! the text from the tokens' `Origin`s, rewriting every line of each value token of type
//! string / single-quoted / double-quoted: `${VAR}` expansion, then, for single-line
//! tokens, re-quoting with Go's `strconv.Quote` whenever `token.IsNeedQuoted` says so (even
//! when nothing was expanded). A lexer error or an interpolation error makes `ReplaceYAML`
//! fail, and `ExpandYAML` then returns an empty document.

use super::interpolate::{EnvLookup, Rep, interpolate_line};
use crate::argbytes::{escape_str, lossy, unescape};
use crate::error::Result;
use crate::gostr::{go_trim_space, go_unquote_bytes};
use goyaml::token::{Arena, TT, is_need_quoted};

/// Rewrite `s` like Go's `expand.ExpandYAML(s, os.LookupEnv)`, then read the result as Go's
/// YAML lexer does (`[]rune(string(b))`: each byte that is not UTF-8 is U+FFFD).
///
/// Go expands bytes: a variable's value may not be UTF-8 and `${VAR:offset:length}` slices
/// bytes. The text is carried in the escape convention of [`crate::argbytes`] (the lookup's
/// values are in it; the file's text is escaped on entry) and read back at the end.
pub(crate) fn expand_yaml(s: &str, env: EnvLookup<'_>) -> Result<String> {
    let escaped = escape_str(s);
    Ok(lossy(&expand_escaped(&escaped, env)?))
}

fn expand_escaped(s: &str, env: EnvLookup<'_>) -> Result<String> {
    let mut a = Arena::new();
    let tokens = goyaml::scanner::tokenize(&mut a, s)?;
    let Some(&last) = tokens.last() else {
        return Ok(String::new());
    };
    let mut texts: Vec<String> = Vec::new();
    let push = |texts: &mut Vec<String>, line: &str, first: bool| {
        if first {
            match texts.last_mut() {
                Some(t) => t.push_str(line),
                None => texts.push(line.to_string()),
            }
        } else {
            texts.push(line.to_string());
        }
    };
    for &id in &tokens {
        let tk = a.get(id);
        if !tk.error.is_empty() {
            // "parse error: ..." -> ExpandYAML returns "".
            return Ok(String::new());
        }
        let lines: Vec<&str> = tk.origin.split('\n').collect();
        let is_map_key = tk.next.map(|n| a.get(n).typ) == Some(TT::MappingValue);
        let mut nte = false;
        let mut qt = false;
        if !is_map_key && matches!(tk.typ, TT::String | TT::SingleQuote | TT::DoubleQuote) {
            nte = true;
            if lines.len() == 1 {
                qt = true;
            } else if lines.len() == 2 && lines[1].trim_matches(' ').is_empty() {
                let prev_literal = tk.prev.map(|p| a.get(p).typ) == Some(TT::Literal);
                qt = !prev_literal;
            }
        }
        for (idx, src) in lines.iter().enumerate() {
            let mut line = (*src).to_string();
            if nte && !line.is_empty() {
                line = match interpolate_line(&line, env)? {
                    Rep::Text(t) => t,
                    Rep::Failed => return Ok(String::new()),
                };
                if is_need_quoted_line(qt, is_map_key, &line)? {
                    line = quote_line(&line)?;
                }
            }
            push(&mut texts, &line, idx == 0);
        }
    }
    let joined = texts.join("\n");
    if s.ends_with('\n') && !a.get(last).value.ends_with('\n') {
        return Ok(format!("{joined}\n"));
    }
    Ok(joined)
}

/// expand's `isNeedQuoted` (with `quoteCollection` off). `line` is in the escape
/// convention; Go's rune-wise checks see each invalid byte as U+FFFD.
fn is_need_quoted_line(quote_target: bool, is_map_key: bool, line: &str) -> Result<bool> {
    let text = lossy(line);
    let trimmed = go_trim_space(&text);
    if trimmed.is_empty() || trimmed == "null" || trimmed == "true" || trimmed == "false" {
        return Ok(false);
    }
    let is_num = number_stat_is_num(trimmed);
    if (quote_target && !is_num && is_need_quoted(trimmed)?) || line.contains('\n') {
        if is_json_string(&unescape(line)) && !is_map_key {
            return Ok(false);
        }
        return Ok(true);
    }
    Ok(false)
}

/// expand's `isJSONString` (of Go's bytes): an array or object `json.Unmarshal` accepts.
fn is_json_string(line: &[u8]) -> bool {
    if !line.contains(&b'{') && !line.contains(&b'[') {
        return false;
    }
    let start = line.iter().position(|&c| c != b' ').unwrap_or(line.len());
    let end = line
        .iter()
        .rposition(|&c| c != b' ')
        .map_or(start, |e| e + 1);
    let t = line.get(start..end).unwrap_or_default();
    if gojson::check_valid(t).is_err() {
        return false;
    }
    matches!(
        t.iter()
            .find(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r')),
        Some(b'[' | b'{')
    )
}

/// expand's `quoteOnce`: `strconv.Quote(strconv.Unquote(s))`, or `Quote(s)`, on Go's bytes
/// (`s` in the escape convention). The result is quoted text (`\xNN` for bytes that are
/// not UTF-8, `\U` escapes for characters that are not printable), in the convention.
fn quote_once(s: &str) -> Result<String> {
    let b = unescape(s);
    let q = match go_unquote_bytes(&b) {
        Some(bytes) => gojson::quote::quote_bytes_str(&bytes),
        None => gojson::quote::quote_bytes_str(&b),
    };
    Ok(escape_str(&q).into_owned())
}

/// expand's `quoteLine`.
fn quote_line(line: &str) -> Result<String> {
    let old = line.trim_matches(' ');
    let new = quote_once(old)?;
    if old.starts_with("\"\\\"") && old.ends_with("\\\"\"") {
        return Ok(line.to_string());
    }
    if new.starts_with("\"'") && new.ends_with("'\"") {
        return Ok(line.to_string());
    }
    let new = if new.starts_with("\"\\\"") && new.ends_with("\\\"\"") {
        let inner = new.strip_prefix("\"\\\"").unwrap_or(&new);
        let inner = inner.strip_suffix("\\\"\"").unwrap_or(inner);
        format!("\"{inner}\"")
    } else {
        new
    };
    Ok(line.replacen(old, &new, 1))
}

/// expand's `getNumberStat(str).isNum` (its own copy of go-yaml's number scan).
pub(crate) fn number_stat_is_num(s: &str) -> bool {
    let b = s.as_bytes();
    if s.is_empty() || matches!(s, "-" | "." | "+" | "_") || b[0] == b'_' {
        return false;
    }
    let mut dot_found = false;
    let is_negative = b[0] == b'-';
    let mut is_exponent = false;
    for (idx, c) in s.char_indices() {
        let ok = match c {
            'x' | 'o' => (is_negative && idx == 2) || (!is_negative && idx == 1),
            '0'..='9' => true,
            'a'..='f' | 'A'..='F' => {
                let hex = (b.len() > 2 && b[0] == b'0' && b[1] == b'x')
                    || (b.len() > 3 && is_negative && b[1] == b'0' && b[2] == b'x');
                let binary = c == 'b' && ((is_negative && idx == 2) || (!is_negative && idx == 1));
                if hex || binary {
                    true
                } else if (c == 'e' || c == 'E') && dot_found {
                    is_exponent = true;
                    true
                } else {
                    false
                }
            }
            '.' => {
                if dot_found {
                    return false;
                }
                dot_found = true;
                true
            }
            '-' | '+' => idx == 0 || is_exponent,
            '_' => true,
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(s: &str) -> String {
        let env = |k: &str| match k {
            "X" => Ok(Some("a: b".to_string())),
            _ => Ok(None),
        };
        expand_yaml(s, &env).unwrap()
    }

    #[test]
    fn rewrites() {
        assert_eq!(ex("a: '\\n'\n"), "a: \"\\n\"\n");
        assert_eq!(ex("a: \"x\\ey\"\n"), "a: \"x\\\\ey\"\n");
        assert_eq!(ex("a: ${X} # c\n"), "a: \"a: b\" # c\n\n");
        assert_eq!(ex("a: [x, y]\n"), "a: [x, \"y\"]\n");
        assert_eq!(ex("a: 'it''s'\n"), "a: 'it''s'\n");
    }
}

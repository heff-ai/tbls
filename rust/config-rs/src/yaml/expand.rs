//! Port of `k1LoW/expand` v0.16.7 `ExpandenvYAMLBytes` (`ReplaceYAML` with
//! `InterpolateRepFn`), the pre-pass tbls runs over every config file before decoding it.
//!
//! Go tokenizes the file with go-yaml's lexer and rewrites every value token of type
//! string / single-quoted / double-quoted: `${VAR}` expansion, then, for single-line tokens,
//! re-quoting with Go's `strconv.Quote` whenever `token.IsNeedQuoted` says so (even when
//! nothing was expanded). That re-quoting changes values: `'\n'` becomes a newline (Go
//! unquotes it as a rune literal) and `"\e"` keeps its backslash. This module reproduces
//! the rewrite on the spans found by [`super::parse`] and returns the rewritten text.

use super::interpolate::{EnvLookup, interpolate_line};
use super::parse::{Span, parse};
use super::scalar::{is_need_quoted, number_stat_is_num};
use crate::error::{Result, unsupported};
use crate::gostr::{go_trim_space, go_unquote, quote_value, trim_spaces};

/// Rewrite `src` like Go's `expand.ExpandYAML(src, os.LookupEnv)`.
pub(crate) fn expand_yaml(src: &str, env: EnvLookup<'_>) -> Result<String> {
    let parsed = parse(src)?;
    let mut spans = parsed.spans;
    spans.sort_by_key(|s| match s {
        Span::Value { start, .. } | Span::BlockLine { start, .. } => *start,
    });
    let mut out = String::with_capacity(src.len());
    let mut at = 0;
    for sp in spans {
        let (start, end, value) = match sp {
            Span::Value { start, end } => (start, end, true),
            Span::BlockLine { start, end } => (start, end, false),
        };
        if start < at {
            return Err(unsupported("overlapping YAML tokens"));
        }
        out.push_str(&src[at..start]);
        let tok = &src[start..end];
        let origin;
        let tok = if value && tok.starts_with('"') {
            origin = double_quote_origin(tok)?;
            origin.as_str()
        } else {
            tok
        };
        let line = interpolate_line(tok, env)?;
        if value {
            out.push_str(&rewrite_value(&line)?);
        } else {
            if line.contains('\n') {
                return Err(unsupported(
                    "an expanded variable with a line break inside a block scalar",
                ));
            }
            out.push_str(&line);
        }
        at = end;
    }
    out.push_str(&src[at..]);
    Ok(out)
}

/// go-yaml's `Token.Origin` of a single-line double-quoted scalar, which is what expand
/// rewrites: the lexer does not record the hex digits of `\x`, `\u` and `\U` escapes in
/// it, so `"\u00e9"` reaches expand (and so the decoder) as `"\"`.
fn double_quote_origin(tok: &str) -> Result<String> {
    let chars: Vec<char> = tok.chars().collect();
    let close = chars.len().saturating_sub(1);
    let hex = |from: usize, n: usize| -> Result<u32> {
        let mut v = 0u32;
        for &c in chars.get(from..from + n).unwrap_or(&[]) {
            v = v * 16
                + c.to_digit(16)
                    .ok_or_else(|| unsupported("non-hex digit in a YAML \\u escape"))?;
        }
        Ok(v)
    };
    let mut out = String::with_capacity(tok.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c != '\\' || i == 0 || i >= close {
            out.push(c);
            i += 1;
            continue;
        }
        let next = chars[i + 1];
        let progress = match next {
            '0' | 'a' | 'b' | 't' | 'n' | 'v' | 'f' | 'r' | 'e' | ' ' | '"' | '/' | '\\' | 'N'
            | '_' | 'L' | 'P' => {
                out.push(c);
                out.push(next);
                1
            }
            'x' => {
                out.push(c);
                3
            }
            'u' => {
                out.push(c);
                let code = hex(i + 2, 4)?;
                if (0xD800..=0xDBFF).contains(&code) {
                    let low_ok = chars.get(i + 6) == Some(&'\\')
                        && chars.get(i + 7) == Some(&'u')
                        && (0xDC00..=0xDFFF).contains(&hex(i + 8, 4)?);
                    if !low_ok {
                        return Err(unsupported(
                            "invalid UTF-16 surrogate escape (go-yaml lexer error)",
                        ));
                    }
                    11
                } else {
                    5
                }
            }
            'U' => {
                out.push(c);
                9
            }
            _ => {
                return Err(unsupported(format!(
                    "YAML double-quoted escape \\{next} (go-yaml lexer error: expand yields an empty document)"
                )));
            }
        };
        if i + progress >= close {
            return Err(unsupported(
                "YAML escape running into the closing quote (go-yaml lexer quirk)",
            ));
        }
        i += progress + 1;
    }
    Ok(out)
}

/// expand's `isNeedQuoted(qt=true, isMapKey=false, ...)` followed by `quoteLine`.
fn rewrite_value(line: &str) -> Result<String> {
    let trimmed = go_trim_space(line);
    if trimmed.is_empty() || trimmed == "null" || trimmed == "true" || trimmed == "false" {
        return Ok(line.to_string());
    }
    let need = (!number_stat_is_num(trimmed) && is_need_quoted(trimmed)?) || line.contains('\n');
    if !need {
        return Ok(line.to_string());
    }
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        // isJSONString: a JSON array/object is left unquoted and read as inline YAML.
        return Err(unsupported(
            "a value that may be read as inline JSON by k1LoW/expand",
        ));
    }
    quote_line(line)
}

/// expand's `quoteLine`.
fn quote_line(line: &str) -> Result<String> {
    let old = trim_spaces(line);
    // quoteOnce: Quote(Unquote(old)) or Quote(old)
    let x: String = match go_unquote(old) {
        Some(bytes) => String::from_utf8(bytes)
            .map_err(|_| unsupported("Go strconv.Unquote yields invalid UTF-8"))?,
        None => old.to_string(),
    };
    let new_starts_dq = x.starts_with('"');
    let new_ends_dq = x.ends_with('"');
    // Go: two separate early-return cases (old already a quoted '"', new single-quoted).
    let replaced = if (old.starts_with("\"\\\"") && old.ends_with("\\\"\""))
        || (x.starts_with('\'') && x.ends_with('\''))
    {
        return Ok(line.to_string());
    } else if new_starts_dq && new_ends_dq {
        if x.len() < 2 {
            return Err(unsupported("k1LoW/expand quoting of a lone '\"'"));
        }
        quote_value(&x[1..x.len() - 1])
    } else {
        quote_value(&x)
    };
    Ok(line.replacen(old, &replaced, 1))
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
        assert_eq!(ex("a: ${X} # c\n"), "a: \"a: b\" # c\n");
        assert_eq!(ex("a: [x, y]\n"), "a: [x, \"y\"]\n");
        assert_eq!(ex("a: 'it''s'\n"), "a: 'it''s'\n");
    }
}

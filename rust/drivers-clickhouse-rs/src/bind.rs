//! clickhouse-go v2.51.0's client-side binding (`bind.go` `bind` with anonymous string
//! arguments: `bindParamsFormats`, `bindPositional`, `bindNumeric`; `format` / `quote` of a
//! string), for the driver's queries.

use schema_rs::{Error, Result};

/// `stringQuoteReplacer` + quotes: `'` + (`\` -> `\\`, `'` -> `\'`, NUL -> `\0`) + `'`.
pub(crate) fn quote(v: &str) -> String {
    let mut s = String::with_capacity(v.len() + 2);
    s.push('\'');
    for c in v.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '\'' => s.push_str("\\'"),
            '\0' => s.push_str("\\0"),
            c => s.push(c),
        }
    }
    s.push('\'');
    s
}

/// `bindQuoteState`: quoted identifiers, string literals and comments, where placeholders
/// are text.
#[derive(Default)]
struct QuoteState {
    backtick: bool,
    single: bool,
    double: bool,
    line_comment: bool,
    block_comment: usize,
}

fn is_escaped(q: &[u8], pos: usize) -> bool {
    q[..pos].iter().rev().take_while(|&&c| c == b'\\').count() % 2 == 1
}

impl QuoteState {
    fn protected(&self) -> bool {
        self.backtick || self.single || self.double || self.line_comment || self.block_comment > 0
    }

    fn identifier_or_comment(&self) -> bool {
        self.backtick || self.double || self.line_comment || self.block_comment > 0
    }

    /// `update`: the index of the last byte consumed.
    fn update(&mut self, q: &[u8], pos: usize) -> usize {
        let next = |c: u8| q.get(pos + 1) == Some(&c);
        if self.line_comment {
            if q[pos] == b'\n' {
                self.line_comment = false;
            }
        } else if self.block_comment > 0 {
            if q[pos] == b'/' && next(b'*') {
                self.block_comment += 1;
                return pos + 1;
            }
            if q[pos] == b'*' && next(b'/') {
                self.block_comment -= 1;
                return pos + 1;
            }
        } else if self.backtick || self.single || self.double {
            let (d, flag) = if self.backtick {
                (b'`', &mut self.backtick)
            } else if self.single {
                (b'\'', &mut self.single)
            } else {
                (b'"', &mut self.double)
            };
            if q[pos] == d && !is_escaped(q, pos) {
                if next(d) {
                    return pos + 1;
                }
                *flag = false;
            }
        } else {
            if is_escaped(q, pos) {
                return pos;
            }
            match q[pos] {
                b'`' => self.backtick = true,
                b'\'' => self.single = true,
                b'"' => self.double = true,
                b'#' => self.line_comment = true,
                b'-' if next(b'-') => {
                    self.line_comment = true;
                    return pos + 1;
                }
                b'/' if next(b'*') => {
                    self.block_comment += 1;
                    return pos + 1;
                }
                _ => {}
            }
        }
        pos
    }
}

/// `bindParamsFormats`: (numeric `$N`, positional `?`).
fn params_formats(q: &[u8]) -> (bool, bool) {
    let (mut numeric, mut positional) = (false, false);
    let mut st = QuoteState::default();
    let mut i = 0;
    while i < q.len() {
        if !st.protected() {
            if q[i] == b'?' && (i == 0 || q[i - 1] != b'\\') {
                positional = true;
            } else if q[i] == b'$' && q.get(i + 1).is_some_and(u8::is_ascii_digit) {
                numeric = true;
            }
            if numeric && positional {
                return (true, true);
            }
        }
        i = st.update(q, i) + 1;
    }
    (numeric, positional)
}

/// `bind(tz, query, args...)` for anonymous string arguments.
pub(crate) fn bind(query: &str, args: &[&str]) -> Result<String> {
    if args.is_empty() {
        return Ok(query.to_string());
    }
    match params_formats(query.as_bytes()) {
        (true, true) => Err(Error::Go(
            "clickhouse [bind]: mixed named, numeric or positional parameters".into(),
        )),
        (true, false) => bind_numeric(query, args),
        _ => bind_positional(query, args),
    }
}

/// `bindPositional`.
pub(crate) fn bind_positional(query: &str, args: &[&str]) -> Result<String> {
    let q = query.as_bytes();
    let mut last: Option<usize> = None;
    let mut next = 0usize;
    let mut buf: Vec<u8> = Vec::with_capacity(q.len());
    let mut unbound = 0usize;
    let mut st = QuoteState::default();
    let mut i = 0;
    let from = |last: Option<usize>| last.map_or(0, |l| l + 1);
    while i < q.len() {
        if q[i] == b'?' {
            if st.identifier_or_comment() {
                i += 1;
                continue;
            }
            if i > 0 && q[i - 1] == b'\\' {
                buf.extend_from_slice(&q[from(last)..i - 1]);
                buf.push(b'?');
                last = Some(i);
                i += 1;
                continue;
            }
            if st.single {
                i += 1;
                continue;
            }
            buf.extend_from_slice(&q[from(last)..i]);
            match args.get(next) {
                Some(a) => {
                    buf.extend_from_slice(quote(a).as_bytes());
                    next += 1;
                }
                None => unbound += 1,
            }
            last = Some(i);
            i += 1;
            continue;
        }
        i = st.update(q, i) + 1;
    }
    let Some(l) = last else {
        return Ok(query.to_string());
    };
    buf.extend_from_slice(&q[l + 1..]);
    if unbound > 0 {
        return Err(Error::Go(format!(
            "have no arg for param ? at last {unbound} positions"
        )));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// `bindNumeric`: `$N` outside quotes and comments replaced by argument N (the text must be
/// exactly `$1`, `$2`, ...); the first unbound one is the error (Go: one in map order).
fn bind_numeric(query: &str, args: &[&str]) -> Result<String> {
    let q = query.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(q.len());
    let mut st = QuoteState::default();
    let mut last: Option<usize> = None;
    let mut unbound: Option<String> = None;
    let mut i = 0;
    while i < q.len() {
        if !st.protected() && q[i] == b'$' && q.get(i + 1).is_some_and(u8::is_ascii_digit) {
            let mut j = i + 2;
            while j < q.len() && q[j].is_ascii_digit() {
                j += 1;
            }
            let param = String::from_utf8_lossy(&q[i..j]).into_owned();
            out.extend_from_slice(&q[last.map_or(0, |l| l + 1)..i]);
            match (1..=args.len()).find(|k| format!("${k}") == param) {
                Some(k) => out.extend_from_slice(quote(args[k - 1]).as_bytes()),
                None => {
                    unbound.get_or_insert(param);
                }
            }
            last = Some(j - 1);
            i = j;
            continue;
        }
        i = st.update(q, i) + 1;
    }
    let Some(l) = last else {
        return Ok(query.to_string());
    };
    out.extend_from_slice(&q[l + 1..]);
    if let Some(p) = unbound {
        return Err(Error::Go(format!("have no arg for {p} param")));
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_like_go() {
        assert_eq!(quote("testdb"), "'testdb'");
        assert_eq!(quote("a'b\\c\0d"), "'a\\'b\\\\c\\0d'");
        assert_eq!(quote("日本"), "'日本'");
    }

    #[test]
    fn binds_positional() {
        assert_eq!(
            bind("WHERE database = ?\n", &["x'y"]).ok(),
            Some("WHERE database = 'x\\'y'\n".to_string())
        );
        assert_eq!(
            bind("SELECT version();", &[]).ok(),
            Some("SELECT version();".to_string())
        );
        assert_eq!(
            bind("a = ? AND b = ?", &["x"]).err(),
            Some(Error::Go(
                "have no arg for param ? at last 1 positions".into()
            ))
        );
        // Quotes, comments and escapes as clickhouse-go treats them.
        assert_eq!(
            bind("a = '?' AND b = ? -- ?\n AND `?` = ? /* ? */", &["x", "y"]).ok(),
            Some("a = '?' AND b = 'x' -- ?\n AND `?` = 'y' /* ? */".to_string())
        );
        assert_eq!(
            bind("a = \\? AND b = ?", &["x"]).ok(),
            Some("a = ? AND b = 'x'".to_string())
        );
        assert_eq!(
            bind("a = $1 AND b = '$2'", &["x"]).ok(),
            Some("a = 'x' AND b = '$2'".to_string())
        );
    }
}

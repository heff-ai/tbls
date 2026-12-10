//! clickhouse-go v2 client-side binding of positional `?` arguments (`bind.go`
//! `bindPositional` with string arguments, `format` / `quote`), for the driver's queries.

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

/// `bind(tz, query, args...)` for string arguments.
///
/// The driver's queries hold no quotes, comments or `{...:...}` query parameters, so
/// `bindPositional`'s quote/comment tracking never applies; a query that has any of them is
/// `Unsupported` rather than half-ported.
pub(crate) fn bind_positional(query: &str, args: &[&str]) -> Result<String> {
    if args.is_empty() {
        return Ok(query.to_string());
    }
    if query.contains(['\'', '"', '`', '\\', '#', '{'])
        || query.contains("--")
        || query.contains("/*")
    {
        return Err(Error::Unsupported(
            "binding a query with quotes, comments or query parameters is not ported".into(),
        ));
    }
    let mut out = String::with_capacity(query.len() + 16);
    let mut next = 0;
    let mut unbound = 0;
    for c in query.chars() {
        if c == '?' {
            match args.get(next) {
                Some(a) => {
                    out.push_str(&quote(a));
                    next += 1;
                }
                None => unbound += 1,
            }
        } else {
            out.push(c);
        }
    }
    if unbound > 0 {
        return Err(Error::Go(format!(
            "have no arg for param ? at last {unbound} positions"
        )));
    }
    Ok(out)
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
            bind_positional("WHERE database = ?\n", &["x'y"]).ok(),
            Some("WHERE database = 'x\\'y'\n".to_string())
        );
        assert_eq!(
            bind_positional("SELECT version();", &[]).ok(),
            Some("SELECT version();".to_string())
        );
        assert_eq!(
            bind_positional("a = ? AND b = ?", &["x"]).err(),
            Some(Error::Go(
                "have no arg for param ? at last 1 positions".into()
            ))
        );
        assert!(bind_positional("a = '?' AND b = ?", &["x"]).is_err());
    }
}

//! Credential masking in the error texts of [`crate::analyze`] (ADR-033, deliberate
//! deviation: the user's rule "never print credentials").
//!
//! Go echoes the DSN it could not use: `net/url`'s `parse "<url>": ...` and tbls'
//! `invalid DSN: parse <url> -> &dburl.URL{...}` (whose `DSN:` field holds the password in
//! the driver's own syntax). The port prints the same texts with the password of the
//! userinfo and the values of credential query parameters replaced by `***` (the mask Go's
//! `net/http` uses for URLs in its own errors); everything else stays Go's text.

/// Query parameter names (lowercase, without `_`, `-`, `.` and spaces) whose values are
/// credentials when the name contains one of these.
const SECRET_PARTS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "passcode",
    "passphrase",
    "signature",
    "privatekey",
    "apikey",
    "accountkey",
    "sharedkey",
    "credentialsjson",
];

/// Query parameter names (normalized as above) that are credentials as a whole.
const SECRET_NAMES: &[&str] = &["pass", "key", "sig", "sas"];

/// The mask.
pub const MASK: &str = "***";

/// True when the query parameter `key` (raw, as written in the URL) names a credential.
pub fn is_secret_key(key: &str) -> bool {
    let n: String = key
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.' | ' ' | '+'))
        .flat_map(char::to_lowercase)
        .collect();
    SECRET_NAMES.contains(&n.as_str()) || SECRET_PARTS.iter().any(|p| n.contains(p))
}

/// Byte length of `s`'s scheme including its `:` (Go `getScheme`), or 0 without one.
fn scheme_len(s: &str) -> usize {
    for (i, c) in s.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if i > 0 => {}
            b':' if i > 0 => return i + 1,
            _ => return 0,
        }
    }
    0
}

/// `raw` (a URL as written, or the inside of its Go-quoted form) with the userinfo
/// password and the values of credential query parameters replaced by [`MASK`].
///
/// The userinfo is what `net/url` takes for it: the authority (after `scheme:` and an
/// optional `//`, up to the first `/`) up to its last `@` before any `?` or `#`. A password
/// holding an unescaped `?` or `#` (which `net/url` cannot parse) is masked too: without an
/// `@` before them, the last `@` before the first `/` ends the userinfo.
pub fn redact_url(raw: &str) -> String {
    let sl = scheme_len(raw);
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    if sl > 0 {
        let auth_start = sl + if raw[sl..].starts_with("//") { 2 } else { 0 };
        let region = &raw[auth_start..];
        let end = region.find('/').unwrap_or(region.len());
        let q = region[..end].find(['?', '#']).unwrap_or(end);
        let at = region[..q].rfind('@').or_else(|| region[..end].rfind('@'));
        if let Some(at) = at
            && let Some(c) = region[..at].find(':')
            && c + 1 < at
        {
            out.push_str(&raw[..auth_start + c + 1]);
            out.push_str(MASK);
            rest = &raw[auth_start + at..];
        }
    }
    // The query: after the first `?`, up to the fragment.
    let Some(qi) = rest.find('?') else {
        out.push_str(rest);
        return out;
    };
    let (head, tail) = rest.split_at(qi + 1);
    out.push_str(head);
    let (query, frag) = match tail.find('#') {
        Some(h) => tail.split_at(h),
        None => (tail, ""),
    };
    out.push_str(&redact_query(query));
    out.push_str(frag);
    out
}

/// A raw query (`a=1&password=x`) with the values of credential parameters masked.
pub fn redact_query(query: &str) -> String {
    query
        .split('&')
        .map(|kv| match kv.split_once('=') {
            Some((k, v)) if !v.is_empty() && is_secret_key(k) => format!("{k}={MASK}"),
            _ => kv.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// `msg` with every `net/url` error's quoted URL (`parse "<url>"`) passed through
/// [`redact_url`]. The quoted form keeps `:`, `/`, `@`, `?`, `#`, `&` and `=` as they are,
/// so the masking works on it directly.
pub fn redact_message(msg: &str) -> String {
    const PREFIX: &str = "parse \"";
    let mut out = String::with_capacity(msg.len());
    let mut rest = msg;
    while let Some(i) = rest.find(PREFIX) {
        let body_start = i + PREFIX.len();
        out.push_str(&rest[..body_start]);
        let body = &rest[body_start..];
        // The closing quote: the first `"` not escaped by a backslash.
        let mut end = None;
        let mut esc = false;
        for (j, c) in body.char_indices() {
            match c {
                _ if esc => esc = false,
                '\\' => esc = true,
                '"' => {
                    end = Some(j);
                    break;
                }
                _ => {}
            }
        }
        match end {
            Some(j) => {
                out.push_str(&redact_url(&body[..j]));
                rest = &body[j..];
            }
            None => {
                rest = body;
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake password assembled at run time.
    fn pw() -> String {
        format!("{}{}", "s3cr", "et-Pw")
    }

    #[test]
    fn userinfo_password_masked() {
        let p = pw();
        assert_eq!(
            redact_url(&format!("pg://u:{p}@h:5432/db?sslmode=disable")),
            "pg://u:***@h:5432/db?sslmode=disable"
        );
        assert_eq!(redact_url(&format!("my:u:{p}@h")), "my:u:***@h");
        assert_eq!(redact_url(&format!("pg://u:{p}@h")), "pg://u:***@h");
        // `@` in the password: net/url takes the last `@` of the authority.
        assert_eq!(redact_url(&format!("pg://u:a@{p}@h/d")), "pg://u:***@h/d");
        // Unescaped `?` / `#` in the password (net/url fails on these).
        assert_eq!(redact_url(&format!("pg://u:a?{p}@h/d")), "pg://u:***@h/d");
        assert_eq!(redact_url(&format!("pg://u:a#{p}@h/d")), "pg://u:***@h/d");
    }

    #[test]
    fn unchanged_without_credentials() {
        for s in [
            "pg://u@h/db",
            "pg://u:@h/db",
            "pg://h/db?sslmode=disable",
            "sq://path/to/x@y.db",
            "/abs/u:p@h",
            "my://h/db?a=1#frag",
            "pg://u@h?x=a@b",
            "",
        ] {
            assert_eq!(redact_url(s), s, "{s}");
        }
    }

    #[test]
    fn query_credentials_masked() {
        let p = pw();
        assert_eq!(
            redact_url(&format!(
                "ms://h?database=d&password={p}&user%20id=u&Password={p}"
            )),
            "ms://h?database=d&password=***&user%20id=u&Password=***"
        );
        assert_eq!(
            redact_url(&format!(
                "dynamodb://r?aws_access_key_id=id&aws_secret_access_key={p}&aws_session_token={p}#f"
            )),
            "dynamodb://r?aws_access_key_id=id&aws_secret_access_key=***&aws_session_token=***#f"
        );
        assert_eq!(
            redact_url(&format!("sf://u:{p}@acct/db?privateKey={p}&token=")),
            "sf://u:***@acct/db?privateKey=***&token="
        );
        assert!(!is_secret_key("sslkey"));
        assert!(!is_secret_key("sslmode"));
        assert!(is_secret_key("sslpassword"));
        assert!(is_secret_key("client_secret"));
        assert!(is_secret_key("sig"));
        assert!(!is_secret_key("aws_access_key_id"));
        assert!(!is_secret_key("sslkey"));
    }

    #[test]
    fn messages() {
        let p = pw();
        assert_eq!(
            redact_message(&format!(
                r#"parse "pg://u:{p}%zz@h:1/db?a=1": invalid URL escape "%zz""#
            )),
            r#"parse "pg://u:***@h:1/db?a=1": invalid URL escape "%zz""#
        );
        // An escaped quote inside the quoted URL.
        assert_eq!(
            redact_message(&format!(r#"parse "pg://u:\"{p}@h:x/d": invalid port"#)),
            r#"parse "pg://u:***@h:x/d": invalid port"#
        );
        assert_eq!(redact_message("no url here"), "no url here");
        assert_eq!(
            redact_message(r#"parse "unterminated"#),
            r#"parse "unterminated"#
        );
    }
}

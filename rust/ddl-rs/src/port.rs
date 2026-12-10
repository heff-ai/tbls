//! The Rust port of `ddl/`.
//!
//! `ParseReferencedTables` tokenizes a view's DDL the way the original's custom
//! `bufio.Scanner` split function does, including the scanner's 64 KiB token limit
//! (`bufio.MaxScanTokenSize`): a token that cannot be ended within 64 KiB of its start stops
//! the scan with `ErrTooLong`, and the tables found so far are kept.

#![forbid(unsafe_code)]

/// `bufio.MaxScanTokenSize`: the default buffer cap of a `bufio.Scanner`.
const MAX_SCAN_TOKEN_SIZE: usize = 64 * 1024;

/// Port of `ParseReferencedTables` (`ddl/ddl.go:12`).
pub fn parse_referenced_tables(src: String) -> Result<Vec<String>, String> {
    let mut tables: Vec<String> = Vec::new();
    let mut with: Vec<String> = Vec::new();
    let (mut t_from, mut t_join, mut t_with) = (false, false, false);
    for token in scan_tokens(src.as_bytes()) {
        let token = String::from_utf8_lossy(token);
        match go_to_upper(&token).as_str() {
            "FROM" => t_from = true,
            "JOIN" => t_join = true,
            "WITH" => t_with = true,
            "SELECT" => (t_from, t_join, t_with) = (false, false, false),
            _ => {
                let name = token.replace('`', "");
                if t_from {
                    tables.push(name.clone());
                }
                if t_join {
                    tables.push(name.clone());
                }
                if t_with {
                    with.push(name);
                }
                (t_from, t_join, t_with) = (false, false, false);
            }
        }
    }
    // lo.Uniq keeps the first occurrence, in order.
    let mut result: Vec<String> = Vec::new();
    for t in tables {
        if with.contains(&t) || result.contains(&t) {
            continue;
        }
        result.push(t);
    }
    Ok(result)
}

/// `strings.ToUpper`, rune by rune: a rune whose uppercase is more than one rune stays as it is
/// (Go has no multi-rune case mappings), so `ﬁ` is not `FI`.
fn go_to_upper(s: &str) -> String {
    s.chars()
        .map(|c| {
            let mut up = c.to_uppercase();
            match (up.next(), up.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect()
}

fn is_skip_symbol(b: u8) -> bool {
    matches!(
        b,
        b',' | b'+' | b'-' | b'*' | b'/' | b'%' | b'=' | b'<' | b'>' | b'(' | b')' | b'&' | b'|'
    )
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Every separator is ASCII, so scanning bytes matches the original's rune scan: a byte of a
/// multi-byte rune is never a separator or a quote.
fn is_separator(b: u8) -> bool {
    is_space(b) || is_skip_symbol(b)
}

/// The tokens the original's split function yields, in order, stopping where the scanner
/// would fail with `ErrTooLong`.
fn scan_tokens(data: &[u8]) -> Vec<&[u8]> {
    let mut tokens = Vec::new();
    let mut pos = 0;
    loop {
        // Skip leading separators.
        while pos < data.len() && is_separator(data[pos]) {
            pos += 1;
        }
        if pos >= data.len() {
            return tokens;
        }
        let start = pos;
        let (mut sq, mut dq, mut bq) = (false, false, false);
        let mut end = None;
        for (i, &b) in data.iter().enumerate().skip(start) {
            match b {
                b'\'' => sq = !sq,
                b'"' => dq = !dq,
                b'`' => bq = !bq,
                _ => {}
            }
            if is_separator(b) && !sq && !dq && !bq {
                end = Some(i);
                break;
            }
        }
        // The scanner holds at most MAX_SCAN_TOKEN_SIZE bytes from the token's start. When those
        // bytes are all read (the input reaches that far) and hold no end of the token, the
        // scanner gives up before it ever sees EOF.
        match end {
            Some(i) if i - start < MAX_SCAN_TOKEN_SIZE => {
                tokens.push(&data[start..i]);
                pos = i + 1;
            }
            Some(_) => return tokens,
            None => {
                if data.len() - start < MAX_SCAN_TOKEN_SIZE {
                    tokens.push(&data[start..]);
                }
                return tokens;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(s: &str) -> Vec<String> {
        parse_referenced_tables(s.to_string()).unwrap()
    }

    #[test]
    fn go_test_table() {
        assert_eq!(run("SELECT * FROM posts"), vec!["posts"]);
        assert_eq!(
            run(
                "CREATE VIEW k1low_posts AS (\nWITH k1low AS (SELECT * FROM users WHERE email = 'k1lowxb@gmail.com')\nSELECT * FROM posts WHERE user_id IN (SELECT id FROM k1low)\n)\n"
            ),
            vec!["users", "posts"]
        );
        assert_eq!(
            run("select 1 from `testdb`.`posts` `p` left join `testdb`.`users` `u`"),
            vec!["testdb.posts", "testdb.users"]
        );
    }

    #[test]
    fn quotes_keep_separators_inside_a_token() {
        assert_eq!(run("FROM 'a b' JOIN \"c d\""), vec!["'a b'", "\"c d\""]);
        assert_eq!(run("FROM 'unterminated tail"), vec!["'unterminated tail"]);
    }

    #[test]
    fn token_limit_matches_bufio_scanner() {
        // A token whose end the scanner cannot see within 64 KiB stops the scan.
        let long = format!("FROM {}", "x".repeat(MAX_SCAN_TOKEN_SIZE));
        assert!(run(&long).is_empty());
        // One byte shorter fits: the final token is returned at EOF.
        let fits = format!("FROM {}", "x".repeat(MAX_SCAN_TOKEN_SIZE - 1));
        assert_eq!(run(&fits).len(), 1);
        // A terminated token of the maximum length minus one is kept.
        let terminated = format!("FROM {} JOIN b", "y".repeat(MAX_SCAN_TOKEN_SIZE - 1));
        assert_eq!(run(&terminated).len(), 2);
        // A terminator just past the window is not seen.
        let past = format!("FROM {} JOIN b", "y".repeat(MAX_SCAN_TOKEN_SIZE));
        assert!(run(&past).is_empty());
    }

    #[test]
    fn upper_is_rune_by_rune() {
        assert_eq!(go_to_upper("ſelect"), "SELECT");
        assert_eq!(go_to_upper("joın"), "JOIN");
        assert_eq!(go_to_upper("ﬁ"), "ﬁ");
        assert_eq!(run("ſelect a ﬀrom b fRoM c"), vec!["c"]);
    }
}

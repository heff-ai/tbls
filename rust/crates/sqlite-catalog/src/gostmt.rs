//! A statement string run the way go-sqlite3 (`SQLiteConn.query`) runs it, for the PRAGMAs
//! the tbls driver builds with `fmt.Sprintf("PRAGMA table_xinfo(`%s`)", name)`: a name that
//! contains a backtick or a NUL changes the SQL text, and go-sqlite3 runs whatever it became.
//!
//! go-sqlite3 hands SQLite a C string (cut at the first NUL), prepares one statement at a time
//! (`sqlite3_prepare_v2`), takes the first step of each, and when the statement leaves a tail
//! (`strings.TrimSpace` of it is not empty) closes it and goes on with the tail; the rows of
//! the last statement are the answer. A statement that is empty (only spaces, comments or
//! semicolons) ends the chain with an empty answer (no columns).
//!
//! SQLite's side is ported for what such text can be: the tokenizer, the grammar of `PRAGMA`
//! (`cmd ::= PRAGMA nm dbnm [EQ|LP nmnum|minus_num RP]`) with its syntax errors
//! (`near "X": syntax error`, `incomplete input`, `unrecognized token: "X"`), unknown pragma
//! names (no-ops), schema names (`main`; `unknown database X`), and the pragmas the driver
//! sends. Any other statement is an internal error: the driver escapes the names it puts in
//! its PRAGMAs (ADR-029 point 1), so its text is always one PRAGMA.

use crate::token::{self, tk};
use crate::{Error, Result};

/// One prepared statement of the chain.
#[derive(Debug, PartialEq)]
pub enum Stmt {
    /// Only spaces, comments and semicolons (`sqlite3_prepare_v2` returns no statement).
    Empty,
    /// `PRAGMA [schema.]name [= value | (value)]` (`schema` as written, `name` and `arg`
    /// dequoted).
    Pragma {
        schema: Option<String>,
        name: String,
        arg: Option<String>,
    },
}

/// The tokens a statement (`cmd`, after `explain`) can begin with in parse.y.
const STATEMENT_START: &[u8] = &[
    tk::EXPLAIN,
    tk::BEGIN,
    tk::COMMIT,
    tk::END,
    tk::ROLLBACK,
    tk::SAVEPOINT,
    tk::RELEASE,
    tk::CREATE,
    tk::DROP,
    tk::SELECT,
    tk::VALUES,
    tk::WITH,
    tk::DELETE,
    tk::UPDATE,
    tk::REPLACE,
    tk::INSERT,
    tk::PRAGMA,
    tk::VACUUM,
    tk::REINDEX,
    tk::ANALYZE,
    tk::ALTER,
    tk::ATTACH,
    tk::DETACH,
];

/// `nm ::= ID|INDEXED|JOIN_KW|STRING` (keywords that fall back to ID included).
fn is_nm(t: u8) -> bool {
    t == tk::ID
        || t == tk::STRING
        || t == tk::INDEXED
        || t == tk::JOIN_KW
        || token::falls_back_to_id(t)
}

fn syntax_error(z: &[u8], s: usize, e: usize) -> Error {
    if s >= z.len() {
        return Error::Sqlite("incomplete input".into());
    }
    Error::Sqlite(format!(
        "near \"{}\": syntax error",
        String::from_utf8_lossy(z.get(s..e).unwrap_or_default())
    ))
}

/// Prepare the statement at the start of `z`: (statement, offset of the tail).
pub fn prepare(z: &[u8]) -> Result<(Stmt, usize)> {
    // Tokens as the parser sees them: (type, start, end); end of input is (0, len, len).
    let mut i = 0usize;
    let mut last = 0u8;
    let next = |i: &mut usize, last: &mut u8| -> Result<(u8, usize, usize)> {
        loop {
            let rest = z.get(*i..).unwrap_or_default();
            if rest.is_empty() {
                return Ok((0, z.len(), z.len()));
            }
            let (t, n) = token::next_token(rest, *last);
            let s = *i;
            *i += n.max(1);
            match t {
                tk::SPACE | tk::COMMENT => continue,
                tk::ILLEGAL => {
                    return Err(Error::Sqlite(format!(
                        "unrecognized token: \"{}\"",
                        String::from_utf8_lossy(z.get(s..s + n).unwrap_or_default())
                    )));
                }
                _ => {
                    *last = t;
                    return Ok((t, s, s + n));
                }
            }
        }
    };
    // Leading semicolons are empty statements of the same prepare (`ecmd ::= SEMI`).
    let mut tok = next(&mut i, &mut last)?;
    while tok.0 == tk::SEMI {
        tok = next(&mut i, &mut last)?;
    }
    if tok.0 == 0 {
        return Ok((Stmt::Empty, z.len()));
    }
    let text = |t: (u8, usize, usize)| {
        String::from_utf8_lossy(z.get(t.1..t.2).unwrap_or_default()).into_owned()
    };
    if tok.0 != tk::PRAGMA {
        if !STATEMENT_START.contains(&tok.0) {
            // No statement begins with this token (an identifier, a fallback keyword ...).
            return Err(syntax_error(z, tok.1, tok.2));
        }
        // Another kind of statement: only its first token is checked here (an illegal token
        // or the end of the input right after it); anything more is not ported.
        let t = next(&mut i, &mut last)?;
        let complete_alone = matches!(
            tok.0,
            tk::BEGIN
                | tk::COMMIT
                | tk::END
                | tk::ROLLBACK
                | tk::VACUUM
                | tk::REINDEX
                | tk::ANALYZE
        );
        if t.0 == 0 && !complete_alone {
            return Err(Error::Sqlite("incomplete input".into()));
        }
        // The driver escapes the names it puts in its PRAGMAs (ADR-029 point 1), so its
        // statements never turn into anything but one PRAGMA.
        return Err(Error::Internal(format!(
            "statement other than PRAGMA: {}",
            String::from_utf8_lossy(z)
        )));
    }
    // PRAGMA nm dbnm
    let t1 = next(&mut i, &mut last)?;
    if !is_nm(t1.0) {
        return Err(syntax_error(z, t1.1, t1.2));
    }
    let mut schema = None;
    let mut name = token::dequote(&text(t1));
    let mut t = next(&mut i, &mut last)?;
    if t.0 == tk::DOT {
        let t2 = next(&mut i, &mut last)?;
        if !is_nm(t2.0) {
            return Err(syntax_error(z, t2.1, t2.2));
        }
        schema = Some(text(t1));
        name = token::dequote(&text(t2));
        t = next(&mut i, &mut last)?;
    }
    let mut arg = None;
    if t.0 == tk::EQ || t.0 == tk::LP {
        let paren = t.0 == tk::LP;
        let mut v = next(&mut i, &mut last)?;
        let mut minus = false;
        if v.0 == tk::MINUS || v.0 == tk::PLUS {
            minus = v.0 == tk::MINUS;
            v = next(&mut i, &mut last)?;
            if v.0 != tk::INTEGER && v.0 != tk::FLOAT {
                return Err(syntax_error(z, v.1, v.2));
            }
        } else if !(is_nm(v.0)
            || matches!(
                v.0,
                tk::INTEGER | tk::FLOAT | tk::ON | tk::DELETE | tk::DEFAULT
            ))
        {
            return Err(syntax_error(z, v.1, v.2));
        }
        // sqlite3NameFromToken (dequoted); a minus_num is "-" followed by the token.
        arg = Some(if minus {
            format!("-{}", text(v))
        } else {
            token::dequote(&text(v))
        });
        if paren {
            let r = next(&mut i, &mut last)?;
            if r.0 != tk::RP {
                return Err(syntax_error(z, r.1, r.2));
            }
        }
        t = next(&mut i, &mut last)?;
    }
    // The statement ends at a semicolon (consumed) or at the end of the input.
    let tail = match t.0 {
        tk::SEMI => t.2,
        0 => z.len(),
        _ => return Err(syntax_error(z, t.1, t.2)),
    };
    Ok((Stmt::Pragma { schema, name, arg }, tail))
}

/// Go's `strings.TrimSpace` (Unicode white space).
pub fn go_trim_space(s: &str) -> &str {
    s.trim_matches(char::is_whitespace)
}

/// The statements go-sqlite3 runs for `sql`: each prepared statement in order; the last one's
/// rows are the answer (an `Empty` one answers no columns and no rows).
pub fn statements(sql: &str) -> Result<Vec<Stmt>> {
    // C.CString: SQLite sees the text up to the first NUL.
    let sql = sql.split('\0').next().unwrap_or_default();
    let mut out = Vec::new();
    let mut rest = sql;
    loop {
        let (stmt, tail) = prepare(rest.as_bytes())?;
        let empty = stmt == Stmt::Empty;
        out.push(stmt);
        // go-sqlite3 keeps the tail only when the byte after the statement is not the end.
        let t = go_trim_space(rest.get(tail..).unwrap_or_default());
        if empty || t.is_empty() {
            return Ok(out);
        }
        rest = t;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(sql: &str) -> String {
        match statements(sql) {
            Err(Error::Sqlite(m)) => m,
            other => format!("{other:?}"),
        }
    }

    #[test]
    fn spliced_names() {
        assert_eq!(err("PRAGMA table_xinfo(`a`b`)"), "near \"b\": syntax error");
        assert_eq!(
            err("PRAGMA table_xinfo(`a\0b`)"),
            "unrecognized token: \"`a\""
        );
        assert_eq!(err("PRAGMA table_xinfo(`a`"), "incomplete input");
        let a = Stmt::Pragma {
            schema: None,
            name: "table_xinfo".into(),
            arg: Some("a".into()),
        };
        // A comment after the statement is part of it (the tail is empty) ...
        assert_eq!(
            statements("PRAGMA table_xinfo(`a`)--`)").ok(),
            Some(vec![a])
        );
        // ... but after a semicolon it is an empty statement of its own.
        assert_eq!(
            statements("PRAGMA table_xinfo(`a`); --`)")
                .ok()
                .map(|v| v.len()),
            Some(2)
        );
        assert!(matches!(
            statements("PRAGMA table_xinfo(`x`);DROP TABLE y;--`)"),
            Err(Error::Internal(_))
        ));
    }
}

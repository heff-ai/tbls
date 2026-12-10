//! Port of goccy/go-yaml v1.19.2 `internal/errors.FormatError` and
//! `printer.PrintErrorToken` (uncolored), which build `err.Error()` for syntax errors.

use crate::token::{Arena, TokId};

/// A detached copy of a token for printing (Go `Token.Clone`, which keeps `Prev`/`Next`).
#[derive(Clone)]
struct PTk {
    origin: String,
    line: i64,
    prev: Option<TokId>,
    next: Option<Next>,
}

/// Go `Token.Next` of a printing clone: an arena token or a modified clone.
#[derive(Clone)]
enum Next {
    Arena(TokId),
    Clone(Box<PTk>),
}

fn clone_of(a: &Arena, id: TokId) -> PTk {
    let t = a.get(id);
    PTk {
        origin: t.origin.clone(),
        line: t.pos.line,
        prev: t.prev,
        next: t.next.map(Next::Arena),
    }
}

fn next_clone(a: &Arena, n: &Option<Next>) -> Option<PTk> {
    match n {
        None => None,
        Some(Next::Arena(id)) => Some(clone_of(a, *id)),
        Some(Next::Clone(c)) => Some((**c).clone()),
    }
}

fn new_line_count(s: &str) -> i64 {
    let src: Vec<char> = s.chars().collect();
    let mut cnt = 0;
    let mut i = 0;
    while i < src.len() {
        match src[i] {
            '\r' => {
                if i + 1 < src.len() && src[i + 1] == '\n' {
                    i += 1;
                }
                cnt += 1;
            }
            '\n' => cnt += 1,
            _ => {}
        }
        i += 1;
    }
    cnt
}

fn remove_left_side_new_line_char(s: &str) -> &str {
    s.trim_start_matches(['\r', '\n'])
}

fn remove_right_side_new_line_char(s: &str) -> &str {
    s.trim_end_matches(['\r', '\n'])
}

fn remove_right_side_white_space_char(s: &str) -> &str {
    remove_right_side_new_line_char(s.trim_end_matches(' '))
}

fn is_new_line_last_char(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = b.len() as i64 - 1;
    while i > 0 {
        match b[i as usize] {
            b' ' => {
                i -= 1;
                continue;
            }
            b'\n' | b'\r' => return true,
            _ => {}
        }
        break;
    }
    false
}

fn print_before_tokens(a: &Arena, tk: TokId, min_line: i64, ext_line: i64) -> Vec<PTk> {
    let mut cur = tk;
    while let Some(p) = a.get(cur).prev {
        if a.get(p).pos.line < min_line {
            break;
        }
        cur = p;
    }
    let mut min_tk = clone_of(a, cur);
    if let Some(prev) = min_tk.prev {
        let po = &a.get(prev).origin;
        let ws = po.len() - po.trim_end_matches(' ').len();
        min_tk.origin = format!("{}{}", " ".repeat(ws), min_tk.origin);
    }
    min_tk.origin = remove_left_side_new_line_char(&min_tk.origin).to_string();
    let mut tokens = vec![min_tk];
    let mut next = tokens[0].next.clone();
    while let Some(n) = next_clone(a, &next) {
        if n.line > ext_line {
            break;
        }
        next = n.next.clone();
        tokens.push(n);
    }
    if let Some(last) = tokens.last_mut() {
        let trimmed = remove_right_side_white_space_char(&last.origin).to_string();
        let suffix = last.origin[trimmed.len()..].to_string();
        last.origin = trimmed;
        if suffix.len() > 1
            && let Some(mut n) = next_clone(a, &last.next)
        {
            let mut suf = suffix.as_str();
            if suf.starts_with('\n') || suf.starts_with('\r') {
                suf = &suf[1..];
            }
            n.origin = format!("{suf}{}", n.origin);
            last.next = Some(Next::Clone(Box::new(n)));
        }
    }
    tokens
}

fn print_after_tokens(a: &Arena, tk: &Option<Next>, max_line: i64) -> Vec<PTk> {
    let mut tokens = Vec::new();
    let Some(mut min_tk) = next_clone(a, tk) else {
        return tokens;
    };
    if min_tk.line > max_line {
        return tokens;
    }
    min_tk.origin = remove_left_side_new_line_char(&min_tk.origin).to_string();
    let mut next = min_tk.next.clone();
    tokens.push(min_tk);
    while let Some(n) = next_clone(a, &next) {
        if n.line > max_line {
            break;
        }
        next = n.next.clone();
        tokens.push(n);
    }
    tokens
}

fn line_header(annotate: i64, num: i64) -> String {
    if annotate == num {
        format!("> {num:2} | ")
    } else {
        format!("  {num:2} | ")
    }
}

fn print_tokens(tokens: &[PTk], annotate: i64) -> String {
    if tokens.is_empty() {
        return String::new();
    }
    let mut texts: Vec<String> = Vec::new();
    let mut line_number = tokens[0].line;
    for t in tokens {
        let lines: Vec<&str> = t.origin.split('\n').collect();
        if lines.len() == 1 {
            let header = line_header(annotate, line_number);
            if texts.is_empty() {
                texts.push(format!("{header}{}", lines[0]));
                line_number += 1;
            } else if let Some(l) = texts.last_mut() {
                l.push_str(lines[0]);
            }
        } else {
            for (idx, src) in lines.iter().enumerate() {
                let header = line_header(annotate, line_number);
                if idx == 0 {
                    if texts.is_empty() {
                        texts.push(format!("{header}{src}"));
                        line_number += 1;
                    } else if let Some(l) = texts.last_mut() {
                        l.push_str(src);
                    }
                } else {
                    texts.push(format!("{header}{src}"));
                    line_number += 1;
                }
            }
        }
    }
    texts.join("\n")
}

/// Go `printer.PrintErrorToken(tk, false)`.
pub fn print_error_token(a: &Arena, tk: TokId) -> String {
    let t = a.get(tk);
    let cur_line = t.pos.line;
    let mut cur_ext_line = cur_line + new_line_count(remove_left_side_new_line_char(&t.origin));
    if is_new_line_last_char(&t.origin) {
        cur_ext_line -= 1;
    }
    let min_line = (cur_line - 3).max(1);
    let max_line = cur_ext_line + 3;
    let before = print_before_tokens(a, tk, min_line, cur_ext_line);
    let last_next = before.last().and_then(|l| l.next.clone());
    let after = print_after_tokens(a, &last_next, max_line);
    let before_source = print_tokens(&before, cur_line);
    let prefix_space_num = format!("  {cur_line:2} | ").len() as i64;
    let n = prefix_space_num + t.pos.column - 1;
    let annotate_line = format!("{}^", " ".repeat(n.max(0) as usize));
    let after_source = print_tokens(&after, cur_line);
    format!("{before_source}\n{annotate_line}\n{after_source}")
}

/// Go `errors.FormatError(msg, tk, false, true)`.
pub fn format_error(a: &Arena, msg: &str, tk: Option<TokId>) -> String {
    let Some(tk) = tk else {
        return msg.to_string();
    };
    let p = a.get(tk).pos;
    format!(
        "[{}:{}] {msg}\n{}",
        p.line,
        p.column,
        print_error_token(a, tk)
    )
}

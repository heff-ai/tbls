//! Validation of Go RE2 (`regexp.Compile`) syntax with Go's exact error
//! messages, and translation of the accepted subset to the Rust `regex`
//! crate with Go's ASCII-only `\d \w \s \b` semantics.

use regex::Regex;
use std::fmt::Write;

pub enum Checked {
    Ok,
    Err(String),
    Unsupported(String),
}

const MAX_LEN: usize = 400;
const MAX_DEPTH: usize = 64;

#[derive(Clone)]
enum RNode {
    Leaf,
    /// `{min,max}` repetition (max -1 = unbounded)
    Repeat(i64, i64, Box<RNode>),
    Group(Vec<RNode>),
}

fn repeat_is_valid(re: &RNode, mut n: i64) -> bool {
    match re {
        RNode::Leaf => true,
        RNode::Repeat(min, max, sub) => {
            let mut m = *max;
            if m == 0 {
                return true;
            }
            if m < 0 {
                m = *min;
            }
            if m > n {
                return false;
            }
            if m > 0 {
                n /= m;
            }
            repeat_is_valid(sub, n)
        }
        RNode::Group(subs) => subs.iter().all(|s| repeat_is_valid(s, n)),
    }
}

struct Piece {
    text: String,
    node: RNode,
    /// Flag directive like `(?i)`: not a repetition target.
    is_flag: bool,
}

struct Frame {
    /// Rust text that opens this group.
    open: String,
    alts: Vec<Vec<Piece>>,
    items: Vec<Piece>,
    saved_ci: bool,
}

enum E {
    Go(String),
    Unsup(String),
}

fn go_err(code: &str, expr: &str) -> E {
    E::Go(format!("error parsing regexp: {code}: `{expr}`"))
}

fn esc(c: char) -> String {
    format!("\\x{{{:X}}}", c as u32)
}

fn perl_class(c: char) -> Option<(&'static str, bool)> {
    match c {
        'd' => Some(("0-9", false)),
        'D' => Some(("0-9", true)),
        's' => Some(("\\t\\n\\x0C\\r ", false)),
        'S' => Some(("\\t\\n\\x0C\\r ", true)),
        'w' => Some(("0-9A-Za-z_", false)),
        'W' => Some(("0-9A-Za-z_", true)),
        _ => None,
    }
}

/// POSIX classes (`[:alpha:]` ...), ASCII only as in Go.
fn posix_class(name: &str) -> Option<&'static str> {
    Some(match name {
        "alnum" => "0-9A-Za-z",
        "alpha" => "A-Za-z",
        "ascii" => "\\x00-\\x7F",
        "blank" => "\\t ",
        "cntrl" => "\\x00-\\x1F\\x7F",
        "digit" => "0-9",
        "graph" => "!-~",
        "lower" => "a-z",
        "print" => " -~",
        "punct" => "!-/:-@\\[-`\\{-~",
        "space" => "\\t\\n\\x0B\\x0C\\r ",
        "upper" => "A-Z",
        "word" => "0-9A-Za-z_",
        "xdigit" => "0-9A-Fa-f",
        _ => return None,
    })
}

/// parseEscape for a single-character escape; `s` starts at the backslash.
/// Returns (rune, bytes consumed).
fn parse_escape(s: &str) -> Result<(char, usize), E> {
    let mut t = &s[1..];
    let Some(c) = t.chars().next() else {
        return Err(go_err("trailing backslash at end of expression", ""));
    };
    t = &t[c.len_utf8()..];
    let consumed = |t: &str| &s[..s.len() - t.len()];
    match c {
        '1'..='7' if !t.starts_with(|d: char| ('0'..='7').contains(&d)) => {}
        '0'..='7' => {
            let mut r = c as u32 - '0' as u32;
            for _ in 1..3 {
                match t.as_bytes().first() {
                    Some(&d) if (b'0'..=b'7').contains(&d) => {
                        r = r * 8 + u32::from(d - b'0');
                        t = &t[1..];
                    }
                    _ => break,
                }
            }
            let ch = char::from_u32(r).ok_or_else(|| E::Unsup("octal".into()))?;
            return Ok((ch, s.len() - t.len()));
        }
        'x' => {
            let Some(c) = t.chars().next() else {
                return Err(go_err("invalid escape sequence", consumed(t)));
            };
            t = &t[c.len_utf8()..];
            if c == '{' {
                let mut nhex = 0;
                let mut r: u32 = 0;
                loop {
                    let Some(c) = t.chars().next() else {
                        return Err(go_err("invalid escape sequence", consumed(t)));
                    };
                    t = &t[c.len_utf8()..];
                    if c == '}' {
                        break;
                    }
                    let Some(v) = c.to_digit(16) else {
                        return Err(go_err("invalid escape sequence", consumed(t)));
                    };
                    r = r * 16 + v;
                    if r > 0x10FFFF {
                        return Err(go_err("invalid escape sequence", consumed(t)));
                    }
                    nhex += 1;
                }
                if nhex == 0 {
                    return Err(go_err("invalid escape sequence", consumed(t)));
                }
                // Surrogates are valid runes for the Go parser.
                let ch = char::from_u32(r).ok_or_else(|| E::Unsup("surrogate escape".into()))?;
                return Ok((ch, s.len() - t.len()));
            }
            let x = c.to_digit(16);
            let y = match t.chars().next() {
                Some(c2) => {
                    t = &t[c2.len_utf8()..];
                    c2.to_digit(16)
                }
                None => None,
            };
            if let (Some(x), Some(y)) = (x, y) {
                let ch = char::from_u32(x * 16 + y).ok_or_else(|| E::Unsup("hex".into()))?;
                return Ok((ch, s.len() - t.len()));
            }
        }
        'a' => return Ok(('\u{7}', s.len() - t.len())),
        'f' => return Ok(('\u{c}', s.len() - t.len())),
        'n' => return Ok(('\n', s.len() - t.len())),
        'r' => return Ok(('\r', s.len() - t.len())),
        't' => return Ok(('\t', s.len() - t.len())),
        'v' => return Ok(('\u{b}', s.len() - t.len())),
        c if c.is_ascii() && !c.is_ascii_alphanumeric() => return Ok((c, s.len() - t.len())),
        _ => {}
    }
    Err(go_err("invalid escape sequence", consumed(t)))
}

fn parse_repeat_spec(s: &str) -> Option<(i64, i64, usize)> {
    // s starts with '{'
    let b = s.as_bytes();
    let mut i = 1;
    let parse_int = |i: &mut usize| -> Option<i64> {
        let st = *i;
        if st >= b.len() || !b[st].is_ascii_digit() {
            return None;
        }
        if b.len() >= st + 2 && b[st] == b'0' && b[st + 1].is_ascii_digit() {
            return None;
        }
        while *i < b.len() && b[*i].is_ascii_digit() {
            *i += 1;
        }
        let mut n: i64 = 0;
        for &d in &b[st..*i] {
            if n >= 100_000_000 {
                n = -1;
                break;
            }
            n = n * 10 + i64::from(d - b'0');
        }
        Some(n)
    };
    let mut min = parse_int(&mut i)?;
    let max;
    if i >= b.len() {
        return None;
    }
    if b[i] != b',' {
        max = min;
    } else {
        i += 1;
        if i >= b.len() {
            return None;
        }
        if b[i] == b'}' {
            max = -1;
        } else {
            let m = parse_int(&mut i)?;
            if m < 0 {
                min = -1;
            }
            max = m;
        }
    }
    if i >= b.len() || b[i] != b'}' {
        return None;
    }
    Some((min, max, i + 1))
}

fn translate(pat: &str) -> Result<String, E> {
    if pat.len() > MAX_LEN {
        return Err(E::Unsup("regexp too long".into()));
    }
    let mut frames: Vec<Frame> = vec![Frame {
        open: String::new(),
        alts: Vec::new(),
        items: Vec::new(),
        saved_ci: false,
    }];
    let mut ci = false;
    let mut t = pat;
    let mut last_repeat: Option<&str> = None;
    while let Some(c0) = t.chars().next() {
        let mut repeat: Option<&str> = None;
        let Some(frame) = frames.last_mut() else {
            return Err(E::Unsup("internal".into()));
        };
        match c0 {
            '(' => {
                if t.len() >= 2 && t.as_bytes()[1] == b'?' {
                    let starts_p = t.len() > 4 && &t.as_bytes()[2..4] == b"P<";
                    let starts_name = t.len() > 3 && t.as_bytes()[2] == b'<';
                    if starts_p || starts_name {
                        let start = if starts_p { 4 } else { 3 };
                        let Some(end) = t.find('>') else {
                            return Err(go_err("invalid named capture", t));
                        };
                        let name = &t[start..end];
                        let valid = !name.is_empty()
                            && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric());
                        if !valid {
                            return Err(go_err("invalid named capture", &t[..=end]));
                        }
                        frames.push(Frame {
                            // Names do not affect matching (and Go allows duplicates).
                            open: "(".to_string(),
                            alts: Vec::new(),
                            items: Vec::new(),
                            saved_ci: ci,
                        });
                        t = &t[end + 1..];
                    } else {
                        // flags
                        let mut rest = &t[2..];
                        let mut sign = 1;
                        let mut saw = false;
                        let mut on: Vec<char> = Vec::new();
                        let mut off: Vec<char> = Vec::new();
                        let mut done: Option<char> = None;
                        while let Some(c) = rest.chars().next() {
                            rest = &rest[c.len_utf8()..];
                            match c {
                                'i' | 'm' | 's' | 'U' => {
                                    saw = true;
                                    if sign > 0 {
                                        if !on.contains(&c) {
                                            on.push(c);
                                        }
                                    } else if !off.contains(&c) {
                                        off.push(c);
                                    }
                                }
                                '-' => {
                                    if sign < 0 {
                                        break;
                                    }
                                    sign = -1;
                                    saw = false;
                                }
                                ':' | ')' => {
                                    if sign < 0 && !saw {
                                        break;
                                    }
                                    done = Some(c);
                                    break;
                                }
                                _ => break,
                            }
                        }
                        let Some(endc) = done else {
                            let used = t.len() - rest.len();
                            return Err(go_err("invalid or unsupported Perl syntax", &t[..used]));
                        };
                        on.retain(|c| !off.contains(c));
                        let mut fl = String::new();
                        for c in &on {
                            fl.push(*c);
                        }
                        if !off.is_empty() {
                            fl.push('-');
                            for c in &off {
                                fl.push(*c);
                            }
                        }
                        let new_ci = (ci || on.contains(&'i')) && !off.contains(&'i');
                        if endc == ':' {
                            let open = if fl.is_empty() {
                                "(?:".to_string()
                            } else {
                                format!("(?{fl}:")
                            };
                            frames.push(Frame {
                                open,
                                alts: Vec::new(),
                                items: Vec::new(),
                                saved_ci: ci,
                            });
                        } else if !fl.is_empty() {
                            frame.items.push(Piece {
                                text: format!("(?{fl})"),
                                node: RNode::Leaf,
                                is_flag: true,
                            });
                        }
                        ci = new_ci;
                        t = rest;
                    }
                } else {
                    frames.push(Frame {
                        open: "(".into(),
                        alts: Vec::new(),
                        items: Vec::new(),
                        saved_ci: ci,
                    });
                    t = &t[1..];
                }
                if frames.len() > MAX_DEPTH {
                    return Err(E::Unsup("regexp nesting".into()));
                }
            }
            '|' => {
                let items = std::mem::take(&mut frame.items);
                frame.alts.push(items);
                t = &t[1..];
            }
            ')' => {
                if frames.len() < 2 {
                    return Err(go_err("unexpected )", pat));
                }
                let Some(mut f) = frames.pop() else {
                    return Err(E::Unsup("internal".into()));
                };
                let items = std::mem::take(&mut f.items);
                f.alts.push(items);
                let mut text = f.open.clone();
                let mut nodes = Vec::new();
                for (i, alt) in f.alts.into_iter().enumerate() {
                    if i > 0 {
                        text.push('|');
                    }
                    for p in alt {
                        text.push_str(&p.text);
                        nodes.push(p.node);
                    }
                }
                text.push(')');
                ci = f.saved_ci;
                let Some(parent) = frames.last_mut() else {
                    return Err(E::Unsup("internal".into()));
                };
                parent.items.push(Piece {
                    text,
                    node: RNode::Group(nodes),
                    is_flag: false,
                });
                t = &t[1..];
            }
            '^' | '$' | '.' => {
                frame.items.push(Piece {
                    text: c0.to_string(),
                    node: RNode::Leaf,
                    is_flag: false,
                });
                t = &t[1..];
            }
            '[' => {
                let (text, used) = parse_class(t)?;
                frame.items.push(Piece {
                    text,
                    node: RNode::Leaf,
                    is_flag: false,
                });
                t = &t[used..];
            }
            '*' | '+' | '?' | '{' => {
                let before = t;
                let (min, max, mut after, op_text) = if c0 == '{' {
                    match parse_repeat_spec(t) {
                        None => {
                            frame.items.push(Piece {
                                text: esc('{'),
                                node: RNode::Leaf,
                                is_flag: false,
                            });
                            t = &t[1..];
                            last_repeat = None;
                            continue;
                        }
                        Some((min, max, used)) => {
                            if !(0..=1000).contains(&min) || max > 1000 || (max >= 0 && min > max) {
                                return Err(go_err("invalid repeat count", &t[..used]));
                            }
                            (min, max, &t[used..], &t[..used])
                        }
                    }
                } else {
                    (0, 0, &t[1..], &t[..1])
                };
                let mut lazy = "";
                if after.starts_with('?') {
                    after = &after[1..];
                    lazy = "?";
                }
                if let Some(lr) = last_repeat {
                    return Err(go_err(
                        "invalid nested repetition operator",
                        &lr[..lr.len() - after.len()],
                    ));
                }
                let used = before.len() - after.len();
                if frame.items.iter().all(|p| p.is_flag) {
                    return Err(go_err(
                        "missing argument to repetition operator",
                        &before[..used],
                    ));
                }
                // Flag groups such as `(?i)` push nothing in Go, so the
                // operator applies to the last real operand before them.
                let Some(idx) = frame.items.iter().rposition(|p| !p.is_flag) else {
                    return Err(E::Unsup("internal".into()));
                };
                let sub = frame.items.remove(idx);
                let node = if c0 == '{' {
                    RNode::Repeat(min, max, Box::new(sub.node))
                } else {
                    RNode::Group(vec![sub.node])
                };
                if c0 == '{' && (min >= 2 || max >= 2) && !repeat_is_valid(&node, 1000) {
                    return Err(go_err("invalid repeat count", &before[..used]));
                }
                frame.items.insert(
                    idx,
                    Piece {
                        text: format!("(?:{}){}{}", sub.text, op_text, lazy),
                        node,
                        is_flag: false,
                    },
                );
                repeat = Some(before);
                t = after;
            }
            '\\' => {
                let b = t.as_bytes();
                if b.len() >= 2 {
                    let special = match b[1] {
                        b'A' => Some("\\A"),
                        b'z' => Some("\\z"),
                        b'b' => Some("(?-u:\\b)"),
                        b'B' => Some("(?-u:\\B)"),
                        _ => None,
                    };
                    if let Some(sp) = special {
                        frame.items.push(Piece {
                            text: sp.into(),
                            node: RNode::Leaf,
                            is_flag: false,
                        });
                        t = &t[2..];
                        last_repeat = None;
                        continue;
                    }
                    match b[1] {
                        b'C' => return Err(go_err("invalid escape sequence", &t[..2])),
                        b'Q' => {
                            // \Q...\E: everything up to \E is literal.
                            let rest = &t[2..];
                            let (lit, after) = match rest.find("\\E") {
                                Some(i) => (&rest[..i], &rest[i + 2..]),
                                None => (rest, ""),
                            };
                            for c in lit.chars() {
                                frame.items.push(Piece {
                                    text: esc(c),
                                    node: RNode::Leaf,
                                    is_flag: false,
                                });
                            }
                            t = after;
                            last_repeat = None;
                            continue;
                        }
                        b'p' | b'P' => return Err(E::Unsup("unicode class".into())),
                        _ => {}
                    }
                    if let Some((set, neg)) = perl_class(b[1] as char) {
                        frame.items.push(Piece {
                            text: format!("[{}{set}]", if neg { "^" } else { "" }),
                            node: RNode::Leaf,
                            is_flag: false,
                        });
                        t = &t[2..];
                        last_repeat = None;
                        continue;
                    }
                }
                let (c, used) = parse_escape(t)?;
                frame.items.push(Piece {
                    text: esc(c),
                    node: RNode::Leaf,
                    is_flag: false,
                });
                t = &t[used..];
            }
            c => {
                frame.items.push(Piece {
                    text: esc(c),
                    node: RNode::Leaf,
                    is_flag: false,
                });
                t = &t[c.len_utf8()..];
            }
        }
        last_repeat = repeat;
    }
    if frames.len() != 1 {
        return Err(go_err("missing closing )", pat));
    }
    let Some(mut f) = frames.pop() else {
        return Err(E::Unsup("internal".into()));
    };
    let items = std::mem::take(&mut f.items);
    f.alts.push(items);
    let mut text = String::new();
    for (i, alt) in f.alts.into_iter().enumerate() {
        if i > 0 {
            text.push('|');
        }
        for p in alt {
            text.push_str(&p.text);
        }
    }
    let _ = ci;
    Ok(text)
}

/// parseClass; `s` starts at `[`. Returns (rust text, bytes consumed).
fn parse_class(s: &str) -> Result<(String, usize), E> {
    let mut t = &s[1..];
    let mut out = String::from("[");
    if t.starts_with('^') {
        out.push('^');
        t = &t[1..];
    }
    let mut first = true;
    loop {
        if !first && t.starts_with(']') {
            break;
        }
        first = false;
        if t.len() > 2
            && t.starts_with("[:")
            && let Some(i) = t[2..].find(":]")
        {
            let name = &t[..i + 4];
            let (neg, base) = match name.strip_prefix("[:^") {
                Some(rest) => (true, rest),
                None => (false, &name[2..]),
            };
            let Some(set) = posix_class(base.trim_end_matches(":]")) else {
                return Err(go_err("invalid character class range", name));
            };
            if neg {
                let _ = write!(out, "[^{set}]");
            } else {
                out.push_str(set);
            }
            t = &t[name.len()..];
            continue;
        }
        if t.starts_with("\\p") || t.starts_with("\\P") {
            return Err(E::Unsup("unicode class".into()));
        }
        if t.len() >= 2
            && t.starts_with('\\')
            && let Some((set, neg)) = perl_class(t.as_bytes()[1] as char)
        {
            if neg {
                let _ = write!(out, "[^{set}]");
            } else {
                out.push_str(set);
            }
            t = &t[2..];
            continue;
        }
        let rng = t;
        let (lo, used) = class_char(t, s)?;
        t = &t[used..];
        let mut hi = lo;
        if t.len() >= 2 && t.starts_with('-') && t.as_bytes()[1] != b']' {
            t = &t[1..];
            let (h, used) = class_char(t, s)?;
            t = &t[used..];
            hi = h;
            if hi < lo {
                let n = rng.len() - t.len();
                return Err(go_err("invalid character class range", &rng[..n]));
            }
        }
        out.push_str(&esc(lo));
        if hi != lo {
            out.push('-');
            out.push_str(&esc(hi));
        }
    }
    // chop ]
    t = &t[1..];
    out.push(']');
    Ok((out, s.len() - t.len()))
}

fn class_char(t: &str, whole: &str) -> Result<(char, usize), E> {
    let Some(c) = t.chars().next() else {
        return Err(go_err("missing closing ]", whole));
    };
    if c == '\\' {
        return parse_escape(t);
    }
    Ok((c, c.len_utf8()))
}

/// Validate a pattern like `regexp.Compile` and make sure the translation
/// compiles in Rust.
pub fn check(pat: &[u8]) -> Checked {
    match compile(pat) {
        Ok(_) => Checked::Ok,
        Err(c) => c,
    }
}

pub struct Re(Regex);

impl Re {
    pub fn is_match(&self, subject: &[u8]) -> bool {
        self.0.is_match(&crate::funcs::go_runes(subject))
    }
}

pub fn compile(pat: &[u8]) -> Result<Re, Checked> {
    let Ok(pat) = std::str::from_utf8(pat) else {
        return Err(Checked::Unsupported("regexp pattern with invalid UTF-8".into()));
    };
    match translate(pat) {
        Ok(text) => Regex::new(&text)
            .map(Re)
            .map_err(|e| Checked::Unsupported(format!("rust regex rejected translation: {e}"))),
        Err(E::Go(m)) => Err(Checked::Err(m)),
        Err(E::Unsup(m)) => Err(Checked::Unsupported(m)),
    }
}

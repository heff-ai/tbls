//! A YAML reader for the subset of YAML that tbls config files use, matching what go-yaml
//! v1.19.2 produces for it. Anything outside the subset is `Unsupported` (the caller falls
//! back to the Go original), never silently read differently.
//!
//! Supported: one document (optionally starting with `---`), block mappings and block
//! sequences (including sequences at the same indentation as their parent key, and compact
//! `- key: value` items), single-line plain / single-quoted / double-quoted scalars,
//! single-line flow sequences and mappings, literal and folded block scalars without an
//! indentation indicator, and comments. Not supported: tabs, CR, BOM, anchors, aliases,
//! tags, directives, explicit keys, multi-line plain or quoted scalars, multiple documents.

use crate::error::{Result, unsupported};
use crate::yaml::scalar::is_string_token;

/// A parsed YAML node.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Node {
    /// No value at all (`key:` with nothing after it).
    Empty,
    Scalar(Scalar),
    Seq(Vec<Node>),
    Map(Vec<(Scalar, Node)>),
}

/// A scalar and whether it was plain (plain scalars are typed by go-yaml's `token.New`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Scalar {
    pub text: String,
    pub plain: bool,
}

/// Where go-yaml's lexer has a value token that `k1LoW/expand` rewrites.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Span {
    /// A single-line `StringType` / quoted value token (byte range of its text).
    Value { start: usize, end: usize },
    /// One line of block-scalar content (the whole line).
    BlockLine { start: usize, end: usize },
}

/// A parsed document: `None` for an empty one (no node at all).
pub(crate) struct Parsed {
    pub root: Option<Node>,
    pub spans: Vec<Span>,
}

struct Line<'a> {
    start: usize,
    text: &'a str,
}

struct P<'a> {
    lines: Vec<Line<'a>>,
    spans: Vec<Span>,
}

fn indent(s: &str) -> usize {
    s.bytes().take_while(|&b| b == b' ').count()
}

fn is_blank(s: &str) -> bool {
    s.bytes().all(|b| b == b' ')
}

fn is_blank_or_comment(s: &str) -> bool {
    let t = s.trim_start_matches(' ');
    t.is_empty() || t.starts_with('#')
}

/// Rest of a line after a node: only spaces, optionally followed by a comment that is
/// separated by at least one space (or nothing at all).
fn rest_is_comment(rest: &str) -> bool {
    let t = rest.trim_start_matches(' ');
    t.is_empty() || (t.starts_with('#') && t.len() < rest.len())
}

const INDICATORS: &[u8] = b"-?:,[]{}#&*!|>'\"%@`";

/// Parse a document. Errors are `Unsupported`.
pub(crate) fn parse(src: &str) -> Result<Parsed> {
    for c in src.chars() {
        if (c < ' ' && c != '\n')
            || c == '\u{7F}'
            || matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}' | '\u{FEFF}')
        {
            return Err(unsupported(format!(
                "YAML with control or special character {c:?} (tabs, CR, BOM, NEL, LS/PS)"
            )));
        }
    }
    let mut lines = Vec::new();
    let mut start = 0;
    for text in src.split('\n') {
        lines.push(Line { start, text });
        start += text.len() + 1;
    }
    let mut p = P {
        lines,
        spans: Vec::new(),
    };
    let root = p.document()?;
    Ok(Parsed {
        root,
        spans: p.spans,
    })
}

impl<'a> P<'a> {
    fn len(&self) -> usize {
        self.lines.len()
    }

    fn text(&self, li: usize) -> &'a str {
        self.lines[li].text
    }

    fn next_content(&self, mut li: usize) -> usize {
        while li < self.len() && is_blank_or_comment(self.text(li)) {
            li += 1;
        }
        li
    }

    fn next_nonblank(&self, mut li: usize) -> usize {
        while li < self.len() && is_blank(self.text(li)) {
            li += 1;
        }
        li
    }

    fn document(&mut self) -> Result<Option<Node>> {
        let mut li = self.next_content(0);
        if li == self.len() {
            return Ok(None);
        }
        let t = self.text(li);
        if t.starts_with('%') {
            return Err(unsupported("YAML directive"));
        }
        if t == "---" || t.starts_with("--- ") {
            if !rest_is_comment(&t[3..]) {
                return Err(unsupported("content on the '---' line"));
            }
            li = self.next_content(li + 1);
            if li == self.len() {
                return Ok(None);
            }
        }
        let t = self.text(li);
        if t.starts_with("---") || t.starts_with("...") {
            return Err(unsupported("YAML document marker"));
        }
        let ind = indent(t);
        let (node, next) = self.block_node(li, ind)?;
        let rest = self.next_content(next);
        if rest < self.len() {
            return Err(unsupported(
                "YAML content after the first node (second document or bad indentation)",
            ));
        }
        match node {
            Node::Map(_) => Ok(Some(node)),
            _ => Err(unsupported("YAML document whose root is not a mapping")),
        }
    }

    fn is_seq_item(&self, li: usize, n: usize) -> bool {
        let t = &self.text(li)[n..];
        t == "-" || t.starts_with("- ")
    }

    /// A block node whose first content line is `li`, at indentation `n`.
    fn block_node(&mut self, li: usize, n: usize) -> Result<(Node, usize)> {
        if self.is_seq_item(li, n) {
            return self.seq(li, n);
        }
        if self.key_at(li, n)?.is_some() {
            return self.map(li, n);
        }
        Err(unsupported("YAML scalar on its own line"))
    }

    /// Parse a mapping key at (li, col). Returns the key and the column after the `:`.
    fn key_at(&self, li: usize, col: usize) -> Result<Option<(Scalar, usize)>> {
        let t = self.text(li);
        let b = t.as_bytes();
        if col >= b.len() {
            return Ok(None);
        }
        let colon_ok = |i: usize| -> bool {
            i < b.len() && b[i] == b':' && (i + 1 == b.len() || b[i + 1] == b' ')
        };
        match b[col] {
            b'"' | b'\'' => {
                let (s, end) = quoted(t, col)?;
                if colon_ok(end) {
                    return Ok(Some((s, end + 1)));
                }
                let after = t[end..].trim_start_matches(' ');
                if after.starts_with(':') {
                    return Err(unsupported("space between a quoted key and ':'"));
                }
                Ok(None)
            }
            b'[' | b'{' => Ok(None),
            _ => {
                // plain: up to the first ": " / ":" EOL, stopping at a comment
                let mut i = col;
                while i < b.len() {
                    if b[i] == b'#' && i > col && b[i - 1] == b' ' {
                        return Ok(None);
                    }
                    if colon_ok(i) {
                        let key = &t[col..i];
                        if key.ends_with(' ') {
                            return Err(unsupported("space before ':' in a key"));
                        }
                        if key.is_empty() {
                            return Err(unsupported("empty key"));
                        }
                        let kb = key.as_bytes();
                        if INDICATORS.contains(&kb[0]) {
                            return Err(unsupported(format!(
                                "YAML key starting with an indicator: {key:?}"
                            )));
                        }
                        if key == "<<" {
                            return Err(unsupported("YAML merge key"));
                        }
                        return Ok(Some((
                            Scalar {
                                text: key.to_string(),
                                plain: true,
                            },
                            i + 1,
                        )));
                    }
                    i += 1;
                }
                Ok(None)
            }
        }
    }

    fn map(&mut self, mut li: usize, col: usize) -> Result<(Node, usize)> {
        let mut entries = Vec::new();
        loop {
            let (key, after) = match self.key_at(li, col)? {
                Some(k) => k,
                None => {
                    return Err(unsupported(
                        "YAML line in a mapping that is not a 'key: value' entry",
                    ));
                }
            };
            let (value, next) = self.value(li, after, col, true)?;
            entries.push((key, value));
            li = self.next_content(next);
            if li >= self.len() {
                break;
            }
            let ind = indent(self.text(li));
            if ind < col {
                break;
            }
            if ind > col {
                return Err(unsupported("YAML line indented deeper than its mapping"));
            }
            if self.is_seq_item(li, col) {
                // A sequence item at the mapping's own indentation is only valid as the
                // value of a key, which `value` consumed.
                return Err(unsupported("YAML sequence item inside a mapping"));
            }
        }
        Ok((Node::Map(entries), li))
    }

    fn seq(&mut self, mut li: usize, n: usize) -> Result<(Node, usize)> {
        let mut items = Vec::new();
        loop {
            let t = self.text(li);
            let after = n + 1;
            let c2 = after + indent(&t[after..]);
            let item;
            let next;
            if c2 >= t.len() || (t.as_bytes()[c2] == b'#' && c2 > after) {
                // "-" alone (maybe with a comment): nested block or empty
                let lj = self.next_content(li + 1);
                if lj < self.len() && indent(self.text(lj)) > n {
                    let ind = indent(self.text(lj));
                    (item, next) = self.block_node(lj, ind)?;
                } else {
                    (item, next) = (Node::Empty, li + 1);
                }
            } else if self.is_seq_item(li, c2) {
                return Err(unsupported("YAML compact nested sequence"));
            } else if self.key_at(li, c2)?.is_some() {
                (item, next) = self.map(li, c2)?;
            } else {
                (item, next) = self.value(li, after, n, false)?;
            }
            items.push(item);
            li = self.next_content(next);
            if li >= self.len() {
                break;
            }
            let ind = indent(self.text(li));
            if ind < n {
                break;
            }
            if ind > n {
                return Err(unsupported("YAML line indented deeper than its sequence"));
            }
            if !self.is_seq_item(li, n) {
                break;
            }
        }
        Ok((Node::Seq(items), li))
    }

    /// No more-indented line may follow a single-line value (multi-line scalars and stray
    /// lines are not supported).
    fn check_no_continuation(&self, li: usize, n: usize) -> Result<()> {
        let lj = self.next_nonblank(li + 1);
        if lj < self.len() && indent(self.text(lj)) > n {
            return Err(unsupported(
                "YAML multi-line scalar or line indented under a scalar",
            ));
        }
        Ok(())
    }

    /// A value starting at column `c` of line `li` (after `key:` or `- `), in a collection
    /// at indentation `n`.
    fn value(&mut self, li: usize, c: usize, n: usize, in_map: bool) -> Result<(Node, usize)> {
        let t = self.text(li);
        let b = t.as_bytes();
        let c2 = c + indent(&t[c..]);
        if c2 >= b.len() || (b[c2] == b'#' && c2 > c) {
            let lj = self.next_content(li + 1);
            if lj < self.len() {
                let ind = indent(self.text(lj));
                if ind > n {
                    return self.block_node(lj, ind);
                }
                if in_map && ind == n && self.is_seq_item(lj, n) {
                    return self.seq(lj, n);
                }
            }
            return Ok((Node::Empty, li + 1));
        }
        if c2 == c && !in_map {
            // "-x" is not an item; callers only get here after "- "
        }
        let base = self.lines[li].start;
        match b[c2] {
            b'|' | b'>' => self.block_scalar(li, c2, n),
            b'[' | b'{' => {
                let mut fp = Flow {
                    t,
                    pos: c2,
                    base,
                    spans: &mut self.spans,
                };
                let node = fp.node(true)?;
                let end = fp.pos;
                if !rest_is_comment(&t[end..]) {
                    return Err(unsupported("text after a YAML flow collection"));
                }
                self.check_no_continuation(li, n)?;
                Ok((node, li + 1))
            }
            b'"' | b'\'' => {
                let (s, end) = quoted(t, c2)?;
                if !rest_is_comment(&t[end..]) {
                    return Err(unsupported("text after a quoted YAML scalar"));
                }
                self.spans.push(Span::Value {
                    start: base + c2,
                    end: base + end,
                });
                self.check_no_continuation(li, n)?;
                Ok((Node::Scalar(s), li + 1))
            }
            b'&' | b'*' | b'!' | b'%' | b'@' | b'`' | b'?' | b':' | b',' | b']' | b'}' => Err(
                unsupported("YAML anchor, alias, tag or reserved indicator in a value"),
            ),
            b'-' if c2 + 1 == b.len() || b[c2 + 1] == b' ' => {
                Err(unsupported("YAML sequence on a key's line"))
            }
            _ => {
                // plain scalar up to a comment
                let mut end = b.len();
                let mut i = c2;
                while i < b.len() {
                    if b[i] == b'#' && b[i - 1] == b' ' {
                        end = i;
                        break;
                    }
                    i += 1;
                }
                let text = t[c2..end].trim_end_matches(' ');
                if text.contains(": ") || text.ends_with(':') {
                    return Err(unsupported("':' followed by a space inside a plain scalar"));
                }
                if is_string_token(text) {
                    self.spans.push(Span::Value {
                        start: base + c2,
                        end: base + c2 + text.len(),
                    });
                }
                self.check_no_continuation(li, n)?;
                Ok((
                    Node::Scalar(Scalar {
                        text: text.to_string(),
                        plain: true,
                    }),
                    li + 1,
                ))
            }
        }
    }

    fn block_scalar(&mut self, li: usize, c: usize, n: usize) -> Result<(Node, usize)> {
        let t = self.text(li);
        let b = t.as_bytes();
        let literal = b[c] == b'|';
        let mut i = c + 1;
        let mut chomp = 0i8; // -1 strip, 0 clip, 1 keep
        if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
            chomp = if b[i] == b'-' { -1 } else { 1 };
            i += 1;
        }
        if i < b.len() && b[i].is_ascii_digit() {
            return Err(unsupported("block scalar indentation indicator"));
        }
        if !rest_is_comment(&t[i..]) {
            return Err(unsupported("text after a block scalar header"));
        }
        // content indentation from the first non-blank line
        let mut j = li + 1;
        let mut max_leading_blank = 0;
        while j < self.len() && is_blank(self.text(j)) {
            max_leading_blank = max_leading_blank.max(self.text(j).len());
            j += 1;
        }
        if j >= self.len() || indent(self.text(j)) <= n {
            return Err(unsupported("empty block scalar"));
        }
        let ind = indent(self.text(j));
        if max_leading_blank > ind {
            return Err(unsupported(
                "block scalar leading blank line longer than its indentation",
            ));
        }
        let mut contents: Vec<Option<&str>> = Vec::new(); // None = empty line
        let mut k = li + 1;
        while k < self.len() {
            let lt = self.text(k);
            if is_blank(lt) {
                if lt.len() > ind {
                    return Err(unsupported("whitespace-only block scalar line"));
                }
                contents.push(None);
                k += 1;
                continue;
            }
            if indent(lt) < ind {
                break;
            }
            self.spans.push(Span::BlockLine {
                start: self.lines[k].start,
                end: self.lines[k].start + lt.len(),
            });
            contents.push(Some(&lt[ind..]));
            k += 1;
        }
        // the final "line" after a trailing '\n' at EOF is not content
        if k == self.len() && matches!(contents.last(), Some(None)) && self.text(k - 1).is_empty() {
            contents.pop();
        }
        let last = contents.iter().rposition(Option::is_some).unwrap_or(0);
        let trailing = contents.len() - last - 1;
        let body_lines = &contents[..=last];
        let mut body = String::new();
        if literal {
            for (x, l) in body_lines.iter().enumerate() {
                if x > 0 {
                    body.push('\n');
                }
                body.push_str(l.unwrap_or(""));
            }
        } else {
            let mut prev_nonempty = false;
            let mut pending_empty = 0;
            for l in body_lines {
                match l {
                    None => pending_empty += 1,
                    Some(s) => {
                        if s.starts_with(' ') {
                            return Err(unsupported("more-indented line in a folded scalar"));
                        }
                        if prev_nonempty {
                            if pending_empty == 0 {
                                body.push(' ');
                            } else {
                                for _ in 0..pending_empty {
                                    body.push('\n');
                                }
                            }
                        } else {
                            for _ in 0..pending_empty {
                                body.push('\n');
                            }
                        }
                        pending_empty = 0;
                        body.push_str(s);
                        prev_nonempty = true;
                    }
                }
            }
        }
        match chomp {
            -1 => {}
            0 => body.push('\n'),
            _ => {
                body.push('\n');
                for _ in 0..trailing {
                    body.push('\n');
                }
            }
        }
        Ok((
            Node::Scalar(Scalar {
                text: body,
                plain: false,
            }),
            k,
        ))
    }
}

/// Parse a single-line quoted scalar starting at `c`. Returns the scalar and the column
/// after the closing quote.
pub(crate) fn quoted(t: &str, c: usize) -> Result<(Scalar, usize)> {
    let b = t.as_bytes();
    let q = b[c];
    let mut out = String::new();
    let mut i = c + 1;
    if q == b'\'' {
        loop {
            let rest = &t[i..];
            let p = rest
                .find('\'')
                .ok_or_else(|| unsupported("multi-line single-quoted YAML scalar"))?;
            out.push_str(&rest[..p]);
            i += p + 1;
            if i < b.len() && b[i] == b'\'' {
                out.push('\'');
                i += 1;
                continue;
            }
            break;
        }
        return Ok((
            Scalar {
                text: out,
                plain: false,
            },
            i,
        ));
    }
    loop {
        let rest = &t[i..];
        let p = rest
            .find(['"', '\\'])
            .ok_or_else(|| unsupported("multi-line double-quoted YAML scalar"))?;
        out.push_str(&rest[..p]);
        i += p;
        if b[i] == b'"' {
            i += 1;
            break;
        }
        // escape
        let e = *b
            .get(i + 1)
            .ok_or_else(|| unsupported("double-quoted YAML scalar ending in '\\'"))?;
        i += 2;
        let simple = match e {
            b'0' => Some('\0'),
            b'a' => Some('\u{07}'),
            b'b' => Some('\u{08}'),
            b't' => Some('\t'),
            b'n' => Some('\n'),
            b'v' => Some('\u{0B}'),
            b'f' => Some('\u{0C}'),
            b'r' => Some('\r'),
            b'e' => Some('\u{1B}'),
            b'"' => Some('"'),
            b'/' => Some('/'),
            b'\\' => Some('\\'),
            b' ' => Some(' '),
            b'N' => Some('\u{85}'),
            b'_' => Some('\u{A0}'),
            b'L' => Some('\u{2028}'),
            b'P' => Some('\u{2029}'),
            _ => None,
        };
        if let Some(ch) = simple {
            out.push(ch);
            continue;
        }
        let n = match e {
            b'x' => 2,
            b'u' => 4,
            b'U' => 8,
            _ => {
                return Err(unsupported(format!(
                    "YAML double-quoted escape '\\{}'",
                    e as char
                )));
            }
        };
        let hex_at = |at: usize| -> Result<u32> {
            let h = t
                .get(at..at + n)
                .filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit()))
                .ok_or_else(|| unsupported("short or malformed YAML hex escape"))?;
            u32::from_str_radix(h, 16).map_err(|_| unsupported("bad YAML hex escape"))
        };
        let mut v = hex_at(i)?;
        if e == b'u' && (0xD800..=0xDBFF).contains(&v) {
            // go-yaml combines a UTF-16 surrogate pair `\uD83D\uDE00`.
            if t.get(i + 4..i + 6) != Some("\\u") {
                return Err(unsupported("YAML escape of a lone surrogate"));
            }
            let low = hex_at(i + 6)?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(unsupported("YAML escape of a lone surrogate"));
            }
            v = ((v - 0xD800) << 10) + (low - 0xDC00) + 0x10000;
            i += 6;
        }
        let ch = char::from_u32(v).ok_or_else(|| unsupported("YAML escape of a surrogate"))?;
        out.push(ch);
        i += n;
    }
    Ok((
        Scalar {
            text: out,
            plain: false,
        },
        i,
    ))
}

struct Flow<'t, 's> {
    t: &'t str,
    pos: usize,
    base: usize,
    spans: &'s mut Vec<Span>,
}

impl Flow<'_, '_> {
    fn peek(&self) -> Option<u8> {
        self.t.as_bytes().get(self.pos).copied()
    }
    fn skip_spaces(&mut self) {
        while self.peek() == Some(b' ') {
            self.pos += 1;
        }
    }

    fn node(&mut self, _top: bool) -> Result<Node> {
        match self.peek() {
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_spaces();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Node::Seq(items));
                }
                loop {
                    self.skip_spaces();
                    items.push(self.item(false)?);
                    self.skip_spaces();
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                            self.skip_spaces();
                            if self.peek() == Some(b']') {
                                return Err(unsupported("trailing comma in a YAML flow sequence"));
                            }
                        }
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Node::Seq(items));
                        }
                        _ => return Err(unsupported("unsupported YAML flow sequence")),
                    }
                }
            }
            Some(b'{') => {
                self.pos += 1;
                let mut entries = Vec::new();
                self.skip_spaces();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Node::Map(entries));
                }
                loop {
                    self.skip_spaces();
                    let key = match self.item(true)? {
                        Node::Scalar(s) => s,
                        _ => return Err(unsupported("YAML flow mapping key that is not a scalar")),
                    };
                    if self.peek() != Some(b':') {
                        return Err(unsupported("YAML flow mapping entry without ': '"));
                    }
                    self.pos += 1;
                    if self.peek() != Some(b' ') {
                        return Err(unsupported("YAML flow mapping ':' without a space"));
                    }
                    self.skip_spaces();
                    if matches!(self.peek(), Some(b',') | Some(b'}') | None) {
                        return Err(unsupported("empty value in a YAML flow mapping"));
                    }
                    let value = self.item(false)?;
                    entries.push((key, value));
                    self.skip_spaces();
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                            self.skip_spaces();
                            if self.peek() == Some(b'}') {
                                return Err(unsupported("trailing comma in a YAML flow mapping"));
                            }
                        }
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Node::Map(entries));
                        }
                        _ => return Err(unsupported("unsupported YAML flow mapping")),
                    }
                }
            }
            _ => Err(unsupported("YAML flow collection expected")),
        }
    }

    fn item(&mut self, is_key: bool) -> Result<Node> {
        let b = self.t.as_bytes();
        match self.peek() {
            None => Err(unsupported("multi-line YAML flow collection")),
            Some(b'[') | Some(b'{') => {
                if is_key {
                    return Err(unsupported("YAML flow collection as a key"));
                }
                self.node(false)
            }
            Some(b'"') | Some(b'\'') => {
                let start = self.pos;
                let (s, end) = quoted(self.t, self.pos)?;
                self.pos = end;
                if !is_key {
                    self.spans.push(Span::Value {
                        start: self.base + start,
                        end: self.base + end,
                    });
                }
                Ok(Node::Scalar(s))
            }
            Some(c) if INDICATORS.contains(&c) && c != b'-' => {
                Err(unsupported("YAML flow scalar starting with an indicator"))
            }
            Some(_) => {
                let start = self.pos;
                let mut i = self.pos;
                while i < b.len() && !b",[]{}:#".contains(&b[i]) {
                    i += 1;
                }
                if i >= b.len() {
                    return Err(unsupported("multi-line YAML flow collection"));
                }
                if b[i] == b'#' {
                    return Err(unsupported("'#' inside a YAML flow collection"));
                }
                if b[i] == b':' && !is_key {
                    return Err(unsupported("':' inside a YAML flow scalar"));
                }
                if b[i] == b':' && is_key && b.get(i + 1) != Some(&b' ') {
                    return Err(unsupported("':' inside a YAML flow key"));
                }
                let text = self.t[start..i].trim_end_matches(' ');
                if text.is_empty() {
                    return Err(unsupported("empty YAML flow scalar"));
                }
                if text.starts_with('-') && (text.len() == 1 || text.as_bytes()[1] == b' ') {
                    return Err(unsupported("'-' YAML flow scalar"));
                }
                if text == "<<" && is_key {
                    return Err(unsupported("YAML merge key"));
                }
                if !is_key && is_string_token(text) {
                    self.spans.push(Span::Value {
                        start: self.base + start,
                        end: self.base + start + text.len(),
                    });
                }
                self.pos = start + text.len();
                Ok(Node::Scalar(Scalar {
                    text: text.to_string(),
                    plain: true,
                }))
            }
        }
    }
}

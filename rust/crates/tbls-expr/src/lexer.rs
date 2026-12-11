//! Port of `expr/parser/lexer` (lexer.go, state.go, utils.go).

use crate::gofmt::{quote, quote_bytes, sharp_u};
use crate::unicode::{is_alphanumeric, is_space};
use std::collections::VecDeque;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Zero value of `lexer.Kind` (the parser's initial token).
    None,
    Identifier,
    Number,
    String,
    Bytes,
    Operator,
    Bracket,
    Eof,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::None => "",
            Kind::Identifier => "Identifier",
            Kind::Number => "Number",
            Kind::String => "String",
            Kind::Bytes => "Bytes",
            Kind::Operator => "Operator",
            Kind::Bracket => "Bracket",
            Kind::Eof => "EOF",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Token {
    pub from: usize,
    pub kind: Kind,
    /// Token value. For `Bytes` tokens this may not be valid UTF-8, which is
    /// why it is kept as bytes.
    pub value: Vec<u8>,
}

impl Token {
    pub fn zero() -> Token {
        Token {
            from: 0,
            kind: Kind::None,
            value: Vec::new(),
        }
    }

    pub fn is(&self, kind: Kind) -> bool {
        self.kind == kind
    }

    pub fn is_v(&self, kind: Kind, v: &str) -> bool {
        self.kind == kind && self.value == v.as_bytes()
    }

    pub fn val(&self) -> &str {
        std::str::from_utf8(&self.value).unwrap_or("")
    }

    /// `Token.String()` (invalid UTF-8 in the value is quoted as `\xNN`, as `%#v` does).
    pub fn render(&self) -> String {
        if self.value.is_empty() {
            return self.kind.name().to_string();
        }
        format!("{}({})", self.kind.name(), quote_bytes(&self.value))
    }
}

/// A lexer error (`file.Error` before binding).
#[derive(Clone, Debug)]
pub struct LexError {
    pub from: usize,
    pub message: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Root,
    Number,
    Dot,
    Identifier,
    Not,
    QuestionMark,
    Slash,
    SingleLineComment,
    MultiLineComment,
    Pointer,
}

#[derive(Clone, Copy, Default)]
struct Pos {
    byte: usize,
    rune: usize,
}

pub enum Next {
    Token(Token),
    Eof,
    Err(LexError),
}

/// Lexes the source as Go does its bytes: `src` carries invalid bytes as
/// [`crate::gobytes`] escapes, which read as `utf8.RuneError` (width 1).
pub struct Lexer<'a> {
    src: &'a str,
    /// Lengths in `src` of the runes `next` returned (for `backup`).
    widths: Vec<usize>,
    state: Option<State>,
    tokens: VecDeque<Token>,
    err: Option<LexError>,
    start: Pos,
    end: Pos,
    eof: bool,
}

const EOF: Option<char> = None;

impl<'a> Lexer<'a> {
    pub fn new(src: &'a str) -> Self {
        Lexer {
            src,
            widths: Vec::new(),
            state: Some(State::Root),
            tokens: VecDeque::new(),
            err: None,
            start: Pos::default(),
            end: Pos::default(),
            eof: false,
        }
    }

    pub fn next_token(&mut self) -> Next {
        while let Some(st) = self.state {
            if self.err.is_some() || !self.tokens.is_empty() {
                break;
            }
            self.state = self.run(st);
        }
        if let Some(e) = &self.err {
            return Next::Err(e.clone());
        }
        match self.tokens.pop_front() {
            Some(t) => Next::Token(t),
            None => Next::Eof,
        }
    }

    fn run(&mut self, st: State) -> Option<State> {
        match st {
            State::Root => self.root(),
            State::Number => self.number(),
            State::Dot => self.dot(),
            State::Identifier => self.identifier(),
            State::Not => self.not(),
            State::QuestionMark => {
                self.accept(".?");
                self.emit(Kind::Operator);
                Some(State::Root)
            }
            State::Slash => {
                if self.accept("/") {
                    return Some(State::SingleLineComment);
                }
                if self.accept("*") {
                    return Some(State::MultiLineComment);
                }
                self.emit(Kind::Operator);
                Some(State::Root)
            }
            State::SingleLineComment => {
                loop {
                    let r = self.next();
                    if r.is_none() || r == Some('\n') {
                        break;
                    }
                }
                self.skip();
                Some(State::Root)
            }
            State::MultiLineComment => {
                loop {
                    let r = self.next();
                    if r.is_none() {
                        return self.error("unclosed comment".to_string());
                    }
                    if r == Some('*') && self.accept("/") {
                        break;
                    }
                }
                self.skip();
                Some(State::Root)
            }
            State::Pointer => {
                self.accept("#");
                self.emit(Kind::Operator);
                loop {
                    match self.next() {
                        Some(r) if is_alphanumeric(r) => {}
                        _ => {
                            self.backup();
                            if !self.word().is_empty() {
                                self.emit(Kind::Identifier);
                            }
                            return Some(State::Root);
                        }
                    }
                }
            }
        }
    }

    fn commit(&mut self) {
        self.start = self.end;
    }

    fn next(&mut self) -> Option<char> {
        if self.end.byte >= self.src.len() {
            self.eof = true;
            return EOF;
        }
        let (r, n) = crate::gobytes::rune_at(self.src, self.end.byte)?;
        self.end.rune += 1;
        self.end.byte += n;
        self.widths.push(n);
        Some(r)
    }

    fn peek(&self) -> Option<char> {
        if self.end.byte < self.src.len() {
            crate::gobytes::rune_at(self.src, self.end.byte).map(|(r, _)| r)
        } else {
            EOF
        }
    }

    fn backup(&mut self) {
        if self.eof {
            self.eof = false;
        } else if self.end.rune > 0
            && let Some(n) = self.widths.pop()
        {
            self.end.byte -= n;
            self.end.rune -= 1;
        }
    }

    fn word(&self) -> &'a str {
        let src: &'a str = self.src;
        src.get(self.start.byte..self.end.byte).unwrap_or("")
    }

    fn emit(&mut self, kind: Kind) {
        let w = self.word().as_bytes().to_vec();
        self.emit_value(kind, w);
    }

    fn emit_value(&mut self, kind: Kind, value: Vec<u8>) {
        self.tokens.push_back(Token {
            from: self.start.rune,
            kind,
            value,
        });
        self.commit();
    }

    fn emit_eof(&mut self) {
        let from = self.end.rune.saturating_sub(1);
        self.tokens.push_back(Token {
            from,
            kind: Kind::Eof,
            value: Vec::new(),
        });
        self.commit();
    }

    fn skip(&mut self) {
        self.commit();
    }

    fn accept(&mut self, valid: &str) -> bool {
        match self.peek() {
            Some(c) if valid.contains(c) => {
                self.next();
                true
            }
            _ => false,
        }
    }

    fn accept_run(&mut self, valid: &str) {
        while self.accept(valid) {}
    }

    fn error(&mut self, msg: String) -> Option<State> {
        if self.err.is_none() {
            let mut end = self.end.rune;
            if self.eof {
                end += 1;
            }
            self.err = Some(LexError {
                from: end.saturating_sub(1),
                message: msg,
            });
        }
        None
    }

    fn root(&mut self) -> Option<State> {
        let r = self.next();
        let Some(r) = r else {
            self.emit_eof();
            return None;
        };
        if is_space(r) {
            self.skip();
            return Some(State::Root);
        }
        match r {
            '\'' | '"' => {
                self.scan_string(r);
                let word = crate::gobytes::go_decoded(self.word());
                match unescape(&word) {
                    Ok(s) => self.emit_value(Kind::String, s.into_bytes()),
                    Err(e) => {
                        self.error(e.to_string());
                        self.emit_value(Kind::String, Vec::new());
                    }
                }
            }
            '`' => self.scan_raw_string(r),
            'b' | 'B' if matches!(self.peek(), Some('\'') | Some('"')) => {
                let q = self.next().unwrap_or('\'');
                self.scan_string(q);
                let word = crate::gobytes::go_decoded(self.word());
                match unescape_bytes(word.get(1..).unwrap_or("")) {
                    Ok(v) => self.emit_value(Kind::Bytes, v),
                    Err(e) => {
                        self.error(e.to_string());
                        self.emit_value(Kind::Bytes, Vec::new());
                    }
                }
            }
            '0'..='9' => {
                self.backup();
                return Some(State::Number);
            }
            '?' => return Some(State::QuestionMark),
            '/' => return Some(State::Slash),
            '#' => return Some(State::Pointer),
            '|' => {
                self.accept("|");
                self.emit(Kind::Operator);
            }
            ':' => {
                self.accept(":");
                self.emit(Kind::Operator);
            }
            '(' | '[' | '{' | ')' | ']' | '}' => self.emit(Kind::Bracket),
            ',' | ';' | '%' | '+' | '-' | '^' => self.emit(Kind::Operator),
            '&' | '!' | '=' | '*' | '<' | '>' => {
                self.accept("&=*");
                self.emit(Kind::Operator);
            }
            '.' => {
                self.backup();
                return Some(State::Dot);
            }
            _ if is_alphanumeric(r) => {
                self.backup();
                return Some(State::Identifier);
            }
            _ => {
                return self.error(format!("unrecognized character: {}", sharp_u(r)));
            }
        }
        Some(State::Root)
    }

    fn number(&mut self) -> Option<State> {
        if !self.scan_number() {
            let w = self.word().to_string();
            return self.error(format!("bad number syntax: {}", quote(&w)));
        }
        self.emit(Kind::Number);
        Some(State::Root)
    }

    fn scan_number(&mut self) -> bool {
        let mut digits = "0123456789_";
        if self.accept("0") {
            if self.accept("xX") {
                digits = "0123456789abcdefABCDEF_";
            } else if self.accept("oO") {
                digits = "01234567_";
            } else if self.accept("bB") {
                digits = "01_";
            }
        }
        self.accept_run(digits);
        let end = self.end;
        if self.accept(".") {
            if self.peek() == Some('.') {
                self.end = end;
                return true;
            }
            self.accept_run(digits);
        }
        if self.accept("eE") {
            self.accept("+-");
            self.accept_run(digits);
        }
        if let Some(c) = self.peek()
            && is_alphanumeric(c)
        {
            self.next();
            return false;
        }
        true
    }

    fn dot(&mut self) -> Option<State> {
        self.next();
        if self.accept("0123456789") {
            self.backup();
            return Some(State::Number);
        }
        self.accept(".");
        self.emit(Kind::Operator);
        Some(State::Root)
    }

    fn identifier(&mut self) -> Option<State> {
        loop {
            match self.next() {
                Some(r) if is_alphanumeric(r) => {}
                _ => {
                    self.backup();
                    match self.word() {
                        "not" => return Some(State::Not),
                        "in" | "or" | "and" | "matches" | "contains" | "startsWith"
                        | "endsWith" | "let" | "if" | "else" => self.emit(Kind::Operator),
                        _ => self.emit(Kind::Identifier),
                    }
                    return Some(State::Root);
                }
            }
        }
    }

    fn not(&mut self) -> Option<State> {
        self.emit(Kind::Operator);
        // skipSpaces
        self.accept_run(" ");
        self.skip();
        let end = self.end;
        loop {
            match self.next() {
                Some(r) if is_alphanumeric(r) => {}
                _ => {
                    self.backup();
                    break;
                }
            }
        }
        match self.word() {
            "in" | "matches" | "contains" | "startsWith" | "endsWith" => self.emit(Kind::Operator),
            _ => self.end = end,
        }
        Some(State::Root)
    }

    fn scan_digits(&mut self, mut ch: Option<char>, base: u32, mut n: i32) -> Option<char> {
        while n > 0 && digit_val(ch) < base {
            ch = self.next();
            n -= 1;
        }
        if n > 0 {
            self.error("invalid char escape".to_string());
        }
        ch
    }

    fn scan_escape(&mut self, quote: char) -> Option<char> {
        let ch = self.next();
        match ch {
            Some(c)
                if matches!(c, 'a' | 'b' | 'f' | 'n' | 'r' | 't' | 'v' | '\\') || c == quote =>
            {
                self.next()
            }
            Some('0'..='7') => self.scan_digits(ch, 8, 3),
            Some('x') => {
                let c = self.next();
                self.scan_digits(c, 16, 2)
            }
            Some('u') => {
                if self.peek() == Some('{') {
                    self.next();
                    let mut digits = 0;
                    loop {
                        let p = self.peek();
                        if p == Some('}') {
                            break;
                        }
                        if digit_val(p) >= 16 {
                            self.error("invalid char escape".to_string());
                            return EOF;
                        }
                        if digits >= 6 {
                            self.error("invalid char escape".to_string());
                            return EOF;
                        }
                        self.next();
                        digits += 1;
                    }
                    if self.peek() != Some('}') || digits == 0 {
                        self.error("invalid char escape".to_string());
                        return EOF;
                    }
                    self.next();
                    return self.next();
                }
                let c = self.next();
                self.scan_digits(c, 16, 4)
            }
            Some('U') => {
                let c = self.next();
                self.scan_digits(c, 16, 8)
            }
            _ => {
                self.error("invalid char escape".to_string());
                ch
            }
        }
    }

    fn scan_string(&mut self, quote: char) {
        let mut ch = self.next();
        while ch != Some(quote) {
            if ch == Some('\n') || ch.is_none() {
                self.error("literal not terminated".to_string());
                return;
            }
            if ch == Some('\\') {
                ch = self.scan_escape(quote);
            } else {
                ch = self.next();
            }
        }
    }

    fn scan_raw_string(&mut self, quote: char) {
        let mut escaped = 0;
        loop {
            let mut ch = self.next();
            while ch == Some(quote) && self.peek() == Some(quote) {
                self.next();
                ch = self.next();
                escaped += 1;
            }
            if ch == Some(quote) {
                break;
            }
            if ch.is_none() {
                self.error("literal not terminated".to_string());
                return;
            }
        }
        let raw = self
            .src
            .get(self.start.byte + 1..self.end.byte - 1)
            .unwrap_or("");
        // Without doubled quotes the value is the source's bytes (invalid UTF-8 included);
        // with them Go rebuilds it rune by rune (`WriteRune`: an invalid byte becomes
        // U+FFFD).
        if escaped == 0 {
            self.emit_value(Kind::String, crate::gobytes::unesc(raw));
            return;
        }
        let s = crate::gobytes::go_decoded(raw);
        let mut out = String::with_capacity(s.len());
        let mut skipped = false;
        for r in s.chars() {
            if r == quote {
                if !skipped {
                    skipped = true;
                    continue;
                }
                skipped = false;
            }
            out.push(r);
        }
        self.emit_value(Kind::String, out.into_bytes());
    }
}

fn digit_val(ch: Option<char>) -> u32 {
    match ch {
        Some(c @ '0'..='9') => c as u32 - '0' as u32,
        Some(c) => {
            let l = (c as u32) | 0x20;
            if ('a' as u32..='f' as u32).contains(&l) {
                l - 'a' as u32 + 10
            } else {
                16
            }
        }
        None => 16,
    }
}

#[derive(Debug)]
pub enum UnescapeError {
    Generic,
    Octal,
    TrailingBackslash,
}

impl std::fmt::Display for UnescapeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UnescapeError::Generic => write!(f, "unable to unescape string"),
            UnescapeError::Octal => write!(f, "unable to unescape octal sequence in string"),
            UnescapeError::TrailingBackslash => {
                write!(f, "unable to unescape string, found '\\' as last character")
            }
        }
    }
}

fn unhex(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a') + 10),
        b'A'..=b'F' => Some(u32::from(b - b'A') + 10),
        _ => None,
    }
}

fn push_rune(out: &mut Vec<u8>, v: u32) {
    // utf8.EncodeRune: surrogates and out-of-range become U+FFFD.
    let c = char::from_u32(v).unwrap_or('\u{FFFD}');
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

/// Port of lexer `unescape`.
pub fn unescape(value: &str) -> Result<String, UnescapeError> {
    let value = value.replace("\r\n", "\n").replace('\r', "\n");
    let b = value.as_bytes();
    let n = b.len();
    if n < 2 {
        return Err(UnescapeError::Generic);
    }
    if b[0] != b[n - 1] || (b[0] != b'"' && b[0] != b'\'') {
        return Err(UnescapeError::Generic);
    }
    let mut s = &b[1..n - 1];
    let mut out: Vec<u8> = Vec::with_capacity(n);
    while let Some(&c) = s.first() {
        if c >= 0x80 {
            // multi-byte UTF-8 sequence, copy as is
            let w = utf8_len(c);
            let w = w.min(s.len());
            out.extend_from_slice(&s[..w]);
            s = &s[w..];
            continue;
        }
        if c != b'\\' {
            out.push(c);
            s = &s[1..];
            continue;
        }
        if s.len() <= 1 {
            return Err(UnescapeError::TrailingBackslash);
        }
        let c = s[1];
        s = &s[2..];
        let simple = match c {
            b'a' => Some(7u8),
            b'b' => Some(8),
            b'f' => Some(12),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            b'v' => Some(11),
            b'\\' => Some(b'\\'),
            b'\'' => Some(b'\''),
            b'"' => Some(b'"'),
            b'`' => Some(b'`'),
            b'?' => Some(b'?'),
            _ => None,
        };
        if let Some(v) = simple {
            out.push(v);
            continue;
        }
        match c {
            b'x' | b'X' | b'u' | b'U' => {
                if c == b'u' && s.first() == Some(&b'{') {
                    s = &s[1..];
                    let mut v: u32 = 0;
                    let mut digits = 0;
                    while let Some(&d) = s.first() {
                        if d == b'}' {
                            break;
                        }
                        let x = unhex(d).ok_or(UnescapeError::Generic)?;
                        if digits >= 6 {
                            return Err(UnescapeError::Generic);
                        }
                        v = (v << 4) | x;
                        s = &s[1..];
                        digits += 1;
                    }
                    if s.first() != Some(&b'}') || digits == 0 {
                        return Err(UnescapeError::Generic);
                    }
                    s = &s[1..];
                    if v > 0x10FFFF {
                        return Err(UnescapeError::Generic);
                    }
                    push_rune(&mut out, v);
                    continue;
                }
                let k = match c {
                    b'x' | b'X' => 2,
                    b'u' => 4,
                    _ => 8,
                };
                if s.len() < k {
                    return Err(UnescapeError::Generic);
                }
                let mut v: u32 = 0;
                for &d in &s[..k] {
                    let x = unhex(d).ok_or(UnescapeError::Generic)?;
                    v = (v << 4) | x;
                }
                s = &s[k..];
                if v > 0x10FFFF {
                    return Err(UnescapeError::Generic);
                }
                push_rune(&mut out, v);
            }
            b'0'..=b'3' => {
                if s.len() < 2 {
                    return Err(UnescapeError::Octal);
                }
                let mut v = u32::from(c - b'0');
                for &x in &s[..2] {
                    if !(b'0'..=b'7').contains(&x) {
                        return Err(UnescapeError::Octal);
                    }
                    v = v * 8 + u32::from(x - b'0');
                }
                s = &s[2..];
                push_rune(&mut out, v);
            }
            _ => return Err(UnescapeError::Generic),
        }
    }
    String::from_utf8(out).map_err(|_| UnescapeError::Generic)
}

fn utf8_len(b: u8) -> usize {
    if b >= 0xF0 {
        4
    } else if b >= 0xE0 {
        3
    } else {
        2
    }
}

/// Port of lexer `unescapeBytes` (input includes the quotes).
pub fn unescape_bytes(value: &str) -> Result<Vec<u8>, UnescapeError> {
    let value = value.replace("\r\n", "\n").replace('\r', "\n");
    let b = value.as_bytes();
    let n = b.len();
    if n < 2 {
        return Err(UnescapeError::Generic);
    }
    if b[0] != b[n - 1] || (b[0] != b'"' && b[0] != b'\'') {
        return Err(UnescapeError::Generic);
    }
    let mut s = &b[1..n - 1];
    let mut out: Vec<u8> = Vec::with_capacity(n);
    while let Some(&c) = s.first() {
        if c != b'\\' {
            out.push(c);
            s = &s[1..];
            continue;
        }
        if s.len() <= 1 {
            return Err(UnescapeError::TrailingBackslash);
        }
        let c = s[1];
        s = &s[2..];
        let v = match c {
            b'a' => 7u8,
            b'b' => 8,
            b'f' => 12,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 11,
            b'\\' => b'\\',
            b'\'' => b'\'',
            b'"' => b'"',
            b'`' => b'`',
            b'?' => b'?',
            b'x' | b'X' => {
                if s.len() < 2 {
                    return Err(UnescapeError::Generic);
                }
                let (Some(hi), Some(lo)) = (unhex(s[0]), unhex(s[1])) else {
                    return Err(UnescapeError::Generic);
                };
                s = &s[2..];
                (hi * 16 + lo) as u8
            }
            b'0'..=b'3' => {
                if s.len() < 2 {
                    return Err(UnescapeError::Octal);
                }
                if !(b'0'..=b'7').contains(&s[0]) || !(b'0'..=b'7').contains(&s[1]) {
                    return Err(UnescapeError::Octal);
                }
                let v =
                    u32::from(c - b'0') * 64 + u32::from(s[0] - b'0') * 8 + u32::from(s[1] - b'0');
                if v > 255 {
                    return Err(UnescapeError::Generic);
                }
                s = &s[2..];
                v as u8
            }
            _ => return Err(UnescapeError::Generic),
        };
        out.push(v);
    }
    Ok(out)
}

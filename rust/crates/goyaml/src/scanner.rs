//! Port of goccy/go-yaml v1.19.2 `scanner` (scanner.go, context.go) and `lexer.Tokenize`.
//!
//! The port is line-for-line: the same state machine, the same quirks (positions computed
//! from byte offsets in multi-line scalars, scanning resumed after an invalid token, ...),
//! because the re-parse of `MarshalYAML` output feeds token positions and origins into
//! the printed YAML and into error messages.

use crate::token::{self as tk, Arena, Position, TT, TokId, Token};
use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndentState {
    Equal,
    Up,
    Down,
    Keep,
}

#[derive(Debug, Clone, Default)]
struct MultiLineState {
    opt: String,
    first_line_indent_column: i64,
    prev_line_indent_column: i64,
    line_indent_column: i64,
    last_not_space_only_line_indent_column: i64,
    space_only_indent_column: i64,
    folded_new_line: bool,
    is_raw_folded: bool,
    is_literal: bool,
}

fn first_line_indent_column_by_opt(opt: &str) -> i64 {
    let o = opt.strip_prefix('-').unwrap_or(opt);
    let o = o.strip_prefix('+').unwrap_or(o);
    let o = o.strip_suffix('-').unwrap_or(o);
    let o = o.strip_suffix('+').unwrap_or(o);
    // strconv.ParseInt(opt, 10, 64) with the error ignored (0 on error).
    crate::gostr::parse_int(o, 10).unwrap_or(0)
}

impl MultiLineState {
    fn last_delim_column(&self) -> i64 {
        if self.first_line_indent_column == 0 {
            return 0;
        }
        self.first_line_indent_column - 1
    }
    fn update_indent_column(&mut self, column: i64) {
        if self.first_line_indent_column == 0 {
            self.first_line_indent_column = column;
        }
        if self.line_indent_column == 0 {
            self.line_indent_column = column;
        }
    }
    fn update_space_only_indent_column(&mut self, column: i64) {
        if self.first_line_indent_column != 0 {
            return;
        }
        self.space_only_indent_column = column;
    }
    fn validate_indent_after_space_only(
        &self,
        column: i64,
    ) -> std::result::Result<(), &'static str> {
        if self.first_line_indent_column != 0 {
            return Ok(());
        }
        if self.space_only_indent_column > column {
            return Err("invalid number of indent is specified after space only");
        }
        Ok(())
    }
    fn validate_indent_column(&self) -> std::result::Result<(), &'static str> {
        if first_line_indent_column_by_opt(&self.opt) == 0 {
            return Ok(());
        }
        if self.first_line_indent_column > self.line_indent_column {
            return Err("invalid number of indent is specified in the multi-line header");
        }
        Ok(())
    }
    fn update_new_line_state(&mut self) {
        self.prev_line_indent_column = self.line_indent_column;
        if self.line_indent_column != 0 {
            self.last_not_space_only_line_indent_column = self.line_indent_column;
        }
        self.folded_new_line = true;
        self.line_indent_column = 0;
    }
    fn is_indent_column(&self, column: i64) -> bool {
        if self.first_line_indent_column == 0 {
            return column == 1;
        }
        self.first_line_indent_column > column
    }
    fn has_trim_all_end_newline_opt(&self) -> bool {
        self.opt.starts_with('-') || self.opt.ends_with('-') || self.is_raw_folded
    }
    fn has_keep_all_end_newline_opt(&self) -> bool {
        self.opt.starts_with('+') || self.opt.ends_with('+')
    }
}

/// A Go `[]rune` used as a buffer: truncating keeps the backing array, and Go code
/// reslices it beyond its length (`c.buf[:c.notSpaceCharPos]` after `c.buf = c.buf[:0]`),
/// reading the runes still stored there.
#[derive(Default)]
struct GoBuf {
    data: Vec<char>,
    len: usize,
}

impl GoBuf {
    fn push(&mut self, r: char) {
        if self.len < self.data.len() {
            self.data[self.len] = r;
        } else {
            self.data.push(r);
        }
        self.len += 1;
    }
    fn clear(&mut self) {
        self.len = 0;
    }
    fn pop(&mut self) {
        self.len = self.len.saturating_sub(1);
    }
    fn prefix(&self, n: usize) -> Result<&[char]> {
        self.data
            .get(..n)
            .ok_or_else(|| bad("buffer resliced beyond what was ever written (Go's capacity)"))
    }
    fn reslice(&mut self, n: usize) -> Result<()> {
        if n > self.data.len() {
            return Err(bad(
                "buffer resliced beyond what was ever written (Go's capacity)",
            ));
        }
        self.len = n;
        Ok(())
    }
}

impl std::ops::Deref for GoBuf {
    type Target = [char];
    fn deref(&self) -> &[char] {
        &self.data[..self.len]
    }
}

impl std::ops::DerefMut for GoBuf {
    fn deref_mut(&mut self) -> &mut [char] {
        &mut self.data[..self.len]
    }
}

struct Context {
    idx: usize,
    size: usize,
    not_space_char_pos: usize,
    not_space_org_char_pos: usize,
    src: std::rc::Rc<[char]>,
    buf: GoBuf,
    obuf: Vec<char>,
    tokens: Vec<TokId>,
    mstate: Option<MultiLineState>,
}

/// Scanner error: Go's `InvalidTokenError` (scanning goes on) or a port limit.
enum ScanErr {
    Invalid(Box<Token>),
    Port(Error),
}

impl From<Error> for ScanErr {
    fn from(e: Error) -> Self {
        ScanErr::Port(e)
    }
}

type SResult<T> = std::result::Result<T, ScanErr>;

const RESERVED_TAGS: [&str; 12] = [
    "!!int",
    "!!float",
    "!!null",
    "!!seq",
    "!!map",
    "!!str",
    "!!binary",
    "!!omap",
    "!!set",
    "!!timestamp",
    "!!bool",
    "!!merge",
];

/// A scanner invariant that goccy/go-yaml v1.19.2 keeps (proven, class X of the decline
/// inventory): an internal error (exit 1), never a fallback. The eight sites:
/// - `prefix`/`reslice` beyond what the buffer ever held: `notSpaceCharPos` is only ever set
///   to `len(c.buf)` or 0, and the buffer's array is never replaced (see the next item), so
///   `c.buf[:c.notSpaceCharPos]` stays within the runes this `GoBuf` keeps;
/// - multi-line buffer reassigned from a trimmed copy: `removeRightSpaceFromBuf` is called
///   only by `scanNewLine`, which `scan` reaches only after `isMultiLine()` was false or
///   `breakMultiLine` cleared the state, so `bufferedSrc` never trims there;
/// - origin buffer slice beyond its length: `notSpaceOrgCharPos` is set to `len(c.obuf)` or 0
///   and `c.obuf` only shrinks to it;
/// - source slice out of range: every `ctx.source(s, e)` call takes `e` from an index of the
///   loop over `ctx.src[ctx.idx:]` (or `ctx.idx` itself) and `s` from `ctx.idx` (minus the
///   `!` just consumed);
/// - index out of range in a double-quoted tab: `foundNotSpaceChar` is only set inside the
///   loop over `src[idx+1:]`, so `idx+1 < len(src)`;
/// - multi-line state missing: every reader runs inside `scanMultiLine`, called only when
///   `isMultiLine()` holds;
/// - no progress: `Scan` consumes at least one rune per call or reaches the end (Go would
///   loop forever, class G: a deterministic error here).
fn bad(msg: &str) -> Error {
    crate::token::internal(&format!("goccy/go-yaml scanner: {msg}"))
}

fn s(v: &[char]) -> String {
    v.iter().collect()
}

impl Context {
    fn new(src: std::rc::Rc<[char]>) -> Self {
        Context {
            idx: 0,
            size: src.len(),
            not_space_char_pos: 0,
            not_space_org_char_pos: 0,
            src,
            buf: GoBuf::default(),
            obuf: Vec::new(),
            tokens: Vec::new(),
            mstate: None,
        }
    }
    fn clear(&mut self) {
        self.reset_buffer();
        self.mstate = None;
    }
    fn reset_buffer(&mut self) {
        self.buf.clear();
        self.obuf.clear();
        self.not_space_char_pos = 0;
        self.not_space_org_char_pos = 0;
    }
    fn break_multi_line(&mut self) {
        self.mstate = None;
    }
    fn set_literal(&mut self, last_delim_column: i64, opt: &str) {
        let mut m = MultiLineState {
            is_literal: true,
            opt: opt.to_string(),
            ..Default::default()
        };
        let indent = first_line_indent_column_by_opt(opt);
        if indent > 0 {
            m.first_line_indent_column = last_delim_column + indent;
        }
        self.mstate = Some(m);
    }
    fn set_folded(&mut self, last_delim_column: i64, opt: &str) {
        let mut m = MultiLineState {
            opt: opt.to_string(),
            ..Default::default()
        };
        let indent = first_line_indent_column_by_opt(opt);
        if indent > 0 {
            m.first_line_indent_column = last_delim_column + indent;
        }
        self.mstate = Some(m);
    }
    fn set_raw_folded(&mut self, column: i64) {
        let mut m = MultiLineState {
            is_raw_folded: true,
            ..Default::default()
        };
        m.update_indent_column(column);
        self.mstate = Some(m);
    }
    fn add_token(&mut self, arena: &mut Arena, t: Option<Token>) {
        if let Some(t) = t {
            let id = arena.alloc(t);
            self.tokens.push(id);
        }
    }
    fn add_buf(&mut self, r: char) {
        if self.buf.is_empty() && (r == ' ' || r == '\t') {
            return;
        }
        self.buf.push(r);
        if r != ' ' && r != '\t' {
            self.not_space_char_pos = self.buf.len();
        }
    }
    fn add_buf_with_tab(&mut self, r: char) {
        if self.buf.is_empty() && r == ' ' {
            return;
        }
        self.buf.push(r);
        if r != ' ' {
            self.not_space_char_pos = self.buf.len();
        }
    }
    fn add_origin_buf(&mut self, r: char) {
        self.obuf.push(r);
        if r != ' ' && r != '\t' {
            self.not_space_org_char_pos = self.obuf.len();
        }
    }
    fn remove_right_space_from_buf(&mut self) -> Result<()> {
        let buflen = self.not_space_org_char_pos.min(self.obuf.len());
        if self.not_space_org_char_pos > self.obuf.len() {
            return Err(bad("origin buffer slice beyond its length"));
        }
        let diff = self.obuf.len() - buflen;
        if diff > 0 {
            self.obuf.truncate(buflen);
            if self.is_multi_line() {
                return Err(bad("multi-line buffer reassigned from a trimmed copy"));
            }
            // `c.buf = c.bufferedSrc()`: the same backing array, resliced.
            self.buf.reslice(self.not_space_char_pos)?;
        }
        Ok(())
    }
    fn is_eos(&self) -> bool {
        self.src.len() as i64 - 1 <= self.idx as i64
    }
    fn is_next_eos(&self) -> bool {
        self.src.len() <= self.idx + 1
    }
    fn next(&self) -> bool {
        self.idx < self.size
    }
    fn source(&self, s0: usize, e: usize) -> Result<String> {
        if s0 > e || e > self.src.len() {
            return Err(bad("source slice out of range"));
        }
        Ok(s(&self.src[s0..e]))
    }
    fn previous_char(&self) -> char {
        if self.idx > 0 {
            return self.src[self.idx - 1];
        }
        '\0'
    }
    fn current_char(&self) -> char {
        if self.size > self.idx {
            return self.src[self.idx];
        }
        '\0'
    }
    fn next_char(&self) -> char {
        if self.size > self.idx + 1 {
            return self.src[self.idx + 1];
        }
        '\0'
    }
    fn repeat_num(&self, r: char) -> usize {
        let mut cnt = 0;
        for i in self.idx..self.size {
            if self.src[i] == r {
                cnt += 1;
            } else {
                break;
            }
        }
        cnt
    }
    fn progress(&mut self, num: usize) {
        self.idx += num;
    }
    fn exists_buffer(&self) -> Result<bool> {
        if self.mstate.is_none() {
            // `len(c.buf[:c.notSpaceCharPos]) != 0` without copying the runes.
            self.buf.prefix(self.not_space_char_pos)?;
            return Ok(self.not_space_char_pos != 0);
        }
        Ok(!self.buffered_src()?.is_empty())
    }
    fn is_multi_line(&self) -> bool {
        self.mstate.is_some()
    }
    fn buffered_src(&self) -> Result<Vec<char>> {
        // `c.buf[:c.notSpaceCharPos]` may read past `len` into the backing array.
        let mut src: Vec<char> = self.buf.prefix(self.not_space_char_pos)?.to_vec();
        if let Some(m) = &self.mstate {
            if m.has_trim_all_end_newline_opt() {
                while src.last() == Some(&'\n') {
                    src.pop();
                }
            } else if !m.has_keep_all_end_newline_opt() {
                let mut n = 0;
                for c in src.iter().rev() {
                    if *c == '\n' {
                        n += 1;
                        continue;
                    }
                    break;
                }
                let mut removed: i64 = n - 1;
                while removed > 0 {
                    if src.last() == Some(&'\n') {
                        src.pop();
                    }
                    removed -= 1;
                }
            }
            if m.has_trim_all_end_newline_opt() {
                while src.last() == Some(&' ') {
                    src.pop();
                }
            }
            if src.len() == 1 && src[0] == '\n' {
                src.clear();
            }
            if m.has_keep_all_end_newline_opt() && src.is_empty() {
                src = vec!['\n'];
            }
        }
        Ok(src)
    }
    fn buffered_token(&mut self, arena: &Arena, pos: Position) -> Result<Option<Token>> {
        if self.idx == 0 {
            return Ok(None);
        }
        let source = self.buffered_src()?;
        if source.is_empty() {
            self.buf.clear();
            return Ok(None);
        }
        let mut t = if self.is_multi_line() {
            tk::string(&s(&source), &s(&self.obuf), pos)
        } else {
            tk::new_token(&s(&source), &s(&self.obuf), pos)?
        };
        // setTokenTypeByPrevTag: a scalar after a non-reserved tag is a string.
        if let Some(last) = self.last_token() {
            let lt = arena.get(last);
            if lt.typ == TT::Tag && !RESERVED_TAGS.contains(&lt.value.as_str()) {
                t.typ = TT::String;
            }
        }
        self.reset_buffer();
        Ok(Some(t))
    }
    fn last_token(&self) -> Option<TokId> {
        self.tokens.last().copied()
    }
}

/// Go `scanner.Scanner`.
struct Scanner {
    source: Vec<char>,
    source_pos: usize,
    source_size: usize,
    line: i64,
    column: i64,
    offset: i64,
    last_delim_column: i64,
    indent_num: i64,
    prev_line_indent_num: i64,
    indent_level: i64,
    is_first_char_at_line: bool,
    is_anchor: bool,
    is_alias: bool,
    is_directive: bool,
    started_flow_sequence_num: i64,
    started_flow_map_num: i64,
    indent_state: IndentState,
    saved_pos: Option<Position>,
}

fn is_new_line_char(c: char) -> bool {
    c == '\n' || c == '\r'
}

fn new_line_count(src: &[char]) -> i64 {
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

fn hex_to_int(b: char) -> i64 {
    let v = b as i64;
    if ('A'..='F').contains(&b) {
        return v - 'A' as i64 + 10;
    }
    if ('a'..='f').contains(&b) {
        return v - 'a' as i64 + 10;
    }
    v - '0' as i64
}

fn hex_runes_to_int(b: &[char]) -> i64 {
    let mut sum: i64 = 0;
    for (i, c) in b.iter().enumerate() {
        let sh = ((b.len() - i - 1) * 4) as u32;
        sum = sum.wrapping_add(hex_to_int(*c).wrapping_shl(sh));
    }
    sum
}

/// Go `rune(int)` appended to a `[]rune` and later converted to a string.
fn rune_of(code: i64) -> char {
    let r = code as i32;
    if r < 0 {
        return '\u{FFFD}';
    }
    char::from_u32(r as u32).unwrap_or('\u{FFFD}')
}

fn go_quote_rune(c: char) -> String {
    crate::gostr::go_quote_rune(c)
}

impl Scanner {
    fn init(text: &str) -> Self {
        let src: Vec<char> = text.chars().collect();
        let n = src.len();
        Scanner {
            source: src,
            source_pos: 0,
            source_size: n,
            line: 1,
            column: 1,
            offset: 1,
            last_delim_column: 0,
            indent_num: 0,
            prev_line_indent_num: 0,
            indent_level: 0,
            is_first_char_at_line: true,
            is_anchor: false,
            is_alias: false,
            is_directive: false,
            started_flow_sequence_num: 0,
            started_flow_map_num: 0,
            indent_state: IndentState::Equal,
            saved_pos: None,
        }
    }

    fn clear_state(&mut self) {
        self.prev_line_indent_num = 0;
        self.last_delim_column = 0;
        self.indent_level = 0;
        self.indent_num = 0;
    }

    fn pos(&self) -> Position {
        Position {
            line: self.line,
            column: self.column,
            offset: self.offset,
            indent_num: self.indent_num,
            indent_level: self.indent_level,
        }
    }

    fn buffered_token(&mut self, ctx: &mut Context, arena: &Arena) -> Result<Option<Token>> {
        if let Some(p) = self.saved_pos.take() {
            return ctx.buffered_token(arena, p);
        }
        let mut line = self.line;
        let mut column = self.column - ctx.buf.len() as i64;
        let mut level = self.indent_level;
        if ctx.is_multi_line() {
            line -= new_line_count(&ctx.buf);
            let ob = s(&ctx.obuf);
            let b = s(&ctx.buf);
            column = match ob.find(&b) {
                Some(i) => i as i64 + 1,
                None => 0,
            };
            if let Some(last) = ctx.last_token() {
                level = arena.get(last).pos.indent_level + 1;
            }
        }
        let pos = Position {
            line,
            column,
            offset: self.offset - ctx.buf.len() as i64,
            indent_num: self.indent_num,
            indent_level: level,
        };
        ctx.buffered_token(arena, pos)
    }

    fn progress_column(&mut self, ctx: &mut Context, num: usize) {
        self.column += num as i64;
        self.offset += num as i64;
        self.progress(ctx, num);
    }

    fn progress_only(&mut self, ctx: &mut Context, num: usize) {
        self.offset += num as i64;
        self.progress(ctx, num);
    }

    fn progress_line(&mut self, ctx: &mut Context) {
        self.prev_line_indent_num = self.indent_num;
        self.column = 1;
        self.line += 1;
        self.offset += 1;
        self.indent_num = 0;
        self.is_first_char_at_line = true;
        self.is_anchor = false;
        self.is_alias = false;
        self.is_directive = false;
        self.progress(ctx, 1);
    }

    fn progress(&mut self, ctx: &mut Context, num: usize) {
        ctx.progress(num);
        self.source_pos += num;
    }

    fn update_indent_level(&mut self) {
        if self.prev_line_indent_num < self.indent_num {
            self.indent_level += 1;
        } else if self.prev_line_indent_num > self.indent_num && self.indent_level > 0 {
            self.indent_level -= 1;
        }
    }

    fn update_indent_state(&mut self) {
        if self.last_delim_column == 0 {
            return;
        }
        if self.last_delim_column < self.column {
            self.indent_state = IndentState::Up;
        } else {
            self.indent_state = IndentState::Down;
        }
    }

    fn update_indent(&mut self, c: char) {
        if self.is_first_char_at_line && is_new_line_char(c) {
            return;
        }
        if self.is_first_char_at_line && c == ' ' {
            self.indent_num += 1;
            return;
        }
        if self.is_first_char_at_line && c == '\t' {
            return;
        }
        if !self.is_first_char_at_line {
            self.indent_state = IndentState::Keep;
            return;
        }
        self.update_indent_level();
        self.update_indent_state();
        self.is_first_char_at_line = false;
    }

    fn add_buffered_token_if_exists(&mut self, ctx: &mut Context, arena: &mut Arena) -> Result<()> {
        let t = self.buffered_token(ctx, arena)?;
        ctx.add_token(arena, t);
        Ok(())
    }

    fn invalid(&self, msg: &str, org: &[char], pos: Position) -> ScanErr {
        ScanErr::Invalid(Box::new(tk::invalid(msg, &s(org), pos)))
    }

    fn validate_document_separator_marker(&self, ctx: &Context, src: &[char]) -> SResult<()> {
        if found_document_separator_marker(src) {
            return Err(self.invalid("found unexpected document separator", &ctx.obuf, self.pos()));
        }
        Ok(())
    }

    fn scan_single_quote(&mut self, ctx: &mut Context) -> SResult<Token> {
        ctx.add_origin_buf('\'');
        let srcpos = self.pos();
        let start_index = ctx.idx + 1;
        let src = ctx.src.clone();
        let size = src.len();
        let mut value: Vec<char> = Vec::new();
        let mut is_first_line_char = false;
        let mut is_new_line = false;
        let mut idx = start_index;
        while idx < size {
            if !is_new_line {
                self.progress_column(ctx, 1);
            } else {
                is_new_line = false;
            }
            let c = src[idx];
            ctx.add_origin_buf(c);
            if is_new_line_char(c) {
                trim_value_spaces(&mut value);
                value.push(if is_first_line_char { '\n' } else { ' ' });
                is_first_line_char = true;
                is_new_line = true;
                self.progress_line(ctx);
                if idx + 1 < size {
                    self.validate_document_separator_marker(ctx, &src[idx + 1..])?;
                }
                idx += 1;
                continue;
            } else if is_first_line_char && c == ' ' {
                idx += 1;
                continue;
            } else if is_first_line_char && c == '\t' {
                if self.last_delim_column >= self.column {
                    return Err(self.invalid(
                        "tab character cannot be used for indentation in single-quoted text",
                        &ctx.obuf,
                        self.pos(),
                    ));
                }
                idx += 1;
                continue;
            } else if c != '\'' {
                value.push(c);
                is_first_line_char = false;
                idx += 1;
                continue;
            } else if idx + 1 < ctx.src.len() && ctx.src[idx + 1] == '\'' {
                value.push(c);
                ctx.add_origin_buf(c);
                idx += 1;
                self.progress_column(ctx, 1);
                idx += 1;
                continue;
            }
            self.progress_column(ctx, 1);
            return Ok(tk::single_quote(&s(&value), &s(&ctx.obuf), srcpos));
        }
        self.progress_column(ctx, 1);
        Err(self.invalid(
            "could not find end character of single-quoted text",
            &ctx.obuf,
            srcpos,
        ))
    }

    fn scan_double_quote(&mut self, ctx: &mut Context) -> SResult<Token> {
        ctx.add_origin_buf('"');
        let srcpos = self.pos();
        let start_index = ctx.idx + 1;
        let src = ctx.src.clone();
        let size = src.len();
        let mut value: Vec<char> = Vec::new();
        let mut is_first_line_char = false;
        let mut is_new_line = false;
        let mut idx = start_index;
        while idx < size {
            if !is_new_line {
                self.progress_column(ctx, 1);
            } else {
                is_new_line = false;
            }
            let c = src[idx];
            ctx.add_origin_buf(c);
            if is_new_line_char(c) {
                trim_value_spaces(&mut value);
                value.push(if is_first_line_char { '\n' } else { ' ' });
                is_first_line_char = true;
                is_new_line = true;
                self.progress_line(ctx);
                if idx + 1 < size {
                    self.validate_document_separator_marker(ctx, &src[idx + 1..])?;
                }
                idx += 1;
                continue;
            } else if is_first_line_char && c == ' ' {
                idx += 1;
                continue;
            } else if is_first_line_char && c == '\t' {
                if self.last_delim_column >= self.column {
                    return Err(self.invalid(
                        "tab character cannot be used for indentation in double-quoted text",
                        &ctx.obuf,
                        self.pos(),
                    ));
                }
                idx += 1;
                continue;
            } else if c == '\\' {
                is_first_line_char = false;
                if idx + 1 >= size {
                    value.push(c);
                    idx += 1;
                    continue;
                }
                let next_char = src[idx + 1];
                let progress: usize;
                let simple = match next_char {
                    '0' => Some('\u{0}'),
                    'a' => Some('\u{7}'),
                    'b' => Some('\u{8}'),
                    't' => Some('\u{9}'),
                    'n' => Some('\u{a}'),
                    'v' => Some('\u{b}'),
                    'f' => Some('\u{c}'),
                    'r' => Some('\u{d}'),
                    'e' => Some('\u{1b}'),
                    ' ' => Some(' '),
                    '"' => Some('"'),
                    '/' => Some('/'),
                    '\\' => Some('\\'),
                    'N' => Some('\u{85}'),
                    '_' => Some('\u{a0}'),
                    'L' => Some('\u{2028}'),
                    'P' => Some('\u{2029}'),
                    '\t' => Some('\t'),
                    _ => None,
                };
                if let Some(v) = simple {
                    progress = 1;
                    ctx.add_origin_buf(next_char);
                    value.push(v);
                } else {
                    match next_char {
                        'x' => {
                            if idx + 3 >= size {
                                progress = 1;
                                ctx.add_origin_buf(next_char);
                                value.push(next_char);
                            } else {
                                progress = 3;
                                let code = hex_runes_to_int(&src[idx + 2..idx + progress + 1]);
                                value.push(rune_of(code));
                            }
                        }
                        'u' => {
                            if idx + 5 >= size {
                                return Err(self.invalid(
                                    "not enough length for escaped UTF-16 character",
                                    &ctx.obuf,
                                    self.pos(),
                                ));
                            }
                            let mut p = 5;
                            let mut code = hex_runes_to_int(&src[idx + 2..idx + 6]);
                            if (0xD800..=0xDBFF).contains(&code) {
                                let high = code;
                                if idx + 11 >= size {
                                    return Err(self.invalid(
                                        "not enough length for escaped UTF-16 surrogate pair",
                                        &ctx.obuf,
                                        self.pos(),
                                    ));
                                }
                                if src[idx + 6] != '\\' || src[idx + 7] != 'u' {
                                    return Err(self.invalid(
                                        "found unexpected character after high surrogate for UTF-16 surrogate pair",
                                        &ctx.obuf,
                                        self.pos(),
                                    ));
                                }
                                let low = hex_runes_to_int(&src[idx + 8..idx + 12]);
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.invalid(
                                        "found unexpected low surrogate after high surrogate",
                                        &ctx.obuf,
                                        self.pos(),
                                    ));
                                }
                                code = ((high - 0xD800) * 0x400) + (low - 0xDC00) + 0x10000;
                                p += 6;
                            }
                            progress = p;
                            value.push(rune_of(code));
                        }
                        'U' => {
                            if idx + 9 >= size {
                                return Err(self.invalid(
                                    "not enough length for escaped UTF-32 character",
                                    &ctx.obuf,
                                    self.pos(),
                                ));
                            }
                            progress = 9;
                            let code = hex_runes_to_int(&src[idx + 2..idx + 10]);
                            value.push(rune_of(code));
                        }
                        '\n' => {
                            is_first_line_char = true;
                            is_new_line = true;
                            ctx.add_origin_buf(next_char);
                            self.progress_column(ctx, 1);
                            self.progress_line(ctx);
                            idx += 1;
                            idx += 1;
                            continue;
                        }
                        '\r' => {
                            is_first_line_char = true;
                            is_new_line = true;
                            ctx.add_origin_buf(next_char);
                            self.progress_line(ctx);
                            let mut p = 1;
                            if idx + 2 < size && src[idx + 2] == '\n' {
                                ctx.add_origin_buf('\n');
                                p = 2;
                            }
                            progress = p;
                        }
                        _ => {
                            self.progress_column(ctx, 1);
                            return Err(self.invalid(
                                &format!(
                                    "found unknown escape character {}",
                                    go_quote_rune(next_char)
                                ),
                                &ctx.obuf,
                                self.pos(),
                            ));
                        }
                    }
                }
                idx += progress;
                self.progress_column(ctx, progress);
                idx += 1;
                continue;
            } else if c == '\t' {
                let mut found_not_space_char = false;
                let mut progress = 0usize;
                for &ch in &src[idx + 1..size] {
                    if ch == ' ' || ch == '\t' {
                        progress += 1;
                        continue;
                    }
                    if is_new_line_char(ch) {
                        break;
                    }
                    found_not_space_char = true;
                }
                if found_not_space_char {
                    value.push(c);
                    if idx + 1 >= size {
                        return Err(ScanErr::Port(bad(
                            "index out of range in double-quoted tab",
                        )));
                    }
                    if src[idx + 1] != '"' {
                        self.progress_column(ctx, 1);
                    }
                } else {
                    idx += progress;
                    self.progress_column(ctx, progress);
                }
                idx += 1;
                continue;
            } else if c != '"' {
                value.push(c);
                is_first_line_char = false;
                idx += 1;
                continue;
            }
            self.progress_column(ctx, 1);
            return Ok(tk::double_quote(&s(&value), &s(&ctx.obuf), srcpos));
        }
        self.progress_column(ctx, 1);
        Err(self.invalid(
            "could not find end character of double-quoted text",
            &ctx.obuf,
            srcpos,
        ))
    }

    fn scan_quote(&mut self, ctx: &mut Context, arena: &mut Arena, ch: char) -> SResult<bool> {
        if ctx.exists_buffer()? {
            return Ok(false);
        }
        let t = if ch == '\'' {
            self.scan_single_quote(ctx)?
        } else {
            self.scan_double_quote(ctx)?
        };
        ctx.add_token(arena, Some(t));
        ctx.clear();
        Ok(true)
    }

    fn scan_white_space(&mut self, ctx: &mut Context, arena: &mut Arena) -> Result<bool> {
        if ctx.is_multi_line() {
            return Ok(false);
        }
        if !self.is_anchor && !self.is_directive && !self.is_alias && !self.is_first_char_at_line {
            return Ok(false);
        }
        if self.is_first_char_at_line {
            self.progress_column(ctx, 1);
            ctx.add_origin_buf(' ');
            return Ok(true);
        }
        if self.is_directive {
            self.add_buffered_token_if_exists(ctx, arena)?;
            self.progress_column(ctx, 1);
            ctx.add_origin_buf(' ');
            return Ok(true);
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        self.is_anchor = false;
        self.is_alias = false;
        Ok(true)
    }

    fn is_merge_key(&self, ctx: &Context) -> bool {
        if ctx.repeat_num('<') != 2 {
            return false;
        }
        let src = &ctx.src;
        let size = src.len();
        let mut idx = ctx.idx + 2;
        while idx < size {
            let c = src[idx];
            if c == ' ' {
                idx += 1;
                continue;
            }
            if c != ':' {
                return false;
            }
            if idx + 1 < size {
                let nc = src[idx + 1];
                if nc == ' ' || is_new_line_char(nc) {
                    return true;
                }
            }
            idx += 1;
        }
        false
    }

    fn scan_tag(&mut self, ctx: &mut Context, arena: &mut Arena) -> SResult<bool> {
        if ctx.exists_buffer()? || self.is_directive {
            return Ok(false);
        }
        ctx.add_origin_buf('!');
        self.progress(ctx, 1);
        let all = ctx.src.clone();
        let rest = &all[ctx.idx..];
        let mut progress = 0usize;
        for (idx, &c) in rest.iter().enumerate() {
            progress = idx + 1;
            match c {
                ' ' => {
                    ctx.add_origin_buf(c);
                    let value = ctx.source(ctx.idx - 1, ctx.idx + idx)?;
                    let t = tk::tag(&value, &s(&ctx.obuf), self.pos());
                    ctx.add_token(arena, Some(t));
                    self.progress_column(ctx, value.chars().count());
                    ctx.clear();
                    return Ok(true);
                }
                ',' => {
                    if self.started_flow_sequence_num > 0 || self.started_flow_map_num > 0 {
                        let value = ctx.source(ctx.idx - 1, ctx.idx + idx)?;
                        let t = tk::tag(&value, &s(&ctx.obuf), self.pos());
                        ctx.add_token(arena, Some(t));
                        self.progress_column(ctx, value.chars().count().saturating_sub(1));
                        ctx.clear();
                        return Ok(true);
                    }
                    ctx.add_origin_buf(c);
                }
                '\n' | '\r' => {
                    ctx.add_origin_buf(c);
                    let value = ctx.source(ctx.idx - 1, ctx.idx + idx)?;
                    let t = tk::tag(&value, &s(&ctx.obuf), self.pos());
                    ctx.add_token(arena, Some(t));
                    self.progress_column(ctx, value.chars().count().saturating_sub(1));
                    ctx.clear();
                    return Ok(true);
                }
                '{' | '}' => {
                    ctx.add_origin_buf(c);
                    self.progress_column(ctx, progress);
                    return Err(self.invalid(
                        &format!("found invalid tag character {}", go_quote_rune(c)),
                        &ctx.obuf,
                        self.pos(),
                    ));
                }
                _ => ctx.add_origin_buf(c),
            }
        }
        self.progress_column(ctx, progress);
        ctx.clear();
        Ok(true)
    }

    fn scan_comment(&mut self, ctx: &mut Context, arena: &mut Arena) -> Result<bool> {
        if ctx.exists_buffer()? {
            let c = ctx.previous_char();
            if c != ' ' && c != '\t' && !is_new_line_char(c) {
                return Ok(false);
            }
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        ctx.add_origin_buf('#');
        self.progress(ctx, 1);
        let all = ctx.src.clone();
        let rest = &all[ctx.idx..];
        for (idx, &c) in rest.iter().enumerate() {
            ctx.add_origin_buf(c);
            if !is_new_line_char(c) {
                continue;
            }
            if ctx.previous_char() == '\\' {
                continue;
            }
            let value = ctx.source(ctx.idx, ctx.idx + idx)?;
            let progress = value.chars().count();
            let t = tk::comment(&value, &s(&ctx.obuf), self.pos());
            ctx.add_token(arena, Some(t));
            self.progress_column(ctx, progress);
            self.progress_line(ctx);
            ctx.clear();
            return Ok(true);
        }
        let value = s(&ctx.src[ctx.idx..]);
        let t = tk::comment(&value, &s(&ctx.obuf), self.pos());
        ctx.add_token(arena, Some(t));
        let progress = value.chars().count();
        self.progress_column(ctx, progress);
        self.progress_line(ctx);
        ctx.clear();
        Ok(true)
    }

    fn scan_multi_line(&mut self, ctx: &mut Context, arena: &mut Arena, c0: char) -> SResult<()> {
        let mut c = c0;
        ctx.add_origin_buf(c);
        if c == '\r' {
            if ctx.next_char() == '\n' {
                ctx.add_origin_buf('\n');
                self.progress(ctx, 1);
                self.offset += 1;
            }
            c = '\n';
        }
        let first_char_at_line = self.is_first_char_at_line;
        let column = self.column;
        if ctx.is_eos() {
            if first_char_at_line && c == ' ' {
                add_indent(ctx, column);
            } else {
                ctx.add_buf(c);
            }
            let res = {
                let m = mstate(ctx)?;
                m.update_indent_column(column);
                m.validate_indent_column()
            };
            if let Err(e) = res {
                let inv = self.invalid(e, &ctx.obuf, self.pos());
                self.progress_column(ctx, 1);
                return Err(inv);
            }
            let value = ctx.buffered_src()?;
            let t = tk::string(&s(&value), &s(&ctx.obuf), self.pos());
            ctx.add_token(arena, Some(t));
            ctx.clear();
            self.progress_column(ctx, 1);
        } else if is_new_line_char(c) {
            ctx.add_buf(c);
            {
                let m = mstate(ctx)?;
                m.update_space_only_indent_column(column - 1);
                m.update_new_line_state();
            }
            self.progress_line(ctx);
            if ctx.next() && found_document_separator_marker(&ctx.src[ctx.idx..]) {
                let value = ctx.buffered_src()?;
                let t = tk::string(&s(&value), &s(&ctx.obuf), self.pos());
                ctx.add_token(arena, Some(t));
                ctx.clear();
                ctx.break_multi_line();
            }
        } else if first_char_at_line && c == ' ' {
            add_indent(ctx, column);
            self.progress_column(ctx, 1);
        } else if first_char_at_line && c == '\t' && mstate(ctx)?.is_indent_column(column) {
            let inv = self.invalid(
                "found a tab character where an indentation space is expected",
                &ctx.obuf,
                self.pos(),
            );
            self.progress_column(ctx, 1);
            return Err(inv);
        } else if c == '\t' && !mstate(ctx)?.is_indent_column(column) {
            ctx.add_buf_with_tab(c);
            self.progress_column(ctx, 1);
        } else {
            let r = mstate(ctx)?.validate_indent_after_space_only(column);
            if let Err(e) = r {
                let inv = self.invalid(e, &ctx.obuf, self.pos());
                self.progress_column(ctx, 1);
                return Err(inv);
            }
            let r = {
                let m = mstate(ctx)?;
                m.update_indent_column(column);
                m.validate_indent_column()
            };
            if let Err(e) = r {
                let inv = self.invalid(e, &ctx.obuf, self.pos());
                self.progress_column(ctx, 1);
                return Err(inv);
            }
            let col = mstate(ctx)?.last_delim_column();
            if col > 0 {
                self.last_delim_column = col;
            }
            update_new_line_in_folded(ctx, column)?;
            ctx.add_buf_with_tab(c);
            self.progress_column(ctx, 1);
        }
        Ok(())
    }

    fn scan_new_line(&mut self, ctx: &mut Context, arena: &mut Arena, c0: char) -> Result<()> {
        let mut c = c0;
        if !ctx.buf.is_empty() && self.saved_pos.is_none() {
            let buf_len = ctx.buffered_src()?.len() as i64;
            let mut p = self.pos();
            p.column -= buf_len;
            p.offset -= buf_len;
            self.saved_pos = Some(p);
        }
        ctx.remove_right_space_from_buf()?;
        if c == '\r' && ctx.next_char() == '\n' {
            ctx.add_origin_buf('\r');
            self.progress(ctx, 1);
            self.offset += 1;
            c = '\n';
        }
        if ctx.is_eos() || self.is_anchor || self.is_alias || self.is_directive {
            self.add_buffered_token_if_exists(ctx, arena)?;
        }
        if ctx.exists_buffer()? && self.is_first_char_at_line {
            if ctx.buf.last() == Some(&' ') {
                if let Some(l) = ctx.buf.last_mut() {
                    *l = '\n';
                }
            } else {
                ctx.buf.push('\n');
            }
        } else {
            ctx.add_buf(' ');
        }
        ctx.add_origin_buf(c);
        self.progress_line(ctx);
        Ok(())
    }

    fn is_flow_mode(&self) -> bool {
        self.started_flow_sequence_num > 0 || self.started_flow_map_num > 0
    }

    fn scan_flow_map_start(&mut self, ctx: &mut Context, arena: &mut Arena) -> Result<bool> {
        if ctx.exists_buffer()? && !self.is_flow_mode() {
            return Ok(false);
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        ctx.add_origin_buf('{');
        let t = tk::mapping_start(&s(&ctx.obuf), self.pos());
        ctx.add_token(arena, Some(t));
        self.started_flow_map_num += 1;
        self.progress_column(ctx, 1);
        ctx.clear();
        Ok(true)
    }

    fn scan_flow_map_end(&mut self, ctx: &mut Context, arena: &mut Arena) -> Result<bool> {
        if self.started_flow_map_num <= 0 {
            return Ok(false);
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        ctx.add_origin_buf('}');
        let t = tk::mapping_end(&s(&ctx.obuf), self.pos());
        ctx.add_token(arena, Some(t));
        self.started_flow_map_num -= 1;
        self.progress_column(ctx, 1);
        ctx.clear();
        Ok(true)
    }

    fn scan_flow_array_start(&mut self, ctx: &mut Context, arena: &mut Arena) -> Result<bool> {
        if ctx.exists_buffer()? && !self.is_flow_mode() {
            return Ok(false);
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        ctx.add_origin_buf('[');
        let t = tk::sequence_start(&s(&ctx.obuf), self.pos());
        ctx.add_token(arena, Some(t));
        self.started_flow_sequence_num += 1;
        self.progress_column(ctx, 1);
        ctx.clear();
        Ok(true)
    }

    fn scan_flow_array_end(&mut self, ctx: &mut Context, arena: &mut Arena) -> Result<bool> {
        if ctx.exists_buffer()? && self.started_flow_sequence_num <= 0 {
            return Ok(false);
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        ctx.add_origin_buf(']');
        let t = tk::sequence_end(&s(&ctx.obuf), self.pos());
        ctx.add_token(arena, Some(t));
        self.started_flow_sequence_num -= 1;
        self.progress_column(ctx, 1);
        ctx.clear();
        Ok(true)
    }

    fn scan_flow_entry(&mut self, ctx: &mut Context, arena: &mut Arena, c: char) -> Result<bool> {
        if self.started_flow_sequence_num <= 0 && self.started_flow_map_num <= 0 {
            return Ok(false);
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        ctx.add_origin_buf(c);
        let t = tk::collect_entry(&s(&ctx.obuf), self.pos());
        ctx.add_token(arena, Some(t));
        self.progress_column(ctx, 1);
        ctx.clear();
        Ok(true)
    }

    fn scan_map_delim(&mut self, ctx: &mut Context, arena: &mut Arena) -> SResult<bool> {
        let nc = ctx.next_char();
        if self.is_directive || self.is_anchor || self.is_alias {
            return Ok(false);
        }
        if self.started_flow_map_num <= 0
            && nc != ' '
            && nc != '\t'
            && !is_new_line_char(nc)
            && !ctx.is_next_eos()
        {
            return Ok(false);
        }
        if self.started_flow_map_num > 0 && nc == '/' {
            return Ok(false);
        }
        if self.started_flow_map_num > 0
            && let Some(t) = ctx.last_token()
            && arena.get(t).typ == TT::MappingValue
        {
            return Ok(false);
        }
        let ob = s(&ctx.obuf);
        let ob_trim = ob.strip_prefix(' ').unwrap_or(&ob);
        if ob_trim.starts_with('\t') && !s(&ctx.buf).starts_with('\t') {
            let inv = self.invalid(
                "tab character cannot use as a map key directly",
                &ctx.obuf,
                self.pos(),
            );
            self.progress_column(ctx, 1);
            return Err(inv);
        }
        let t = self.buffered_token(ctx, arena)?;
        if let Some(t) = t {
            self.last_delim_column = t.pos.column;
            ctx.add_token(arena, Some(t));
        } else if let Some(last) = ctx.last_token()
            && arena.get(last).indicator == tk::Indicator::QuotedScalar
        {
            self.last_delim_column = arena.get(last).pos.column;
        }
        let t = tk::mapping_value(self.pos());
        ctx.add_token(arena, Some(t));
        self.progress_column(ctx, 1);
        ctx.clear();
        Ok(true)
    }

    fn scan_document_start(&mut self, ctx: &mut Context, arena: &mut Arena) -> Result<bool> {
        if self.indent_num != 0 || self.column != 1 || ctx.repeat_num('-') != 3 {
            return Ok(false);
        }
        if ctx.size > ctx.idx + 3 {
            let c = ctx.src[ctx.idx + 3];
            if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
                return Ok(false);
            }
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        let t = tk::document_header(&format!("{}---", s(&ctx.obuf)), self.pos());
        ctx.add_token(arena, Some(t));
        self.progress_column(ctx, 3);
        ctx.clear();
        self.clear_state();
        Ok(true)
    }

    fn scan_document_end(&mut self, ctx: &mut Context, arena: &mut Arena) -> Result<bool> {
        if self.indent_num != 0 || self.column != 1 || ctx.repeat_num('.') != 3 {
            return Ok(false);
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        let t = tk::document_end(&format!("{}...", s(&ctx.obuf)), self.pos());
        ctx.add_token(arena, Some(t));
        self.progress_column(ctx, 3);
        ctx.clear();
        Ok(true)
    }

    fn scan_merge_key(&mut self, ctx: &mut Context, arena: &mut Arena) -> bool {
        if !self.is_merge_key(ctx) {
            return false;
        }
        self.last_delim_column = self.column;
        let t = tk::merge_key(&format!("{}<<", s(&ctx.obuf)), self.pos());
        ctx.add_token(arena, Some(t));
        self.progress_column(ctx, 2);
        ctx.clear();
        true
    }

    fn scan_raw_folded_char(&mut self, ctx: &mut Context) -> Result<bool> {
        if !ctx.exists_buffer()? {
            return Ok(false);
        }
        if self.indent_state != IndentState::Up {
            return Ok(false);
        }
        ctx.set_raw_folded(self.column);
        ctx.add_buf('-');
        ctx.add_origin_buf('-');
        self.progress_column(ctx, 1);
        Ok(true)
    }

    fn scan_sequence(&mut self, ctx: &mut Context, arena: &mut Arena) -> SResult<bool> {
        if ctx.exists_buffer()? {
            return Ok(false);
        }
        let nc = ctx.next_char();
        if nc != '\0' && nc != ' ' && nc != '\t' && !is_new_line_char(nc) {
            return Ok(false);
        }
        let ob = s(&ctx.obuf);
        let ob_trim = ob.strip_prefix(' ').unwrap_or(&ob);
        if ob_trim.starts_with('\t') {
            let inv = self.invalid(
                "tab character cannot use as a sequence delimiter",
                &ctx.obuf,
                self.pos(),
            );
            self.progress_column(ctx, 1);
            return Err(inv);
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        ctx.add_origin_buf('-');
        let t = tk::sequence_entry(&s(&ctx.obuf), self.pos());
        self.last_delim_column = t.pos.column;
        ctx.add_token(arena, Some(t));
        self.progress_column(ctx, 1);
        ctx.clear();
        Ok(true)
    }

    fn scan_multi_line_header(&mut self, ctx: &mut Context, arena: &mut Arena) -> SResult<bool> {
        if ctx.exists_buffer()? {
            return Ok(false);
        }
        self.scan_multi_line_header_option(ctx, arena)?;
        self.progress_line(ctx);
        Ok(true)
    }

    fn scan_multi_line_header_option(
        &mut self,
        ctx: &mut Context,
        arena: &mut Arena,
    ) -> SResult<()> {
        let header = ctx.current_char();
        ctx.add_origin_buf(header);
        self.progress(ctx, 1);
        let all = ctx.src.clone();
        let rest = &all[ctx.idx..];
        let mut progress = 0usize;
        let mut crlf = false;
        for (idx, &c) in rest.iter().enumerate() {
            progress = idx;
            ctx.add_origin_buf(c);
            if is_new_line_char(c) {
                let next_idx = ctx.idx + idx + 1;
                if c == '\r' && next_idx < ctx.src.len() && ctx.src[next_idx] == '\n' {
                    crlf = true;
                    continue;
                }
                break;
            }
        }
        let mut end_pos = ctx.idx + progress;
        if crlf {
            end_pos -= 1;
        }
        let raw = ctx.source(ctx.idx, end_pos)?;
        let value = raw.trim_end_matches(' ').to_string();
        let comment_value_index = value.find('#');
        let mut opt = value.clone();
        if let Some(i) = comment_value_index
            && i > 0
        {
            opt = value[..i].to_string();
        }
        let opt = opt.trim_end_matches([' ', '\t']).to_string();
        if !opt.is_empty()
            && let Err(e) = validate_multi_line_header_option(&opt)
        {
            let inv = self.invalid(&e, &ctx.obuf, self.pos());
            self.progress_column(ctx, progress);
            return Err(inv);
        }
        if self.column == 1 {
            self.last_delim_column = 1;
        }
        let ob = s(&ctx.obuf);
        let comment_index = ob.find('#');
        let mut header_buf = ob.clone();
        if let Some(i) = comment_index
            && i > 0
        {
            header_buf = ob[..i].to_string();
        }
        match header {
            '|' => {
                let t = tk::literal(&format!("|{opt}"), &header_buf, self.pos());
                ctx.add_token(arena, Some(t));
                ctx.set_literal(self.last_delim_column, &opt);
            }
            _ => {
                let t = tk::folded(&format!(">{opt}"), &header_buf, self.pos());
                ctx.add_token(arena, Some(t));
                ctx.set_folded(self.last_delim_column, &opt);
            }
        }
        if let Some(i) = comment_index
            && i > 0
        {
            let cvi = comment_value_index.unwrap_or(0);
            let comment = value.get(cvi + 1..).unwrap_or("").to_string();
            self.offset += header_buf.len() as i64;
            self.column += header_buf.len() as i64;
            let org: String = ctx.obuf.iter().skip(header_buf.len()).collect();
            let t = tk::comment(&comment, &org, self.pos());
            ctx.add_token(arena, Some(t));
        }
        self.indent_state = IndentState::Keep;
        ctx.reset_buffer();
        self.progress_column(ctx, progress);
        Ok(())
    }

    fn scan_map_key(&mut self, ctx: &mut Context, arena: &mut Arena) -> Result<bool> {
        if ctx.exists_buffer()? {
            return Ok(false);
        }
        let nc = ctx.next_char();
        if nc != ' ' && nc != '\t' {
            return Ok(false);
        }
        let t = tk::mapping_key(self.pos());
        self.last_delim_column = t.pos.column;
        ctx.add_token(arena, Some(t));
        self.progress_column(ctx, 1);
        ctx.clear();
        Ok(true)
    }

    fn scan_directive(&mut self, ctx: &mut Context, arena: &mut Arena) -> Result<bool> {
        if ctx.exists_buffer()? || self.indent_num != 0 {
            return Ok(false);
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        ctx.add_origin_buf('%');
        let t = tk::directive(&s(&ctx.obuf), self.pos());
        ctx.add_token(arena, Some(t));
        self.progress_column(ctx, 1);
        ctx.clear();
        self.is_directive = true;
        Ok(true)
    }

    fn scan_anchor(&mut self, ctx: &mut Context, arena: &mut Arena) -> Result<bool> {
        if ctx.exists_buffer()? {
            return Ok(false);
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        ctx.add_origin_buf('&');
        let t = tk::anchor(&s(&ctx.obuf), self.pos());
        ctx.add_token(arena, Some(t));
        self.progress_column(ctx, 1);
        self.is_anchor = true;
        ctx.clear();
        Ok(true)
    }

    fn scan_alias(&mut self, ctx: &mut Context, arena: &mut Arena) -> Result<bool> {
        if ctx.exists_buffer()? {
            return Ok(false);
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        ctx.add_origin_buf('*');
        let t = tk::alias(&s(&ctx.obuf), self.pos());
        ctx.add_token(arena, Some(t));
        self.progress_column(ctx, 1);
        self.is_alias = true;
        ctx.clear();
        Ok(true)
    }

    fn scan_reserved_char(&mut self, ctx: &mut Context, c: char) -> SResult<()> {
        if ctx.exists_buffer()? {
            return Ok(());
        }
        ctx.add_buf(c);
        ctx.add_origin_buf(c);
        let inv = self.invalid(
            &format!("{} is a reserved character", go_quote_rune(c)),
            &ctx.obuf,
            self.pos(),
        );
        self.progress_column(ctx, 1);
        ctx.clear();
        Err(inv)
    }

    fn scan_tab(&mut self, ctx: &mut Context, c: char) -> SResult<()> {
        if self.started_flow_sequence_num > 0 || self.started_flow_map_num > 0 {
            return Ok(());
        }
        if !self.is_first_char_at_line {
            return Ok(());
        }
        ctx.add_buf(c);
        ctx.add_origin_buf(c);
        let inv = self.invalid(
            "found character '\t' that cannot start any token",
            &ctx.obuf,
            self.pos(),
        );
        self.progress_column(ctx, 1);
        ctx.clear();
        Err(inv)
    }

    fn scan(&mut self, ctx: &mut Context, arena: &mut Arena) -> SResult<()> {
        while ctx.next() {
            let c = ctx.current_char();
            self.update_indent(c);
            if self.indent_state == IndentState::Down {
                self.add_buffered_token_if_exists(ctx, arena)?;
            }
            if ctx.is_multi_line() {
                if self.indent_state == IndentState::Down {
                    if let Some(last) = ctx.last_token() {
                        let lt = arena.get(last);
                        if lt.pos.column == 1 {
                            return Err(self.invalid(
                                "could not find multi-line content",
                                &ctx.obuf,
                                self.pos(),
                            ));
                        }
                        if lt.typ != TT::String {
                            let t = tk::string("", "", self.pos());
                            ctx.add_token(arena, Some(t));
                        }
                    }
                    ctx.break_multi_line();
                } else {
                    self.scan_multi_line(ctx, arena, c)?;
                    continue;
                }
            }
            match c {
                '{' => {
                    if self.scan_flow_map_start(ctx, arena)? {
                        continue;
                    }
                }
                '}' => {
                    if self.scan_flow_map_end(ctx, arena)? {
                        continue;
                    }
                }
                '.' => {
                    if self.scan_document_end(ctx, arena)? {
                        continue;
                    }
                }
                '<' => {
                    if self.scan_merge_key(ctx, arena) {
                        continue;
                    }
                }
                '-' => {
                    if self.scan_document_start(ctx, arena)? {
                        continue;
                    }
                    if self.scan_raw_folded_char(ctx)? {
                        continue;
                    }
                    if self.scan_sequence(ctx, arena)? {
                        continue;
                    }
                }
                '[' => {
                    if self.scan_flow_array_start(ctx, arena)? {
                        continue;
                    }
                }
                ']' => {
                    if self.scan_flow_array_end(ctx, arena)? {
                        continue;
                    }
                }
                ',' => {
                    if self.scan_flow_entry(ctx, arena, c)? {
                        continue;
                    }
                }
                ':' => {
                    if self.scan_map_delim(ctx, arena)? {
                        continue;
                    }
                }
                '|' | '>' => {
                    if self.scan_multi_line_header(ctx, arena)? {
                        continue;
                    }
                }
                '!' => {
                    if self.scan_tag(ctx, arena)? {
                        continue;
                    }
                }
                '%' => {
                    if self.scan_directive(ctx, arena)? {
                        continue;
                    }
                }
                '?' => {
                    if self.scan_map_key(ctx, arena)? {
                        continue;
                    }
                }
                '&' => {
                    if self.scan_anchor(ctx, arena)? {
                        continue;
                    }
                }
                '*' => {
                    if self.scan_alias(ctx, arena)? {
                        continue;
                    }
                }
                '#' => {
                    if self.scan_comment(ctx, arena)? {
                        continue;
                    }
                }
                '\'' | '"' => {
                    if self.scan_quote(ctx, arena, c)? {
                        continue;
                    }
                }
                '\r' | '\n' => {
                    self.scan_new_line(ctx, arena, c)?;
                    continue;
                }
                ' ' => {
                    if self.scan_white_space(ctx, arena)? {
                        continue;
                    }
                }
                '@' | '`' => {
                    self.scan_reserved_char(ctx, c)?;
                }
                '\t' => {
                    if ctx.exists_buffer()? && self.last_delim_column == 0 {
                        self.indent_num += 1;
                        ctx.add_origin_buf(c);
                        self.progress_only(ctx, 1);
                        continue;
                    }
                    if self.last_delim_column < self.column {
                        self.indent_num += 1;
                        ctx.add_origin_buf(c);
                        self.progress_only(ctx, 1);
                        continue;
                    }
                    self.scan_tab(ctx, c)?;
                }
                _ => {}
            }
            ctx.add_buf(c);
            ctx.add_origin_buf(c);
            self.progress_column(ctx, 1);
        }
        self.add_buffered_token_if_exists(ctx, arena)?;
        Ok(())
    }
}

fn mstate(ctx: &mut Context) -> Result<&mut MultiLineState> {
    ctx.mstate
        .as_mut()
        .ok_or_else(|| bad("multi-line state missing"))
}

fn add_indent(ctx: &mut Context, column: i64) {
    let Some(m) = ctx.mstate.as_mut() else {
        return;
    };
    if m.first_line_indent_column == 0 {
        return;
    }
    if column < m.first_line_indent_column {
        return;
    }
    if !m.is_literal && m.folded_new_line {
        m.folded_new_line = false;
    }
    ctx.buf.push(' ');
    ctx.not_space_char_pos = ctx.buf.len();
}

fn update_new_line_in_folded(ctx: &mut Context, column: i64) -> Result<()> {
    let (is_literal, folded_new_line, line_ic, prev_ic, last_nso) = {
        let m = mstate(ctx)?;
        (
            m.is_literal,
            m.folded_new_line,
            m.line_indent_column,
            m.prev_line_indent_column,
            m.last_not_space_only_line_indent_column,
        )
    };
    if is_literal || !folded_new_line {
        return Ok(());
    }
    let last_char = ctx.buf.last().copied().unwrap_or('\0');
    let prev_last_char = if ctx.buf.len() > 1 {
        ctx.buf[ctx.buf.len() - 2]
    } else {
        '\0'
    };
    if line_ic == prev_ic {
        if last_char == '\n'
            && let Some(l) = ctx.buf.last_mut()
        {
            *l = ' ';
        }
    } else if prev_ic == 0 && last_nso == column && last_char == '\n' && prev_last_char == '\n' {
        ctx.buf.pop();
        ctx.not_space_char_pos = ctx.buf.len();
    }
    mstate(ctx)?.folded_new_line = false;
    Ok(())
}

fn trim_value_spaces(value: &mut Vec<char>) {
    let mut not_space_idx: i64 = -1;
    for i in (0..value.len()).rev() {
        if value[i] == ' ' {
            continue;
        }
        not_space_idx = i as i64;
        break;
    }
    let keep = (not_space_idx + 1) as usize;
    if value.len() > keep {
        value.truncate(keep);
    }
}

fn found_document_separator_marker(src: &[char]) -> bool {
    if src.len() < 3 {
        return false;
    }
    let marker: String = if src.len() == 3 {
        s(src)
    } else {
        s(&src[..4])
            .trim_end_matches([' ', '\t', '\n', '\r'])
            .to_string()
    };
    marker == "---" || marker == "..."
}

fn validate_multi_line_header_option(opt: &str) -> std::result::Result<(), String> {
    if opt.is_empty() {
        return Ok(());
    }
    let q = crate::gostr::go_quote(opt);
    let o = opt.strip_prefix('-').unwrap_or(opt);
    let o = o.strip_prefix('+').unwrap_or(o);
    let o = o.strip_suffix('-').unwrap_or(o);
    let o = o.strip_suffix('+').unwrap_or(o);
    if o.is_empty() {
        return Ok(());
    }
    if o == "0" {
        return Err(format!("invalid header option: {q}"));
    }
    match crate::gostr::parse_int(o, 10) {
        Ok(i) if i <= 9 => Ok(()),
        _ => Err(format!("invalid header option: {q}")),
    }
}

/// Go `lexer.Tokenize`: scan everything (resuming after invalid tokens) and link the
/// tokens. Returns the token ids in order.
pub fn tokenize(arena: &mut Arena, text: &str) -> Result<Vec<TokId>> {
    let mut sc = Scanner::init(text);
    let mut out: Vec<TokId> = Vec::new();
    loop {
        if sc.source_pos >= sc.source_size {
            break;
        }
        let before = sc.source_pos;
        let mut ctx = Context::new(sc.source[sc.source_pos..].into());
        let res = sc.scan(&mut ctx, arena);
        let mut sub = ctx.tokens.clone();
        match res {
            Ok(()) => {}
            Err(ScanErr::Invalid(t)) => {
                let id = arena.alloc(*t);
                sub.push(id);
            }
            Err(ScanErr::Port(e)) => return Err(e),
        }
        for id in sub {
            if let Some(&last) = out.last() {
                arena.link(last, id);
            }
            out.push(id);
        }
        if sc.source_pos == before {
            return Err(bad("scanner made no progress (Go loops forever)"));
        }
    }
    Ok(out)
}

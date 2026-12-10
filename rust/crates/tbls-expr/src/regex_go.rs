//! Port of Go's `regexp` (RE2) as `matches` uses it: `regexp/syntax`
//! (parser with Go's exact errors and size/height limits, simplifier,
//! compiler) and a Pike-VM matcher with Go's semantics (`\d \w \s \b`
//! are ASCII, `(?i)` folds with Go's `unicode.SimpleFold`, `\pN` and
//! `\p{Greek}` use Go's Unicode 17 tables, invalid UTF-8 decodes as
//! U+FFFD of width 1).

use crate::regex_tables::{
    CATEGORIES, CATEGORY_ALIASES, FOLD_CATEGORY, FOLD_SCRIPT, SCRIPTS, SIMPLE_FOLD,
};
use std::collections::HashMap;

pub enum Checked {
    Ok,
    Err(String),
    Unsupported(String),
}

type Rune = i32;
const MAX_RUNE: Rune = 0x10FFFF;

// Ops
const OP_NO_MATCH: u8 = 1;
const OP_EMPTY_MATCH: u8 = 2;
const OP_LITERAL: u8 = 3;
const OP_CHAR_CLASS: u8 = 4;
const OP_ANY_CHAR_NOT_NL: u8 = 5;
const OP_ANY_CHAR: u8 = 6;
const OP_BEGIN_LINE: u8 = 7;
const OP_END_LINE: u8 = 8;
const OP_BEGIN_TEXT: u8 = 9;
const OP_END_TEXT: u8 = 10;
const OP_WORD_BOUNDARY: u8 = 11;
const OP_NO_WORD_BOUNDARY: u8 = 12;
const OP_CAPTURE: u8 = 13;
const OP_STAR: u8 = 14;
const OP_PLUS: u8 = 15;
const OP_QUEST: u8 = 16;
const OP_REPEAT: u8 = 17;
const OP_CONCAT: u8 = 18;
const OP_ALTERNATE: u8 = 19;
const OP_PSEUDO: u8 = 128;
const OP_LEFT_PAREN: u8 = 128;
const OP_VERTICAL_BAR: u8 = 129;

// Flags
const FOLD_CASE: u16 = 1;
const CLASS_NL: u16 = 4;
const DOT_NL: u16 = 8;
const ONE_LINE: u16 = 16;
const NON_GREEDY: u16 = 32;
const PERL_X: u16 = 64;
const UNICODE_GROUPS: u16 = 128;
const WAS_DOLLAR: u16 = 256;
const PERL: u16 = CLASS_NL | ONE_LINE | PERL_X | UNICODE_GROUPS;

const MAX_HEIGHT: usize = 1000;
const MAX_SIZE: i64 = (128 << 20) / 40;
const MAX_RUNES: usize = (128 << 20) / 4;

const MIN_FOLD: Rune = 0x0041;
const MAX_FOLD: Rune = 0x1e943;

#[derive(Clone, Default, Debug)]
struct Re {
    op: u8,
    flags: u16,
    sub: Vec<usize>,
    rune: Vec<Rune>,
    min: i32,
    max: i32,
    cap: i32,
    name: Vec<u8>,
}

#[derive(Debug)]
enum PErr {
    /// (code, expr)
    Code(&'static str, Vec<u8>),
}

type PResult<T> = Result<T, PErr>;

fn err<T>(code: &'static str, expr: &[u8]) -> PResult<T> {
    Err(PErr::Code(code, expr.to_vec()))
}

const ERR_INVALID_CHAR_RANGE: &str = "invalid character class range";
const ERR_INVALID_ESCAPE: &str = "invalid escape sequence";
const ERR_INVALID_NAMED_CAPTURE: &str = "invalid named capture";
const ERR_INVALID_PERL_OP: &str = "invalid or unsupported Perl syntax";
const ERR_INVALID_REPEAT_OP: &str = "invalid nested repetition operator";
const ERR_INVALID_REPEAT_SIZE: &str = "invalid repeat count";
const ERR_INVALID_UTF8: &str = "invalid UTF-8";
const ERR_MISSING_BRACKET: &str = "missing closing ]";
const ERR_MISSING_PAREN: &str = "missing closing )";
const ERR_MISSING_REPEAT_ARGUMENT: &str = "missing argument to repetition operator";
const ERR_TRAILING_BACKSLASH: &str = "trailing backslash at end of expression";
const ERR_UNEXPECTED_PAREN: &str = "unexpected )";
const ERR_NESTING_DEPTH: &str = "expression nests too deeply";
const ERR_LARGE: &str = "expression too large";

/// Panics of the parser (`panic(ErrLarge)`), reported for the whole regexp.
const PANIC_LARGE: &str = "\u{0}large";
const PANIC_DEPTH: &str = "\u{0}depth";

/// `unicode.SimpleFold`
fn simple_fold(r: Rune) -> Rune {
    if !(0..=MAX_RUNE).contains(&r) {
        return r;
    }
    match SIMPLE_FOLD.binary_search_by_key(&(r as u32), |&(k, _)| k) {
        Ok(i) => SIMPLE_FOLD[i].1 as Rune,
        Err(_) => r,
    }
}

/// `utf8.DecodeRune`: (rune, size); invalid gives (0xFFFD, 1), empty (0xFFFD, 0).
fn decode(s: &[u8]) -> (Rune, usize) {
    let (r, n) = crate::gotime::decode_rune(s);
    (r as Rune, n)
}

fn next_rune(s: &[u8]) -> PResult<(Rune, &[u8])> {
    let (c, size) = decode(s);
    if c == 0xFFFD && size == 1 {
        return err(ERR_INVALID_UTF8, s);
    }
    Ok((c, &s[size..]))
}

fn check_utf8(s: &[u8]) -> PResult<()> {
    let mut t = s;
    while !t.is_empty() {
        let (c, size) = decode(t);
        if c == 0xFFFD && size == 1 {
            return err(ERR_INVALID_UTF8, t);
        }
        t = &t[size..];
    }
    Ok(())
}

fn is_alnum(c: Rune) -> bool {
    (b'0' as Rune..=b'9' as Rune).contains(&c)
        || (b'A' as Rune..=b'Z' as Rune).contains(&c)
        || (b'a' as Rune..=b'z' as Rune).contains(&c)
}

fn unhex(c: Rune) -> Rune {
    match c {
        0x30..=0x39 => c - 0x30,
        0x61..=0x66 => c - 0x61 + 10,
        0x41..=0x46 => c - 0x41 + 10,
        _ => -1,
    }
}

struct Parser<'a> {
    flags: u16,
    stack: Vec<usize>,
    arena: Vec<Re>,
    free: Vec<usize>,
    num_cap: i32,
    whole: &'a [u8],
    num_regexp: usize,
    num_runes: usize,
    repeats: i64,
    height: Option<HashMap<usize, i64>>,
    size: Option<HashMap<usize, i64>>,
}

impl Parser<'_> {
    fn new_regexp(&mut self, op: u8) -> usize {
        let i = match self.free.pop() {
            Some(i) => {
                self.arena[i] = Re::default();
                i
            }
            None => {
                self.arena.push(Re::default());
                self.num_regexp += 1;
                self.arena.len() - 1
            }
        };
        self.arena[i].op = op;
        i
    }

    fn reuse(&mut self, re: usize) {
        if let Some(h) = &mut self.height {
            h.remove(&re);
        }
        self.free.push(re);
    }

    fn check_limits(&mut self, re: usize) -> PResult<()> {
        if self.num_runes > MAX_RUNES {
            return err(PANIC_LARGE, b"");
        }
        self.check_size(re)?;
        self.check_height(re)
    }

    fn check_size(&mut self, re: usize) -> PResult<()> {
        if self.size.is_none() {
            if self.repeats == 0 {
                self.repeats = 1;
            }
            let r = &self.arena[re];
            if r.op == OP_REPEAT {
                let mut n = r.max;
                if n == -1 {
                    n = r.min;
                }
                if n <= 0 {
                    n = 1;
                }
                if i64::from(n) > MAX_SIZE / self.repeats {
                    self.repeats = MAX_SIZE;
                } else {
                    self.repeats *= i64::from(n);
                }
            }
            if (self.num_regexp as i64) < MAX_SIZE / self.repeats {
                return Ok(());
            }
            self.size = Some(HashMap::new());
            let stack = self.stack.clone();
            for s in stack {
                self.check_size(s)?;
            }
        }
        if self.calc_size(re, true) > MAX_SIZE {
            return err(PANIC_LARGE, b"");
        }
        Ok(())
    }

    fn calc_size(&mut self, re: usize, force: bool) -> i64 {
        if !force
            && let Some(m) = &self.size
            && let Some(s) = m.get(&re)
        {
            return *s;
        }
        let r = self.arena[re].clone();
        let mut size: i64 = 0;
        match r.op {
            OP_LITERAL => size = r.rune.len() as i64,
            OP_CAPTURE | OP_STAR => size = 2 + self.calc_size(r.sub[0], false),
            OP_PLUS | OP_QUEST => size = 1 + self.calc_size(r.sub[0], false),
            OP_CONCAT => {
                for s in &r.sub {
                    size += self.calc_size(*s, false);
                }
            }
            OP_ALTERNATE => {
                for s in &r.sub {
                    size += self.calc_size(*s, false);
                }
                if r.sub.len() > 1 {
                    size += r.sub.len() as i64 - 1;
                }
            }
            OP_REPEAT => {
                let sub = self.calc_size(r.sub[0], false);
                if r.max == -1 {
                    if r.min == 0 {
                        size = 2 + sub;
                    } else {
                        size = 1 + i64::from(r.min) * sub;
                    }
                } else {
                    size = i64::from(r.max) * sub + i64::from(r.max - r.min);
                }
            }
            _ => {}
        }
        let size = size.max(1);
        if let Some(m) = &mut self.size {
            m.insert(re, size);
        }
        size
    }

    fn check_height(&mut self, re: usize) -> PResult<()> {
        if self.num_regexp < MAX_HEIGHT {
            return Ok(());
        }
        if self.height.is_none() {
            self.height = Some(HashMap::new());
            let stack = self.stack.clone();
            for s in stack {
                self.check_height(s)?;
            }
        }
        if self.calc_height(re, true) > MAX_HEIGHT as i64 {
            return err(PANIC_DEPTH, b"");
        }
        Ok(())
    }

    fn calc_height(&mut self, re: usize, force: bool) -> i64 {
        if !force
            && let Some(m) = &self.height
            && let Some(h) = m.get(&re)
        {
            return *h;
        }
        let mut h = 1;
        let subs = self.arena[re].sub.clone();
        for s in subs {
            let hs = self.calc_height(s, false);
            if h < 1 + hs {
                h = 1 + hs;
            }
        }
        if let Some(m) = &mut self.height {
            m.insert(re, h);
        }
        h
    }

    fn push(&mut self, re: usize) -> PResult<Option<usize>> {
        self.num_runes += self.arena[re].rune.len();
        let r = &self.arena[re];
        if r.op == OP_CHAR_CLASS && r.rune.len() == 2 && r.rune[0] == r.rune[1] {
            let c = r.rune[0];
            if self.maybe_concat(c, self.flags & !FOLD_CASE) {
                return Ok(None);
            }
            let f = self.flags & !FOLD_CASE;
            let r = &mut self.arena[re];
            r.op = OP_LITERAL;
            r.rune.truncate(1);
            r.flags = f;
        } else if (r.op == OP_CHAR_CLASS
            && r.rune.len() == 4
            && r.rune[0] == r.rune[1]
            && r.rune[2] == r.rune[3]
            && simple_fold(r.rune[0]) == r.rune[2]
            && simple_fold(r.rune[2]) == r.rune[0])
            || (r.op == OP_CHAR_CLASS
                && r.rune.len() == 2
                && r.rune[0] + 1 == r.rune[1]
                && simple_fold(r.rune[0]) == r.rune[1]
                && simple_fold(r.rune[1]) == r.rune[0])
        {
            let c = r.rune[0];
            if self.maybe_concat(c, self.flags | FOLD_CASE) {
                return Ok(None);
            }
            let f = self.flags | FOLD_CASE;
            let r = &mut self.arena[re];
            r.op = OP_LITERAL;
            r.rune.truncate(1);
            r.flags = f;
        } else {
            self.maybe_concat(-1, 0);
        }
        self.stack.push(re);
        self.check_limits(re)?;
        Ok(Some(re))
    }

    fn maybe_concat(&mut self, r: Rune, flags: u16) -> bool {
        let n = self.stack.len();
        if n < 2 {
            return false;
        }
        let re1 = self.stack[n - 1];
        let re2 = self.stack[n - 2];
        {
            let (a, b) = (&self.arena[re1], &self.arena[re2]);
            if a.op != OP_LITERAL
                || b.op != OP_LITERAL
                || a.flags & FOLD_CASE != b.flags & FOLD_CASE
            {
                return false;
            }
        }
        let runes = self.arena[re1].rune.clone();
        self.arena[re2].rune.extend(runes);
        if r >= 0 {
            let a = &mut self.arena[re1];
            a.rune = vec![r];
            a.flags = flags;
            return true;
        }
        self.stack.pop();
        self.reuse(re1);
        false
    }

    fn literal(&mut self, r: Rune) -> PResult<()> {
        let re = self.new_regexp(OP_LITERAL);
        self.arena[re].flags = self.flags;
        let r = if self.flags & FOLD_CASE != 0 {
            min_fold_rune(r)
        } else {
            r
        };
        self.arena[re].rune = vec![r];
        self.push(re)?;
        Ok(())
    }

    fn op(&mut self, op: u8) -> PResult<Option<usize>> {
        let re = self.new_regexp(op);
        self.arena[re].flags = self.flags;
        self.push(re)
    }

    fn repeat<'s>(
        &mut self,
        op: u8,
        min: i32,
        max: i32,
        before: &'s [u8],
        after: &'s [u8],
        last_repeat: &'s [u8],
    ) -> PResult<&'s [u8]> {
        let mut after = after;
        let mut flags = self.flags;
        if self.flags & PERL_X != 0 {
            if after.first() == Some(&b'?') {
                after = &after[1..];
                flags ^= NON_GREEDY;
            }
            if !last_repeat.is_empty() {
                return err(
                    ERR_INVALID_REPEAT_OP,
                    &last_repeat[..last_repeat.len() - after.len()],
                );
            }
        }
        let n = self.stack.len();
        if n == 0 {
            return err(
                ERR_MISSING_REPEAT_ARGUMENT,
                &before[..before.len() - after.len()],
            );
        }
        let sub = self.stack[n - 1];
        if self.arena[sub].op >= OP_PSEUDO {
            return err(
                ERR_MISSING_REPEAT_ARGUMENT,
                &before[..before.len() - after.len()],
            );
        }
        let re = self.new_regexp(op);
        {
            let r = &mut self.arena[re];
            r.min = min;
            r.max = max;
            r.flags = flags;
            r.sub = vec![sub];
        }
        self.stack[n - 1] = re;
        self.check_limits(re)?;
        if op == OP_REPEAT && (min >= 2 || max >= 2) && !self.repeat_is_valid(re, 1000) {
            return err(
                ERR_INVALID_REPEAT_SIZE,
                &before[..before.len() - after.len()],
            );
        }
        Ok(after)
    }

    fn repeat_is_valid(&self, re: usize, n: i32) -> bool {
        let mut n = n;
        let r = &self.arena[re];
        if r.op == OP_REPEAT {
            let mut m = r.max;
            if m == 0 {
                return true;
            }
            if m < 0 {
                m = r.min;
            }
            if m > n {
                return false;
            }
            if m > 0 {
                n /= m;
            }
        }
        r.sub.iter().all(|s| self.repeat_is_valid(*s, n))
    }

    fn concat(&mut self) -> PResult<Option<usize>> {
        self.maybe_concat(-1, 0);
        let mut i = self.stack.len();
        while i > 0 && self.arena[self.stack[i - 1]].op < OP_PSEUDO {
            i -= 1;
        }
        let subs: Vec<usize> = self.stack[i..].to_vec();
        self.stack.truncate(i);
        if subs.is_empty() {
            let re = self.new_regexp(OP_EMPTY_MATCH);
            return self.push(re);
        }
        let c = self.collapse(&subs, OP_CONCAT)?;
        self.push(c)
    }

    fn alternate(&mut self) -> PResult<Option<usize>> {
        let mut i = self.stack.len();
        while i > 0 && self.arena[self.stack[i - 1]].op < OP_PSEUDO {
            i -= 1;
        }
        let subs: Vec<usize> = self.stack[i..].to_vec();
        self.stack.truncate(i);
        if let Some(&last) = subs.last() {
            self.clean_alt(last);
        }
        if subs.is_empty() {
            let re = self.new_regexp(OP_NO_MATCH);
            return self.push(re);
        }
        let c = self.collapse(&subs, OP_ALTERNATE)?;
        self.push(c)
    }

    fn clean_alt(&mut self, re: usize) {
        let r = &mut self.arena[re];
        if r.op == OP_CHAR_CLASS {
            clean_class(&mut r.rune);
            if r.rune.len() == 2 && r.rune[0] == 0 && r.rune[1] == MAX_RUNE {
                r.rune.clear();
                r.op = OP_ANY_CHAR;
                return;
            }
            if r.rune.len() == 4
                && r.rune[0] == 0
                && r.rune[1] == 0x0a - 1
                && r.rune[2] == 0x0a + 1
                && r.rune[3] == MAX_RUNE
            {
                r.rune.clear();
                r.op = OP_ANY_CHAR_NOT_NL;
            }
        }
    }

    fn collapse(&mut self, subs: &[usize], op: u8) -> PResult<usize> {
        if subs.len() == 1 {
            return Ok(subs[0]);
        }
        let mut re = self.new_regexp(op);
        let mut list = Vec::new();
        for &s in subs {
            if self.arena[s].op == op {
                let inner = self.arena[s].sub.clone();
                list.extend(inner);
                self.reuse(s);
            } else {
                list.push(s);
            }
        }
        self.arena[re].sub = list;
        if op == OP_ALTERNATE {
            let subs2 = self.arena[re].sub.clone();
            let f = self.factor(subs2)?;
            self.arena[re].sub = f;
            if self.arena[re].sub.len() == 1 {
                let old = re;
                re = self.arena[re].sub[0];
                self.reuse(old);
            }
        }
        Ok(re)
    }

    fn leading_string(&self, re: usize) -> (Vec<Rune>, u16) {
        let mut re = re;
        if self.arena[re].op == OP_CONCAT && !self.arena[re].sub.is_empty() {
            re = self.arena[re].sub[0];
        }
        let r = &self.arena[re];
        if r.op != OP_LITERAL {
            return (Vec::new(), 0);
        }
        (r.rune.clone(), r.flags & FOLD_CASE)
    }

    fn remove_leading_string(&mut self, re: usize, n: usize) -> usize {
        let mut re = re;
        if self.arena[re].op == OP_CONCAT && !self.arena[re].sub.is_empty() {
            let sub = self.arena[re].sub[0];
            let sub = self.remove_leading_string(sub, n);
            self.arena[re].sub[0] = sub;
            if self.arena[sub].op == OP_EMPTY_MATCH {
                self.reuse(sub);
                match self.arena[re].sub.len() {
                    0 | 1 => {
                        self.arena[re].op = OP_EMPTY_MATCH;
                        self.arena[re].sub.clear();
                    }
                    2 => {
                        let old = re;
                        re = self.arena[re].sub[1];
                        self.reuse(old);
                    }
                    _ => {
                        self.arena[re].sub.remove(0);
                    }
                }
            }
            return re;
        }
        if self.arena[re].op == OP_LITERAL {
            let r = &mut self.arena[re];
            let n = n.min(r.rune.len());
            r.rune.drain(..n);
            if r.rune.is_empty() {
                r.op = OP_EMPTY_MATCH;
            }
        }
        re
    }

    fn leading_regexp(&self, re: usize) -> Option<usize> {
        let r = &self.arena[re];
        if r.op == OP_EMPTY_MATCH {
            return None;
        }
        if r.op == OP_CONCAT && !r.sub.is_empty() {
            let sub = r.sub[0];
            if self.arena[sub].op == OP_EMPTY_MATCH {
                return None;
            }
            return Some(sub);
        }
        Some(re)
    }

    fn remove_leading_regexp(&mut self, re: usize, reuse: bool) -> usize {
        if self.arena[re].op == OP_CONCAT && !self.arena[re].sub.is_empty() {
            if reuse {
                let s0 = self.arena[re].sub[0];
                self.reuse(s0);
            }
            self.arena[re].sub.remove(0);
            match self.arena[re].sub.len() {
                0 => {
                    self.arena[re].op = OP_EMPTY_MATCH;
                    self.arena[re].sub.clear();
                }
                1 => {
                    let old = re;
                    let r2 = self.arena[re].sub[0];
                    self.reuse(old);
                    return r2;
                }
                _ => {}
            }
            return re;
        }
        if reuse {
            self.reuse(re);
        }
        self.new_regexp(OP_EMPTY_MATCH)
    }

    fn equal(&self, x: usize, y: usize) -> bool {
        let (a, b) = (&self.arena[x], &self.arena[y]);
        if a.op != b.op {
            return false;
        }
        match a.op {
            OP_END_TEXT => a.flags & WAS_DOLLAR == b.flags & WAS_DOLLAR,
            OP_LITERAL | OP_CHAR_CLASS => {
                a.flags & FOLD_CASE == b.flags & FOLD_CASE && a.rune == b.rune
            }
            OP_ALTERNATE | OP_CONCAT => {
                a.sub.len() == b.sub.len()
                    && a.sub
                        .iter()
                        .zip(b.sub.iter())
                        .all(|(p, q)| self.equal(*p, *q))
            }
            OP_STAR | OP_PLUS | OP_QUEST => {
                a.flags & NON_GREEDY == b.flags & NON_GREEDY && self.equal(a.sub[0], b.sub[0])
            }
            OP_REPEAT => {
                a.flags & NON_GREEDY == b.flags & NON_GREEDY
                    && a.min == b.min
                    && a.max == b.max
                    && self.equal(a.sub[0], b.sub[0])
            }
            OP_CAPTURE => a.cap == b.cap && a.name == b.name && self.equal(a.sub[0], b.sub[0]),
            _ => true,
        }
    }

    fn is_char_class(&self, re: usize) -> bool {
        let r = &self.arena[re];
        (r.op == OP_LITERAL && r.rune.len() == 1)
            || r.op == OP_CHAR_CLASS
            || r.op == OP_ANY_CHAR_NOT_NL
            || r.op == OP_ANY_CHAR
    }

    #[allow(clippy::too_many_lines)]
    fn factor(&mut self, sub: Vec<usize>) -> PResult<Vec<usize>> {
        if sub.len() < 2 {
            return Ok(sub);
        }
        let mut sub = sub;
        // Round 1: common literal prefixes.
        let mut out: Vec<usize> = Vec::new();
        let mut str_: Vec<Rune> = Vec::new();
        let mut strflags: u16 = 0;
        let mut start = 0usize;
        let mut i = 0usize;
        while i <= sub.len() {
            let mut istr: Vec<Rune> = Vec::new();
            let mut iflags: u16 = 0;
            if i < sub.len() {
                let (s, f) = self.leading_string(sub[i]);
                istr = s;
                iflags = f;
                if iflags == strflags {
                    let mut same = 0;
                    while same < str_.len() && same < istr.len() && str_[same] == istr[same] {
                        same += 1;
                    }
                    if same > 0 {
                        str_.truncate(same);
                        i += 1;
                        continue;
                    }
                }
            }
            if i == start {
            } else if i == start + 1 {
                out.push(sub[start]);
            } else {
                let prefix = self.new_regexp(OP_LITERAL);
                self.arena[prefix].flags = strflags;
                self.arena[prefix].rune = str_.clone();
                for item in sub.iter_mut().take(i).skip(start) {
                    *item = self.remove_leading_string(*item, str_.len());
                    self.check_limits(*item)?;
                }
                let slice: Vec<usize> = sub[start..i].to_vec();
                let suffix = self.collapse(&slice, OP_ALTERNATE)?;
                let re = self.new_regexp(OP_CONCAT);
                self.arena[re].sub = vec![prefix, suffix];
                out.push(re);
            }
            start = i;
            str_ = istr;
            strflags = iflags;
            i += 1;
        }
        sub = out;

        // Round 2: common leading regexp (simple pieces).
        let mut out: Vec<usize> = Vec::new();
        let mut start = 0usize;
        let mut first: Option<usize> = None;
        let mut i = 0usize;
        while i <= sub.len() {
            let mut ifirst: Option<usize> = None;
            if i < sub.len() {
                ifirst = self.leading_regexp(sub[i]);
                if let (Some(f), Some(fi)) = (first, ifirst)
                    && self.equal(f, fi)
                    && (self.is_char_class(f)
                        || (self.arena[f].op == OP_REPEAT
                            && self.arena[f].min == self.arena[f].max
                            && self.is_char_class(self.arena[f].sub[0])))
                {
                    i += 1;
                    continue;
                }
                if first.is_none() && ifirst.is_none() {
                    // Go: first != nil is required; nil never matches.
                }
            }
            if i == start {
            } else if i == start + 1 {
                out.push(sub[start]);
            } else {
                let prefix = first;
                for (j, item) in sub.iter_mut().enumerate().take(i).skip(start) {
                    let reuse = j != start;
                    *item = self.remove_leading_regexp(*item, reuse);
                    self.check_limits(*item)?;
                }
                let slice: Vec<usize> = sub[start..i].to_vec();
                let suffix = self.collapse(&slice, OP_ALTERNATE)?;
                let re = self.new_regexp(OP_CONCAT);
                let mut v = Vec::new();
                if let Some(p) = prefix {
                    v.push(p);
                }
                v.push(suffix);
                self.arena[re].sub = v;
                out.push(re);
            }
            start = i;
            first = ifirst;
            i += 1;
        }
        sub = out;

        // Round 3: merge runs of single-character classes.
        let mut out: Vec<usize> = Vec::new();
        let mut start = 0usize;
        let mut i = 0usize;
        while i <= sub.len() {
            if i < sub.len() && self.is_char_class(sub[i]) {
                i += 1;
                continue;
            }
            if i == start {
            } else if i == start + 1 {
                out.push(sub[start]);
            } else {
                let mut max = start;
                for j in start + 1..i {
                    let (a, b) = (&self.arena[sub[max]], &self.arena[sub[j]]);
                    if a.op < b.op || (a.op == b.op && a.rune.len() < b.rune.len()) {
                        max = j;
                    }
                }
                sub.swap(start, max);
                for j in start + 1..i {
                    self.merge_char_class(sub[start], sub[j]);
                    self.reuse(sub[j]);
                }
                self.clean_alt(sub[start]);
                out.push(sub[start]);
            }
            if i < sub.len() {
                out.push(sub[i]);
            }
            start = i + 1;
            i += 1;
        }
        sub = out;

        // Round 4: collapse runs of empty matches.
        let mut out: Vec<usize> = Vec::new();
        for i in 0..sub.len() {
            if i + 1 < sub.len()
                && self.arena[sub[i]].op == OP_EMPTY_MATCH
                && self.arena[sub[i + 1]].op == OP_EMPTY_MATCH
            {
                continue;
            }
            out.push(sub[i]);
        }
        Ok(out)
    }

    fn merge_char_class(&mut self, dst: usize, src: usize) {
        let s = self.arena[src].clone();
        let d = &mut self.arena[dst];
        match d.op {
            OP_ANY_CHAR => {}
            OP_ANY_CHAR_NOT_NL => {
                if match_rune(&s, 0x0a) {
                    d.op = OP_ANY_CHAR;
                }
            }
            OP_CHAR_CLASS => {
                if s.op == OP_LITERAL {
                    append_literal(&mut d.rune, s.rune[0], s.flags);
                } else {
                    append_class(&mut d.rune, &s.rune);
                }
            }
            OP_LITERAL => {
                if s.rune[0] == d.rune[0] && s.flags == d.flags {
                    return;
                }
                d.op = OP_CHAR_CLASS;
                let (r0, f0) = (d.rune[0], d.flags);
                d.rune.clear();
                append_literal(&mut d.rune, r0, f0);
                append_literal(&mut d.rune, s.rune[0], s.flags);
            }
            _ => {}
        }
    }

    fn swap_vertical_bar(&mut self) -> bool {
        let n = self.stack.len();
        if n >= 3
            && self.arena[self.stack[n - 2]].op == OP_VERTICAL_BAR
            && self.is_char_class(self.stack[n - 1])
            && self.is_char_class(self.stack[n - 3])
        {
            let mut re1 = self.stack[n - 1];
            let mut re3 = self.stack[n - 3];
            if self.arena[re1].op > self.arena[re3].op {
                std::mem::swap(&mut re1, &mut re3);
                self.stack[n - 3] = re3;
            }
            self.merge_char_class(re3, re1);
            self.reuse(re1);
            self.stack.pop();
            return true;
        }
        if n >= 2 {
            let re1 = self.stack[n - 1];
            let re2 = self.stack[n - 2];
            if self.arena[re2].op == OP_VERTICAL_BAR {
                if n >= 3 {
                    self.clean_alt(self.stack[n - 3]);
                }
                self.stack[n - 2] = re1;
                self.stack[n - 1] = re2;
                return true;
            }
        }
        false
    }

    fn parse_vertical_bar(&mut self) -> PResult<()> {
        self.concat()?;
        if !self.swap_vertical_bar() {
            self.op(OP_VERTICAL_BAR)?;
        }
        Ok(())
    }

    fn parse_right_paren(&mut self) -> PResult<()> {
        self.concat()?;
        if self.swap_vertical_bar() {
            self.stack.pop();
        }
        self.alternate()?;
        let n = self.stack.len();
        if n < 2 {
            return err(ERR_UNEXPECTED_PAREN, self.whole);
        }
        let re1 = self.stack[n - 1];
        let re2 = self.stack[n - 2];
        self.stack.truncate(n - 2);
        if self.arena[re2].op != OP_LEFT_PAREN {
            return err(ERR_UNEXPECTED_PAREN, self.whole);
        }
        self.flags = self.arena[re2].flags;
        if self.arena[re2].cap == 0 {
            self.push(re1)?;
        } else {
            let r = &mut self.arena[re2];
            r.op = OP_CAPTURE;
            r.sub = vec![re1];
            self.push(re2)?;
        }
        Ok(())
    }

    fn parse_escape<'s>(&self, s: &'s [u8]) -> PResult<(Rune, &'s [u8])> {
        let t = &s[1..];
        if t.is_empty() {
            return err(ERR_TRAILING_BACKSLASH, b"");
        }
        let (c, mut t) = next_rune(t)?;
        let bad = |t: &[u8]| err(ERR_INVALID_ESCAPE, &s[..s.len() - t.len()]);
        match c {
            0x31..=0x37 if t.is_empty() || !(b'0'..=b'7').contains(&t[0]) => {}
            0x30..=0x37 => {
                let mut r = c - 0x30;
                for _ in 1..3 {
                    if t.is_empty() || !(b'0'..=b'7').contains(&t[0]) {
                        break;
                    }
                    r = r * 8 + Rune::from(t[0]) - 0x30;
                    t = &t[1..];
                }
                return Ok((r, t));
            }
            0x78 => {
                // x
                if t.is_empty() {
                    return bad(t);
                }
                let (c2, t2) = next_rune(t)?;
                t = t2;
                if c2 == 0x7b {
                    let mut nhex = 0;
                    let mut r: Rune = 0;
                    loop {
                        if t.is_empty() {
                            return bad(t);
                        }
                        let (c3, t3) = next_rune(t)?;
                        t = t3;
                        if c3 == 0x7d {
                            break;
                        }
                        let v = unhex(c3);
                        if v < 0 {
                            return bad(t);
                        }
                        r = r * 16 + v;
                        if r > MAX_RUNE {
                            return bad(t);
                        }
                        nhex += 1;
                    }
                    if nhex == 0 {
                        return bad(t);
                    }
                    return Ok((r, t));
                }
                let x = unhex(c2);
                let (c3, t3) = next_rune(t)?;
                t = t3;
                let y = unhex(c3);
                if x < 0 || y < 0 {
                    return bad(t);
                }
                return Ok((x * 16 + y, t));
            }
            0x61 => return Ok((7, t)),
            0x66 => return Ok((12, t)),
            0x6e => return Ok((10, t)),
            0x72 => return Ok((13, t)),
            0x74 => return Ok((9, t)),
            0x76 => return Ok((11, t)),
            _ => {
                if c < 0x80 && !is_alnum(c) {
                    return Ok((c, t));
                }
            }
        }
        bad(t)
    }

    fn parse_class_char<'s>(&self, s: &'s [u8], whole_class: &[u8]) -> PResult<(Rune, &'s [u8])> {
        if s.is_empty() {
            return err(ERR_MISSING_BRACKET, whole_class);
        }
        if s[0] == b'\\' {
            return self.parse_escape(s);
        }
        next_rune(s)
    }

    fn append_group(&mut self, r: &mut Vec<Rune>, sign: i32, class: &[Rune]) {
        if self.flags & FOLD_CASE == 0 {
            if sign < 0 {
                append_negated_class(r, class);
            } else {
                append_class(r, class);
            }
        } else {
            let mut tmp = Vec::new();
            append_folded_class(&mut tmp, class);
            clean_class(&mut tmp);
            if sign < 0 {
                append_negated_class(r, &tmp);
            } else {
                append_class(r, &tmp);
            }
        }
    }

    fn parse_perl_class_escape<'s>(&mut self, s: &'s [u8], r: &mut Vec<Rune>) -> Option<&'s [u8]> {
        if self.flags & PERL_X == 0 || s.len() < 2 || s[0] != b'\\' {
            return None;
        }
        let (sign, class): (i32, &[Rune]) = match s[1] {
            b'd' => (1, &[0x30, 0x39]),
            b'D' => (-1, &[0x30, 0x39]),
            b's' => (1, &[0x9, 0xa, 0xc, 0xd, 0x20, 0x20]),
            b'S' => (-1, &[0x9, 0xa, 0xc, 0xd, 0x20, 0x20]),
            b'w' => (1, &[0x30, 0x39, 0x41, 0x5a, 0x5f, 0x5f, 0x61, 0x7a]),
            b'W' => (-1, &[0x30, 0x39, 0x41, 0x5a, 0x5f, 0x5f, 0x61, 0x7a]),
            _ => return None,
        };
        self.append_group(r, sign, class);
        Some(&s[2..])
    }

    fn parse_named_class<'s>(
        &mut self,
        s: &'s [u8],
        r: &mut Vec<Rune>,
    ) -> PResult<Option<&'s [u8]>> {
        if s.len() < 2 || s[0] != b'[' || s[1] != b':' {
            return Ok(None);
        }
        let Some(i) = find(&s[2..], b":]") else {
            return Ok(None);
        };
        let i = i + 2;
        let name = &s[..i + 2];
        let rest = &s[i + 2..];
        let Some((sign, class)) = posix_group(name) else {
            return err(ERR_INVALID_CHAR_RANGE, name);
        };
        self.append_group(r, sign, class);
        Ok(Some(rest))
    }

    fn parse_unicode_class<'s>(
        &mut self,
        s: &'s [u8],
        r: &mut Vec<Rune>,
    ) -> PResult<Option<&'s [u8]>> {
        if self.flags & UNICODE_GROUPS == 0
            || s.len() < 2
            || s[0] != b'\\'
            || (s[1] != b'p' && s[1] != b'P')
        {
            return Ok(None);
        }
        let mut sign = if s[1] == b'P' { -1 } else { 1 };
        let t = &s[2..];
        let (c, t) = next_rune(t)?;
        let (seq, name, rest): (&[u8], &[u8], &[u8]);
        if c != 0x7b {
            seq = &s[..s.len() - t.len()];
            name = &seq[2..];
            rest = t;
        } else {
            let Some(end) = s.iter().position(|b| *b == b'}') else {
                check_utf8(s)?;
                return err(ERR_INVALID_CHAR_RANGE, s);
            };
            seq = &s[..=end];
            rest = &s[end + 1..];
            name = &s[3..end];
            check_utf8(name)?;
        }
        let mut name = name;
        if name.first() == Some(&b'^') {
            sign = -sign;
            name = &name[1..];
        }
        let Some((tab, fold, tsign)) = unicode_table(name) else {
            return err(ERR_INVALID_CHAR_RANGE, seq);
        };
        if tsign < 0 {
            sign = -sign;
        }
        if self.flags & FOLD_CASE == 0 || fold.is_none() {
            if sign > 0 {
                append_table(r, tab);
            } else {
                append_negated_table(r, tab);
            }
        } else {
            let mut tmp = Vec::new();
            append_table(&mut tmp, tab);
            if let Some(f) = fold {
                append_table(&mut tmp, f);
            }
            clean_class(&mut tmp);
            if sign > 0 {
                append_class(r, &tmp);
            } else {
                append_negated_class(r, &tmp);
            }
        }
        Ok(Some(rest))
    }

    fn parse_class<'s>(&mut self, s: &'s [u8]) -> PResult<&'s [u8]> {
        let mut t = &s[1..];
        let re = self.new_regexp(OP_CHAR_CLASS);
        self.arena[re].flags = self.flags;
        let mut class: Vec<Rune> = Vec::new();
        let mut sign = 1;
        if t.first() == Some(&b'^') {
            sign = -1;
            t = &t[1..];
            if self.flags & CLASS_NL == 0 {
                class.push(0x0a);
                class.push(0x0a);
            }
        }
        let mut first = true;
        while t.is_empty() || t[0] != b']' || first {
            if !t.is_empty()
                && t[0] == b'-'
                && self.flags & PERL_X == 0
                && !first
                && (t.len() == 1 || t[1] != b']')
            {
                let (_, size) = decode(&t[1..]);
                return err(ERR_INVALID_CHAR_RANGE, &t[..1 + size]);
            }
            first = false;
            if t.len() > 2
                && t[0] == b'['
                && t[1] == b':'
                && let Some(nt) = self.parse_named_class(t, &mut class)?
            {
                t = nt;
                continue;
            }
            if let Some(nt) = self.parse_unicode_class(t, &mut class)? {
                t = nt;
                continue;
            }
            if let Some(nt) = self.parse_perl_class_escape(t, &mut class) {
                t = nt;
                continue;
            }
            let rng = t;
            let (lo, nt) = self.parse_class_char(t, s)?;
            t = nt;
            let mut hi = lo;
            if t.len() >= 2 && t[0] == b'-' && t[1] != b']' {
                t = &t[1..];
                let (h, nt) = self.parse_class_char(t, s)?;
                t = nt;
                hi = h;
                if hi < lo {
                    return err(ERR_INVALID_CHAR_RANGE, &rng[..rng.len() - t.len()]);
                }
            }
            if self.flags & FOLD_CASE == 0 {
                append_range(&mut class, lo, hi);
            } else {
                append_folded_range(&mut class, lo, hi);
            }
        }
        t = &t[1..];
        clean_class(&mut class);
        if sign < 0 {
            negate_class(&mut class);
        }
        self.arena[re].rune = class;
        self.push(re)?;
        Ok(t)
    }

    fn parse_perl_flags<'s>(&mut self, s: &'s [u8]) -> PResult<&'s [u8]> {
        let t = s;
        let starts_p = t.len() > 4 && t[2] == b'P' && t[3] == b'<';
        let starts_name = t.len() > 3 && t[2] == b'<';
        if starts_p || starts_name {
            let start = if starts_name { 3 } else { 4 };
            let Some(end) = t.iter().position(|b| *b == b'>') else {
                check_utf8(t)?;
                return err(ERR_INVALID_NAMED_CAPTURE, s);
            };
            let capture = &t[..=end];
            let name = &t[start..end];
            check_utf8(name)?;
            if !is_valid_capture_name(name) {
                return err(ERR_INVALID_NAMED_CAPTURE, capture);
            }
            self.num_cap += 1;
            if let Some(re) = self.op(OP_LEFT_PAREN)? {
                self.arena[re].cap = self.num_cap;
                self.arena[re].name = name.to_vec();
            }
            return Ok(&t[end + 1..]);
        }
        let mut t = &t[2..];
        let mut flags = self.flags;
        let mut sign = 1;
        let mut saw_flag = false;
        while !t.is_empty() {
            let (c, nt) = next_rune(t)?;
            t = nt;
            match c {
                0x69 => {
                    flags |= FOLD_CASE;
                    saw_flag = true;
                }
                0x6d => {
                    flags &= !ONE_LINE;
                    saw_flag = true;
                }
                0x73 => {
                    flags |= DOT_NL;
                    saw_flag = true;
                }
                0x55 => {
                    flags |= NON_GREEDY;
                    saw_flag = true;
                }
                0x2d => {
                    if sign < 0 {
                        break;
                    }
                    sign = -1;
                    flags = !flags;
                    saw_flag = false;
                }
                0x3a | 0x29 => {
                    if sign < 0 {
                        if !saw_flag {
                            break;
                        }
                        flags = !flags;
                    }
                    if c == 0x3a {
                        self.op(OP_LEFT_PAREN)?;
                    }
                    self.flags = flags;
                    return Ok(t);
                }
                _ => break,
            }
        }
        err(ERR_INVALID_PERL_OP, &s[..s.len() - t.len()])
    }
}

fn is_valid_capture_name(name: &[u8]) -> bool {
    if name.is_empty() {
        return false;
    }
    let s = String::from_utf8_lossy(name);
    s.chars().all(|c| c == '_' || is_alnum(c as Rune))
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn parse_int(s: &[u8]) -> Option<(i32, &[u8])> {
    if s.is_empty() || !s[0].is_ascii_digit() {
        return None;
    }
    if s.len() >= 2 && s[0] == b'0' && s[1].is_ascii_digit() {
        return None;
    }
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        i += 1;
    }
    let mut n: i32 = 0;
    for &d in &s[..i] {
        if n >= 100_000_000 {
            n = -1;
            break;
        }
        n = n * 10 + i32::from(d - b'0');
    }
    Some((n, &s[i..]))
}

fn parse_repeat(s: &[u8]) -> Option<(i32, i32, &[u8])> {
    if s.first() != Some(&b'{') {
        return None;
    }
    let s = &s[1..];
    let (mut min, s) = parse_int(s)?;
    if s.is_empty() {
        return None;
    }
    let max;
    let mut s = s;
    if s[0] != b',' {
        max = min;
    } else {
        s = &s[1..];
        if s.is_empty() {
            return None;
        }
        if s[0] == b'}' {
            max = -1;
        } else {
            let (m, s2) = parse_int(s)?;
            s = s2;
            max = m;
            if max < 0 {
                min = -1;
            }
        }
    }
    if s.first() != Some(&b'}') {
        return None;
    }
    Some((min, max, &s[1..]))
}

fn min_fold_rune(r: Rune) -> Rune {
    if !(MIN_FOLD..=MAX_FOLD).contains(&r) {
        return r;
    }
    let mut m = r;
    let r0 = r;
    let mut r = simple_fold(r);
    while r != r0 {
        m = m.min(r);
        r = simple_fold(r);
    }
    m
}

fn match_rune(re: &Re, r: Rune) -> bool {
    match re.op {
        OP_LITERAL => re.rune.len() == 1 && re.rune[0] == r,
        OP_CHAR_CLASS => re.rune.chunks(2).any(|p| p[0] <= r && r <= p[1]),
        OP_ANY_CHAR_NOT_NL => r != 0x0a,
        OP_ANY_CHAR => true,
        _ => false,
    }
}

fn clean_class(r: &mut Vec<Rune>) {
    let mut pairs: Vec<(Rune, Rune)> = r.chunks(2).map(|p| (p[0], p[1])).collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    r.clear();
    for (lo, hi) in pairs {
        if let Some(last) = r.last_mut()
            && lo <= *last + 1
        {
            if hi > *last {
                *last = hi;
            }
            continue;
        }
        r.push(lo);
        r.push(hi);
    }
}

fn append_literal(r: &mut Vec<Rune>, x: Rune, flags: u16) {
    if flags & FOLD_CASE != 0 {
        append_folded_range(r, x, x);
    } else {
        append_range(r, x, x);
    }
}

fn append_range(r: &mut Vec<Rune>, lo: Rune, hi: Rune) {
    let n = r.len();
    for i in [2usize, 4] {
        if n >= i {
            let (rlo, rhi) = (r[n - i], r[n - i + 1]);
            if lo <= rhi + 1 && rlo <= hi + 1 {
                if lo < rlo {
                    r[n - i] = lo;
                }
                if hi > rhi {
                    r[n - i + 1] = hi;
                }
                return;
            }
        }
    }
    r.push(lo);
    r.push(hi);
}

fn append_folded_range(r: &mut Vec<Rune>, lo: Rune, hi: Rune) {
    let (mut lo, mut hi) = (lo, hi);
    if lo <= MIN_FOLD && hi >= MAX_FOLD {
        append_range(r, lo, hi);
        return;
    }
    if hi < MIN_FOLD || lo > MAX_FOLD {
        append_range(r, lo, hi);
        return;
    }
    if lo < MIN_FOLD {
        append_range(r, lo, MIN_FOLD - 1);
        lo = MIN_FOLD;
    }
    if hi > MAX_FOLD {
        append_range(r, MAX_FOLD + 1, hi);
        hi = MAX_FOLD;
    }
    let mut c = lo;
    while c <= hi {
        append_range(r, c, c);
        let mut f = simple_fold(c);
        while f != c {
            append_range(r, f, f);
            f = simple_fold(f);
        }
        c += 1;
    }
}

fn append_class(r: &mut Vec<Rune>, x: &[Rune]) {
    for p in x.chunks(2) {
        append_range(r, p[0], p[1]);
    }
}

fn append_folded_class(r: &mut Vec<Rune>, x: &[Rune]) {
    for p in x.chunks(2) {
        append_folded_range(r, p[0], p[1]);
    }
}

fn append_negated_class(r: &mut Vec<Rune>, x: &[Rune]) {
    let mut next_lo: Rune = 0;
    for p in x.chunks(2) {
        let (lo, hi) = (p[0], p[1]);
        if next_lo < lo {
            append_range(r, next_lo, lo - 1);
        }
        next_lo = hi + 1;
    }
    if next_lo <= MAX_RUNE {
        append_range(r, next_lo, MAX_RUNE);
    }
}

fn append_table(r: &mut Vec<Rune>, x: &[(u32, u32, u32)]) {
    for &(lo, hi, stride) in x {
        let (lo, hi, stride) = (lo as Rune, hi as Rune, stride as Rune);
        if stride == 1 {
            append_range(r, lo, hi);
            continue;
        }
        let mut c = lo;
        while c <= hi {
            append_range(r, c, c);
            c += stride;
        }
    }
}

fn append_negated_table(r: &mut Vec<Rune>, x: &[(u32, u32, u32)]) {
    let mut next_lo: Rune = 0;
    for &(lo, hi, stride) in x {
        let (lo, hi, stride) = (lo as Rune, hi as Rune, stride as Rune);
        if stride == 1 {
            if next_lo < lo {
                append_range(r, next_lo, lo - 1);
            }
            next_lo = hi + 1;
            continue;
        }
        let mut c = lo;
        while c <= hi {
            if next_lo < c {
                append_range(r, next_lo, c - 1);
            }
            next_lo = c + 1;
            c += stride;
        }
    }
    if next_lo <= MAX_RUNE {
        append_range(r, next_lo, MAX_RUNE);
    }
}

fn negate_class(r: &mut Vec<Rune>) {
    let mut next_lo: Rune = 0;
    let mut out = Vec::with_capacity(r.len() + 2);
    for p in r.chunks(2) {
        let (lo, hi) = (p[0], p[1]);
        if next_lo < lo {
            out.push(next_lo);
            out.push(lo - 1);
        }
        next_lo = hi + 1;
    }
    if next_lo <= MAX_RUNE {
        out.push(next_lo);
        out.push(MAX_RUNE);
    }
    *r = out;
}

fn posix_group(name: &[u8]) -> Option<(i32, &'static [Rune])> {
    let (neg, base) = match name.strip_prefix(b"[:^") {
        Some(b) => (true, b),
        None => (false, name.strip_prefix(b"[:")?),
    };
    let base = base.strip_suffix(b":]")?;
    let class: &'static [Rune] = match base {
        b"alnum" => &[0x30, 0x39, 0x41, 0x5a, 0x61, 0x7a],
        b"alpha" => &[0x41, 0x5a, 0x61, 0x7a],
        b"ascii" => &[0x0, 0x7f],
        b"blank" => &[0x9, 0x9, 0x20, 0x20],
        b"cntrl" => &[0x0, 0x1f, 0x7f, 0x7f],
        b"digit" => &[0x30, 0x39],
        b"graph" => &[0x21, 0x7e],
        b"lower" => &[0x61, 0x7a],
        b"print" => &[0x20, 0x7e],
        b"punct" => &[0x21, 0x2f, 0x3a, 0x40, 0x5b, 0x60, 0x7b, 0x7e],
        b"space" => &[0x9, 0xd, 0x20, 0x20],
        b"upper" => &[0x41, 0x5a],
        b"word" => &[0x30, 0x39, 0x41, 0x5a, 0x5f, 0x5f, 0x61, 0x7a],
        b"xdigit" => &[0x30, 0x39, 0x41, 0x46, 0x61, 0x66],
        _ => return None,
    };
    Some((if neg { -1 } else { 1 }, class))
}

use crate::regex_tables::Table;

fn lookup_table(set: &'static [(&'static str, Table)], name: &str) -> Option<Table> {
    set.iter().find(|(n, _)| *n == name).map(|(_, t)| *t)
}

/// `canonicalName`
fn canonical_name(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    let mut first = true;
    for &c0 in name {
        let mut c = c0;
        if c == b'_' || c == b'-' || c == b' ' {
            continue;
        } else if first {
            c = c.to_ascii_uppercase();
            first = false;
        } else {
            c = c.to_ascii_lowercase();
        }
        out.push(c);
    }
    out
}

static ANY_TABLE: &[(u32, u32, u32)] = &[(0, 0xFFFF, 1), (0x10000, 0x10FFFF, 1)];
static ASCII_TABLE: &[(u32, u32, u32)] = &[(0, 0x7F, 1)];
static ASCII_FOLD_TABLE: &[(u32, u32, u32)] =
    &[(0, 0x7F, 1), (0x017F, 0x017F, 1), (0x212A, 0x212A, 1)];

/// `unicodeTable`: (table, fold table, sign)
fn unicode_table(name: &[u8]) -> Option<(Table, Option<Table>, i32)> {
    let n = String::from_utf8_lossy(&canonical_name(name)).into_owned();
    match n.as_str() {
        "Any" => return Some((ANY_TABLE, Some(ANY_TABLE), 1)),
        "Assigned" => {
            let cn = lookup_table(CATEGORIES, "Cn")?;
            return Some((cn, Some(cn), -1));
        }
        "Ascii" => return Some((ASCII_TABLE, Some(ASCII_FOLD_TABLE), 1)),
        "Lc" => {
            let t = lookup_table(CATEGORIES, "LC")?;
            return Some((t, lookup_table(FOLD_CATEGORY, "LC"), 1));
        }
        _ => {}
    }
    if let Some(t) = lookup_table(CATEGORIES, &n) {
        return Some((t, lookup_table(FOLD_CATEGORY, &n), 1));
    }
    if let Some(t) = lookup_table(SCRIPTS, &n) {
        return Some((t, lookup_table(FOLD_SCRIPT, &n), 1));
    }
    for (alias, actual) in CATEGORY_ALIASES {
        if canonical_name(alias.as_bytes()) == n.as_bytes() {
            let t = lookup_table(CATEGORIES, actual)?;
            return Some((t, lookup_table(FOLD_CATEGORY, actual), 1));
        }
    }
    for (script, t) in SCRIPTS {
        if canonical_name(script.as_bytes()) == n.as_bytes() {
            return Some((t, lookup_table(FOLD_SCRIPT, script), 1));
        }
    }
    None
}

/// `syntax.Parse(s, syntax.Perl)`: arena and root.
fn parse(s: &[u8]) -> PResult<(Vec<Re>, usize)> {
    let mut p = Parser {
        flags: PERL,
        stack: Vec::new(),
        arena: Vec::new(),
        free: Vec::new(),
        num_cap: 0,
        whole: s,
        num_regexp: 0,
        num_runes: 0,
        repeats: 0,
        height: None,
        size: None,
    };
    match parse_inner(&mut p, s) {
        Ok(root) => Ok((p.arena, root)),
        Err(PErr::Code(c, _)) if c == PANIC_LARGE => err(ERR_LARGE, s),
        Err(PErr::Code(c, _)) if c == PANIC_DEPTH => err(ERR_NESTING_DEPTH, s),
        Err(e) => Err(e),
    }
}

#[allow(clippy::too_many_lines)]
fn parse_inner(p: &mut Parser, s: &[u8]) -> PResult<usize> {
    let mut t: &[u8] = s;
    let mut last_repeat: &[u8] = b"";
    while !t.is_empty() {
        let mut repeat: &[u8] = b"";
        match t[0] {
            b'(' => {
                if p.flags & PERL_X != 0 && t.len() >= 2 && t[1] == b'?' {
                    t = p.parse_perl_flags(t)?;
                } else {
                    p.num_cap += 1;
                    let cap = p.num_cap;
                    if let Some(re) = p.op(OP_LEFT_PAREN)? {
                        p.arena[re].cap = cap;
                    }
                    t = &t[1..];
                }
            }
            b'|' => {
                p.parse_vertical_bar()?;
                t = &t[1..];
            }
            b')' => {
                p.parse_right_paren()?;
                t = &t[1..];
            }
            b'^' => {
                if p.flags & ONE_LINE != 0 {
                    p.op(OP_BEGIN_TEXT)?;
                } else {
                    p.op(OP_BEGIN_LINE)?;
                }
                t = &t[1..];
            }
            b'$' => {
                if p.flags & ONE_LINE != 0 {
                    if let Some(re) = p.op(OP_END_TEXT)? {
                        p.arena[re].flags |= WAS_DOLLAR;
                    }
                } else {
                    p.op(OP_END_LINE)?;
                }
                t = &t[1..];
            }
            b'.' => {
                if p.flags & DOT_NL != 0 {
                    p.op(OP_ANY_CHAR)?;
                } else {
                    p.op(OP_ANY_CHAR_NOT_NL)?;
                }
                t = &t[1..];
            }
            b'[' => {
                t = p.parse_class(t)?;
            }
            b'*' | b'+' | b'?' => {
                let before = t;
                let op = match t[0] {
                    b'*' => OP_STAR,
                    b'+' => OP_PLUS,
                    _ => OP_QUEST,
                };
                let after = &t[1..];
                let after = p.repeat(op, 0, 0, before, after, last_repeat)?;
                repeat = before;
                t = after;
            }
            b'{' => {
                let before = t;
                match parse_repeat(t) {
                    None => {
                        p.literal(0x7b)?;
                        t = &t[1..];
                    }
                    Some((min, max, after)) => {
                        if !(0..=1000).contains(&min) || max > 1000 || (max >= 0 && min > max) {
                            return err(
                                ERR_INVALID_REPEAT_SIZE,
                                &before[..before.len() - after.len()],
                            );
                        }
                        let after = p.repeat(OP_REPEAT, min, max, before, after, last_repeat)?;
                        repeat = before;
                        t = after;
                    }
                }
            }
            b'\\' => {
                let mut handled = false;
                if p.flags & PERL_X != 0 && t.len() >= 2 {
                    match t[1] {
                        b'A' => {
                            p.op(OP_BEGIN_TEXT)?;
                            t = &t[2..];
                            handled = true;
                        }
                        b'b' => {
                            p.op(OP_WORD_BOUNDARY)?;
                            t = &t[2..];
                            handled = true;
                        }
                        b'B' => {
                            p.op(OP_NO_WORD_BOUNDARY)?;
                            t = &t[2..];
                            handled = true;
                        }
                        b'C' => return err(ERR_INVALID_ESCAPE, &t[..2]),
                        b'Q' => {
                            let rest = &t[2..];
                            let (lit, after) = match find(rest, b"\\E") {
                                Some(i) => (&rest[..i], &rest[i + 2..]),
                                None => (rest, &rest[rest.len()..]),
                            };
                            t = after;
                            let mut lit = lit;
                            while !lit.is_empty() {
                                let (c, rest) = next_rune(lit)?;
                                p.literal(c)?;
                                lit = rest;
                            }
                            handled = true;
                        }
                        b'z' => {
                            p.op(OP_END_TEXT)?;
                            t = &t[2..];
                            handled = true;
                        }
                        _ => {}
                    }
                }
                if !handled {
                    let re = p.new_regexp(OP_CHAR_CLASS);
                    p.arena[re].flags = p.flags;
                    if t.len() >= 2 && (t[1] == b'p' || t[1] == b'P') {
                        let mut r = Vec::new();
                        if let Some(rest) = p.parse_unicode_class(t, &mut r)? {
                            p.arena[re].rune = r;
                            t = rest;
                            p.push(re)?;
                            last_repeat = repeat;
                            continue;
                        }
                    }
                    let mut r = Vec::new();
                    if let Some(rest) = p.parse_perl_class_escape(t, &mut r) {
                        p.arena[re].rune = r;
                        t = rest;
                        p.push(re)?;
                        last_repeat = repeat;
                        continue;
                    }
                    p.reuse(re);
                    let (c, rest) = p.parse_escape(t)?;
                    t = rest;
                    p.literal(c)?;
                }
            }
            _ => {
                let (c, rest) = next_rune(t)?;
                t = rest;
                p.literal(c)?;
            }
        }
        last_repeat = repeat;
    }
    p.concat()?;
    if p.swap_vertical_bar() {
        p.stack.pop();
    }
    p.alternate()?;
    if p.stack.len() != 1 {
        return err(ERR_MISSING_PAREN, s);
    }
    Ok(p.stack[0])
}

// ---- simplify + compile + match ----

#[derive(Clone, Debug)]
enum Node {
    NoMatch,
    Empty,
    Lit(Vec<Rune>, bool),
    Class(Vec<Rune>),
    AnyNotNL,
    Any,
    Assert(u8),
    Star(Box<Node>),
    Plus(Box<Node>),
    Quest(Box<Node>),
    Concat(Vec<Node>),
    Alt(Vec<Node>),
}

/// The language of the parsed regexp (`Simplify` expands repeats).
fn lower(a: &[Re], i: usize) -> Node {
    let r = &a[i];
    match r.op {
        OP_NO_MATCH => Node::NoMatch,
        OP_EMPTY_MATCH => Node::Empty,
        OP_LITERAL => Node::Lit(r.rune.clone(), r.flags & FOLD_CASE != 0),
        OP_CHAR_CLASS => Node::Class(r.rune.clone()),
        OP_ANY_CHAR_NOT_NL => Node::AnyNotNL,
        OP_ANY_CHAR => Node::Any,
        OP_BEGIN_LINE => Node::Assert(EMPTY_BEGIN_LINE),
        OP_END_LINE => Node::Assert(EMPTY_END_LINE),
        OP_BEGIN_TEXT => Node::Assert(EMPTY_BEGIN_TEXT),
        OP_END_TEXT => Node::Assert(EMPTY_END_TEXT),
        OP_WORD_BOUNDARY => Node::Assert(EMPTY_WORD_BOUNDARY),
        OP_NO_WORD_BOUNDARY => Node::Assert(EMPTY_NO_WORD_BOUNDARY),
        OP_CAPTURE => lower(a, r.sub[0]),
        OP_STAR => Node::Star(Box::new(lower(a, r.sub[0]))),
        OP_PLUS => Node::Plus(Box::new(lower(a, r.sub[0]))),
        OP_QUEST => Node::Quest(Box::new(lower(a, r.sub[0]))),
        OP_REPEAT => {
            let sub = lower(a, r.sub[0]);
            if r.min == 0 && r.max == 0 {
                return Node::Empty;
            }
            if r.max == -1 {
                let mut v: Vec<Node> = (0..(r.min - 1).max(0)).map(|_| sub.clone()).collect();
                if r.min == 0 {
                    return Node::Star(Box::new(sub));
                }
                v.push(Node::Plus(Box::new(sub)));
                return Node::Concat(v);
            }
            let mut v: Vec<Node> = (0..r.min).map(|_| sub.clone()).collect();
            for _ in r.min..r.max {
                v.push(Node::Quest(Box::new(sub.clone())));
            }
            Node::Concat(v)
        }
        OP_CONCAT => Node::Concat(r.sub.iter().map(|s| lower(a, *s)).collect()),
        OP_ALTERNATE => Node::Alt(r.sub.iter().map(|s| lower(a, *s)).collect()),
        _ => Node::NoMatch,
    }
}

const EMPTY_BEGIN_LINE: u8 = 1;
const EMPTY_END_LINE: u8 = 2;
const EMPTY_BEGIN_TEXT: u8 = 4;
const EMPTY_END_TEXT: u8 = 8;
const EMPTY_WORD_BOUNDARY: u8 = 16;
const EMPTY_NO_WORD_BOUNDARY: u8 = 32;

#[derive(Clone, Debug)]
enum Inst {
    Match,
    Rune(Vec<Rune>, bool),
    Any,
    AnyNotNL,
    Empty(u8),
    Split(usize, usize),
    Jmp(usize),
    Fail,
}

struct Prog {
    insts: Vec<Inst>,
}

impl Prog {
    fn emit(&mut self, i: Inst) -> usize {
        self.insts.push(i);
        self.insts.len() - 1
    }

    /// Compile `n` so that it continues at `next`; returns the entry.
    fn compile(&mut self, n: &Node, next: usize) -> usize {
        match n {
            Node::NoMatch => self.emit(Inst::Fail),
            Node::Empty => next,
            Node::Lit(runes, fold) => {
                let mut cur = next;
                for &r in runes.iter().rev() {
                    let f = *fold && simple_fold(r) != r;
                    let pc = self.emit(Inst::Rune(vec![r], f));
                    self.patch_next(pc, cur);
                    cur = pc;
                }
                cur
            }
            Node::Class(r) => {
                let pc = self.emit(Inst::Rune(r.clone(), false));
                self.patch_next(pc, next);
                pc
            }
            Node::Any => {
                let pc = self.emit(Inst::Any);
                self.patch_next(pc, next);
                pc
            }
            Node::AnyNotNL => {
                let pc = self.emit(Inst::AnyNotNL);
                self.patch_next(pc, next);
                pc
            }
            Node::Assert(op) => {
                let pc = self.emit(Inst::Empty(*op));
                self.patch_next(pc, next);
                pc
            }
            Node::Quest(sub) => {
                let body = self.compile(sub, next);
                self.emit(Inst::Split(body, next))
            }
            Node::Star(sub) => {
                let split = self.emit(Inst::Split(0, next));
                let body = self.compile(sub, split);
                self.insts[split] = Inst::Split(body, next);
                split
            }
            Node::Plus(sub) => {
                let split = self.emit(Inst::Split(0, next));
                let body = self.compile(sub, split);
                self.insts[split] = Inst::Split(body, next);
                body
            }
            Node::Concat(v) => {
                let mut cur = next;
                for s in v.iter().rev() {
                    cur = self.compile(s, cur);
                }
                cur
            }
            Node::Alt(v) => {
                if v.is_empty() {
                    return self.emit(Inst::Fail);
                }
                let mut entries: Vec<usize> = v.iter().map(|s| self.compile(s, next)).collect();
                let mut cur = entries.pop().unwrap_or(next);
                while let Some(e) = entries.pop() {
                    cur = self.emit(Inst::Split(e, cur));
                }
                cur
            }
        }
    }

    /// Successor links are stored as a following `Jmp`.
    fn patch_next(&mut self, pc: usize, next: usize) {
        let j = self.emit(Inst::Jmp(next));
        debug_assert_eq!(j, pc + 1);
    }
}

fn is_word_char(r: Rune) -> bool {
    (0x41..=0x5a).contains(&r)
        || (0x61..=0x7a).contains(&r)
        || (0x30..=0x39).contains(&r)
        || r == 0x5f
}

/// `syntax.EmptyOpContext`
fn empty_op_context(r1: Rune, r2: Rune) -> u8 {
    let mut op = EMPTY_NO_WORD_BOUNDARY;
    let mut boundary = 0u8;
    if is_word_char(r1) {
        boundary = 1;
    } else if r1 == 0x0a {
        op |= EMPTY_BEGIN_LINE;
    } else if r1 < 0 {
        op |= EMPTY_BEGIN_TEXT | EMPTY_BEGIN_LINE;
    }
    if is_word_char(r2) {
        boundary ^= 1;
    } else if r2 == 0x0a {
        op |= EMPTY_END_LINE;
    } else if r2 < 0 {
        op |= EMPTY_END_TEXT | EMPTY_END_LINE;
    }
    if boundary != 0 {
        op ^= EMPTY_WORD_BOUNDARY | EMPTY_NO_WORD_BOUNDARY;
    }
    op
}

fn rune_match(runes: &[Rune], fold: bool, r: Rune) -> bool {
    if runes.len() == 1 {
        let r0 = runes[0];
        if r == r0 {
            return true;
        }
        if fold {
            let mut r1 = simple_fold(r0);
            while r1 != r0 {
                if r == r1 {
                    return true;
                }
                r1 = simple_fold(r1);
            }
        }
        return false;
    }
    // ranges are sorted and disjoint
    let n = runes.len() / 2;
    let (mut lo, mut hi) = (0usize, n);
    while lo < hi {
        let m = (lo + hi) / 2;
        let (a, b) = (runes[2 * m], runes[2 * m + 1]);
        if r < a {
            hi = m;
        } else if r > b {
            lo = m + 1;
        } else {
            return true;
        }
    }
    false
}

pub struct Re2 {
    prog: Prog,
    start: usize,
}

impl Re2 {
    fn add(&self, list: &mut Vec<usize>, seen: &mut [bool], pc: usize, cond: u8) {
        let mut stack = vec![pc];
        while let Some(pc) = stack.pop() {
            if seen[pc] {
                continue;
            }
            seen[pc] = true;
            match &self.prog.insts[pc] {
                Inst::Jmp(n) => stack.push(*n),
                Inst::Split(a, b) => {
                    stack.push(*b);
                    stack.push(*a);
                }
                Inst::Empty(op) => {
                    if op & !cond == 0 {
                        stack.push(pc + 1);
                    }
                }
                Inst::Fail => {}
                _ => list.push(pc),
            }
        }
    }

    /// `regexp.MatchString` / `Match` (unanchored search).
    pub fn is_match(&self, s: &[u8]) -> bool {
        let n = self.prog.insts.len();
        let step = |pos: usize| -> (Rune, usize) {
            if pos >= s.len() {
                return (-1, 0);
            }
            if s[pos] < 0x80 {
                return (Rune::from(s[pos]), 1);
            }
            decode(&s[pos..])
        };
        let mut clist: Vec<usize> = Vec::new();
        let mut nlist: Vec<usize> = Vec::new();
        let mut cseen = vec![false; n];
        let mut pos = 0usize;
        let (mut r, mut width) = step(pos);
        let mut prev: Rune = -1;
        loop {
            // A new thread starts at every position (unanchored).
            let cond = empty_op_context(prev, r);
            self.add(&mut clist, &mut cseen, self.start, cond);
            let (r1, width1) = if width > 0 {
                step(pos + width)
            } else {
                (-1, 0)
            };
            let next_cond = empty_op_context(r, r1);
            let mut nseen = vec![false; n];
            for &pc in &clist {
                let ok = match &self.prog.insts[pc] {
                    Inst::Match => return true,
                    Inst::Rune(runes, fold) => width > 0 && rune_match(runes, *fold, r),
                    Inst::Any => width > 0,
                    Inst::AnyNotNL => width > 0 && r != 0x0a,
                    _ => false,
                };
                if ok {
                    self.add(&mut nlist, &mut nseen, pc + 1, next_cond);
                }
            }
            if width == 0 {
                return false;
            }
            pos += width;
            prev = r;
            r = r1;
            width = width1;
            std::mem::swap(&mut clist, &mut nlist);
            nlist.clear();
            cseen = nseen;
        }
    }
}

fn go_err(code: &str, expr: &[u8]) -> Checked {
    match std::str::from_utf8(expr) {
        Ok(e) => Checked::Err(format!("error parsing regexp: {code}: `{e}`")),
        Err(_) => Checked::Unsupported("regexp error message contains invalid UTF-8".into()),
    }
}

/// Validate a pattern like `regexp.Compile`.
pub fn check(pat: &[u8]) -> Checked {
    match parse(pat) {
        Ok(_) => Checked::Ok,
        Err(PErr::Code(code, expr)) => go_err(code, &expr),
    }
}

/// `regexp.Compile`.
pub fn compile(pat: &[u8]) -> Result<Re2, Checked> {
    let (arena, root) = match parse(pat) {
        Ok(r) => r,
        Err(PErr::Code(code, expr)) => return Err(go_err(code, &expr)),
    };
    let node = lower(&arena, root);
    let mut prog = Prog { insts: Vec::new() };
    let m = prog.emit(Inst::Match);
    let start = prog.compile(&node, m);
    Ok(Re2 { prog, start })
}

//! Port of `text/template/parse/parse.go` (and `NumberNode` construction from `node.go`).

use crate::Error;
use crate::lex::{Item, ItemType, Lexer};
use crate::node::*;
use crate::strconv::{self, Conv, Unq};
use std::collections::{BTreeMap, BTreeSet};

/// A parsed template (Go `parse.Tree`).
#[derive(Debug, Clone)]
pub struct Tree {
    pub name: String,
    pub parse_name: String,
    pub root: List,
    pub delims: Delims,
}

/// Stack reserved for parsing (the OS commits it lazily) on top of [`STACK_PER_LEVEL`] per
/// possible nesting level (every `(` and every left delimiter may open one). Go grows its
/// stack instead; the parse runs on the caller's thread when that much is left there, else
/// on a thread with this stack (or the largest of `gostack::LARGE_STACKS` the OS grants), so
/// no depth Go parses in its 1 GB is refused.
const STACK_BASE: usize = 64 << 20;
const STACK_PER_LEVEL: usize = 64 << 10;

#[derive(Default)]
struct TreeState {
    vars: Vec<String>,
    range_depth: usize,
    action_line: usize,
    stack_depth: usize,
    nesting: usize,
}

struct Parser<'s, 'f> {
    lex: Lexer<'s>,
    token: [Item; 3],
    peek_count: usize,
    st: TreeState,
    parse_name: String,
    delims: Delims,
    funcs: &'f BTreeSet<String>,
    tree_set: BTreeMap<String, Tree>,
}

type PResult<T> = Result<T, Error>;

fn blank() -> Item {
    Item {
        typ: ItemType::Eof,
        pos: 0,
        val: String::new(),
        line: 0,
    }
}

impl<'s> Parser<'s, '_> {
    fn next(&mut self) -> Item {
        if self.peek_count > 0 {
            self.peek_count -= 1;
        } else {
            self.token[0] = self.lex.next_item();
        }
        self.token[self.peek_count].clone()
    }

    fn backup(&mut self) {
        self.peek_count += 1;
    }

    fn backup2(&mut self, t1: Item) {
        self.token[1] = t1;
        self.peek_count = 2;
    }

    fn backup3(&mut self, t2: Item, t1: Item) {
        self.token[1] = t1;
        self.token[2] = t2;
        self.peek_count = 3;
    }

    fn peek(&mut self) -> Item {
        if self.peek_count > 0 {
            return self.token[self.peek_count - 1].clone();
        }
        self.peek_count = 1;
        self.token[0] = self.lex.next_item();
        self.token[0].clone()
    }

    fn next_non_space(&mut self) -> Item {
        loop {
            let t = self.next();
            if t.typ != ItemType::Space {
                return t;
            }
        }
    }

    fn peek_non_space(&mut self) -> Item {
        let t = self.next_non_space();
        self.backup();
        t
    }

    /// Go `(*Tree).errorf`. Go splices `ParseName` into the format string, so a `%` in the
    /// name is read as a verb over the message's arguments; this port prints the name as
    /// written (the parse fails in both, only the garbled name differs).
    fn errorf(&self, msg: String) -> Error {
        Error::Go(format!(
            "template: {}:{}: {}",
            self.parse_name, self.token[0].line, msg
        ))
    }

    fn expect(&mut self, expected: ItemType, context: &str) -> PResult<Item> {
        let token = self.next_non_space();
        if token.typ != expected {
            return Err(self.unexpected(&token, context));
        }
        Ok(token)
    }

    fn expect_one_of(&mut self, e1: ItemType, e2: ItemType, context: &str) -> PResult<Item> {
        let token = self.next_non_space();
        if token.typ != e1 && token.typ != e2 {
            return Err(self.unexpected(&token, context));
        }
        Ok(token)
    }

    fn unexpected(&self, token: &Item, context: &str) -> Error {
        if token.typ == ItemType::Error {
            let mut extra = String::new();
            if self.st.action_line != 0 && self.st.action_line != token.line {
                extra = format!(
                    " in action started at {}:{}",
                    self.parse_name, self.st.action_line
                );
                if token.val.ends_with(" action") {
                    extra = extra[" in action".len()..].to_string();
                }
            }
            return self.errorf(format!("{}{}", token.go_string(), extra));
        }
        self.errorf(format!("unexpected {} in {}", token.go_string(), context))
    }

    fn has_function(&self, name: &str) -> bool {
        self.funcs.contains(name) || crate::funcs::is_builtin(name)
    }

    fn add(&mut self, name: &str, root: List) -> PResult<()> {
        let replace = match self.tree_set.get(name) {
            None => true,
            Some(t) => is_empty_tree(&t.root),
        };
        if replace {
            self.tree_set.insert(
                name.to_string(),
                Tree {
                    name: name.to_string(),
                    parse_name: self.parse_name.clone(),
                    root,
                    delims: self.delims.clone(),
                },
            );
            return Ok(());
        }
        if !is_empty_tree(&root) {
            return Err(self.errorf(format!(
                "template: multiple definition of template {}",
                crate::lex::go_quote(name)
            )));
        }
        Ok(())
    }

    fn fresh_state() -> TreeState {
        TreeState {
            vars: vec!["$".into()],
            ..TreeState::default()
        }
    }

    fn parse(&mut self) -> PResult<List> {
        let mut root = List {
            pos: self.peek().pos,
            nodes: Vec::new(),
        };
        while self.peek().typ != ItemType::Eof {
            if self.peek().typ == ItemType::LeftDelim {
                let delim = self.next();
                if self.next_non_space().typ == ItemType::Define {
                    let saved = std::mem::replace(&mut self.st, Self::fresh_state());
                    let r = self.parse_definition();
                    self.st = saved;
                    r?;
                    continue;
                }
                self.backup2(delim);
            }
            let n = self.text_or_action()?;
            match n {
                Node::End { .. } | Node::Else { .. } => {
                    return Err(self.errorf(format!("unexpected {}", n.string(&self.delims))));
                }
                _ => root.nodes.push(n),
            }
        }
        Ok(root)
    }

    fn parse_definition(&mut self) -> PResult<()> {
        let context = "define clause";
        let name = self.expect_one_of(ItemType::String, ItemType::RawString, context)?;
        let name = match strconv::unquote(&name.val) {
            Conv::Ok(s) => s,
            Conv::Err => return Err(self.errorf("invalid syntax".into())),
        };
        self.expect(ItemType::RightDelim, context)?;
        let (root, end) = self.item_list()?;
        if !matches!(end, Node::End { .. }) {
            return Err(self.errorf(format!(
                "unexpected {} in {}",
                end.string(&self.delims),
                context
            )));
        }
        self.add(&name, root)
    }

    fn item_list(&mut self) -> PResult<(List, Node)> {
        self.st.nesting += 1;
        if !gostack::has_room(STACK_PER_LEVEL) {
            return Err(stack_exhausted());
        }
        let mut list = List {
            pos: self.peek_non_space().pos,
            nodes: Vec::new(),
        };
        while self.peek_non_space().typ != ItemType::Eof {
            let n = self.text_or_action()?;
            match n {
                Node::End { .. } | Node::Else { .. } => {
                    self.st.nesting -= 1;
                    return Ok((list, n));
                }
                _ => list.nodes.push(n),
            }
        }
        Err(self.errorf("unexpected EOF".into()))
    }

    fn text_or_action(&mut self) -> PResult<Node> {
        let token = self.next_non_space();
        match token.typ {
            ItemType::Text => Ok(Node::Text {
                pos: token.pos,
                text: token.val,
            }),
            ItemType::LeftDelim => {
                self.st.action_line = token.line;
                let r = self.action();
                self.st.action_line = 0;
                r
            }
            ItemType::Comment => Ok(Node::Comment {
                pos: token.pos,
                text: token.val,
            }),
            _ => Err(self.unexpected(&token, "input")),
        }
    }

    fn action(&mut self) -> PResult<Node> {
        let token = self.next_non_space();
        match token.typ {
            ItemType::Block => return self.block_control(),
            ItemType::Break => return self.break_control(token.pos, token.line, "break"),
            ItemType::Continue => {
                return self.break_control(token.pos, token.line, "continue");
            }
            ItemType::Else => return self.else_control(),
            ItemType::End => return self.end_control(),
            ItemType::If => return self.if_control(),
            ItemType::Range => return self.range_control(),
            ItemType::Template => return self.template_control(),
            ItemType::With => return self.with_control(),
            _ => {}
        }
        self.backup();
        let token = self.peek();
        let pipe = self.pipeline("command", ItemType::RightDelim)?;
        Ok(Node::Action {
            pos: token.pos,
            line: token.line,
            pipe,
        })
    }

    fn break_control(&mut self, pos: usize, line: usize, word: &str) -> PResult<Node> {
        let token = self.next_non_space();
        if token.typ != ItemType::RightDelim {
            return Err(self.unexpected(&token, &format!("{{{{{word}}}}}")));
        }
        if self.st.range_depth == 0 {
            return Err(self.errorf(format!("{{{{{word}}}}} outside {{{{range}}}}")));
        }
        Ok(if word == "break" {
            Node::Break { pos, line }
        } else {
            Node::Continue { pos, line }
        })
    }

    fn pipeline(&mut self, context: &str, end: ItemType) -> PResult<Pipe> {
        let token = self.peek_non_space();
        let mut pipe = Pipe {
            pos: token.pos,
            line: token.line,
            is_assign: false,
            decl: Vec::new(),
            cmds: Vec::new(),
        };
        'decls: loop {
            let v = self.peek_non_space();
            if v.typ == ItemType::Variable {
                self.next();
                let token_after_variable = self.peek();
                let next = self.peek_non_space();
                if next.typ == ItemType::Assign || next.typ == ItemType::Declare {
                    pipe.is_assign = next.typ == ItemType::Assign;
                    self.next_non_space();
                    pipe.decl.push(new_variable(v.pos, &v.val));
                    self.st.vars.push(v.val.clone());
                } else if next.typ == ItemType::Char && next.val == "," {
                    self.next_non_space();
                    pipe.decl.push(new_variable(v.pos, &v.val));
                    self.st.vars.push(v.val.clone());
                    if context == "range" && pipe.decl.len() < 2 {
                        match self.peek_non_space().typ {
                            ItemType::Variable | ItemType::RightDelim | ItemType::RightParen => {
                                continue 'decls;
                            }
                            _ => {
                                return Err(
                                    self.errorf("range can only initialize variables".into())
                                );
                            }
                        }
                    }
                    return Err(self.errorf(format!("too many declarations in {context}")));
                } else if token_after_variable.typ == ItemType::Space {
                    self.backup3(v, token_after_variable);
                } else {
                    self.backup2(v);
                }
            }
            break;
        }
        loop {
            let token = self.next_non_space();
            if token.typ == end {
                self.check_pipeline(&pipe, context)?;
                return Ok(pipe);
            }
            match token.typ {
                ItemType::Bool
                | ItemType::CharConstant
                | ItemType::Complex
                | ItemType::Dot
                | ItemType::Field
                | ItemType::Identifier
                | ItemType::Number
                | ItemType::Nil
                | ItemType::RawString
                | ItemType::String
                | ItemType::Variable
                | ItemType::LeftParen => {
                    self.backup();
                    let c = self.command()?;
                    pipe.cmds.push(c);
                }
                _ => return Err(self.unexpected(&token, context)),
            }
        }
    }

    fn check_pipeline(&self, pipe: &Pipe, context: &str) -> PResult<()> {
        if pipe.cmds.is_empty() {
            return Err(self.errorf(format!("missing value for {context}")));
        }
        for (i, c) in pipe.cmds.iter().enumerate().skip(1) {
            if c.args[0].is_literal_like() {
                return Err(self.errorf(format!(
                    "non executable command in pipeline stage {}",
                    i + 1
                )));
            }
        }
        Ok(())
    }

    fn parse_control(&mut self, context: &str) -> PResult<Branch> {
        let mark = self.st.vars.len();
        let r = self.parse_control_inner(context);
        self.st.vars.truncate(mark);
        r
    }

    fn parse_control_inner(&mut self, context: &str) -> PResult<Branch> {
        let pipe = self.pipeline(context, ItemType::RightDelim)?;
        if context == "range" {
            self.st.range_depth += 1;
        }
        let (list, next) = self.item_list()?;
        if context == "range" {
            self.st.range_depth -= 1;
        }
        let mut else_list = None;
        match next {
            Node::End { .. } => {}
            Node::Else { pos, .. } => {
                if context == "if" && self.peek().typ == ItemType::If {
                    self.next();
                    let n = self.if_control()?;
                    else_list = Some(List {
                        pos,
                        nodes: vec![n],
                    });
                } else if context == "with" && self.peek().typ == ItemType::With {
                    self.next();
                    let n = self.with_control()?;
                    else_list = Some(List {
                        pos,
                        nodes: vec![n],
                    });
                } else {
                    let (l, next) = self.item_list()?;
                    if !matches!(next, Node::End { .. }) {
                        return Err(self
                            .errorf(format!("expected end; found {}", next.string(&self.delims))));
                    }
                    else_list = Some(l);
                }
            }
            _ => {}
        }
        Ok(Branch {
            pos: pipe.pos,
            line: pipe.line,
            pipe,
            list,
            else_list,
        })
    }

    fn if_control(&mut self) -> PResult<Node> {
        Ok(Node::If(self.parse_control("if")?))
    }

    fn range_control(&mut self) -> PResult<Node> {
        Ok(Node::Range(self.parse_control("range")?))
    }

    fn with_control(&mut self) -> PResult<Node> {
        Ok(Node::With(self.parse_control("with")?))
    }

    fn end_control(&mut self) -> PResult<Node> {
        let t = self.expect(ItemType::RightDelim, "end")?;
        Ok(Node::End { pos: t.pos })
    }

    fn else_control(&mut self) -> PResult<Node> {
        let peek = self.peek_non_space();
        if peek.typ == ItemType::If || peek.typ == ItemType::With {
            return Ok(Node::Else {
                pos: peek.pos,
                line: peek.line,
            });
        }
        let token = self.expect(ItemType::RightDelim, "else")?;
        Ok(Node::Else {
            pos: token.pos,
            line: token.line,
        })
    }

    fn block_control(&mut self) -> PResult<Node> {
        let context = "block clause";
        let token = self.next_non_space();
        let name = self.parse_template_name(&token, context)?;
        let pipe = self.pipeline(context, ItemType::RightDelim)?;
        let saved = std::mem::replace(&mut self.st, Self::fresh_state());
        // The block is a new Tree with its own token buffer; the outer tree's token[0]
        // (for its own error line) stays the one it read last.
        let outer_tok0 = self.token[0].clone();
        let r = self.item_list();
        let (root, end) = match r {
            Ok(x) => x,
            Err(e) => {
                self.st = saved;
                return Err(e);
            }
        };
        if !matches!(end, Node::End { .. }) {
            self.st = saved;
            self.token[0] = outer_tok0;
            return Err(self.errorf(format!(
                "unexpected {} in {}",
                end.string(&self.delims),
                context
            )));
        }
        let r = self.add(&name, root);
        self.st = saved;
        r?;
        Ok(Node::Template {
            pos: token.pos,
            line: token.line,
            name,
            pipe: Some(pipe),
        })
    }

    fn template_control(&mut self) -> PResult<Node> {
        let context = "template clause";
        let token = self.next_non_space();
        let name = self.parse_template_name(&token, context)?;
        let mut pipe = None;
        if self.next_non_space().typ != ItemType::RightDelim {
            self.backup();
            pipe = Some(self.pipeline(context, ItemType::RightDelim)?);
        }
        Ok(Node::Template {
            pos: token.pos,
            line: token.line,
            name,
            pipe,
        })
    }

    fn parse_template_name(&mut self, token: &Item, context: &str) -> PResult<String> {
        match token.typ {
            ItemType::String | ItemType::RawString => match strconv::unquote(&token.val) {
                Conv::Ok(s) => Ok(s),
                Conv::Err => Err(self.errorf("invalid syntax".into())),
            },
            _ => Err(self.unexpected(token, context)),
        }
    }

    fn command(&mut self) -> PResult<Command> {
        let pos = self.peek_non_space().pos;
        let mut cmd = Command {
            pos,
            args: Vec::new(),
        };
        loop {
            self.peek_non_space();
            if let Some(op) = self.operand()? {
                cmd.args.push(op);
            }
            let token = self.next();
            match token.typ {
                ItemType::Space => continue,
                ItemType::RightDelim | ItemType::RightParen => self.backup(),
                ItemType::Pipe => {}
                _ => return Err(self.unexpected(&token, "operand")),
            }
            break;
        }
        if cmd.args.is_empty() {
            return Err(self.errorf("empty command".into()));
        }
        Ok(cmd)
    }

    fn operand(&mut self) -> PResult<Option<Arg>> {
        let Some(node) = self.term()? else {
            return Ok(None);
        };
        if self.peek().typ == ItemType::Field {
            let pos = self.peek().pos;
            let mut fields = Vec::new();
            while self.peek().typ == ItemType::Field {
                let f = self.next().val;
                fields.push(f[1..].to_string());
            }
            let chain_string = |node: &Arg, d: &Delims| {
                let mut s = String::new();
                if let Arg::Pipe(p) = node {
                    s.push('(');
                    p.write_to(&mut s, d);
                    s.push(')');
                } else {
                    node.write_to(&mut s, d);
                }
                for f in &fields {
                    s.push('.');
                    s.push_str(f);
                }
                s
            };
            return Ok(Some(match node {
                Arg::Field { .. } => {
                    let s = chain_string(&node, &self.delims);
                    Arg::Field {
                        pos,
                        ident: s[1..].split('.').map(String::from).collect(),
                    }
                }
                Arg::Variable(_) => {
                    let s = chain_string(&node, &self.delims);
                    Arg::Variable(new_variable(pos, &s))
                }
                Arg::Bool { .. }
                | Arg::String { .. }
                | Arg::Number(_)
                | Arg::Nil { .. }
                | Arg::Dot { .. } => {
                    return Err(self.errorf(format!(
                        "unexpected . after term {}",
                        crate::lex::go_quote(&node.string(&self.delims))
                    )));
                }
                _ => Arg::Chain {
                    pos,
                    node: Box::new(node),
                    field: fields,
                },
            }));
        }
        Ok(Some(node))
    }

    fn term(&mut self) -> PResult<Option<Arg>> {
        let token = self.next_non_space();
        match token.typ {
            ItemType::Identifier => {
                if !self.has_function(&token.val) {
                    return Err(self.errorf(format!(
                        "function {} not defined",
                        crate::lex::go_quote(&token.val)
                    )));
                }
                Ok(Some(Arg::Identifier {
                    pos: token.pos,
                    ident: token.val,
                }))
            }
            ItemType::Dot => Ok(Some(Arg::Dot { pos: token.pos })),
            ItemType::Nil => Ok(Some(Arg::Nil { pos: token.pos })),
            ItemType::Variable => {
                let v = new_variable(token.pos, &token.val);
                if self.st.vars.iter().any(|n| *n == v.ident[0]) {
                    return Ok(Some(Arg::Variable(v)));
                }
                Err(self.errorf(format!(
                    "undefined variable {}",
                    crate::lex::go_quote(&v.ident[0])
                )))
            }
            ItemType::Field => Ok(Some(Arg::Field {
                pos: token.pos,
                ident: token.val[1..].split('.').map(String::from).collect(),
            })),
            ItemType::Bool => Ok(Some(Arg::Bool {
                pos: token.pos,
                val: token.val == "true",
            })),
            ItemType::CharConstant | ItemType::Complex | ItemType::Number => {
                Ok(Some(Arg::Number(self.new_number(&token)?)))
            }
            ItemType::LeftParen => {
                if self.st.stack_depth >= 10000 {
                    return Err(self.errorf("max expression depth exceeded".into()));
                }
                if !gostack::has_room(STACK_PER_LEVEL) {
                    return Err(stack_exhausted());
                }
                self.st.stack_depth += 1;
                let r = self.pipeline("parenthesized pipeline", ItemType::RightParen);
                self.st.stack_depth -= 1;
                Ok(Some(Arg::Pipe(Box::new(r?))))
            }
            ItemType::String | ItemType::RawString => match strconv::unquote(&token.val) {
                Conv::Ok(s) => Ok(Some(Arg::String {
                    pos: token.pos,
                    quoted: token.val,
                    text: s,
                })),
                Conv::Err => Err(self.errorf("invalid syntax".into())),
            },
            _ => {
                self.backup();
                Ok(None)
            }
        }
    }

    fn new_number(&self, token: &Item) -> PResult<Number> {
        let text = token.val.as_str();
        let mut n = Number {
            pos: token.pos,
            text: text.to_string(),
            ..Number::default()
        };
        match token.typ {
            ItemType::CharConstant => {
                let Some((u, used)) = strconv::unquote_char(&text[1..], b'\'') else {
                    return Err(self.errorf("invalid syntax".into()));
                };
                if &text[1 + used..] != "'" {
                    return Err(self.errorf(format!("malformed character constant: {text}")));
                }
                let r = match u {
                    Unq::Rune(c) => c as u32,
                    Unq::Byte(b) => u32::from(b),
                };
                n.int64 = i64::from(r);
                n.is_int = true;
                n.uint64 = u64::from(r);
                n.is_uint = true;
                n.float64 = f64::from(r);
                n.is_float = true;
                return Ok(n);
            }
            ItemType::Complex => {
                // fmt.Sscan(text, &n.Complex128)
                let (re, im) = sscan_complex(text).map_err(|e| self.errorf(e))?;
                n.is_complex = true;
                n.complex = (re, im);
                simplify_complex(&mut n);
                return Ok(n);
            }
            _ => {}
        }
        // Imaginary constants can only be complex unless they are zero.
        if let Some(body) = text.strip_suffix('i')
            && let Conv::Ok(f) = strconv::parse_float(body)
        {
            n.is_complex = true;
            n.complex = (0.0, f);
            simplify_complex(&mut n);
            return Ok(n);
        }
        let u = strconv::parse_uint0(text);
        if let Some(u) = u {
            n.is_uint = true;
            n.uint64 = u;
        }
        if let Some(i) = strconv::parse_int0(text) {
            n.is_int = true;
            n.int64 = i;
            if i == 0 {
                n.is_uint = true;
                n.uint64 = u.unwrap_or(0);
            }
        }
        if n.is_int {
            n.is_float = true;
            n.float64 = n.int64 as f64;
        } else if n.is_uint {
            n.is_float = true;
            n.float64 = n.uint64 as f64;
        } else {
            match strconv::parse_float(text) {
                Conv::Ok(f) => {
                    if !text.contains(['.', 'e', 'E', 'p', 'P']) {
                        return Err(self
                            .errorf(format!("integer overflow: {}", crate::lex::go_quote(text))));
                    }
                    n.is_float = true;
                    n.float64 = f;
                    if !n.is_int && go_f64_to_i64_exact(f).is_some() {
                        n.is_int = true;
                        n.int64 = go_f64_to_i64_exact(f).unwrap_or(0);
                    }
                    if !n.is_uint && go_f64_to_u64_exact(f).is_some() {
                        n.is_uint = true;
                        n.uint64 = go_f64_to_u64_exact(f).unwrap_or(0);
                    }
                }
                Conv::Err => {}
            }
        }
        if !n.is_int && !n.is_uint && !n.is_float {
            return Err(self.errorf(format!(
                "illegal number syntax: {}",
                crate::lex::go_quote(text)
            )));
        }
        Ok(n)
    }
}

/// Go `NumberNode.simplifyComplex`.
fn simplify_complex(n: &mut Number) {
    n.is_float = n.complex.1 == 0.0;
    if n.is_float {
        n.float64 = n.complex.0;
        if let Some(i) = go_f64_to_i64_exact(n.float64) {
            n.is_int = true;
            n.int64 = i;
        }
        if let Some(u) = go_f64_to_u64_exact(n.float64) {
            n.is_uint = true;
            n.uint64 = u;
        }
    }
}

/// `fmt.Sscan(text, &c)` for a `complex128` (`complexTokens` + `convertFloat`): the real and
/// imaginary parts, or Sscan's error text.
fn sscan_complex(text: &str) -> Result<(f64, f64), String> {
    const ERR_COMPLEX: &str = "syntax error scanning complex number";
    let b = text.as_bytes();
    let mut i = 0usize;
    let accept = |i: &mut usize, set: &[u8]| -> bool {
        if *i < b.len() && set.contains(&b[*i]) {
            *i += 1;
            true
        } else {
            false
        }
    };
    // floatToken
    let float_token = |i: &mut usize| -> String {
        let start = *i;
        let save = *i;
        if accept(i, b"nN") && accept(i, b"aA") && accept(i, b"nN") {
            return text[start..*i].to_string();
        }
        *i = save;
        accept(i, b"+-");
        let after_sign = *i;
        if accept(i, b"iI") && accept(i, b"nN") && accept(i, b"fF") {
            return text[start..*i].to_string();
        }
        *i = after_sign;
        let mut digits: &[u8] = b"0123456789_";
        let mut exp: &[u8] = b"eEpP";
        if accept(i, b"0") && accept(i, b"xX") {
            digits = b"0123456789aAbBcCdDeEfF_";
            exp = b"pP";
        }
        while accept(i, digits) {}
        if accept(i, b".") {
            while accept(i, digits) {}
        }
        if accept(i, exp) {
            accept(i, b"+-");
            while accept(i, b"0123456789_") {}
        }
        text[start..*i].to_string()
    };
    let parens = accept(&mut i, b"(");
    let real = float_token(&mut i);
    let sign_at = i;
    if !accept(&mut i, b"+-") {
        return Err(ERR_COMPLEX.into());
    }
    let imag = format!("{}{}", &text[sign_at..i], float_token(&mut i));
    if !accept(&mut i, b"i") {
        return Err(ERR_COMPLEX.into());
    }
    if parens && !accept(&mut i, b")") {
        return Err(ERR_COMPLEX.into());
    }
    Ok((convert_float(&real)?, convert_float(&imag)?))
}

/// fmt's `convertFloat` (64-bit): ParseFloat, with fmt's own decimal mantissa + binary
/// exponent form (`1.5p3`).
fn convert_float(s: &str) -> Result<f64, String> {
    let parse = |t: &str, shown: &str| match strconv::parse_float_full(t) {
        Ok(f) => Ok(f),
        Err(true) => Err(format!(
            "strconv.ParseFloat: parsing {}: value out of range",
            crate::lex::go_quote(shown)
        )),
        Err(false) => Err(format!(
            "strconv.ParseFloat: parsing {}: invalid syntax",
            crate::lex::go_quote(shown)
        )),
    };
    let has_x = s.contains(['x', 'X']);
    if let Some(p) = s.find('p')
        && !has_x
    {
        let f = parse(&s[..p], s)?;
        let m: i64 = s[p + 1..].parse().map_err(|_| {
            format!(
                "strconv.Atoi: parsing {}: invalid syntax",
                crate::lex::go_quote(&s[p + 1..])
            )
        })?;
        return Ok(ldexp(f, m));
    }
    parse(s, s)
}

/// Go `math.Ldexp(frac, exp)`.
fn ldexp(frac: f64, exp: i64) -> f64 {
    if frac == 0.0 || frac.is_infinite() || frac.is_nan() {
        return frac;
    }
    let e = exp.clamp(-2200, 2200) as i32;
    // Scale in steps that stay exact (powers of two).
    let mut f = frac;
    let mut e = e;
    while e > 1000 {
        f *= 2f64.powi(1000);
        e -= 1000;
    }
    while e < -1000 {
        f *= 2f64.powi(-1000);
        e += 1000;
    }
    f * 2f64.powi(e)
}

/// `float64(int64(f)) == f` (Go's conversion of an out-of-range float is
/// implementation-defined; on amd64 it yields 0x8000000000000000, which never round-trips
/// except for -2^63 itself).
fn go_f64_to_i64_exact(f: f64) -> Option<i64> {
    const TWO63: f64 = 9_223_372_036_854_775_808.0;
    if f.is_nan() || !(-TWO63..TWO63).contains(&f) {
        return None;
    }
    let i = f as i64;
    if i as f64 == f { Some(i) } else { None }
}

/// `float64(uint64(f)) == f` for amd64 semantics.
fn go_f64_to_u64_exact(f: f64) -> Option<u64> {
    const TWO63: f64 = 9_223_372_036_854_775_808.0;
    const TWO64: f64 = 18_446_744_073_709_551_616.0;
    if f.is_nan() || !(0.0..TWO64).contains(&f) {
        // Negative values convert through int64 on amd64; -0.0 round-trips as 0.
        if f == 0.0 {
            return Some(0);
        }
        if f < 0.0 && f > -TWO63 {
            let i = f as i64;
            let u = i as u64;
            if u as f64 == f {
                return Some(u);
            }
        }
        return None;
    }
    let u = f as u64;
    if u as f64 == f { Some(u) } else { None }
}

fn new_variable(pos: usize, ident: &str) -> VarNode {
    VarNode {
        pos,
        ident: ident.split('.').map(String::from).collect(),
    }
}

/// The thread's stack is used up (Go's goroutine would have grown to 1 GB): Go's fatal
/// `stack overflow` (D7: its first line and exit code 2, recorded with `godiag::crash`).
fn stack_exhausted() -> Error {
    Error::Unsupported(godiag::crash::stack_overflow())
}

/// Go `parse.Parse(name, text, "", "", funcs, builtins)`: the trees by name.
pub fn parse(
    name: &str,
    text: &str,
    left: &str,
    right: &str,
    funcs: &BTreeSet<String>,
) -> Result<BTreeMap<String, Tree>, Error> {
    let opener = if left.is_empty() { "{{" } else { left };
    let levels = text.matches('(').count() + text.matches(opener).count();
    let stack = STACK_BASE.saturating_add(levels.saturating_mul(STACK_PER_LEVEL));
    // Enough stack left on the caller's thread (the front door's command thread): no thread.
    if gostack::has_room(stack) {
        return parse_on_stack(name, text, left, right, funcs);
    }
    // Else the full estimate, then the largest the OS grants (a reservation larger than
    // memory may be refused) as long as it beats what the caller has left.
    let here = gostack::remaining();
    let sizes = std::iter::once(stack).chain(
        gostack::LARGE_STACKS
            .iter()
            .copied()
            .filter(|&s| s < stack && s > here),
    );
    std::thread::scope(|scope| {
        for size in sizes {
            let worker = std::thread::Builder::new()
                .name("gotemplate-parse".into())
                .stack_size(size)
                .spawn_scoped(scope, move || {
                    parse_on_stack(name, text, left, right, funcs)
                });
            if let Ok(h) = worker {
                return h.join().unwrap_or_else(|p| std::panic::resume_unwind(p));
            }
        }
        // No thread could be started: parse on the caller's stack (nesting is then checked
        // against its real bounds).
        parse_on_stack(name, text, left, right, funcs)
    })
}

fn parse_on_stack(
    name: &str,
    text: &str,
    left: &str,
    right: &str,
    funcs: &BTreeSet<String>,
) -> Result<BTreeMap<String, Tree>, Error> {
    let delims = Delims {
        left: if left.is_empty() {
            "{{".into()
        } else {
            left.into()
        },
        right: if right.is_empty() {
            "}}".into()
        } else {
            right.into()
        },
    };
    let mut lex = Lexer::new(text, &delims.left, &delims.right);
    let has = |n: &str| funcs.contains(n) || crate::funcs::is_builtin(n);
    lex.break_ok = !has("break");
    lex.continue_ok = !has("continue");
    let mut p = Parser {
        lex,
        token: [blank(), blank(), blank()],
        peek_count: 0,
        st: Parser::fresh_state(),
        parse_name: name.to_string(),
        delims,
        funcs,
        tree_set: BTreeMap::new(),
    };
    let root = p.parse()?;
    p.add(name, root)?;
    Ok(p.tree_set)
}

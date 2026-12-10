//! Port of `expr/parser/parser.go` (with `DisableIfOperator == false`).

use crate::ast::{Node, NodeKind};
use crate::gofmt::{FloatParse, NumErr, parse_float, parse_int, quote};
use crate::lexer::{Kind, Lexer, Next, Token};
use crate::unicode::{is_alphabetic, is_alphanumeric};

/// Located error before binding to the source.
#[derive(Clone, Debug)]
pub struct LocError {
    pub from: usize,
    pub message: String,
}

/// Construct not reproduced.
#[derive(Debug)]
pub struct Unsup(pub String);

type PResult<T> = Result<T, Unsup>;
type N = Option<Box<Node>>;

const MAX_NODES: usize = 10_000;
/// Recursion guard so deeply nested input cannot overflow the Rust stack.
const MAX_DEPTH: usize = 6000;

/// Predicate builtins and their argument kinds: (is_predicate, optional).
fn predicate_args(name: &str) -> Option<&'static [(bool, bool)]> {
    const EP: &[(bool, bool)] = &[(false, false), (true, false)];
    const EPO: &[(bool, bool)] = &[(false, false), (true, true)];
    const EPEO: &[(bool, bool)] = &[(false, false), (true, false), (false, true)];
    Some(match name {
        "all" | "none" | "any" | "one" | "filter" | "map" | "find" | "findIndex"
        | "findLast" | "findLastIndex" | "groupBy" => EP,
        "count" | "sum" => EPO,
        "sortBy" | "reduce" => EPEO,
        _ => return None,
    })
}

pub const BUILTINS: &[&str] = &[
    "all",
    "none",
    "any",
    "one",
    "filter",
    "map",
    "find",
    "findIndex",
    "findLast",
    "findLastIndex",
    "count",
    "sum",
    "groupBy",
    "sortBy",
    "reduce",
    "len",
    "type",
    "abs",
    "ceil",
    "floor",
    "round",
    "int",
    "float",
    "string",
    "trim",
    "trimPrefix",
    "trimSuffix",
    "upper",
    "lower",
    "split",
    "splitAfter",
    "replace",
    "repeat",
    "join",
    "indexOf",
    "lastIndexOf",
    "hasPrefix",
    "hasSuffix",
    "max",
    "min",
    "mean",
    "median",
    "toJSON",
    "fromJSON",
    "toBase64",
    "fromBase64",
    "now",
    "duration",
    "date",
    "timezone",
    "first",
    "last",
    "get",
    "take",
    "keys",
    "values",
    "toPairs",
    "fromPairs",
    "reverse",
    "uniq",
    "concat",
    "flatten",
    "sort",
    "bitand",
    "bitor",
    "bitxor",
    "bitnand",
    "bitnot",
    "bitshl",
    "bitshr",
    "bitushr",
];

fn unary_prec(op: &str) -> Option<i32> {
    match op {
        "not" | "!" => Some(50),
        "-" | "+" => Some(90),
        _ => None,
    }
}

/// (precedence, right-associative)
fn binary_op(op: &str) -> Option<(i32, bool)> {
    Some(match op {
        "|" => (0, false),
        "or" | "||" => (10, false),
        "and" | "&&" => (15, false),
        "==" | "!=" | "<" | ">" | ">=" | "<=" | "in" | "matches" | "contains" | "startsWith"
        | "endsWith" => (20, false),
        ".." => (25, false),
        "+" | "-" => (30, false),
        "*" | "/" | "%" => (60, false),
        "**" | "^" => (100, true),
        "??" => (500, false),
        _ => return None,
    })
}

fn is_comparison(op: &str) -> bool {
    matches!(op, "<" | ">" | ">=" | "<=")
}

fn allowed_negate_suffix(op: &str) -> bool {
    matches!(
        op,
        "contains" | "matches" | "startsWith" | "endsWith" | "in"
    )
}

pub fn is_valid_identifier(s: &str) -> bool {
    let mut it = s.chars();
    match it.next() {
        Some(h) if is_alphabetic(h) => it.all(is_alphanumeric),
        _ => false,
    }
}

pub struct Parser<'a> {
    lexer: Lexer<'a>,
    current: Token,
    stashed: Token,
    has_stash: bool,
    err: Option<LocError>,
    node_count: usize,
    depth: usize,
    /// Predicate nesting (`Parser.depth` in Go).
    pred_depth: usize,
}

pub fn parse(input: &str) -> PResult<Result<Node, LocError>> {
    let mut p = Parser {
        lexer: Lexer::new(input),
        current: Token::zero(),
        stashed: Token::zero(),
        has_stash: false,
        err: None,
        node_count: 0,
        depth: 0,
        pred_depth: 0,
    };
    p.next()?;
    let node = p.parse_sequence_expression()?;
    if !p.current.is(Kind::Eof) {
        let t = p.render_current()?;
        p.error(format!("unexpected token {t}"));
    }
    if let Some(e) = p.err {
        return Ok(Err(e));
    }
    match node {
        Some(n) => Ok(Ok(*n)),
        None => Err(Unsup("internal: nil node without error".into())),
    }
}

impl<'a> Parser<'a> {
    fn render(&self, t: &Token) -> PResult<String> {
        t.render()
            .ok_or_else(|| Unsup("token value is not UTF-8".into()))
    }

    fn render_current(&self) -> PResult<String> {
        self.render(&self.current)
    }

    fn error(&mut self, msg: String) {
        let from = self.current.from;
        self.error_at(from, msg);
    }

    fn error_at(&mut self, from: usize, msg: String) {
        if self.err.is_none() {
            self.err = Some(LocError { from, message: msg });
        }
    }

    fn next(&mut self) -> PResult<()> {
        if self.has_stash {
            self.current = self.stashed.clone();
            self.has_stash = false;
            return Ok(());
        }
        match self.lexer.next_token() {
            Next::Token(t) => self.current = t,
            Next::Eof => self.error("unexpected end of expression".into()),
            Next::Err(e) => {
                self.err = Some(LocError {
                    from: e.from,
                    message: e.message,
                })
            }
        }
        Ok(())
    }

    fn expect(&mut self, kind: Kind, value: Option<&str>) -> PResult<()> {
        let ok = match value {
            Some(v) => self.current.is_v(kind, v),
            None => self.current.is(kind),
        };
        if ok {
            return self.next();
        }
        let t = self.render_current()?;
        self.error(format!("unexpected token {t}"));
        Ok(())
    }

    fn create(&mut self, kind: NodeKind, loc: usize) -> N {
        self.node_count += 1;
        if self.node_count > MAX_NODES {
            self.error("compilation failed: expression exceeds maximum allowed nodes".into());
            return None;
        }
        if self.err.is_some() {
            return None;
        }
        Some(Box::new(Node::new(kind, loc)))
    }

    fn parse_sequence_expression(&mut self) -> PResult<N> {
        let first = self.parse_expression(0)?;
        let first_loc = first.as_ref().map(|n| n.loc);
        let mut nodes: Vec<N> = vec![first];
        while self.current.is_v(Kind::Operator, ";") && self.err.is_none() {
            self.next()?;
            if self.current.is(Kind::Eof) {
                break;
            }
            let n = self.parse_expression(0)?;
            nodes.push(n);
        }
        if nodes.len() == 1 {
            return Ok(nodes.pop().flatten());
        }
        // nodes[0].Location() would panic in Go on a nil node; with an error
        // set Go's createNode returns nil before that matters only if err is
        // set... but Location() is evaluated first.
        let Some(loc) = first_loc else {
            return Err(Unsup("nil first node in sequence".into()));
        };
        let mut v = Vec::with_capacity(nodes.len());
        for n in nodes {
            match n {
                Some(n) => v.push(*n),
                None => {
                    // only possible when an error is set; createNode returns nil
                    self.node_count += 1;
                    if self.err.is_none() {
                        return Err(Unsup("internal: nil sequence item".into()));
                    }
                    return Ok(None);
                }
            }
        }
        Ok(self.create(NodeKind::Seq(v), loc))
    }

    fn parse_expression(&mut self, precedence: i32) -> PResult<N> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Unsup("expression nesting too deep".into()));
        }
        let r = self.parse_expression_inner(precedence);
        self.depth -= 1;
        r
    }

    fn parse_expression_inner(&mut self, precedence: i32) -> PResult<N> {
        if self.err.is_some() {
            return Ok(None);
        }
        if precedence == 0 && self.current.is_v(Kind::Operator, "let") {
            return self.parse_variable_declaration();
        }
        if precedence == 0 && self.current.is_v(Kind::Operator, "if") {
            return self.parse_conditional_if();
        }
        let mut node_left = self.parse_primary()?;
        let mut prev_operator = String::new();
        let mut op_token = self.current.clone();
        while op_token.is(Kind::Operator) && self.err.is_none() {
            let negate = op_token.is_v(Kind::Operator, "not");
            let mut not_token = Token::zero();
            if negate {
                let backup = self.current.clone();
                self.next()?;
                if allowed_negate_suffix(self.current.val()) {
                    match binary_op(self.current.val()) {
                        Some((prec, _)) if prec >= precedence => {
                            not_token = self.current.clone();
                            op_token = self.current.clone();
                        }
                        _ => {
                            self.has_stash = true;
                            self.stashed = self.current.clone();
                            self.current = backup;
                            break;
                        }
                    }
                } else {
                    let t = self.render_current()?;
                    self.error(format!("unexpected token {t}"));
                    break;
                }
            }
            let opv = op_token.val().to_string();
            if let Some((prec, right)) = binary_op(&opv)
                && prec >= precedence
            {
                self.next()?;
                if opv == "|" {
                    let ident = self.current.clone();
                    self.expect(Kind::Identifier, None)?;
                    let left = node_left.take();
                    node_left = self.parse_call(ident, vec![left], true)?;
                    prev_operator = opv;
                    op_token = self.current.clone();
                    continue;
                }
                if prev_operator == "??" && opv != "??" && !op_token.is_v(Kind::Bracket, "(") {
                    self.error_at(
                        op_token.from,
                        format!(
                            "Operator ({opv}) and coalesce expressions (??) cannot be mixed. Wrap either by parentheses."
                        ),
                    );
                    break;
                }
                if is_comparison(&opv) {
                    node_left = self.parse_comparison(node_left, op_token.clone(), prec)?;
                    prev_operator = opv;
                    op_token = self.current.clone();
                    continue;
                }
                let node_right = if right {
                    self.parse_expression(prec)?
                } else {
                    self.parse_expression(prec + 1)?
                };
                let made = match (node_left.take(), node_right) {
                    (Some(l), Some(r)) => self.create(
                        NodeKind::Binary {
                            op: opv.clone(),
                            left: l,
                            right: r,
                        },
                        op_token.from,
                    ),
                    _ => {
                        self.create_nil();
                        None
                    }
                };
                node_left = made;
                if node_left.is_none() {
                    return Ok(None);
                }
                if negate {
                    let inner = node_left.take();
                    node_left = match inner {
                        Some(n) => self.create(
                            NodeKind::Unary {
                                op: "not".into(),
                                node: n,
                            },
                            not_token.from,
                        ),
                        None => None,
                    };
                    if node_left.is_none() {
                        return Ok(None);
                    }
                }
                prev_operator = opv;
                op_token = self.current.clone();
                continue;
            }
            break;
        }
        if precedence == 0 {
            node_left = self.parse_conditional(node_left)?;
        }
        Ok(node_left)
    }

    /// createNode with a nil child: counts the node; returns nil (an error is
    /// necessarily set when a child is nil).
    fn create_nil(&mut self) {
        self.node_count += 1;
        if self.node_count > MAX_NODES {
            self.error("compilation failed: expression exceeds maximum allowed nodes".into());
        }
    }

    fn parse_variable_declaration(&mut self) -> PResult<N> {
        self.expect(Kind::Operator, Some("let"))?;
        let name = self.current.clone();
        self.expect(Kind::Identifier, None)?;
        self.expect(Kind::Operator, Some("="))?;
        let value = self.parse_expression(0)?;
        self.expect(Kind::Operator, Some(";"))?;
        let node = self.parse_sequence_expression()?;
        match (value, node) {
            (Some(v), Some(e)) => Ok(self.create(
                NodeKind::VarDecl {
                    name: name.val().to_string(),
                    value: v,
                    expr: e,
                },
                name.from,
            )),
            _ => {
                self.create_nil();
                Ok(None)
            }
        }
    }

    fn parse_conditional_if(&mut self) -> PResult<N> {
        self.next()?;
        if self.err.is_some() {
            return Ok(None);
        }
        let cond = self.parse_expression(0)?;
        self.expect(Kind::Bracket, Some("{"))?;
        let e1 = self.parse_sequence_expression()?;
        self.expect(Kind::Bracket, Some("}"))?;
        self.expect(Kind::Operator, Some("else"))?;
        let e2 = if self.current.is_v(Kind::Operator, "if") {
            self.parse_conditional_if()?
        } else {
            self.expect(Kind::Bracket, Some("{"))?;
            let e = self.parse_sequence_expression()?;
            self.expect(Kind::Bracket, Some("}"))?;
            e
        };
        match (cond, e1, e2) {
            (Some(c), Some(a), Some(b)) if self.err.is_none() => Ok(Some(Box::new(Node::new(
                NodeKind::Cond {
                    ternary: false,
                    cond: c,
                    e1: a,
                    e2: b,
                },
                0,
            )))),
            _ => {
                if self.err.is_none() {
                    return Err(Unsup("internal: nil if branch".into()));
                }
                Ok(None)
            }
        }
    }

    fn parse_conditional(&mut self, mut node: N) -> PResult<N> {
        while self.current.is_v(Kind::Operator, "?") && self.err.is_none() {
            self.next()?;
            let (e1, e2);
            if !self.current.is_v(Kind::Operator, ":") {
                e1 = self.parse_expression(0)?;
                self.expect(Kind::Operator, Some(":"))?;
                e2 = self.parse_expression(0)?;
                let loc = self.current.from;
                node = match (node.take(), e1, e2) {
                    (Some(c), Some(a), Some(b)) => self.create(
                        NodeKind::Cond {
                            ternary: true,
                            cond: c,
                            e1: a,
                            e2: b,
                        },
                        loc,
                    ),
                    _ => {
                        self.create_nil();
                        None
                    }
                };
            } else {
                self.next()?;
                e2 = self.parse_expression(0)?;
                let loc = self.current.from;
                node = match (node.take(), e2) {
                    (Some(c), Some(b)) => {
                        let a = c.clone();
                        self.create(
                            NodeKind::Cond {
                                ternary: true,
                                cond: c,
                                e1: a,
                                e2: b,
                            },
                            loc,
                        )
                    }
                    _ => {
                        self.create_nil();
                        None
                    }
                };
            }
            if node.is_none() {
                return Ok(None);
            }
        }
        Ok(node)
    }

    fn parse_primary(&mut self) -> PResult<N> {
        let token = self.current.clone();
        if token.is(Kind::Operator)
            && let Some(prec) = unary_prec(token.val())
        {
            self.next()?;
            let expr = self.parse_expression(prec)?;
            let node = match expr {
                Some(e) => self.create(
                    NodeKind::Unary {
                        op: token.val().to_string(),
                        node: e,
                    },
                    token.from,
                ),
                None => {
                    self.create_nil();
                    None
                }
            };
            if node.is_none() {
                return Ok(None);
            }
            return self.parse_postfix_expression(node);
        }
        if token.is_v(Kind::Bracket, "(") {
            self.next()?;
            let expr = self.parse_sequence_expression()?;
            self.expect(Kind::Bracket, Some(")"))?;
            return self.parse_postfix_expression(expr);
        }
        if self.pred_depth > 0
            && (token.is_v(Kind::Operator, "#") || token.is_v(Kind::Operator, "."))
        {
            let mut name = String::new();
            if token.is_v(Kind::Operator, "#") {
                self.next()?;
                if self.current.is(Kind::Identifier) {
                    name = self.current.val().to_string();
                    self.next()?;
                }
            }
            let node = self.create(NodeKind::Pointer(name), token.from);
            if node.is_none() {
                return Ok(None);
            }
            return self.parse_postfix_expression(node);
        }
        if token.is_v(Kind::Operator, "::") {
            self.next()?;
            let t = self.current.clone();
            self.expect(Kind::Identifier, None)?;
            let call = self.parse_call(t, vec![], false)?;
            return self.parse_postfix_expression(call);
        }
        self.parse_secondary()
    }

    fn parse_secondary(&mut self) -> PResult<N> {
        let token = self.current.clone();
        let node: N;
        match token.kind {
            Kind::Identifier => {
                self.next()?;
                match token.val() {
                    "true" => return Ok(self.create(NodeKind::Bool(true), token.from)),
                    "false" => return Ok(self.create(NodeKind::Bool(false), token.from)),
                    "nil" => return Ok(self.create(NodeKind::Nil, token.from)),
                    _ => {
                        if self.current.is_v(Kind::Bracket, "(") {
                            node = self.parse_call(token, vec![], true)?;
                        } else {
                            node =
                                self.create(NodeKind::Ident(token.val().to_string()), token.from);
                            if node.is_none() {
                                return Ok(None);
                            }
                        }
                    }
                }
            }
            Kind::Number => {
                self.next()?;
                let value: String = token.val().chars().filter(|c| *c != '_').collect();
                let lower = value.to_ascii_lowercase();
                let mut n: N;
                if lower.starts_with("0x") {
                    n = self.int_node(parse_int(&value, true), "hex", &value)?;
                } else if lower.contains('.') || lower.contains('e') {
                    match parse_float(&value) {
                        FloatParse::Ok(f) => {
                            let loc = self.current.from;
                            n = self.create(NodeKind::Float(f), loc);
                        }
                        FloatParse::Syntax => {
                            self.error(format!(
                                "invalid float literal: strconv.ParseFloat: parsing {}: invalid syntax",
                                quote(&value)
                            ));
                            n = None;
                        }
                        FloatParse::Range => {
                            self.error(format!(
                                "invalid float literal: strconv.ParseFloat: parsing {}: value out of range",
                                quote(&value)
                            ));
                            n = None;
                        }
                        FloatParse::Unsupported => {
                            return Err(Unsup("float literal".into()));
                        }
                    }
                } else if lower.starts_with("0b") {
                    n = self.int_node(parse_int(&value, true), "binary", &value)?;
                } else if lower.starts_with("0o") {
                    n = self.int_node(parse_int(&value, true), "octal", &value)?;
                } else {
                    n = self.int_node(parse_int(&value, false), "integer", &value)?;
                }
                if let Some(x) = n.as_mut() {
                    x.loc = token.from;
                }
                return Ok(n);
            }
            Kind::String => {
                self.next()?;
                node = self.create(NodeKind::Str(token.value.clone()), token.from);
                if node.is_none() {
                    return Ok(None);
                }
            }
            Kind::Bytes => {
                self.next()?;
                node = self.create(NodeKind::Bytes(token.value.clone()), token.from);
                if node.is_none() {
                    return Ok(None);
                }
            }
            _ => {
                if token.is_v(Kind::Bracket, "[") {
                    node = self.parse_array_expression(token)?;
                } else if token.is_v(Kind::Bracket, "{") {
                    node = self.parse_map_expression(token)?;
                } else {
                    let t = self.render(&token)?;
                    self.error(format!("unexpected token {t}"));
                    node = None;
                }
            }
        }
        self.parse_postfix_expression(node)
    }

    fn int_node(&mut self, r: Result<i64, NumErr>, what: &str, value: &str) -> PResult<N> {
        match r {
            Ok(v) => {
                let loc = self.current.from;
                Ok(self.create(NodeKind::Int(v), loc))
            }
            Err(e) => {
                let why = match e {
                    NumErr::Syntax => "invalid syntax",
                    NumErr::Range => "value out of range",
                };
                self.error(format!(
                    "invalid {what} literal: strconv.ParseInt: parsing {}: {why}",
                    quote(value)
                ));
                // toIntegerNode(0) -> createNode -> nil (error set)
                self.create_nil();
                Ok(None)
            }
        }
    }

    fn parse_call(
        &mut self,
        token: Token,
        mut arguments: Vec<N>,
        check_overrides: bool,
    ) -> PResult<N> {
        let name = token.val().to_string();
        // Config.IsOverridden: only `Env` (a field of the environment struct).
        let is_overridden = check_overrides && name == "Env";
        if let Some(specs) = predicate_args(&name)
            && !is_overridden
        {
            self.expect(Kind::Bracket, Some("("))?;
            let specs = &specs[arguments.len().min(specs.len())..];
            let nspecs = specs.len();
            for (i, (is_pred, optional)) in specs.iter().enumerate() {
                if *optional {
                    if self.current.is_v(Kind::Bracket, ")") {
                        break;
                    }
                } else if self.current.is_v(Kind::Bracket, ")") {
                    self.error(format!("expected at least {nspecs} arguments"));
                }
                if i > 0 {
                    self.expect(Kind::Operator, Some(","))?;
                }
                let n = if *is_pred {
                    self.parse_predicate()?
                } else {
                    self.parse_expression(0)?
                };
                arguments.push(n);
            }
            if self.current.is_v(Kind::Operator, ",") {
                self.next()?;
            }
            self.expect(Kind::Bracket, Some(")"))?;
            return Ok(self.make_with_args(
                arguments,
                |args| Node::builtin(&name, args),
                token.from,
            ));
        }
        if BUILTINS.contains(&name.as_str()) && !is_overridden {
            let args = self.parse_arguments(arguments)?;
            return Ok(self.make_with_args(
                args,
                |args| Node::builtin(&name, args),
                token.from,
            ));
        }
        let callee = self.create(NodeKind::Ident(name.clone()), token.from);
        let Some(callee) = callee else {
            return Ok(None);
        };
        let args = self.parse_arguments(std::mem::take(&mut arguments))?;
        Ok(self.make_with_args(args, |args| NodeKind::Call { callee, args }, token.from))
    }

    fn make_with_args(
        &mut self,
        args: Vec<N>,
        mk: impl FnOnce(Vec<Node>) -> NodeKind,
        loc: usize,
    ) -> N {
        let mut v = Vec::with_capacity(args.len());
        for a in args {
            match a {
                Some(a) => v.push(*a),
                None => {
                    self.create_nil();
                    return None;
                }
            }
        }
        self.create(mk(v), loc)
    }

    fn parse_predicate(&mut self) -> PResult<N> {
        let start = self.current.from;
        let mut with_brackets = false;
        if self.current.is_v(Kind::Bracket, "{") {
            self.next()?;
            with_brackets = true;
        }
        self.pred_depth += 1;
        let node = if with_brackets {
            self.parse_sequence_expression()?
        } else {
            let n = self.parse_expression(0)?;
            if self.current.is_v(Kind::Operator, ";") {
                self.error("wrap predicate with brackets { and }".into());
            }
            n
        };
        self.pred_depth -= 1;
        if with_brackets {
            self.expect(Kind::Bracket, Some("}"))?;
        }
        match node {
            Some(n) => Ok(self.create(NodeKind::Predicate(n), start)),
            None => {
                self.create_nil();
                Ok(None)
            }
        }
    }

    fn parse_arguments(&mut self, mut arguments: Vec<N>) -> PResult<Vec<N>> {
        let offset = arguments.len();
        self.expect(Kind::Bracket, Some("("))?;
        while !self.current.is_v(Kind::Bracket, ")") && self.err.is_none() {
            if arguments.len() > offset {
                self.expect(Kind::Operator, Some(","))?;
            }
            if self.current.is_v(Kind::Bracket, ")") {
                break;
            }
            let n = self.parse_expression(0)?;
            arguments.push(n);
        }
        self.expect(Kind::Bracket, Some(")"))?;
        Ok(arguments)
    }

    fn parse_array_expression(&mut self, token: Token) -> PResult<N> {
        let mut nodes: Vec<N> = Vec::new();
        self.expect(Kind::Bracket, Some("["))?;
        while !self.current.is_v(Kind::Bracket, "]") && self.err.is_none() {
            if !nodes.is_empty() {
                self.expect(Kind::Operator, Some(","))?;
                if self.current.is_v(Kind::Bracket, "]") {
                    break;
                }
            }
            let n = self.parse_expression(0)?;
            nodes.push(n);
        }
        self.expect(Kind::Bracket, Some("]"))?;
        Ok(self.make_with_args(nodes, NodeKind::Array, token.from))
    }

    fn parse_map_expression(&mut self, token: Token) -> PResult<N> {
        self.expect(Kind::Bracket, Some("{"))?;
        let mut nodes: Vec<N> = Vec::new();
        while !self.current.is_v(Kind::Bracket, "}") && self.err.is_none() {
            if !nodes.is_empty() {
                self.expect(Kind::Operator, Some(","))?;
                if self.current.is_v(Kind::Bracket, "}") {
                    break;
                }
                if self.current.is_v(Kind::Operator, ",") {
                    let t = self.render_current()?;
                    self.error(format!("unexpected token {t}"));
                }
            }
            let key: N;
            if self.current.is(Kind::Number)
                || self.current.is(Kind::String)
                || self.current.is(Kind::Identifier)
            {
                let s = self.current.value.clone();
                let loc = self.current.from;
                key = self.create(NodeKind::Str(s), loc);
                if key.is_none() {
                    return Ok(None);
                }
                self.next()?;
            } else if self.current.is_v(Kind::Bracket, "(") {
                key = self.parse_expression(0)?;
            } else {
                let t = self.render_current()?;
                self.error(format!(
                    "a map key must be a quoted string, a number, a identifier, or an expression enclosed in parentheses (unexpected token {t})"
                ));
                key = None;
            }
            self.expect(Kind::Operator, Some(":"))?;
            let value = self.parse_expression(0)?;
            let pair = match (key, value) {
                (Some(k), Some(v)) => self.create(NodeKind::Pair { key: k, value: v }, token.from),
                _ => {
                    self.create_nil();
                    None
                }
            };
            if pair.is_none() {
                return Ok(None);
            }
            nodes.push(pair);
        }
        self.expect(Kind::Bracket, Some("}"))?;
        Ok(self.make_with_args(nodes, NodeKind::Map, token.from))
    }

    fn parse_postfix_expression(&mut self, mut node: N) -> PResult<N> {
        let mut postfix = self.current.clone();
        while (postfix.is(Kind::Operator) || postfix.is(Kind::Bracket)) && self.err.is_none() {
            let optional = postfix.val() == "?.";
            if postfix.val() == "." || postfix.val() == "?." {
                self.next()?;
                let prop_token = self.current.clone();
                if optional && prop_token.is_v(Kind::Bracket, "[") {
                    postfix = prop_token;
                    node = self.parse_index(node, &postfix, optional)?;
                    if node.is_none() && self.err.is_none() {
                        return Ok(None);
                    }
                    if node.is_none() {
                        return Ok(None);
                    }
                    postfix = self.current.clone();
                    continue;
                }
                self.next()?;
                if prop_token.kind != Kind::Identifier
                    && (prop_token.kind != Kind::Operator || !is_valid_identifier(prop_token.val()))
                {
                    self.error("expected name".into());
                }
                let property =
                    self.create(NodeKind::Str(prop_token.value.clone()), prop_token.from);
                let Some(property) = property else {
                    return Ok(None);
                };
                let Some(base) = node.take() else {
                    return Err(Unsup("internal: nil member base".into()));
                };
                let (base, is_chain) = match base.kind {
                    NodeKind::Chain(inner) => (inner, true),
                    _ => (base, false),
                };
                // createMemberNode
                self.node_count += 1;
                if self.node_count > MAX_NODES {
                    self.error(
                        "compilation failed: expression exceeds maximum allowed nodes".into(),
                    );
                    return Ok(None);
                }
                if self.err.is_some() {
                    return Ok(None);
                }
                let mut member = Node::new(
                    NodeKind::Member {
                        node: base,
                        prop: property,
                        optional,
                        method: false,
                    },
                    prop_token.from,
                );
                let mut out: Box<Node>;
                if self.current.is_v(Kind::Bracket, "(") {
                    if let NodeKind::Member { method, .. } = &mut member.kind {
                        *method = true;
                    }
                    let args = self.parse_arguments(vec![])?;
                    let callee = Box::new(member);
                    let made = self.make_with_args(
                        args,
                        |args| NodeKind::Call { callee, args },
                        prop_token.from,
                    );
                    let Some(m) = made else {
                        return Ok(None);
                    };
                    out = m;
                } else {
                    out = Box::new(member);
                }
                if is_chain || optional {
                    let made = self.create(NodeKind::Chain(out), prop_token.from);
                    let Some(m) = made else {
                        return Ok(None);
                    };
                    out = m;
                }
                node = Some(out);
            } else if postfix.val() == "[" {
                node = self.parse_index(node, &postfix, optional)?;
                if node.is_none() {
                    return Ok(None);
                }
            } else {
                break;
            }
            postfix = self.current.clone();
        }
        Ok(node)
    }

    /// The `[` branch of parsePostfixExpression.
    fn parse_index(&mut self, node: N, postfix: &Token, optional: bool) -> PResult<N> {
        self.next()?;
        if self.current.is_v(Kind::Operator, ":") {
            self.next()?;
            let mut to = None;
            if !self.current.is_v(Kind::Bracket, "]") {
                to = self.parse_expression(0)?;
            }
            let made = match node {
                Some(n) => {
                    if to.is_none() && self.err.is_some() {
                        self.create_nil();
                        None
                    } else {
                        self.create(
                            NodeKind::Slice {
                                node: n,
                                from: None,
                                to,
                            },
                            postfix.from,
                        )
                    }
                }
                None => {
                    self.create_nil();
                    None
                }
            };
            if made.is_none() {
                return Ok(None);
            }
            self.expect(Kind::Bracket, Some("]"))?;
            return Ok(made);
        }
        let from = self.parse_expression(0)?;
        if self.current.is_v(Kind::Operator, ":") {
            self.next()?;
            let mut to = None;
            if !self.current.is_v(Kind::Bracket, "]") {
                to = self.parse_expression(0)?;
            }
            let made = match (node, from) {
                (Some(n), Some(f)) if self.err.is_none() => self.create(
                    NodeKind::Slice {
                        node: n,
                        from: Some(f),
                        to,
                    },
                    postfix.from,
                ),
                _ => {
                    self.create_nil();
                    None
                }
            };
            if made.is_none() {
                return Ok(None);
            }
            self.expect(Kind::Bracket, Some("]"))?;
            return Ok(made);
        }
        let made = match (node, from) {
            (Some(n), Some(f)) => self.create(
                NodeKind::Member {
                    node: n,
                    prop: f,
                    optional,
                    method: false,
                },
                postfix.from,
            ),
            _ => {
                self.create_nil();
                None
            }
        };
        let Some(mut made) = made else {
            return Ok(None);
        };
        if optional {
            let c = self.create(NodeKind::Chain(made), postfix.from);
            let Some(c) = c else {
                return Ok(None);
            };
            made = c;
        }
        self.expect(Kind::Bracket, Some("]"))?;
        Ok(Some(made))
    }

    fn parse_comparison(&mut self, left: N, token: Token, precedence: i32) -> PResult<N> {
        let mut left = left;
        let mut token = token;
        let mut root: N = None;
        loop {
            let comparator = self.parse_expression(precedence + 1)?;
            let cmp = match (left.take(), comparator.clone()) {
                (Some(l), Some(r)) => self.create(
                    NodeKind::Binary {
                        op: token.val().to_string(),
                        left: l,
                        right: r,
                    },
                    token.from,
                ),
                _ => {
                    self.create_nil();
                    None
                }
            };
            let Some(cmp) = cmp else {
                return Ok(None);
            };
            root = match root {
                None => Some(cmp),
                Some(r) => {
                    let n = self.create(
                        NodeKind::Binary {
                            op: "&&".into(),
                            left: r,
                            right: cmp,
                        },
                        token.from,
                    );
                    if n.is_none() {
                        return Ok(None);
                    }
                    n
                }
            };
            left = comparator;
            token = self.current.clone();
            if !(token.is(Kind::Operator) && is_comparison(token.val()) && self.err.is_none()) {
                break;
            }
            self.next()?;
        }
        Ok(root)
    }
}

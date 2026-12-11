//! Port of `expr/compiler`: turns the checked, optimized tree into the
//! bytecode `vm` runs, with one source location per instruction (runtime
//! errors are attributed to the instruction that panicked).

use crate::ast::{Node, NodeKind};
use crate::builtins;
use crate::parser::Unsup;
use crate::types::{Kind, Type};
use crate::value::V;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Push,
    Int,
    Pop,
    Store,
    LoadVar,
    LoadConst,
    LoadEnv,
    Fetch,
    Method,
    True,
    False,
    Nil,
    Negate,
    Not,
    Equal,
    EqualInt,
    EqualString,
    Jump,
    JumpIfTrue,
    JumpIfFalse,
    JumpIfNil,
    JumpIfNotNil,
    JumpIfEnd,
    JumpBackward,
    In,
    Less,
    More,
    LessOrEqual,
    MoreOrEqual,
    Add,
    Subtract,
    Multiply,
    Divide,
    Modulo,
    Exponent,
    Range,
    Matches,
    MatchesConst,
    Contains,
    StartsWith,
    EndsWith,
    Slice,
    Call,
    CallFunc,
    CallTyped,
    CallBuiltin1,
    CallSafe,
    Array,
    Map,
    Len,
    Cast,
    Deref,
    IncrementIndex,
    DecrementIndex,
    IncrementCount,
    GetIndex,
    GetCount,
    GetLen,
    GetAcc,
    SetAcc,
    SetIndex,
    Pointer,
    Throw,
    Create,
    GroupBy,
    SortBy,
    Sort,
    Begin,
    End,
}

/// Program constants.
#[derive(Clone, Debug)]
pub enum Const {
    Value(V),
    /// A method of the receiver type (`runtime.Method`).
    Method(&'static str),
    /// A compiled regular expression (pattern).
    Regex(Vec<u8>),
    /// An `error` value thrown by `OpThrow`.
    Error(&'static str),
    /// A `Safe` builtin (by index).
    SafeFn(usize),
    /// The function type an `OpCallTyped` asserts (`vm.FuncTypes[i]`).
    Sig(Type),
}

pub struct Program {
    pub ops: Vec<Op>,
    pub args: Vec<i64>,
    pub locs: Vec<usize>,
    pub consts: Vec<Const>,
    pub variables: usize,
}

const PLACEHOLDER: i64 = 12345;

struct Compiler {
    p: Program,
    /// Locations of the nodes being compiled (innermost last).
    locs: Vec<usize>,
    /// Whether each node being compiled is a `??` binary node.
    nullish: Vec<bool>,
    scopes: Vec<(String, usize)>,
    chains: Vec<Vec<usize>>,
}

pub fn compile(tree: &Node) -> Result<Program, Unsup> {
    let mut c = Compiler {
        p: Program {
            ops: Vec::new(),
            args: Vec::new(),
            locs: Vec::new(),
            consts: Vec::new(),
            variables: 0,
        },
        locs: Vec::new(),
        nullish: Vec::new(),
        scopes: Vec::new(),
        chains: Vec::new(),
    };
    c.compile(tree)?;
    // AsBool: OpCast 3 with the zero location.
    c.emit_at(0, Op::Cast, 3);
    c.thread_jumps();
    Ok(c.p)
}

/// Function types `OpCallTyped` handles (vm/func_types), receiver removed.
fn is_typed_func(ins: &[Type], outs: &[Type]) -> bool {
    if outs.len() != 1 {
        return false;
    }
    let out = &outs[0];
    match ins {
        [] => {
            matches!(
                out,
                Type::Duration
                    | Type::Month
                    | Type::Time
                    | Type::Weekday
                    | Type::Any
                    | Type::Bool
                    | Type::Uint8
                    | Type::Float64
                    | Type::Int
                    | Type::Int64
                    | Type::String
            ) || *out == Type::any_slice()
                || *out == Type::slice(Type::Uint8)
                || *out == Type::map(Type::String, Type::Any)
        }
        [Type::Duration] => matches!(out, Type::Duration | Type::Time),
        [Type::Time] => matches!(out, Type::Duration | Type::Bool),
        [Type::String] => {
            matches!(out, Type::Bool | Type::Float64 | Type::Int | Type::String)
                || *out == Type::slice(Type::Uint8)
                || *out == Type::slice(Type::String)
        }
        [Type::Any] => {
            matches!(
                out,
                Type::Any | Type::Bool | Type::Float64 | Type::Int | Type::String
            ) || *out == Type::any_slice()
                || *out == Type::map(Type::String, Type::Any)
        }
        [Type::Int] => matches!(out, Type::Bool | Type::Float64 | Type::Int | Type::String),
        [Type::Bool] => matches!(out, Type::Bool | Type::Float64 | Type::Int | Type::String),
        [Type::Float64] => matches!(out, Type::Bool | Type::Float64 | Type::Int | Type::String),
        [Type::Int, Type::Int] => matches!(out, Type::Bool | Type::Int | Type::String),
        [Type::String, Type::String] => matches!(out, Type::Bool | Type::String),
        [Type::String, Type::Int] => matches!(out, Type::Int),
        [Type::String, Type::Uint8] => matches!(out, Type::Int),
        [Type::Bool, Type::Bool] => matches!(out, Type::Bool),
        [Type::Float64, Type::Float64] => matches!(out, Type::Bool),
        [Type::Any, Type::Any] => {
            matches!(out, Type::Any | Type::Bool | Type::String) || *out == Type::any_slice()
        }
        [Type::Uint8] => matches!(out, Type::Uint8),
        [a] if *a == Type::any_slice() => {
            matches!(out, Type::Any)
                || *out == Type::any_slice()
                || *out == Type::map(Type::String, Type::Any)
        }
        [a, Type::String] if *a == Type::any_slice() || *a == Type::slice(Type::String) => {
            matches!(out, Type::String)
        }
        [a] if *a == Type::slice(Type::Uint8) => matches!(out, Type::String),
        [Type::Int64] => matches!(out, Type::Time),
        _ => false,
    }
}

impl Compiler {
    fn emit_at(&mut self, loc: usize, op: Op, arg: i64) -> usize {
        self.p.ops.push(op);
        self.p.args.push(arg);
        self.p.locs.push(loc);
        self.p.ops.len()
    }

    fn emit(&mut self, op: Op, arg: i64) -> usize {
        let loc = self.locs.last().copied().unwrap_or(0);
        self.emit_at(loc, op, arg)
    }

    fn emit0(&mut self, op: Op) -> usize {
        self.emit(op, 0)
    }

    fn add_const(&mut self, c: Const) -> i64 {
        self.p.consts.push(c);
        (self.p.consts.len() - 1) as i64
    }

    fn emit_push(&mut self, v: V) -> usize {
        let i = self.add_const(Const::Value(v));
        self.emit(Op::Push, i)
    }

    fn patch_jump(&mut self, ph: usize) {
        let offset = self.p.ops.len() - ph;
        self.p.args[ph - 1] = offset as i64;
    }

    fn backward(&self, to: usize) -> i64 {
        (self.p.ops.len() + 1 - to) as i64
    }

    /// `compiler.optimize`: thread chains of identical conditional jumps.
    fn thread_jumps(&mut self) {
        let n = self.p.ops.len();
        for i in 0..n {
            let op = self.p.ops[i];
            if matches!(
                op,
                Op::JumpIfTrue | Op::JumpIfFalse | Op::JumpIfNil | Op::JumpIfNotNil
            ) {
                let mut target = i as i64 + self.p.args[i] + 1;
                while (target as usize) < n && self.p.ops[target as usize] == op {
                    target += self.p.args[target as usize] + 1;
                }
                self.p.args[i] = target - i as i64 - 1;
            }
        }
    }

    fn deref_if_needed(&mut self, n: &Node) {
        if n.nat.nil {
            return;
        }
        if matches!(n.nat.node_type().kind(), Kind::Ptr | Kind::Interface) {
            self.emit0(Op::Deref);
        }
    }

    fn compile_d(&mut self, n: &Node) -> Result<(), Unsup> {
        self.compile(n)?;
        self.deref_if_needed(n);
        Ok(())
    }

    fn lookup_var(&self, name: &str) -> Option<usize> {
        self.scopes
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, i)| *i)
    }

    fn compile(&mut self, node: &Node) -> Result<(), Unsup> {
        self.locs.push(node.loc);
        let is_nullish = matches!(&node.kind, NodeKind::Binary { op, .. } if op == "??");
        self.nullish.push(is_nullish);
        let r = self.compile_inner(node);
        self.locs.pop();
        self.nullish.pop();
        r
    }

    fn parent_is_nullish(&self) -> bool {
        let n = self.nullish.len();
        n > 1 && self.nullish[n - 2]
    }

    #[allow(clippy::too_many_lines)]
    fn compile_inner(&mut self, node: &Node) -> Result<(), Unsup> {
        match &node.kind {
            NodeKind::Nil => {
                self.emit0(Op::Nil);
            }
            NodeKind::Ident(name) => {
                if let Some(i) = self.lookup_var(name) {
                    self.emit(Op::LoadVar, i as i64);
                } else if name == "$env" {
                    self.emit0(Op::LoadEnv);
                } else {
                    let i = self.add_const(Const::Value(V::s(name)));
                    self.emit(Op::LoadConst, i);
                }
            }
            NodeKind::Int(i) => match node.nat.ty {
                Some(Type::Float64) => {
                    self.emit_push(V::Float(*i as f64));
                }
                _ => {
                    self.emit_push(V::Int(*i));
                }
            },
            NodeKind::Float(f) => {
                self.emit_push(V::Float(*f));
            }
            NodeKind::Bool(b) => {
                self.emit0(if *b { Op::True } else { Op::False });
            }
            NodeKind::Str(s) => {
                self.emit_push(V::b(s));
            }
            NodeKind::Bytes(b) => {
                let items = b.iter().map(|x| V::U8(*x)).collect();
                self.emit_push(V::slice(Type::Uint8, items));
            }
            NodeKind::Const(v) => {
                if matches!(v, V::Nil) {
                    self.emit0(Op::Nil);
                } else {
                    self.emit_push(v.clone());
                }
            }
            NodeKind::Unary { op, node: inner } => {
                self.compile_d(inner)?;
                match op.as_str() {
                    "!" | "not" => {
                        self.emit0(Op::Not);
                    }
                    "+" => {}
                    "-" => {
                        self.emit0(Op::Negate);
                    }
                    _ => return Err(Unsup("internal: unknown unary operator".into())),
                }
            }
            NodeKind::Binary { op, left, right } => self.binary(op, left, right)?,
            NodeKind::Chain(inner) => {
                self.chains.push(Vec::new());
                self.compile(inner)?;
                let phs = self.chains.pop().unwrap_or_default();
                for ph in phs {
                    self.patch_jump(ph);
                }
                if !self.parent_is_nullish() {
                    let j = self.emit(Op::JumpIfNotNil, PLACEHOLDER);
                    self.emit0(Op::Pop);
                    self.emit0(Op::Nil);
                    self.patch_jump(j);
                }
            }
            NodeKind::Member {
                node: base,
                prop,
                optional,
                ..
            } => {
                if let NodeKind::Str(name) = &prop.kind {
                    let bt = base.nat.node_type();
                    if bt.kind() != Kind::Interface
                        && let Ok(name) = std::str::from_utf8(name)
                        && let Some(m) = bt.method_by_name(name)
                    {
                        self.compile(base)?;
                        let i = self.add_const(Const::Method(m.name));
                        self.emit(Op::Method, i);
                        return Ok(());
                    }
                }
                self.compile(base)?;
                if *optional && !self.chains.is_empty() {
                    let ph = self.emit(Op::JumpIfNil, PLACEHOLDER);
                    if let Some(c) = self.chains.last_mut() {
                        c.push(ph);
                    }
                }
                self.compile(prop)?;
                let mut deref = true;
                let bt = base.nat.node_type();
                if let Type::Map(k, _) = &bt
                    && prop.nat.node_type().assignable_to(k)
                {
                    deref = false;
                }
                if deref {
                    self.deref_if_needed(prop);
                }
                self.emit0(Op::Fetch);
            }
            NodeKind::Slice {
                node: base,
                from,
                to,
            } => {
                self.compile(base)?;
                match to {
                    Some(t) => self.compile_d(t)?,
                    None => {
                        self.emit0(Op::Len);
                    }
                }
                match from {
                    Some(f) => self.compile_d(f)?,
                    None => {
                        self.emit_push(V::Int(0));
                    }
                }
                self.emit0(Op::Slice);
            }
            NodeKind::Call { callee, args } => self.call(callee, args)?,
            NodeKind::Builtin { .. } => self.builtin(node)?,
            NodeKind::Predicate(inner) => self.compile(inner)?,
            NodeKind::Pointer(name) => match name.as_str() {
                "index" => {
                    self.emit0(Op::GetIndex);
                }
                "acc" => {
                    self.emit0(Op::GetAcc);
                }
                "" => {
                    self.emit0(Op::Pointer);
                }
                _ => return Err(Unsup("internal: unknown pointer".into())),
            },
            NodeKind::VarDecl { name, value, expr } => {
                self.compile(value)?;
                let index = self.p.variables;
                self.p.variables += 1;
                self.emit(Op::Store, index as i64);
                self.scopes.push((name.clone(), index));
                self.compile(expr)?;
                self.scopes.pop();
            }
            NodeKind::Seq(nodes) => {
                for (i, n) in nodes.iter().enumerate() {
                    self.compile(n)?;
                    if i + 1 < nodes.len() {
                        self.emit0(Op::Pop);
                    }
                }
            }
            NodeKind::Cond { cond, e1, e2, .. } => {
                self.compile_d(cond)?;
                let otherwise = self.emit(Op::JumpIfFalse, PLACEHOLDER);
                self.emit0(Op::Pop);
                self.compile(e1)?;
                let end = self.emit(Op::Jump, PLACEHOLDER);
                self.patch_jump(otherwise);
                self.emit0(Op::Pop);
                self.compile(e2)?;
                self.patch_jump(end);
            }
            NodeKind::Array(nodes) => {
                for n in nodes {
                    self.compile(n)?;
                }
                self.emit_push(V::Int(nodes.len() as i64));
                self.emit0(Op::Array);
            }
            NodeKind::Map(pairs) => {
                for p in pairs {
                    self.compile(p)?;
                }
                self.emit_push(V::Int(pairs.len() as i64));
                self.emit0(Op::Map);
            }
            NodeKind::Pair { key, value } => {
                self.compile(key)?;
                self.compile(value)?;
            }
        }
        Ok(())
    }

    fn binary(&mut self, op: &str, left: &Node, right: &Node) -> Result<(), Unsup> {
        let simple = |op: Op| op;
        match op {
            "==" | "!=" => {
                let l = left.nat.node_type();
                let r = right.nat.node_type();
                let l_simple = left.nat.ty.is_some() && l.pkg_path().is_empty();
                let r_simple = right.nat.ty.is_some() && r.pkg_path().is_empty();
                self.compile_d(left)?;
                self.compile_d(right)?;
                if l.kind() == r.kind() && l.kind() == Kind::Int && l_simple && r_simple {
                    self.emit0(Op::EqualInt);
                } else if l.kind() == r.kind() && l.kind() == Kind::String && l_simple && r_simple {
                    self.emit0(Op::EqualString);
                } else {
                    self.emit0(Op::Equal);
                }
                if op == "!=" {
                    self.emit0(Op::Not);
                }
            }
            "or" | "||" | "and" | "&&" => {
                self.compile_d(left)?;
                let j = if op == "or" || op == "||" {
                    Op::JumpIfTrue
                } else {
                    Op::JumpIfFalse
                };
                let end = self.emit(j, PLACEHOLDER);
                self.emit0(Op::Pop);
                self.compile_d(right)?;
                self.patch_jump(end);
            }
            "??" => {
                self.compile_d(left)?;
                let end = self.emit(Op::JumpIfNotNil, PLACEHOLDER);
                self.emit0(Op::Pop);
                self.compile_d(right)?;
                self.patch_jump(end);
            }
            "matches" => {
                if let NodeKind::Str(s) = &right.kind {
                    match crate::regex_go::check(s) {
                        crate::regex_go::Checked::Ok => {}
                        // regexp.MustCompile panics; Compile recovers it into an error with
                        // `debug.Stack()` appended (addresses: fixed placeholder, class G).
                        crate::regex_go::Checked::Err(m) => {
                            return Err(Unsup(crate::go_error(&format!(
                                "{m}\n{}",
                                crate::STACK_PLACEHOLDER
                            ))));
                        }
                    }
                    self.compile_d(left)?;
                    let i = self.add_const(Const::Regex(s.clone()));
                    self.emit(Op::MatchesConst, i);
                } else {
                    self.compile_d(left)?;
                    self.compile_d(right)?;
                    self.emit0(Op::Matches);
                }
            }
            _ => {
                let o = match op {
                    "<" => Op::Less,
                    ">" => Op::More,
                    "<=" => Op::LessOrEqual,
                    ">=" => Op::MoreOrEqual,
                    "+" => Op::Add,
                    "-" => Op::Subtract,
                    "*" => Op::Multiply,
                    "/" => Op::Divide,
                    "%" => Op::Modulo,
                    "**" | "^" => Op::Exponent,
                    "in" => Op::In,
                    "contains" => Op::Contains,
                    "startsWith" => Op::StartsWith,
                    "endsWith" => Op::EndsWith,
                    ".." => Op::Range,
                    _ => return Err(Unsup("internal: unknown binary operator".into())),
                };
                self.compile_d(left)?;
                self.compile_d(right)?;
                self.emit0(simple(o));
            }
        }
        Ok(())
    }

    fn call(&mut self, callee: &Node, args: &[Node]) -> Result<(), Unsup> {
        let fty = callee.nat.node_type();
        let mut is_method = false;
        if let Type::Func(f) = &fty {
            let mut offset = 0usize;
            let mut num_in = f.ins.len();
            if let NodeKind::Member {
                node: base, prop, ..
            } = &callee.kind
                && let NodeKind::Str(pname) = &prop.kind
            {
                let bt = base.nat.node_type();
                if let Ok(pname) = std::str::from_utf8(pname)
                    && bt.method_by_name(pname).is_some()
                    && bt.kind() != Kind::Interface
                {
                    offset = 1;
                    num_in = num_in.saturating_sub(1);
                }
            }
            for (i, a) in args.iter().enumerate() {
                self.compile(a)?;
                let inn = if f.variadic && i + 1 >= num_in {
                    f.ins
                        .last()
                        .and_then(Type::elem)
                        .cloned()
                        .unwrap_or(Type::Any)
                } else {
                    f.ins.get(i + offset).cloned().unwrap_or(Type::Any)
                };
                if !a.nat.nil {
                    let at = a.nat.node_type();
                    if !at.assignable_to(&inn) && inn.kind() != Kind::Ptr && at.kind() == Kind::Ptr
                    {
                        self.emit0(Op::Deref);
                    }
                }
            }
        } else {
            for a in args {
                self.compile(a)?;
            }
        }
        self.compile(callee)?;
        if let NodeKind::Member {
            node: base, prop, ..
        } = &callee.kind
            && let NodeKind::Str(pname) = &prop.kind
        {
            let bt = base.nat.node_type();
            if bt.kind() != Kind::Interface
                && let Ok(pname) = std::str::from_utf8(pname)
                && bt.method_by_name(pname).is_some()
            {
                is_method = true;
            }
        }
        if let Type::Func(f) = &fty
            && !f.variadic
        {
            let ins: &[Type] = if is_method {
                f.ins.get(1..).unwrap_or(&[])
            } else {
                &f.ins
            };
            if is_typed_func(ins, &f.outs) {
                let sig = Type::func(ins.to_vec(), f.outs.clone(), false);
                let i = self.add_const(Const::Sig(sig));
                self.emit(Op::CallTyped, i);
                return Ok(());
            }
        }
        self.emit(Op::Call, args.len() as i64);
        Ok(())
    }

    fn emit_loop(
        &mut self,
        body: &mut dyn FnMut(&mut Self) -> Result<(), Unsup>,
    ) -> Result<(), Unsup> {
        let begin = self.p.ops.len();
        let end = self.emit(Op::JumpIfEnd, PLACEHOLDER);
        body(self)?;
        self.emit0(Op::IncrementIndex);
        let b = self.backward(begin);
        self.emit(Op::JumpBackward, b);
        self.patch_jump(end);
        Ok(())
    }

    fn emit_loop_backwards(
        &mut self,
        body: &mut dyn FnMut(&mut Self) -> Result<(), Unsup>,
    ) -> Result<(), Unsup> {
        self.emit0(Op::GetLen);
        self.emit(Op::Int, 1);
        self.emit0(Op::Subtract);
        self.emit0(Op::SetIndex);
        let begin = self.p.ops.len();
        self.emit0(Op::GetIndex);
        self.emit(Op::Int, 0);
        self.emit0(Op::MoreOrEqual);
        let end = self.emit(Op::JumpIfFalse, PLACEHOLDER);
        body(self)?;
        self.emit0(Op::DecrementIndex);
        let b = self.backward(begin);
        self.emit(Op::JumpBackward, b);
        self.patch_jump(end);
        Ok(())
    }

    fn emit_cond(
        &mut self,
        body: &mut dyn FnMut(&mut Self) -> Result<(), Unsup>,
    ) -> Result<(), Unsup> {
        let noop = self.emit(Op::JumpIfFalse, PLACEHOLDER);
        self.emit0(Op::Pop);
        body(self)?;
        let jmp = self.emit(Op::Jump, PLACEHOLDER);
        self.patch_jump(noop);
        self.emit0(Op::Pop);
        self.patch_jump(jmp);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn builtin(&mut self, node: &Node) -> Result<(), Unsup> {
        let NodeKind::Builtin {
            name,
            args,
            throws,
            map,
            threshold,
        } = &node.kind
        else {
            return Ok(());
        };
        let arg = |i: usize| -> Result<&Node, Unsup> {
            args.get(i)
                .ok_or_else(|| Unsup("internal: missing builtin argument".into()))
        };
        let begin = |c: &mut Self| -> Result<(), Unsup> {
            c.compile_d(arg(0)?)?;
            c.emit0(Op::Begin);
            Ok(())
        };
        match name.as_str() {
            "all" | "none" | "any" => {
                begin(self)?;
                let mut loop_break = 0usize;
                let jump = if name == "any" {
                    Op::JumpIfTrue
                } else {
                    Op::JumpIfFalse
                };
                let negate = name == "none";
                self.emit_loop(&mut |c: &mut Self| {
                    c.compile(arg(1)?)?;
                    if negate {
                        c.emit0(Op::Not);
                    }
                    loop_break = c.emit(jump, PLACEHOLDER);
                    c.emit0(Op::Pop);
                    Ok(())
                })?;
                self.emit0(if name == "any" { Op::False } else { Op::True });
                self.patch_jump(loop_break);
                self.emit0(Op::End);
            }
            "one" => {
                begin(self)?;
                self.emit_loop(&mut |c: &mut Self| {
                    c.compile(arg(1)?)?;
                    c.emit_cond(&mut |c: &mut Self| {
                        c.emit0(Op::IncrementCount);
                        Ok(())
                    })
                })?;
                self.emit0(Op::GetCount);
                self.emit_push(V::Int(1));
                self.emit0(Op::Equal);
                self.emit0(Op::End);
            }
            "filter" => {
                begin(self)?;
                self.emit_loop(&mut |c: &mut Self| {
                    c.compile(arg(1)?)?;
                    c.emit_cond(&mut |c: &mut Self| {
                        c.emit0(Op::IncrementCount);
                        match map {
                            Some(m) => c.compile(m)?,
                            None => {
                                c.emit0(Op::Pointer);
                            }
                        }
                        Ok(())
                    })
                })?;
                self.emit0(Op::GetCount);
                self.emit0(Op::End);
                self.emit0(Op::Array);
            }
            "map" => {
                begin(self)?;
                self.emit_loop(&mut |c: &mut Self| c.compile(arg(1)?))?;
                self.emit0(Op::GetLen);
                self.emit0(Op::End);
                self.emit0(Op::Array);
            }
            "count" => {
                begin(self)?;
                let mut loop_break = 0usize;
                let two = args.len() == 2;
                self.emit_loop(&mut |c: &mut Self| {
                    if two {
                        c.compile(arg(1)?)?;
                    } else {
                        c.emit0(Op::Pointer);
                    }
                    c.emit_cond(&mut |c: &mut Self| {
                        c.emit0(Op::IncrementCount);
                        if let Some(t) = threshold {
                            c.emit0(Op::GetCount);
                            c.emit(Op::Int, *t);
                            c.emit0(Op::MoreOrEqual);
                            loop_break = c.emit(Op::JumpIfTrue, PLACEHOLDER);
                            c.emit0(Op::Pop);
                        }
                        Ok(())
                    })
                })?;
                self.emit0(Op::GetCount);
                if threshold.is_some() {
                    let end = self.emit(Op::Jump, PLACEHOLDER);
                    self.patch_jump(loop_break);
                    self.emit0(Op::Pop);
                    self.emit0(Op::GetCount);
                    self.patch_jump(end);
                }
                self.emit0(Op::End);
            }
            "sum" => {
                begin(self)?;
                self.emit(Op::Int, 0);
                self.emit0(Op::SetAcc);
                let two = args.len() == 2;
                self.emit_loop(&mut |c: &mut Self| {
                    if two {
                        c.compile(arg(1)?)?;
                    } else {
                        c.emit0(Op::Pointer);
                    }
                    c.emit0(Op::GetAcc);
                    c.emit0(Op::Add);
                    c.emit0(Op::SetAcc);
                    Ok(())
                })?;
                self.emit0(Op::GetAcc);
                self.emit0(Op::End);
            }
            "find" | "findLast" | "findIndex" | "findLastIndex" => {
                begin(self)?;
                let mut loop_break = 0usize;
                let index = name == "findIndex" || name == "findLastIndex";
                let mut body = |c: &mut Self| -> Result<(), Unsup> {
                    c.compile(arg(1)?)?;
                    let noop = c.emit(Op::JumpIfFalse, PLACEHOLDER);
                    c.emit0(Op::Pop);
                    if index {
                        c.emit0(Op::GetIndex);
                    } else {
                        match map {
                            Some(m) => c.compile(m)?,
                            None => {
                                c.emit0(Op::Pointer);
                            }
                        }
                    }
                    loop_break = c.emit(Op::Jump, PLACEHOLDER);
                    c.patch_jump(noop);
                    c.emit0(Op::Pop);
                    Ok(())
                };
                if name == "find" || name == "findIndex" {
                    self.emit_loop(&mut body)?;
                } else {
                    self.emit_loop_backwards(&mut body)?;
                }
                if *throws && !index {
                    let i = self.add_const(Const::Error("reflect: slice index out of range"));
                    self.emit(Op::Push, i);
                    self.emit0(Op::Throw);
                } else {
                    self.emit0(Op::Nil);
                }
                self.patch_jump(loop_break);
                self.emit0(Op::End);
            }
            "groupBy" => {
                begin(self)?;
                self.emit(Op::Create, 1);
                self.emit0(Op::SetAcc);
                self.emit_loop(&mut |c: &mut Self| {
                    c.compile(arg(1)?)?;
                    c.emit0(Op::GroupBy);
                    Ok(())
                })?;
                self.emit0(Op::GetAcc);
                self.emit0(Op::End);
            }
            "sortBy" => {
                begin(self)?;
                if args.len() == 3 {
                    self.compile(arg(2)?)?;
                } else {
                    self.emit_push(V::s("asc"));
                }
                self.emit(Op::Create, 2);
                self.emit0(Op::SetAcc);
                self.emit_loop(&mut |c: &mut Self| {
                    c.compile(arg(1)?)?;
                    c.emit0(Op::SortBy);
                    Ok(())
                })?;
                self.emit0(Op::Sort);
                self.emit0(Op::End);
            }
            "reduce" => {
                begin(self)?;
                if args.len() == 3 {
                    self.compile_d(arg(2)?)?;
                    self.emit0(Op::SetAcc);
                } else {
                    let empty = self.emit(Op::JumpIfEnd, PLACEHOLDER);
                    self.emit0(Op::Pointer);
                    self.emit0(Op::IncrementIndex);
                    self.emit0(Op::SetAcc);
                    let past = self.emit(Op::Jump, PLACEHOLDER);
                    self.patch_jump(empty);
                    let i =
                        self.add_const(Const::Error("reduce of empty array with no initial value"));
                    self.emit(Op::Push, i);
                    self.emit0(Op::Throw);
                    self.patch_jump(past);
                }
                self.emit_loop(&mut |c: &mut Self| {
                    c.compile(arg(1)?)?;
                    c.emit0(Op::SetAcc);
                    Ok(())
                })?;
                self.emit0(Op::GetAcc);
                self.emit0(Op::End);
            }
            _ => {
                let Some(f) = builtins::lookup(name) else {
                    return Err(Unsup(format!("internal: unknown builtin {name}")));
                };
                for (i, a) in args.iter().enumerate() {
                    self.compile(a)?;
                    let at = a.nat.node_type();
                    if at.kind() == Kind::Ptr || a.nat.is_unknown() {
                        let d = match f.deref {
                            None => true,
                            Some(d) => d(i, &at),
                        };
                        if d {
                            self.emit0(Op::Deref);
                        }
                    }
                }
                if f.fast {
                    self.emit(Op::CallBuiltin1, f.index as i64);
                } else if f.safe {
                    let i = self.add_const(Const::SafeFn(f.index));
                    self.emit(Op::Push, i);
                    self.emit(Op::CallSafe, args.len() as i64);
                } else {
                    self.emit_func_call(f.index, args.len());
                }
            }
        }
        Ok(())
    }

    /// `emitFunction`: OpCall0..3 or OpLoadFunc + OpCallN (same semantics).
    fn emit_func_call(&mut self, index: usize, nargs: usize) {
        self.p.ops.push(Op::CallFunc);
        self.p.args.push(((index as i64) << 16) | nargs as i64);
        let loc = self.locs.last().copied().unwrap_or(0);
        self.p.locs.push(loc);
    }
}

//! Port of `text/template/exec.go`.

use crate::funcs::{self, indirect, indirect_interface, is_true};
use crate::node::{Arg, Command, Delims, List, Node, Pipe, VarNode};
use crate::value::{
    BoxPointee, CallErr, Data, FuncSig, Kind, MethodInfo, Type, V, Val, assignable, types,
};
use crate::{Error, Func, MissingKey, Template};
use std::rc::Rc;

/// Go `maxExecDepth`.
const GO_MAX_EXEC_DEPTH: usize = 100_000;
/// Stack kept free below the deepest frame checked by `enter` (one nesting level takes at
/// most 6.2 KiB in a debug build, measured).
const STACK_MARGIN: usize = 64 << 10;
/// The stack execution may use unless the caller says more ([`set_stack_budget`]): an 8 MiB
/// thread (Linux and macOS main threads) less 1 MiB for the caller's own frames.
const DEFAULT_STACK_BUDGET: usize = 7 << 20;

/// The address of a local of this frame: how deep the stack is (it grows down on every
/// supported target).
#[inline(never)]
fn stack_position() -> usize {
    let marker = 0u8;
    std::hint::black_box(std::ptr::addr_of!(marker)) as usize
}

/// Without [`set_stack_budget`], `{{template}}` invocations nest at most this deep (about
/// 1.9 MiB of stack in a debug build, so a 2 MiB thread, as Rust's test threads, holds it).
const DEFAULT_TEMPLATE_DEPTH: usize = 300;

thread_local! {
    static STACK_BUDGET: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Tell this thread's executions how much stack they may use (Go grows its stack up to
/// 1 GB, so `{{template}}` recursion reaches `maxExecDepth` = 100,000). A caller running
/// templates on a thread with a large stack sets it; nesting beyond the budget is not
/// executed (it would overflow the stack).
pub fn set_stack_budget(bytes: usize) {
    STACK_BUDGET.with(|b| b.set(Some(bytes)));
}

enum Ctl {
    Err(Error),
    Break,
    Continue,
}

impl From<Error> for Ctl {
    fn from(e: Error) -> Self {
        Ctl::Err(e)
    }
}

type R<T> = Result<T, Ctl>;

#[derive(Clone, Copy)]
enum NodeRef<'t> {
    None,
    Node(&'t Node),
    Pipe(&'t Pipe),
    Arg(&'t Arg),
    Cmd(&'t Command),
    Var(&'t VarNode),
}

impl NodeRef<'_> {
    fn pos(&self) -> usize {
        match self {
            NodeRef::None => 0,
            NodeRef::Node(n) => n.pos(),
            NodeRef::Pipe(p) => p.pos,
            NodeRef::Arg(a) => a.pos(),
            NodeRef::Cmd(c) => c.pos,
            NodeRef::Var(v) => v.pos,
        }
    }
    fn string(&self, d: &Delims) -> String {
        match self {
            NodeRef::None => String::new(),
            NodeRef::Node(n) => n.string(d),
            NodeRef::Pipe(p) => p.string(d),
            NodeRef::Arg(a) => a.string(d),
            NodeRef::Cmd(c) => c.string(d),
            NodeRef::Var(v) => {
                let mut s = String::new();
                v.write_to(&mut s);
                s
            }
        }
    }
}

/// What can be called.
enum Callee<'t, 'a> {
    Builtin(&'static str),
    User(&'t Func<'a>),
    Method(Val<'a>, MethodInfo),
}

impl Callee<'_, '_> {
    fn sig(&self) -> FuncSig {
        match self {
            Callee::Builtin(n) => funcs::builtin_sig(n),
            Callee::User(f) => f.sig.clone(),
            Callee::Method(_, m) => m.sig.clone(),
        }
    }
}

struct State<'t, 'a> {
    tmpl: &'t Template<'a>,
    /// Name of the template being executed (`s.tmpl.Name()`).
    name: &'t str,
    delims: &'t Delims,
    node: NodeRef<'t>,
    vars: Vec<(String, V<'a>)>,
    depth: usize,
    /// [`stack_position`] when execution started.
    stack_base: usize,
    budget: Option<usize>,
    /// Template invocation depth this thread's stack holds.
    max_depth: usize,
    out: String,
}

fn type_str(t: &Type) -> &str {
    &t.name
}

pub(crate) fn execute<'a>(t: &Template<'a>, data: V<'a>) -> (String, Option<Error>) {
    let Some(tree) = t.trees.get(&t.name) else {
        let msg = format!(
            "template: {}: {} is an incomplete or empty template",
            t.name,
            crate::lex::go_quote(&t.name)
        );
        return (String::new(), Some(Error::Go(msg)));
    };
    let mut s = State {
        tmpl: t,
        name: &tree.name,
        delims: &tree.delims,
        node: NodeRef::None,
        vars: vec![("$".into(), data.clone())],
        depth: 0,
        stack_base: stack_position(),
        budget: STACK_BUDGET.with(std::cell::Cell::get),
        max_depth: match STACK_BUDGET.with(std::cell::Cell::get) {
            Some(_) => GO_MAX_EXEC_DEPTH,
            None => DEFAULT_TEMPLATE_DEPTH,
        },
        out: String::new(),
    };
    let r = s.walk_list(data, &tree.root);
    let err = match r {
        Ok(()) => None,
        Err(Ctl::Err(e)) => Some(e),
        // The parser rejects {{break}}/{{continue}} outside {{range}} (in every template
        // definition), so they cannot reach the top: an internal error, never a Go answer.
        Err(Ctl::Break | Ctl::Continue) => Some(Error::Go(
            "template: internal error: break/continue outside range at run time".into(),
        )),
    };
    (s.out, err)
}

fn unsupported(e: CallErr) -> Ctl {
    match e {
        CallErr::Go(m) | CallErr::Unsupported(m) => Ctl::Err(Error::Unsupported(m)),
    }
}

impl<'t, 'a> State<'t, 'a> {
    fn at(&mut self, n: NodeRef<'t>) {
        self.node = n;
    }

    fn errorf(&self, msg: String) -> Ctl {
        let name = self.name;
        if matches!(self.node, NodeRef::None) {
            return Ctl::Err(Error::Go(format!("template: {name}: {msg}")));
        }
        // Go splices the location (holding `ParseName`) into the format string, so a `%` in
        // the parse name is read as a verb over the message's arguments; this port prints the
        // name as written (execution fails in both, only the garbled name differs).
        let parse_name = &self.tmpl.name;
        let pos = self.node.pos();
        let text = &self.tmpl.text[..pos.min(self.tmpl.text.len())];
        let byte_num = match text.rfind('\n') {
            None => pos,
            Some(i) => pos - (i + 1),
        };
        let line_num = 1 + text.matches('\n').count();
        let context = self.node.string(self.delims);
        Ctl::Err(Error::Go(format!(
            "template: {parse_name}:{line_num}:{byte_num}: executing {} at <{context}>: {msg}",
            crate::lex::go_quote(name)
        )))
    }

    fn push(&mut self, name: &str, v: V<'a>) {
        self.vars.push((name.to_string(), v));
    }

    fn mark(&self) -> usize {
        self.vars.len()
    }

    fn pop(&mut self, mark: usize) {
        self.vars.truncate(mark);
    }

    fn set_var(&mut self, name: &str, v: V<'a>) -> R<()> {
        for i in (0..self.vars.len()).rev() {
            if self.vars[i].0 == name {
                self.vars[i].1 = v;
                return Ok(());
            }
        }
        Err(self.errorf(format!("undefined variable: {name}")))
    }

    fn set_top_var(&mut self, n: usize, v: V<'a>) {
        let l = self.vars.len();
        self.vars[l - n].1 = v;
    }

    fn var_value(&self, name: &str) -> R<V<'a>> {
        for (n, v) in self.vars.iter().rev() {
            if n == name {
                return Ok(v.clone());
            }
        }
        Err(self.errorf(format!("undefined variable: {name}")))
    }

    fn write(&mut self, s: &str) {
        self.out.push_str(s);
    }

    /// Whether one more nesting level fits the stack budget.
    fn enter(&self) -> R<()> {
        let used = self.stack_base.saturating_sub(stack_position());
        if used.saturating_add(STACK_MARGIN) > self.budget.unwrap_or(DEFAULT_STACK_BUDGET) {
            return Err(Ctl::Err(Error::Unsupported(
                "template nesting deeper than this thread's stack budget (gotemplate::set_stack_budget)".into(),
            )));
        }
        Ok(())
    }

    fn walk_list(&mut self, dot: V<'a>, list: &'t List) -> R<()> {
        self.enter()?;
        for n in &list.nodes {
            self.walk(dot.clone(), n)?;
        }
        Ok(())
    }

    fn walk(&mut self, dot: V<'a>, node: &'t Node) -> R<()> {
        self.at(NodeRef::Node(node));
        match node {
            Node::Action { pipe, .. } => {
                let val = self.eval_pipeline(dot, Some(pipe))?;
                if pipe.decl.is_empty() {
                    self.print_value(node, val)?;
                }
                Ok(())
            }
            Node::Break { .. } => Err(Ctl::Break),
            Node::Continue { .. } => Err(Ctl::Continue),
            Node::Comment { .. } => Ok(()),
            Node::If(b) => self.walk_if_or_with(false, dot, &b.pipe, &b.list, b.else_list.as_ref()),
            Node::With(b) => {
                self.walk_if_or_with(true, dot, &b.pipe, &b.list, b.else_list.as_ref())
            }
            Node::List(l) => self.walk_list(dot, l),
            Node::Range(_) => self.walk_range(dot, node),
            Node::Template { name, pipe, .. } => self.walk_template(dot, node, name, pipe.as_ref()),
            Node::Text { text, .. } => {
                self.write(text);
                Ok(())
            }
            Node::End { .. } | Node::Else { .. } => {
                Err(self.errorf(format!("unknown node: {}", node.string(self.delims))))
            }
        }
    }

    fn walk_if_or_with(
        &mut self,
        with: bool,
        dot: V<'a>,
        pipe: &'t Pipe,
        list: &'t List,
        else_list: Option<&'t List>,
    ) -> R<()> {
        let mark = self.mark();
        let r = (|| {
            let val = self.eval_pipeline(dot.clone(), Some(pipe))?;
            let (truth, ok) = is_true(&indirect_interface(val.clone()));
            if !ok {
                let v = fmt_v(&val).map_err(unsupported)?;
                return Err(self.errorf(format!("if/with can't use {v}")));
            }
            if truth {
                if with {
                    self.walk_list(val, list)
                } else {
                    self.walk_list(dot.clone(), list)
                }
            } else if let Some(e) = else_list {
                self.walk_list(dot.clone(), e)
            } else {
                Ok(())
            }
        })();
        self.pop(mark);
        r
    }

    fn walk_range(&mut self, dot: V<'a>, node: &'t Node) -> R<()> {
        let Node::Range(r) = node else {
            return Ok(());
        };
        self.at(NodeRef::Node(node));
        let mark0 = self.mark();
        let res = self.walk_range_inner(dot, r);
        self.pop(mark0);
        match res {
            Err(Ctl::Break) => Ok(()),
            other => other,
        }
    }

    fn one_iteration(
        &mut self,
        r: &'t crate::node::Branch,
        mark: usize,
        index: V<'a>,
        elem: V<'a>,
    ) -> R<()> {
        let decl = &r.pipe.decl;
        if !decl.is_empty() {
            if r.pipe.is_assign {
                if decl.len() > 1 {
                    self.set_var(&decl[0].ident[0], index.clone())?;
                } else {
                    self.set_var(&decl[0].ident[0], elem.clone())?;
                }
            } else {
                self.set_top_var(1, elem.clone());
            }
        }
        if decl.len() > 1 {
            if r.pipe.is_assign {
                self.set_var(&decl[1].ident[0], elem.clone())?;
            } else {
                self.set_top_var(2, index);
            }
        }
        let res = self.walk_list(elem, &r.list);
        self.pop(mark);
        match res {
            Err(Ctl::Continue) => Ok(()),
            other => other,
        }
    }

    fn walk_range_inner(&mut self, dot: V<'a>, r: &'t crate::node::Branch) -> R<()> {
        let val = self.eval_pipeline(dot.clone(), Some(&r.pipe))?;
        let val = val.map(|v| indirect(v).0);
        let mark = self.mark();
        let ran = match &val {
            None => false,
            Some(v) if v.kind().is_int() || v.kind().is_uint() => {
                if r.pipe.decl.len() > 1 {
                    let s = fmt_v(&val).map_err(unsupported)?;
                    return Err(self.errorf(format!(
                        "can't use {s} to iterate over more than one variable"
                    )));
                }
                let n: i128 = if v.kind().is_int() {
                    i128::from(v.int_val())
                } else {
                    i128::from(v.uint_val())
                };
                let mut i: i128 = 0;
                while i < n {
                    let e = match v.kind().is_int() {
                        true => Val::new(v.ty.clone(), Data::Int(i as i64)),
                        false => Val::new(v.ty.clone(), Data::Uint(i as u64)),
                    };
                    self.one_iteration(r, mark, None, Some(e))?;
                    i += 1;
                }
                n > 0
            }
            Some(v) if v.kind() == Kind::Slice => {
                if v.is_empty() {
                    false
                } else {
                    for i in 0..v.len() {
                        self.one_iteration(r, mark, Some(Val::int(i as i64)), Some(v.index(i)))?;
                    }
                    true
                }
            }
            Some(v) if v.kind() == Kind::Map => {
                if v.is_empty() {
                    false
                } else {
                    let sorted = crate::fmt::sort_map(&v.map_entries());
                    for (k, e) in sorted {
                        self.one_iteration(r, mark, Some(k), Some(e))?;
                    }
                    true
                }
            }
            // Go 1.23 iterators (`CanSeq`/`CanSeq2`: one `yield` parameter, no results); no
            // value tbls hands to a template is one. Any other func falls through to the
            // default case, as in Go.
            Some(v) if v.kind() == Kind::Func && is_iterator(v) => {
                return Err(Ctl::Err(Error::Go(format!(
                    "template: internal error: range over the iterator func {}",
                    v.ty.name
                ))));
            }
            Some(_) => {
                let s = fmt_v(&val).map_err(unsupported)?;
                return Err(self.errorf(format!("range can't iterate over {s}")));
            }
        };
        if ran {
            return Ok(());
        }
        if let Some(e) = &r.else_list {
            self.walk_list(dot, e)?;
        }
        Ok(())
    }

    fn walk_template(
        &mut self,
        dot: V<'a>,
        node: &'t Node,
        name: &'t str,
        pipe: Option<&'t Pipe>,
    ) -> R<()> {
        self.at(NodeRef::Node(node));
        let Some(tree) = self.tmpl.trees.get(name) else {
            return Err(self.errorf(format!(
                "template {} not defined",
                crate::lex::go_quote(name)
            )));
        };
        if self.depth == GO_MAX_EXEC_DEPTH {
            return Err(self.errorf(format!(
                "exceeded maximum template depth ({GO_MAX_EXEC_DEPTH})"
            )));
        }
        if self.depth >= self.max_depth {
            return Err(Ctl::Err(Error::Unsupported(
                "template invocations deeper than this thread's stack holds (gotemplate::set_stack_budget)".into(),
            )));
        }
        let dot = self.eval_pipeline(dot, pipe)?;
        let saved_vars = std::mem::replace(&mut self.vars, vec![("$".into(), dot.clone())]);
        let saved_name = self.name;
        let saved_delims = self.delims;
        self.depth += 1;
        self.name = &tree.name;
        self.delims = &tree.delims;
        let r = self.walk_list(dot, &tree.root);
        self.depth -= 1;
        self.name = saved_name;
        self.delims = saved_delims;
        self.vars = saved_vars;
        r
    }

    fn eval_pipeline(&mut self, dot: V<'a>, pipe: Option<&'t Pipe>) -> R<V<'a>> {
        let Some(pipe) = pipe else {
            return Ok(None);
        };
        self.enter()?;
        self.eval_pipeline_inner(dot, pipe)
    }

    fn eval_pipeline_inner(&mut self, dot: V<'a>, pipe: &'t Pipe) -> R<V<'a>> {
        self.at(NodeRef::Pipe(pipe));
        let mut value: Option<V<'a>> = None; // None = missingVal
        for cmd in &pipe.cmds {
            let mut v = self.eval_command(dot.clone(), cmd, value)?;
            if let Some(x) = &v
                && x.kind() == Kind::Interface
                && x.ty.iface.is_empty()
            {
                v = x.elem();
            }
            value = Some(v);
        }
        let value = value.unwrap_or(None);
        for var in &pipe.decl {
            if pipe.is_assign {
                self.set_var(&var.ident[0], value.clone())?;
            } else {
                self.push(&var.ident[0], value.clone());
            }
        }
        Ok(value)
    }

    fn not_a_function(&self, args: &'t [Arg], fin: &Option<V<'a>>) -> R<()> {
        if args.len() > 1 || fin.is_some() {
            return Err(self.errorf(format!(
                "can't give argument to non-function {}",
                args[0].string(self.delims)
            )));
        }
        Ok(())
    }

    fn eval_command(&mut self, dot: V<'a>, cmd: &'t Command, fin: Option<V<'a>>) -> R<V<'a>> {
        let first = &cmd.args[0];
        match first {
            Arg::Field { ident, .. } => {
                return self.eval_field_node(dot, first, ident, Some(&cmd.args), fin);
            }
            Arg::Chain { .. } => return self.eval_chain_node(dot, first, Some(&cmd.args), fin),
            Arg::Identifier { ident, .. } => {
                return self.eval_function(
                    dot,
                    first,
                    ident,
                    NodeRef::Cmd(cmd),
                    Some(&cmd.args),
                    fin,
                );
            }
            Arg::Pipe(p) => {
                self.not_a_function(&cmd.args, &fin)?;
                return self.eval_pipeline(dot, Some(p));
            }
            Arg::Variable(v) => return self.eval_variable_node(dot, v, Some(&cmd.args), fin),
            _ => {}
        }
        self.at(NodeRef::Arg(first));
        self.not_a_function(&cmd.args, &fin)?;
        match first {
            Arg::Bool { val, .. } => Ok(Some(Val::bool_(*val))),
            Arg::Dot { .. } => Ok(dot),
            Arg::Nil { .. } => Err(self.errorf("nil is not a command".into())),
            Arg::Number(n) => self.ideal_constant(first, n),
            Arg::String { text, .. } => Ok(Some(Val::string(text))),
            _ => Err(self.errorf(format!(
                "can't evaluate command {}",
                crate::lex::go_quote(&first.string(self.delims))
            ))),
        }
    }

    fn ideal_constant(&mut self, node: &'t Arg, c: &crate::node::Number) -> R<V<'a>> {
        self.at(NodeRef::Arg(node));
        let t = &c.text;
        let is_hex_int = t.len() > 2
            && t.as_bytes()[0] == b'0'
            && (t.as_bytes()[1] == b'x' || t.as_bytes()[1] == b'X')
            && !t.contains(['p', 'P']);
        let is_rune_int = t.starts_with('\'');
        if c.is_complex {
            // reflect.ValueOf(constant.Complex128)
            return Ok(Some(Val::new(
                crate::value::types::complex128(),
                Data::Complex(c.complex.0, c.complex.1),
            )));
        }
        if c.is_float && !is_hex_int && !is_rune_int && t.contains(['.', 'e', 'E', 'p', 'P']) {
            return Ok(Some(Val::float64(c.float64)));
        }
        if c.is_int {
            return Ok(Some(Val::int(c.int64)));
        }
        if c.is_uint {
            return Err(self.errorf(format!("{t} overflows int")));
        }
        Ok(None)
    }

    fn eval_field_node(
        &mut self,
        dot: V<'a>,
        node: &'t Arg,
        ident: &'t [String],
        args: Option<&'t [Arg]>,
        fin: Option<V<'a>>,
    ) -> R<V<'a>> {
        self.at(NodeRef::Arg(node));
        self.eval_field_chain(dot.clone(), dot, NodeRef::Arg(node), ident, args, fin)
    }

    fn eval_chain_node(
        &mut self,
        dot: V<'a>,
        node: &'t Arg,
        args: Option<&'t [Arg]>,
        fin: Option<V<'a>>,
    ) -> R<V<'a>> {
        self.at(NodeRef::Arg(node));
        let Arg::Chain {
            node: inner, field, ..
        } = node
        else {
            return Ok(None);
        };
        if field.is_empty() {
            return Err(self.errorf("internal error: no fields in evalChainNode".into()));
        }
        if matches!(**inner, Arg::Nil { .. }) {
            return Err(self.errorf(format!(
                "indirection through explicit nil in {}",
                node.string(self.delims)
            )));
        }
        let pipe = self.eval_arg(dot.clone(), None, inner)?;
        self.eval_field_chain(dot, pipe, NodeRef::Arg(node), field, args, fin)
    }

    fn eval_variable_node(
        &mut self,
        dot: V<'a>,
        v: &'t VarNode,
        args: Option<&'t [Arg]>,
        fin: Option<V<'a>>,
    ) -> R<V<'a>> {
        self.at(NodeRef::Var(v));
        let value = self.var_value(&v.ident[0])?;
        if v.ident.len() == 1 {
            if let Some(a) = args {
                self.not_a_function(a, &fin)?;
            } else if fin.is_some() {
                // unreachable in Go (args is non-nil whenever final is present)
            }
            return Ok(value);
        }
        self.eval_field_chain(dot, value, NodeRef::Var(v), &v.ident[1..], args, fin)
    }

    fn eval_field_chain(
        &mut self,
        dot: V<'a>,
        receiver: V<'a>,
        node: NodeRef<'t>,
        ident: &'t [String],
        args: Option<&'t [Arg]>,
        fin: Option<V<'a>>,
    ) -> R<V<'a>> {
        let n = ident.len();
        let mut receiver = receiver;
        for id in &ident[..n - 1] {
            receiver = self.eval_field(dot.clone(), id, node, None, None, receiver)?;
        }
        self.eval_field(dot, &ident[n - 1], node, args, fin, receiver)
    }

    fn eval_function(
        &mut self,
        dot: V<'a>,
        node: &'t Arg,
        name: &'t str,
        cmd: NodeRef<'t>,
        args: Option<&'t [Arg]>,
        fin: Option<V<'a>>,
    ) -> R<V<'a>> {
        self.at(NodeRef::Arg(node));
        let callee = if let Some(f) = self.tmpl.funcs.get(name) {
            Callee::User(f)
        } else if let Some(b) = builtin_name(name) {
            Callee::Builtin(b)
        } else {
            return Err(self.errorf(format!(
                "{} is not a defined function",
                crate::lex::go_quote(name)
            )));
        };
        self.eval_call(dot, callee, cmd, name, args, fin)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_field(
        &mut self,
        dot: V<'a>,
        field_name: &'t str,
        node: NodeRef<'t>,
        args: Option<&'t [Arg]>,
        fin: Option<V<'a>>,
        receiver: V<'a>,
    ) -> R<V<'a>> {
        let Some(receiver) = receiver else {
            if self.tmpl.missing_key == MissingKey::Error {
                return Err(self.errorf(format!(
                    "nil data; no entry for key {}",
                    crate::lex::go_quote(field_name)
                )));
            }
            return Ok(None);
        };
        let typ = receiver.ty.clone();
        let (receiver, is_nil) = indirect(receiver);
        if receiver.kind() == Kind::Interface && is_nil {
            return Err(self.errorf(format!(
                "nil pointer evaluating {}.{field_name}",
                type_str(&typ)
            )));
        }
        // Method lookup on *T when addressable.
        let method = match receiver.kind() {
            Kind::Ptr => {
                let own = receiver.ty.method(field_name, true).cloned();
                own.or_else(|| {
                    receiver
                        .ty
                        .elem
                        .as_ref()
                        .and_then(|e| e.method(field_name, true).cloned())
                })
                .map(|m| (receiver.clone(), m))
            }
            Kind::Interface => None,
            _ => {
                if receiver.addr {
                    receiver.ty.method(field_name, true).cloned().map(|m| {
                        let p = Val::new(
                            types::ptr(&receiver.ty),
                            Data::Ptr(Some(Rc::new(BoxPointee(receiver.clone())))),
                        );
                        (p, m)
                    })
                } else {
                    receiver
                        .ty
                        .method(field_name, false)
                        .cloned()
                        .map(|m| (receiver.clone(), m))
                }
            }
        };
        if let Some((recv, m)) = method {
            return self.eval_call(dot, Callee::Method(recv, m), node, field_name, args, fin);
        }
        let has_args = args.is_some_and(|a| a.len() > 1) || fin.is_some();
        match receiver.kind() {
            Kind::Struct => {
                if let Some(i) = receiver.ty.field_index(field_name) {
                    if !receiver.ty.fields[i].exported {
                        return Err(self.errorf(format!(
                            "{field_name} is an unexported field of struct type {}",
                            type_str(&typ)
                        )));
                    }
                    if has_args {
                        return Err(self.errorf(format!(
                            "{field_name} has arguments but cannot be invoked as function"
                        )));
                    }
                    return receiver
                        .try_field(i)
                        .map(Some)
                        .map_err(|u| Ctl::Err(Error::Unsupported(u)));
                }
            }
            Kind::Map => {
                let key_t = receiver.ty.key.clone();
                if let Some(kt) = key_t
                    && assignable(&types::string(), &kt)
                {
                    if has_args {
                        return Err(
                            self.errorf(format!("{field_name} is not a method but has arguments"))
                        );
                    }
                    let k = Val::string(field_name);
                    let result = funcs::map_lookup(&receiver, &k).map_err(unsupported)?;
                    if result.is_none() {
                        match self.tmpl.missing_key {
                            MissingKey::Invalid => {}
                            MissingKey::Zero => {
                                let et = receiver.ty.elem.clone();
                                return match et.and_then(|t| Val::zero(&t)) {
                                    Some(z) => Ok(Some(z)),
                                    None => Err(Ctl::Err(Error::Unsupported(
                                        "zero value of a struct map element".into(),
                                    ))),
                                };
                            }
                            MissingKey::Error => {
                                return Err(self.errorf(format!(
                                    "map has no entry for key {}",
                                    crate::lex::go_quote(field_name)
                                )));
                            }
                        }
                    }
                    return Ok(result);
                }
            }
            Kind::Ptr => {
                let etyp = receiver.ty.elem.clone();
                let no_field = etyp
                    .as_ref()
                    .is_some_and(|e| e.kind == Kind::Struct && e.field_index(field_name).is_none());
                if !no_field && is_nil {
                    return Err(self.errorf(format!(
                        "nil pointer evaluating {}.{field_name}",
                        type_str(&typ)
                    )));
                }
            }
            _ => {}
        }
        Err(self.errorf(format!(
            "can't evaluate field {field_name} in type {}",
            type_str(&typ)
        )))
    }

    fn eval_call(
        &mut self,
        dot: V<'a>,
        fun: Callee<'t, 'a>,
        node: NodeRef<'t>,
        name: &str,
        args: Option<&'t [Arg]>,
        fin: Option<V<'a>>,
    ) -> R<V<'a>> {
        let args: &'t [Arg] = match args {
            Some(a) => &a[1..],
            None => &[],
        };
        let sig = fun.sig();
        let num_in_t = sig.ins.len();
        let num_in = args.len() + usize::from(fin.is_some());
        let mut num_fixed = args.len();
        if sig.variadic {
            num_fixed = num_in_t - 1;
            if num_in < num_fixed {
                return Err(self.errorf(format!(
                    "wrong number of args for {name}: want at least {} got {}",
                    num_in_t - 1,
                    args.len()
                )));
            }
        } else if num_in != num_in_t {
            return Err(self.errorf(format!(
                "wrong number of args for {name}: want {num_in_t} got {num_in}"
            )));
        }
        if let Err(e) = funcs::good_func(name, &sig) {
            return Err(self.errorf(e));
        }
        let is_builtin = matches!(fun, Callee::Builtin(_));
        if is_builtin && (name == "and" || name == "or") {
            let arg_type = sig.ins[0].clone();
            let mut v: V<'a> = None;
            for arg in args {
                v = self.eval_arg(dot.clone(), Some(&arg_type), arg)?;
                if funcs::truth(&v) == (name == "or") {
                    return Ok(v);
                }
            }
            if let Some(f) = fin {
                v = self.validate_type(f, Some(&arg_type))?;
            }
            return Ok(v);
        }
        let mut argv: Vec<V<'a>> = Vec::with_capacity(num_in);
        let mut i = 0;
        while i < num_fixed && i < args.len() {
            let t = sig.ins[i].clone();
            argv.push(self.eval_arg(dot.clone(), Some(&t), &args[i])?);
            i += 1;
        }
        if sig.variadic {
            let arg_type = sig.ins[num_in_t - 1]
                .elem
                .clone()
                .unwrap_or_else(types::any);
            while i < args.len() {
                argv.push(self.eval_arg(dot.clone(), Some(&arg_type), &args[i])?);
                i += 1;
            }
        }
        let fin_given = fin.is_some();
        if let Some(f) = fin {
            let mut t = sig.ins[num_in_t - 1].clone();
            if sig.variadic {
                if num_in - 1 < num_fixed {
                    t = sig.ins[num_in - 1].clone();
                } else {
                    t = t.elem.clone().unwrap_or_else(types::any);
                }
            }
            argv.push(self.validate_type(f, Some(&t))?);
        }
        let result = match &fun {
            Callee::Builtin("call") => {
                let callee_name = if args.is_empty() {
                    // final.String()
                    match argv.first() {
                        Some(Some(v)) if v.kind() == Kind::String => v.str().to_string(),
                        Some(Some(v)) => format!("<{} Value>", v.ty.name),
                        _ => "<invalid Value>".into(),
                    }
                } else {
                    args[0].string(self.delims)
                };
                let _ = fin_given;
                funcs::call(&callee_name, &argv[0], &argv[1..])
            }
            Callee::Builtin(b) => funcs::call_builtin(b, &argv),
            Callee::User(f) => (f.imp)(&argv),
            Callee::Method(recv, m) => {
                let mut sv = Some(recv.clone());
                while let Some(v) = &sv
                    && v.kind() == Kind::Ptr
                {
                    sv = v.elem();
                }
                let by_data = match sv.as_ref().map(|v| &v.data) {
                    Some(Data::Struct(sd)) => sd.call_method(&m.name, &argv),
                    _ => None,
                };
                match by_data {
                    Some(r) => r,
                    None => (m.imp)(recv, &argv),
                }
            }
        };
        match result {
            Ok(v) => Ok(v),
            Err(CallErr::Go(e)) => {
                self.at(node);
                Err(self.errorf(format!("error calling {name}: {e}")))
            }
            Err(CallErr::Unsupported(u)) => Err(Ctl::Err(Error::Unsupported(u))),
        }
    }

    /// Go `validateType`; `None` type is Go's nil `reflect.Type`.
    fn validate_type(&mut self, value: V<'a>, typ: Option<&Type>) -> R<V<'a>> {
        let Some(value) = value else {
            let Some(t) = typ else {
                return Ok(None);
            };
            if can_be_nil(t) {
                if t.name == "reflect.Value" {
                    return Ok(None);
                }
                return Ok(Val::zero(t));
            }
            return Err(self.errorf(format!("invalid value; expected {}", t.name)));
        };
        let Some(t) = typ else {
            return Ok(Some(value));
        };
        if t.name == "reflect.Value" {
            return Ok(Some(value));
        }
        if !assignable(&value.ty, t) {
            if value.kind() == Kind::Interface && !value.is_nil() {
                let e = value.elem();
                if let Some(e) = &e
                    && assignable(&e.ty, t)
                {
                    return Ok(Some(e.clone()));
                }
                // fallthrough with the element
                let e = e.unwrap_or(value.clone());
                return self.validate_type_tail(e, t);
            }
            return self.validate_type_tail(value, t);
        }
        Ok(Some(value))
    }

    fn validate_type_tail(&mut self, value: Val<'a>, t: &Type) -> R<V<'a>> {
        if value.kind() == Kind::Ptr && value.ty.elem.as_ref().is_some_and(|e| assignable(e, t)) {
            return match value.elem() {
                Some(e) => Ok(Some(e)),
                None => Err(self.errorf(format!("dereference of nil pointer of type {}", t.name))),
            };
        }
        if value.addr && assignable(&types::ptr(&value.ty), t) {
            return Ok(Some(Val::new(
                types::ptr(&value.ty),
                Data::Ptr(Some(Rc::new(BoxPointee(value)))),
            )));
        }
        Err(self.errorf(format!(
            "wrong type for value; expected {}; got {}",
            t.name, value.ty.name
        )))
    }

    fn eval_arg(&mut self, dot: V<'a>, typ: Option<&Type>, n: &'t Arg) -> R<V<'a>> {
        self.at(NodeRef::Arg(n));
        match n {
            Arg::Dot { .. } => return self.validate_type(dot, typ),
            Arg::Nil { .. } => {
                if let Some(t) = typ
                    && can_be_nil(t)
                {
                    if t.name == "reflect.Value" {
                        return Ok(None);
                    }
                    return Ok(Val::zero(t));
                }
                let tn = typ.map_or("<nil>".to_string(), |t| t.name.clone());
                return Err(self.errorf(format!("cannot assign nil to {tn}")));
            }
            Arg::Field { ident, .. } => {
                let v = self.eval_field_node(dot, n, ident, Some(std::slice::from_ref(n)), None)?;
                return self.validate_type(v, typ);
            }
            Arg::Variable(v) => {
                let v = self.eval_variable_node(dot, v, None, None)?;
                return self.validate_type(v, typ);
            }
            Arg::Pipe(p) => {
                let v = self.eval_pipeline(dot, Some(p))?;
                return self.validate_type(v, typ);
            }
            Arg::Identifier { ident, .. } => {
                let v = self.eval_function(dot, n, ident, NodeRef::Arg(n), None, None)?;
                return self.validate_type(v, typ);
            }
            Arg::Chain { .. } => {
                let v = self.eval_chain_node(dot, n, None, None)?;
                return self.validate_type(v, typ);
            }
            _ => {}
        }
        let Some(t) = typ else {
            // typ is nil only for chain nodes, which are not constants.
            return Err(self.errorf(format!(
                "can't handle {} for arg of type <nil>",
                n.string(self.delims)
            )));
        };
        let k = t.kind;
        if k == Kind::Bool {
            if let Arg::Bool { val, .. } = n {
                return Ok(Some(Val::new(t.clone(), Data::Bool(*val))));
            }
            return Err(self.errorf(format!("expected bool; found {}", n.string(self.delims))));
        }
        if k.is_complex() {
            if let Arg::Number(num) = n
                && num.is_complex
            {
                // value.SetComplex(n.Complex128): complex64 rounds each part to float32.
                let (re, im) = if k == Kind::Complex64 {
                    (
                        f64::from(num.complex.0 as f32),
                        f64::from(num.complex.1 as f32),
                    )
                } else {
                    num.complex
                };
                return Ok(Some(Val::new(t.clone(), Data::Complex(re, im))));
            }
            return Err(self.errorf(format!("expected complex; found {}", n.string(self.delims))));
        }
        if k.is_float() {
            if let Arg::Number(num) = n
                && num.is_float
            {
                // value.SetFloat: a float32 parameter rounds the constant to float32.
                let f = if k == Kind::Float32 {
                    f64::from(num.float64 as f32)
                } else {
                    num.float64
                };
                return Ok(Some(Val::new(t.clone(), Data::Float(f))));
            }
            return Err(self.errorf(format!("expected float; found {}", n.string(self.delims))));
        }
        if k.is_int() {
            if let Arg::Number(num) = n
                && num.is_int
            {
                let v = Val::new(types::int64(), Data::Int(num.int64));
                return Ok(Some(funcs::convert_int(&v, t)));
            }
            return Err(self.errorf(format!("expected integer; found {}", n.string(self.delims))));
        }
        if k == Kind::Interface && t.iface.is_empty() {
            return self.eval_empty_interface(dot, n);
        }
        if k == Kind::Struct && t.name == "reflect.Value" {
            return self.eval_empty_interface(dot, n);
        }
        if k == Kind::String {
            if let Arg::String { text, .. } = n {
                return Ok(Some(Val::new(
                    t.clone(),
                    Data::Str(Rc::from(text.as_str())),
                )));
            }
            return Err(self.errorf(format!("expected string; found {}", n.string(self.delims))));
        }
        if k.is_uint() {
            if let Arg::Number(num) = n
                && num.is_uint
            {
                let v = Val::new(types::uint64(), Data::Uint(num.uint64));
                return Ok(Some(funcs::convert_int(&v, t)));
            }
            return Err(self.errorf(format!(
                "expected unsigned integer; found {}",
                n.string(self.delims)
            )));
        }
        Err(self.errorf(format!(
            "can't handle {} for arg of type {}",
            n.string(self.delims),
            t.name
        )))
    }

    fn eval_empty_interface(&mut self, dot: V<'a>, n: &'t Arg) -> R<V<'a>> {
        self.at(NodeRef::Arg(n));
        match n {
            Arg::Bool { val, .. } => Ok(Some(Val::bool_(*val))),
            Arg::Dot { .. } => Ok(dot),
            Arg::Number(num) => self.ideal_constant(n, num),
            Arg::String { text, .. } => Ok(Some(Val::string(text))),
            Arg::Nil { .. } => Err(self.errorf("evalEmptyInterface: nil (can't happen)".into())),
            _ => Err(self.errorf(format!(
                "can't handle assignment of {} to empty interface argument",
                n.string(self.delims)
            ))),
        }
    }

    fn print_value(&mut self, n: &'t Node, v: V<'a>) -> R<()> {
        self.at(NodeRef::Node(n));
        let iface = match funcs::printable_value(&v) {
            Ok(i) => i,
            Err(()) => {
                let tn = v.as_ref().map_or(String::new(), |v| v.ty.name.clone());
                return Err(self.errorf(format!(
                    "can't print {} of type {tn}",
                    n.string(self.delims)
                )));
            }
        };
        let s = crate::fmt::sprint(&[iface]).map_err(unsupported)?;
        self.write(&s);
        Ok(())
    }
}

fn can_be_nil(t: &Type) -> bool {
    match t.kind {
        Kind::Func | Kind::Interface | Kind::Map | Kind::Ptr | Kind::Slice => true,
        Kind::Struct => t.name == "reflect.Value",
        _ => false,
    }
}

fn builtin_name(name: &str) -> Option<&'static str> {
    [
        "and", "call", "html", "index", "slice", "js", "len", "not", "or", "print", "printf",
        "println", "urlquery", "eq", "ge", "gt", "le", "lt", "ne",
    ]
    .into_iter()
    .find(|b| *b == name)
}

/// `fmt.Sprintf("%v", val)` for a `reflect.Value`.
fn fmt_v(v: &V<'_>) -> Result<String, CallErr> {
    match v {
        None => Ok("<invalid reflect.Value>".into()),
        Some(v) => crate::fmt::sprintf("%v", &[Some(v.clone())]),
    }
}

/// `reflect.Type.CanSeq() || CanSeq2()`: `func(yield func(...) bool)` with no results.
fn is_iterator(v: &Val<'_>) -> bool {
    v.ty.sig.as_ref().is_some_and(|sig| {
        sig.outs.is_empty()
            && !sig.variadic
            && sig.ins.len() == 1
            && sig.ins[0].kind == Kind::Func
            && sig.ins[0]
                .sig
                .as_ref()
                .is_some_and(|y| y.outs == ["bool"] && (1..=2).contains(&y.ins.len()))
    })
}

//! Port of `expr/checker/checker.go` for the tbls environment
//! (`*cmdutil.WhenEnv`, strict, `AsBool`), including the two passes of
//! `PatchAndCheck` (a check before the `EnvPatcher` runs, whose natures stay
//! on the nodes, and the real check after it).

use crate::ast::{Node, NodeKind};
use crate::builtins::{self, Builtin};
use crate::nature::{Check, Nature, env_nature};
use crate::parser::{LocError, Unsup};
use crate::regex_go;
use crate::types::{Kind, Type};

pub const ENV_TYPE: &str = "*cmdutil.WhenEnv";

struct PredScope {
    collection: Nature,
    vars: Vec<(&'static str, Nature)>,
}

pub struct Checker {
    err: Option<LocError>,
    pred_scopes: Vec<PredScope>,
    var_scopes: Vec<(String, Nature)>,
}

type CResult = Result<Nature, Unsup>;

/// Outcome of type checking.
pub enum Checked {
    Ok,
    Err(LocError),
    /// Error without location (AsBool mismatch).
    Plain(String),
}

/// One `Checker.check` pass; errors are reported only for the final pass.
pub fn check(tree: &mut Node, final_pass: bool) -> Result<Checked, Unsup> {
    let mut c = Checker {
        err: None,
        pred_scopes: Vec::new(),
        var_scopes: Vec::new(),
    };
    let nt = match c.visit(tree) {
        Ok(nt) => nt,
        Err(u) => {
            if final_pass {
                return Err(u);
            }
            return Ok(Checked::Ok);
        }
    };
    if !final_pass {
        return Ok(Checked::Ok);
    }
    if let Some(e) = c.err {
        return Ok(Checked::Err(e));
    }
    if nt.is_unknown() {
        return Ok(Checked::Ok);
    }
    if nt.kind != Kind::Bool {
        return Ok(Checked::Plain(format!(
            "expected bool, but got {}",
            nt.name()
        )));
    }
    Ok(Checked::Ok)
}

fn is_builtin(name: &str) -> bool {
    builtins::lookup(name).is_some()
}

fn ident_nature(name: &str) -> Option<Nature> {
    env_nature().get(name)
}

impl Checker {
    fn error(&mut self, loc: usize, msg: String) -> Nature {
        if self.err.is_none() {
            self.err = Some(LocError {
                from: loc,
                message: msg,
            });
        }
        Nature::unknown()
    }

    fn unsup(&self, why: &str) -> CResult {
        if self.err.is_some() {
            Ok(Nature::unknown())
        } else {
            Err(Unsup(why.to_string()))
        }
    }

    fn visit(&mut self, node: &mut Node) -> CResult {
        let nt = self.visit_inner(node)?;
        node.nat = nt.clone();
        Ok(nt)
    }

    #[allow(clippy::too_many_lines)]
    fn visit_inner(&mut self, node: &mut Node) -> CResult {
        let loc = node.loc;
        let node_nat = node.nat.clone();
        match &mut node.kind {
            NodeKind::Nil => Ok(Nature::nil()),
            NodeKind::Ident(name) => {
                let name = name.clone();
                self.identifier(&name, loc)
            }
            NodeKind::Int(_) => Ok(Nature::of(Type::Int)),
            NodeKind::Float(_) => Ok(Nature::of(Type::Float64)),
            NodeKind::Bool(_) => Ok(Nature::of(Type::Bool)),
            NodeKind::Str(_) => Ok(Nature::of(Type::String)),
            NodeKind::Bytes(_) => Ok(Nature::of(Type::slice(Type::Uint8))),
            NodeKind::Const(v) => Ok(Nature::of_opt(v.type_of())),
            NodeKind::Unary { op, node: inner } => {
                let op = op.clone();
                let nt = self.visit(inner)?.deref();
                match op.as_str() {
                    "!" | "not" => {
                        if nt.is_bool() || nt.is_unknown() {
                            return Ok(Nature::of(Type::Bool));
                        }
                    }
                    "+" | "-" => {
                        if nt.is_number() {
                            return Ok(nt);
                        }
                        if nt.is_unknown() {
                            return Ok(Nature::unknown());
                        }
                    }
                    _ => return Ok(self.error(loc, format!("unknown operator ({op})"))),
                }
                Ok(self.error(
                    loc,
                    format!("invalid operation: {op} (mismatched type {})", nt.name()),
                ))
            }
            NodeKind::Binary { op, left, right } => {
                let op = op.clone();
                let l = self.visit(left)?.deref();
                let r = self.visit(right)?.deref();
                let right_str = match &right.kind {
                    NodeKind::Str(s) => Some(s.clone()),
                    _ => None,
                };
                self.binary(&op, &l, &r, loc, right_str)
            }
            NodeKind::Chain(inner) => self.visit(inner),
            NodeKind::Member {
                node: base,
                prop,
                optional,
                method,
            } => {
                let optional = *optional;
                let method = *method;
                self.member(base, prop, optional, method, loc)
            }
            NodeKind::Slice {
                node: base,
                from,
                to,
            } => {
                let nt = self.visit(base)?;
                if nt.is_unknown() {
                    return Ok(Nature::unknown());
                }
                match nt.kind {
                    Kind::String | Kind::Array | Kind::Slice => {}
                    _ => return Ok(self.error(loc, format!("cannot slice {}", nt.name()))),
                }
                if let Some(f) = from {
                    let fl = f.loc;
                    let n = self.visit(f)?.deref();
                    if !n.is_integer && !n.is_unknown() {
                        return Ok(self.error(fl, format!("non-integer slice index {}", n.name())));
                    }
                }
                if let Some(t) = to {
                    let tl = t.loc;
                    let n = self.visit(t)?.deref();
                    if !n.is_integer && !n.is_unknown() {
                        return Ok(self.error(tl, format!("non-integer slice index {}", n.name())));
                    }
                }
                Ok(nt)
            }
            NodeKind::Call { callee, args } => {
                // A type set on the node by an earlier pass is kept.
                if node_nat.ty.is_some() && node_nat.ty != Some(Type::Any) {
                    return Ok(node_nat);
                }
                if let NodeKind::Ident(id) = &callee.kind
                    && id == "$env"
                {
                    return Ok(self.error(loc, format!("{ENV_TYPE} is not callable")));
                }
                let nt = self.visit(callee)?;
                if nt.is_unknown() {
                    return Ok(Nature::unknown());
                }
                if let Some(f) = nt.func {
                    return self.check_function(f, Some(callee), args, loc);
                }
                let mut fn_name = "function".to_string();
                if let NodeKind::Ident(id) = &callee.kind {
                    fn_name = id.clone();
                }
                if let NodeKind::Member { prop, .. } = &callee.kind
                    && let NodeKind::Str(s) = &prop.kind
                {
                    fn_name = String::from_utf8_lossy(s).into_owned();
                }
                if nt.nil {
                    return Ok(self.error(
                        loc,
                        format!("{fn_name} is nil; cannot call nil as function"),
                    ));
                }
                if nt.kind == Kind::Func {
                    return match self.check_arguments(&fn_name, &nt, args, loc)? {
                        Ok(out) => Ok(out),
                        Err(e) => {
                            if self.err.is_none() {
                                self.err = Some(e);
                            }
                            Ok(Nature::unknown())
                        }
                    };
                }
                Ok(self.error(loc, format!("{} is not callable", nt.name())))
            }
            NodeKind::Builtin { name, args, .. } => {
                let name = name.clone();
                self.builtin(&name, args, loc)
            }
            NodeKind::Predicate(inner) => {
                let nt = self.visit(inner)?;
                let outs = if nt.is_unknown() {
                    vec![Type::Any]
                } else if !nt.nil {
                    vec![nt.node_type()]
                } else {
                    vec![]
                };
                let mut n = Nature::of(Type::func(vec![Type::Any], outs, false));
                n.ref_ = Some(std::sync::Arc::new(nt));
                Ok(n)
            }
            NodeKind::Pointer(name) => {
                let name = name.clone();
                self.pointer(&name, loc)
            }
            NodeKind::VarDecl { name, value, expr } => {
                let name = name.clone();
                if ident_nature(&name).is_some() {
                    return Ok(self.error(loc, format!("cannot redeclare {name}")));
                }
                if is_builtin(&name) {
                    return Ok(self.error(loc, format!("cannot redeclare builtin {name}")));
                }
                if self.var_scopes.iter().any(|(n, _)| *n == name) {
                    return Ok(self.error(loc, format!("cannot redeclare variable {name}")));
                }
                let vn = self.visit(value)?;
                self.var_scopes.push((name, vn));
                let r = self.visit(expr);
                self.var_scopes.pop();
                r
            }
            NodeKind::Seq(nodes) => {
                if nodes.is_empty() {
                    return Ok(self.error(loc, "empty sequence expression".into()));
                }
                let mut last = Nature::unknown();
                for n in nodes.iter_mut() {
                    last = self.visit(n)?;
                }
                Ok(last)
            }
            NodeKind::Cond { cond, e1, e2, .. } => {
                let cl = cond.loc;
                let c = self.visit(cond)?.deref();
                if !c.is_bool() && !c.is_unknown() {
                    return Ok(self.error(
                        cl,
                        format!("non-bool expression (type {}) used as condition", c.name()),
                    ));
                }
                let t1 = self.visit(e1)?;
                let t2 = self.visit(e2)?;
                if t1.nil && !t2.nil {
                    return Ok(t2);
                }
                if !t1.nil && t2.nil {
                    return Ok(t1);
                }
                if t1.nil && t2.nil {
                    return Ok(Nature::nil());
                }
                if t1.assignable_to(&t2) {
                    if t1.is_array() && t2.is_array() {
                        let a = t1.elem();
                        let b = t2.elem();
                        if !a.assignable_to(&b) || !b.assignable_to(&a) {
                            return Ok(Nature::of(Type::any_slice()));
                        }
                    }
                    return Ok(t1);
                }
                Ok(Nature::unknown())
            }
            NodeKind::Array(nodes) => {
                let mut prev = Nature::unknown();
                let mut same = true;
                for (i, n) in nodes.iter_mut().enumerate() {
                    let cur = self.visit(n)?;
                    if i > 0 && cur.kind != prev.kind {
                        same = false;
                    }
                    prev = cur;
                }
                if same {
                    return Ok(prev.make_array_of());
                }
                Ok(Nature::of(Type::any_slice()))
            }
            NodeKind::Map(pairs) => {
                for p in pairs.iter_mut() {
                    self.visit(p)?;
                }
                Ok(Nature::of(Type::map(Type::String, Type::Any)))
            }
            NodeKind::Pair { key, value } => {
                self.visit(key)?;
                self.visit(value)?;
                Ok(Nature::nil())
            }
        }
    }

    fn identifier(&mut self, name: &str, loc: usize) -> CResult {
        for (n, nt) in self.var_scopes.iter().rev() {
            if n == name {
                return Ok(nt.clone());
            }
        }
        if name == "$env" {
            return Ok(Nature::unknown());
        }
        if let Some(nt) = ident_nature(name) {
            return Ok(nt);
        }
        if let Some(b) = builtins::lookup(name) {
            let mut nt = Nature::of(b.ty());
            nt.func = Some(b);
            return Ok(nt);
        }
        Ok(self.error(loc, format!("unknown name {name}")))
    }

    fn binary(
        &mut self,
        op: &str,
        l: &Nature,
        r: &Nature,
        loc: usize,
        right_str: Option<Vec<u8>>,
    ) -> CResult {
        let b = || Nature::of(Type::Bool);
        use Check as C;
        match op {
            "==" | "!=" => {
                if l.comparable_to(r) {
                    return Ok(b());
                }
            }
            "or" | "||" | "and" | "&&" => {
                if l.is_bool() && r.is_bool() {
                    return Ok(b());
                }
                if l.maybe_compatible(r, &[C::Bool]) {
                    return Ok(b());
                }
            }
            "<" | ">" | ">=" | "<=" => {
                if (l.is_number() && r.is_number())
                    || (l.is_string() && r.is_string())
                    || (l.is_time() && r.is_time())
                    || (l.is_duration() && r.is_duration())
                {
                    return Ok(b());
                }
                if l.maybe_compatible(r, &[C::Number, C::String, C::Time, C::Duration]) {
                    return Ok(b());
                }
            }
            "-" => {
                if l.is_number() && r.is_number() {
                    return Ok(l.promote_numeric(r));
                }
                if l.is_time() && r.is_time() {
                    return Ok(Nature::of(Type::Duration));
                }
                if l.is_time() && r.is_duration() {
                    return Ok(Nature::of(Type::Time));
                }
                if l.is_duration() && r.is_duration() {
                    return Ok(Nature::of(Type::Duration));
                }
                if l.maybe_compatible(r, &[C::Number, C::Time, C::Duration]) {
                    return Ok(Nature::unknown());
                }
            }
            "*" => {
                if l.is_number() && r.is_number() {
                    return Ok(l.promote_numeric(r));
                }
                if (l.is_number() && r.is_duration())
                    || (l.is_duration() && r.is_number())
                    || (l.is_duration() && r.is_duration())
                {
                    return Ok(Nature::of(Type::Duration));
                }
                if l.maybe_compatible(r, &[C::Number, C::Duration]) {
                    return Ok(Nature::unknown());
                }
            }
            "/" | "**" | "^" => {
                if l.is_number() && r.is_number() {
                    return Ok(Nature::of(Type::Float64));
                }
                if l.maybe_compatible(r, &[C::Number]) {
                    return Ok(Nature::of(Type::Float64));
                }
            }
            "%" => {
                if l.is_integer && r.is_integer {
                    return Ok(Nature::of(Type::Int));
                }
                if l.maybe_compatible(r, &[C::Integer]) {
                    return Ok(Nature::of(Type::Int));
                }
            }
            "+" => {
                if l.is_number() && r.is_number() {
                    return Ok(l.promote_numeric(r));
                }
                if l.is_string() && r.is_string() {
                    return Ok(Nature::of(Type::String));
                }
                if (l.is_time() && r.is_duration()) || (l.is_duration() && r.is_time()) {
                    return Ok(Nature::of(Type::Time));
                }
                if l.is_duration() && r.is_duration() {
                    return Ok(Nature::of(Type::Duration));
                }
                if l.maybe_compatible(r, &[C::Number, C::String, C::Time, C::Duration]) {
                    return Ok(Nature::unknown());
                }
            }
            "in" => {
                if (l.is_string() || l.is_unknown()) && r.is_struct() {
                    return Ok(b());
                }
                if r.is_map() {
                    let key = r.key();
                    if !l.is_unknown() && !l.assignable_to(&key) {
                        return Ok(self.error(
                            loc,
                            format!(
                                "cannot use {} as type {} in map key",
                                l.name(),
                                key.name()
                            ),
                        ));
                    }
                    return Ok(b());
                }
                if r.is_array() {
                    let e = r.elem();
                    if !l.comparable_to(&e) {
                        return Ok(self.error(
                            loc,
                            format!("cannot use {} as type {} in array", l.name(), e.name()),
                        ));
                    }
                    return Ok(b());
                }
                if l.is_unknown() && r.is_any_of(&[C::String, C::Array, C::Map]) {
                    return Ok(b());
                }
                if r.is_unknown() {
                    return Ok(b());
                }
            }
            "matches" => {
                if let Some(pat) = right_str {
                    match regex_go::check(&pat) {
                        regex_go::Checked::Ok => {}
                        regex_go::Checked::Err(msg) => {
                            // Go passes the message to v.error as a format string.
                            let Some(msg) = crate::gofmt::sprintf_no_args(&msg) else {
                                return self.unsup("regexp error message used as format string");
                            };
                            return Ok(self.error(loc, msg));
                        }
                        regex_go::Checked::Unsupported(why) => return self.unsup(&why),
                    }
                }
                if (l.is_string() || l.is_byte_slice()) && r.is_string() {
                    return Ok(b());
                }
                if l.maybe_compatible(r, &[C::String]) {
                    return Ok(b());
                }
            }
            "contains" | "startsWith" | "endsWith" => {
                if l.is_string() && r.is_string() {
                    return Ok(b());
                }
                if l.maybe_compatible(r, &[C::String]) {
                    return Ok(b());
                }
            }
            ".." => {
                if (l.is_integer && r.is_integer) || l.maybe_compatible(r, &[C::Integer]) {
                    return Ok(Nature::array_of_type(Type::Int));
                }
            }
            "??" => {
                if l.nil && !r.nil {
                    return Ok(r.clone());
                }
                if !l.nil && r.nil {
                    return Ok(l.clone());
                }
                if l.nil && r.nil {
                    return Ok(Nature::nil());
                }
                if r.assignable_to(l) {
                    return Ok(l.clone());
                }
                return Ok(Nature::unknown());
            }
            _ => return Ok(self.error(loc, format!("unknown operator ({op})"))),
        }
        Ok(self.error(
            loc,
            format!(
                "invalid operation: {op} (mismatched types {} and {})",
                l.name(),
                r.name()
            ),
        ))
    }

    fn member(
        &mut self,
        base: &mut Node,
        prop: &mut Node,
        optional: bool,
        method: bool,
        loc: usize,
    ) -> CResult {
        if let NodeKind::Ident(id) = &base.kind
            && id == "$env"
        {
            if let NodeKind::Str(name) = &prop.kind {
                let name = String::from_utf8_lossy(name).into_owned();
                if let Some(nt) = ident_nature(&name) {
                    return Ok(nt);
                }
                if !optional {
                    return Ok(self.error(loc, format!("unknown name {name}")));
                }
                return Ok(Nature::unknown());
            }
            return Ok(Nature::unknown());
        }
        let b = self.visit(base)?;
        let mut p = self.visit(prop)?;
        if b.is_unknown() {
            return Ok(Nature::unknown());
        }
        let prop_str = match &prop.kind {
            NodeKind::Str(s) => Some(String::from_utf8_lossy(s).into_owned()),
            _ => None,
        };
        if let Some(name) = &prop_str {
            if b.nil {
                return Ok(self.error(loc, format!("type nil has no field {name}")));
            }
            if let Some(m) = b.method_by_name(name) {
                return Ok(m);
            }
        }
        let b = b.deref();
        match b.kind {
            Kind::Map => {
                let key = b.key();
                if !p.assignable_to(&key) {
                    let pd = p.deref();
                    if pd.assignable_to(&key) {
                        p = pd;
                    }
                }
                if !p.assignable_to(&key) && !p.is_unknown() {
                    return Ok(self.error(
                        prop.loc,
                        format!(
                            "cannot use {} to get an element from {}",
                            p.name(),
                            b.name()
                        ),
                    ));
                }
                return Ok(b.elem());
            }
            Kind::Array | Kind::Slice => {
                let p = p.deref();
                if !p.is_integer && !p.is_unknown() {
                    return Ok(self.error(
                        prop.loc,
                        format!(
                            "array elements can only be selected using an integer (got {})",
                            p.name()
                        ),
                    ));
                }
                return Ok(b.elem());
            }
            Kind::Struct => {
                if let Some(name) = &prop_str {
                    if let Some(f) = b.field_by_name(name) {
                        return Ok(f);
                    }
                    if method {
                        return Ok(
                            self.error(loc, format!("type {} has no method {name}", b.name()))
                        );
                    }
                    return Ok(self.error(loc, format!("type {} has no field {name}", b.name())));
                }
            }
            _ => {}
        }
        if let Some(name) = prop_str {
            if method {
                return Ok(self.error(loc, format!("type {} has no method {name}", b.name())));
            }
            return Ok(self.error(loc, format!("type {} has no field {name}", b.name())));
        }
        Ok(self.error(loc, format!("type {}[{}] is undefined", b.name(), p.name())))
    }

    fn pointer(&mut self, name: &str, loc: usize) -> CResult {
        let Some(scope) = self.pred_scopes.last() else {
            return Ok(self.error(loc, "cannot use pointer accessor outside predicate".into()));
        };
        if name.is_empty() {
            if scope.collection.is_unknown() {
                return Ok(Nature::unknown());
            }
            if matches!(scope.collection.kind, Kind::Array | Kind::Slice) {
                return Ok(scope.collection.elem());
            }
            return self.unsup("Go prints the predicate scope struct with pointers");
        }
        for (n, nt) in &scope.vars {
            if *n == name {
                return Ok(nt.clone());
            }
        }
        Ok(self.error(loc, format!("unknown pointer #{name}")))
    }

    fn begin(&mut self, collection: Nature, vars: Vec<(&'static str, Nature)>) {
        self.pred_scopes.push(PredScope { collection, vars });
    }

    fn end(&mut self) {
        self.pred_scopes.pop();
    }

    /// Shared opening of the predicate builtins: visit and check the
    /// collection; `Err(nature)` is an early return.
    fn collection(&mut self, name: &str, args: &mut [Node]) -> Result<Result<Nature, Nature>, Unsup> {
        let Some(a0) = args.first_mut() else {
            return Ok(Err(Nature::unknown()));
        };
        let loc0 = a0.loc;
        let c = self.visit(a0)?.deref();
        if !c.is_array() && !c.is_unknown() {
            return Ok(Err(self.error(
                loc0,
                format!("builtin {name} takes only array (got {})", c.name()),
            )));
        }
        Ok(Ok(c))
    }

    fn visit_pred(
        &mut self,
        collection: &Nature,
        vars: Vec<(&'static str, Nature)>,
        args: &mut [Node],
    ) -> Result<(Nature, usize), Unsup> {
        self.begin(collection.clone(), vars);
        let r = match args.get_mut(1) {
            Some(a1) => {
                let loc = a1.loc;
                self.visit(a1).map(|n| (n, loc))
            }
            None => Ok((Nature::unknown(), 0)),
        };
        self.end();
        r
    }

    fn pred_ok(p: &Nature) -> bool {
        p.is_func() && p.num_out() == 1 && p.num_in() == 1 && p.is_first_arg_unknown()
    }

    #[allow(clippy::too_many_lines)]
    fn builtin(&mut self, name: &str, args: &mut [Node], loc: usize) -> CResult {
        let one_two = "predicate should has one input and one output param";
        match name {
            "all" | "none" | "any" | "one" | "filter" | "find" | "findLast" | "findIndex"
            | "findLastIndex" => {
                let c = match self.collection(name, args)? {
                    Ok(c) => c,
                    Err(n) => return Ok(n),
                };
                let (p, ploc) = self.visit_pred(&c, vec![], args)?;
                if Self::pred_ok(&p) {
                    let out = p.out(0);
                    if !out.is_bool() && !out.is_unknown() {
                        return Ok(self.error(
                            ploc,
                            format!("predicate should return boolean (got {})", out.name()),
                        ));
                    }
                    return Ok(match name {
                        "filter" => {
                            if c.is_unknown() {
                                Nature::of(Type::any_slice())
                            } else {
                                c.elem().make_array_of()
                            }
                        }
                        "find" | "findLast" => {
                            if c.is_unknown() {
                                Nature::unknown()
                            } else {
                                c.elem()
                            }
                        }
                        "findIndex" | "findLastIndex" => Nature::of(Type::Int),
                        _ => Nature::of(Type::Bool),
                    });
                }
                Ok(self.error(ploc, one_two.into()))
            }
            "map" => {
                let c = match self.collection(name, args)? {
                    Ok(c) => c,
                    Err(n) => return Ok(n),
                };
                let (p, ploc) =
                    self.visit_pred(&c, vec![("index", Nature::of(Type::Int))], args)?;
                if Self::pred_ok(&p) {
                    let r = p.ref_.as_deref().cloned().unwrap_or_default();
                    return Ok(r.make_array_of());
                }
                Ok(self.error(ploc, one_two.into()))
            }
            "count" => {
                let c = match self.collection(name, args)? {
                    Ok(c) => c,
                    Err(n) => return Ok(n),
                };
                if args.len() == 1 {
                    return Ok(Nature::of(Type::Int));
                }
                let (p, ploc) = self.visit_pred(&c, vec![], args)?;
                if Self::pred_ok(&p) {
                    let out = p.out(0);
                    if !out.is_bool() && !out.is_unknown() {
                        return Ok(self.error(
                            ploc,
                            format!("predicate should return boolean (got {})", out.name()),
                        ));
                    }
                    return Ok(Nature::of(Type::Int));
                }
                Ok(self.error(ploc, one_two.into()))
            }
            "sum" => {
                let c = match self.collection(name, args)? {
                    Ok(c) => c,
                    Err(n) => return Ok(n),
                };
                if args.len() == 2 {
                    let (p, ploc) = self.visit_pred(&c, vec![], args)?;
                    if Self::pred_ok(&p) {
                        return Ok(p.out(0));
                    }
                    // Go falls through to the generic builtin check.
                    let _ = ploc;
                } else {
                    if c.is_unknown() {
                        return Ok(Nature::unknown());
                    }
                    return Ok(c.elem());
                }
                self.generic_builtin(name, args, loc)
            }
            "groupBy" => {
                let c = match self.collection(name, args)? {
                    Ok(c) => c,
                    Err(n) => return Ok(n),
                };
                let (p, ploc) = self.visit_pred(&c, vec![], args)?;
                if Self::pred_ok(&p) {
                    let elem = c.elem().make_array_of();
                    let mut nt = Nature::of(Type::map(Type::Any, Type::any_slice()));
                    nt.ref_ = Some(std::sync::Arc::new(elem));
                    return Ok(nt);
                }
                Ok(self.error(ploc, one_two.into()))
            }
            "sortBy" => {
                let c = match self.collection(name, args)? {
                    Ok(c) => c,
                    Err(n) => return Ok(n),
                };
                let (p, ploc) = self.visit_pred(&c, vec![], args)?;
                if args.len() == 3 {
                    let a2 = &mut args[2];
                    let l2 = a2.loc;
                    let order = self.visit(a2)?;
                    if !order.is_string() && !order.is_unknown() {
                        return Ok(self.error(
                            l2,
                            format!(
                                "sortBy order argument must be a string (got {})",
                                order.name()
                            ),
                        ));
                    }
                }
                if Self::pred_ok(&p) {
                    return Ok(c);
                }
                Ok(self.error(ploc, one_two.into()))
            }
            "reduce" => {
                let c = match self.collection(name, args)? {
                    Ok(c) => c,
                    Err(n) => return Ok(n),
                };
                let (p, ploc) = self.visit_pred(
                    &c,
                    vec![("index", Nature::of(Type::Int)), ("acc", Nature::unknown())],
                    args,
                )?;
                if args.len() == 3 {
                    self.visit(&mut args[2])?;
                }
                if p.is_func() && p.num_out() == 1 {
                    return Ok(p.ref_.as_deref().cloned().unwrap_or_default());
                }
                Ok(self.error(
                    ploc,
                    "predicate should has two input and one output param".into(),
                ))
            }
            _ => self.generic_builtin(name, args, loc),
        }
    }

    fn generic_builtin(&mut self, name: &str, args: &mut [Node], loc: usize) -> CResult {
        let Some(f) = builtins::lookup(name) else {
            return Ok(self.error(loc, format!("unknown builtin {name}")));
        };
        if name == "get" {
            return self.builtin_get(args, loc);
        }
        self.check_function(f, None, args, loc)
    }

    fn builtin_get(&mut self, args: &mut [Node], loc: usize) -> CResult {
        if args.len() != 2 {
            return Ok(self.error(
                loc,
                format!(
                    "invalid number of arguments (expected 2, got {})",
                    args.len()
                ),
            ));
        }
        let (a0, a1) = args.split_at_mut(1);
        let base = self.visit(&mut a0[0])?;
        let prop = self.visit(&mut a1[0])?.deref();
        if let NodeKind::Ident(id) = &a0[0].kind
            && id == "$env"
        {
            if let NodeKind::Str(s) = &a1[0].kind
                && let Some(nt) = ident_nature(&String::from_utf8_lossy(s))
            {
                return Ok(nt);
            }
            return Ok(Nature::unknown());
        }
        if base.is_unknown() {
            return Ok(Nature::unknown());
        }
        match base.kind {
            Kind::Slice | Kind::Array => {
                if !prop.is_integer && !prop.is_unknown() {
                    return Ok(self.error(
                        a1[0].loc,
                        format!("non-integer slice index {}", prop.name()),
                    ));
                }
                return Ok(base.elem());
            }
            Kind::Map => {
                if !prop.assignable_to(&base.key()) && !prop.is_unknown() {
                    return Ok(self.error(
                        a1[0].loc,
                        format!(
                            "cannot use {} to get an element from {}",
                            prop.name(),
                            base.name()
                        ),
                    ));
                }
                return Ok(base.elem());
            }
            _ => {}
        }
        Ok(self.error(
            a0[0].loc,
            format!("type {} does not support indexing", base.name()),
        ))
    }

    /// `checkFunction`; `callee` is set for call nodes (overload types are
    /// recorded on it).
    fn check_function(
        &mut self,
        f: &'static Builtin,
        callee: Option<&mut Box<Node>>,
        args: &mut [Node],
        loc: usize,
    ) -> CResult {
        if let Some(validate) = f.validate {
            let mut types = Vec::with_capacity(args.len());
            for a in args.iter_mut() {
                let n = self.visit(a)?;
                if n.is_unknown() {
                    types.push(Some(Type::Any));
                } else {
                    types.push(n.ty);
                }
            }
            return match validate(&types) {
                Ok(t) => Ok(Nature::of(t)),
                Err(e) => Ok(self.error(loc, e)),
            };
        }
        if f.types.is_empty() {
            let fnat = Nature::of(f.ty());
            return match self.check_arguments(f.name, &fnat, args, loc)? {
                Ok(n) => Ok(n),
                Err(e) => {
                    if self.err.is_none() {
                        self.err = Some(e);
                    }
                    Ok(Nature::unknown())
                }
            };
        }
        let mut last_err: Option<LocError> = None;
        let mut callee = callee;
        for t in &f.types {
            let fnat = Nature::of(t.clone());
            match self.check_arguments(f.name, &fnat, args, loc)? {
                Ok(out) => {
                    if let Some(c) = callee.as_deref_mut() {
                        c.nat = Nature::of(t.clone());
                    }
                    return Ok(out);
                }
                Err(e) => last_err = Some(e),
            }
        }
        if let Some(e) = last_err {
            if self.err.is_none() {
                self.err = Some(e);
            }
            return Ok(Nature::unknown());
        }
        Ok(self.error(loc, format!("no matching overload for {}", f.name)))
    }

    fn check_arguments(
        &mut self,
        name: &str,
        fnat: &Nature,
        args: &mut [Node],
        loc: usize,
    ) -> Result<Result<Nature, LocError>, Unsup> {
        if fnat.is_unknown() {
            return Ok(Ok(Nature::unknown()));
        }
        let num_out = fnat.num_out();
        if num_out == 0 {
            return Ok(Err(LocError {
                from: loc,
                message: format!("func {name} doesn't return value"),
            }));
        }
        if num_out > 2 {
            return Ok(Err(LocError {
                from: loc,
                message: format!("func {name} returns more then two values"),
            }));
        }
        let mut num_in = fnat.num_in();
        let mut offset = 0;
        if fnat.method {
            num_in = num_in.saturating_sub(1);
            offset = 1;
        }
        let variadic = fnat.is_variadic();
        let mut err: Option<String> = None;
        if variadic {
            if args.len() + 1 < num_in {
                err = Some(format!("not enough arguments to call {name}"));
            }
        } else {
            if args.len() > num_in {
                err = Some(format!("too many arguments to call {name}"));
            }
            if args.len() < num_in {
                err = Some(format!("not enough arguments to call {name}"));
            }
        }
        if let Some(message) = err {
            for a in args.iter_mut() {
                self.visit(a)?;
            }
            return Ok(Err(LocError { from: loc, message }));
        }
        for (i, a) in args.iter_mut().enumerate() {
            let an = self.visit(a)?;
            let inn = if variadic && i + 1 >= num_in {
                fnat.in_elem(num_in - 1 + offset)
            } else {
                fnat.in_(i + offset)
            };
            if inn.is_float && an.is_integer {
                replace_ints_with_floats(a, &inn);
                continue;
            }
            if inn.is_integer && an.is_integer && an.kind != inn.kind {
                retype_ints(a, &inn);
                continue;
            }
            if an.nil {
                if matches!(inn.kind, Kind::Ptr | Kind::Interface) {
                    continue;
                }
                return Ok(Err(LocError {
                    from: a.loc,
                    message: format!(
                        "cannot use nil as argument (type {}) to call {name}",
                        inn.name()
                    ),
                }));
            }
            let mut assignable = an.assignable_to(&inn);
            if !assignable && an.is_pointer() {
                assignable = an.deref().assignable_to(&inn);
            }
            if !assignable && !an.is_unknown() {
                return Ok(Err(LocError {
                    from: a.loc,
                    message: format!(
                        "cannot use {} as argument (type {}) to call {name} ",
                        an.name(),
                        inn.name()
                    ),
                }));
            }
        }
        Ok(Ok(fnat.out(0)))
    }
}

fn replace_ints_with_floats(node: &mut Node, t: &Nature) {
    match &mut node.kind {
        NodeKind::Int(i) => {
            let v = *i as f64;
            node.kind = NodeKind::Float(v);
            node.nat = t.retyped();
        }
        NodeKind::Unary { node: inner, .. } => replace_ints_with_floats(inner, t),
        NodeKind::Binary { op, left, right } if matches!(op.as_str(), "+" | "-" | "*") => {
            replace_ints_with_floats(left, t);
            replace_ints_with_floats(right, t);
        }
        _ => {}
    }
}

fn retype_ints(node: &mut Node, t: &Nature) {
    match &mut node.kind {
        NodeKind::Int(_) => node.nat = t.retyped(),
        NodeKind::Unary { node: inner, .. } => {
            retype_ints(inner, t);
            node.nat = t.retyped();
        }
        NodeKind::Binary { op, left, right } if matches!(op.as_str(), "+" | "-" | "*") => {
            retype_ints(left, t);
            retype_ints(right, t);
        }
        _ => {}
    }
}

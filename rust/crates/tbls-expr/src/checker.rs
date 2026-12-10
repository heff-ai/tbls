//! Port of the relevant parts of `expr/checker/checker.go` for the tbls
//! environment (`*cmdutil.WhenEnv{Env map[string]string}`, strict mode,
//! `AsBool`).

use crate::ast::{Check, Nature, Node, NodeKind, RKind, Ty};
use crate::parser::{BUILTINS, LocError, Unsup};
use crate::regex_go;

pub const ENV_TYPE: &str = "*cmdutil.WhenEnv";

pub struct Checker {
    err: Option<LocError>,
    vars: Vec<(String, Nature)>,
}

type CResult = Result<Nature, Unsup>;

/// Outcome of type checking.
pub enum Checked {
    Ok,
    Err(LocError),
    /// Error without location (AsBool mismatch).
    Plain(String),
}

pub fn check(tree: &mut Node) -> Result<Checked, Unsup> {
    let mut c = Checker {
        err: None,
        vars: Vec::new(),
    };
    let nt = c.visit(tree)?;
    if let Some(e) = c.err {
        return Ok(Checked::Err(e));
    }
    if nt.is_unknown() {
        return Ok(Checked::Ok);
    }
    if nt.kind() != RKind::Bool {
        return Ok(Checked::Plain(format!(
            "expected bool, but got {}",
            nt.name()
        )));
    }
    Ok(Checked::Ok)
}

/// Env struct field lookup (`Env.Get` on `*WhenEnv`).
fn env_field(name: &str) -> Option<Nature> {
    if name == "Env" {
        Some(Nature::of(Ty::MapStr))
    } else {
        None
    }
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

    fn visit_inner(&mut self, node: &mut Node) -> CResult {
        let loc = node.loc;
        match &mut node.kind {
            NodeKind::Nil => Ok(Nature::nil()),
            NodeKind::Ident(name) => {
                let name = name.clone();
                self.identifier(&name, loc)
            }
            NodeKind::Int(_) => Ok(Nature::of(Ty::Int)),
            NodeKind::Float(_) => Ok(Nature::of(Ty::Float)),
            NodeKind::Bool(_) => Ok(Nature::of(Ty::Bool)),
            NodeKind::Str(_) => Ok(Nature::of(Ty::Str)),
            NodeKind::Const(_) => self.unsup("constant node in checker"),
            NodeKind::Unary { op, node: inner } => {
                let op = op.clone();
                let nt = self.visit(inner)?;
                match op.as_str() {
                    "!" | "not" => {
                        if nt.is_bool() || nt.is_unknown() {
                            return Ok(Nature::of(Ty::Bool));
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
                let l = self.visit(left)?;
                let r = self.visit(right)?;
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
                match nt.kind() {
                    RKind::String | RKind::Slice => {}
                    _ => return Ok(self.error(loc, format!("cannot slice {}", nt.name()))),
                }
                if let Some(f) = from {
                    let fl = f.loc;
                    let n = self.visit(f)?;
                    if !n.is_integer() && !n.is_unknown() {
                        return Ok(self.error(fl, format!("non-integer slice index {}", n.name())));
                    }
                }
                if let Some(t) = to {
                    let tl = t.loc;
                    let n = self.visit(t)?;
                    if !n.is_integer() && !n.is_unknown() {
                        return Ok(self.error(tl, format!("non-integer slice index {}", n.name())));
                    }
                }
                Ok(nt)
            }
            NodeKind::Call { callee, args: _ } => {
                if let NodeKind::Ident(id) = &callee.kind
                    && id == "$env"
                {
                    return Ok(self.error(loc, format!("{ENV_TYPE} is not callable")));
                }
                let nt = self.visit(callee)?;
                if nt.is_unknown() {
                    return Ok(Nature::unknown());
                }
                if nt.kind() == RKind::Func {
                    return self.unsup("call of a function value");
                }
                let fn_name = match &callee.kind {
                    NodeKind::Ident(id) => id.clone(),
                    NodeKind::Member { prop, .. } => match &prop.kind {
                        NodeKind::Str(s) => s.clone(),
                        _ => "function".to_string(),
                    },
                    _ => "function".to_string(),
                };
                if nt.nil {
                    return Ok(self.error(
                        loc,
                        format!("{fn_name} is nil; cannot call nil as function"),
                    ));
                }
                Ok(self.error(loc, format!("{} is not callable", nt.name())))
            }
            NodeKind::Builtin { name, args } => {
                let name = name.clone();
                self.builtin(&name, args, loc)
            }
            NodeKind::VarDecl { name, value, expr } => {
                let name = name.clone();
                if env_field(&name).is_some() {
                    return Ok(self.error(loc, format!("cannot redeclare {name}")));
                }
                if BUILTINS.contains(&name.as_str()) {
                    return Ok(self.error(loc, format!("cannot redeclare builtin {name}")));
                }
                if self.vars.iter().any(|(n, _)| *n == name) {
                    return Ok(self.error(loc, format!("cannot redeclare variable {name}")));
                }
                let vn = self.visit(value)?;
                self.vars.push((name, vn));
                let r = self.visit(expr);
                self.vars.pop();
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
            NodeKind::Cond { cond, e1, e2 } => {
                let cl = cond.loc;
                let c = self.visit(cond)?;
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
                        let a = t1.elem_nature();
                        let b = t2.elem_nature();
                        if !a.assignable_to(&b) || !b.assignable_to(&a) {
                            return Ok(Nature::of(Ty::ArrAny));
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
                    if i > 0 && cur.kind() != prev.kind() {
                        same = false;
                    }
                    prev = cur;
                }
                if same {
                    return Ok(prev.make_array_of());
                }
                Ok(Nature::of(Ty::ArrAny))
            }
            NodeKind::Map(pairs) => {
                for p in pairs.iter_mut() {
                    self.visit(p)?;
                }
                Ok(Nature::of(Ty::MapAny))
            }
            NodeKind::Pair { key, value } => {
                self.visit(key)?;
                self.visit(value)?;
                Ok(Nature::nil())
            }
        }
    }

    fn identifier(&mut self, name: &str, loc: usize) -> CResult {
        for (n, nt) in self.vars.iter().rev() {
            if n == name {
                return Ok(nt.clone());
            }
        }
        if name == "$env" {
            return Ok(Nature::unknown());
        }
        if let Some(nt) = env_field(name) {
            return Ok(nt);
        }
        if BUILTINS.contains(&name) {
            return Ok(Nature::of(Ty::Func(builtin_type(name))));
        }
        Ok(self.error(loc, format!("unknown name {name}")))
    }

    fn binary(
        &mut self,
        op: &str,
        l: &Nature,
        r: &Nature,
        loc: usize,
        right_str: Option<String>,
    ) -> CResult {
        let b = Nature::of(Ty::Bool);
        use Check as C;
        match op {
            "==" | "!=" => {
                if l.comparable_to(r) {
                    return Ok(b);
                }
            }
            "or" | "||" | "and" | "&&" => {
                if l.is_bool() && r.is_bool() {
                    return Ok(b);
                }
                if l.maybe_compatible(r, &[C::Bool]) {
                    return Ok(b);
                }
            }
            "<" | ">" | ">=" | "<=" => {
                if (l.is_number() && r.is_number()) || (l.is_string() && r.is_string()) {
                    return Ok(b);
                }
                if l.maybe_compatible(r, &[C::Number, C::String, C::Time, C::Duration]) {
                    return Ok(b);
                }
            }
            "-" => {
                if l.is_number() && r.is_number() {
                    return Ok(l.promote_numeric(r));
                }
                if l.maybe_compatible(r, &[C::Number, C::Time, C::Duration]) {
                    return Ok(Nature::unknown());
                }
            }
            "*" => {
                if l.is_number() && r.is_number() {
                    return Ok(l.promote_numeric(r));
                }
                if l.maybe_compatible(r, &[C::Number, C::Duration]) {
                    return Ok(Nature::unknown());
                }
            }
            "/" | "**" | "^" => {
                if l.is_number() && r.is_number() {
                    return Ok(Nature::of(Ty::Float));
                }
                if l.maybe_compatible(r, &[C::Number]) {
                    return Ok(Nature::of(Ty::Float));
                }
            }
            "%" => {
                if l.is_integer() && r.is_integer() {
                    return Ok(Nature::of(Ty::Int));
                }
                if l.maybe_compatible(r, &[C::Integer]) {
                    return Ok(Nature::of(Ty::Int));
                }
            }
            "+" => {
                if l.is_number() && r.is_number() {
                    return Ok(l.promote_numeric(r));
                }
                if l.is_string() && r.is_string() {
                    return Ok(Nature::of(Ty::Str));
                }
                if l.maybe_compatible(r, &[C::Number, C::String, C::Time, C::Duration]) {
                    return Ok(Nature::unknown());
                }
            }
            "in" => {
                if r.is_map() {
                    let key = Nature::of(Ty::Str);
                    if !l.is_unknown() && !l.assignable_to(&key) {
                        return Ok(self.error(
                            loc,
                            format!("cannot use {} as type string in map key", l.name()),
                        ));
                    }
                    return Ok(b);
                }
                if r.is_array() {
                    let e = r.elem_nature();
                    if !l.comparable_to(&e) {
                        return Ok(self.error(
                            loc,
                            format!("cannot use {} as type {} in array", l.name(), e.name()),
                        ));
                    }
                    return Ok(b);
                }
                if l.is_unknown() && r.is_any_of(&[C::String, C::Array, C::Map]) {
                    return Ok(b);
                }
                if r.is_unknown() {
                    return Ok(b);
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
                if l.is_string() && r.is_string() {
                    return Ok(b);
                }
                if l.maybe_compatible(r, &[C::String]) {
                    return Ok(b);
                }
            }
            "contains" | "startsWith" | "endsWith" => {
                if l.is_string() && r.is_string() {
                    return Ok(b);
                }
                if l.maybe_compatible(r, &[C::String]) {
                    return Ok(b);
                }
            }
            ".." => {
                if (l.is_integer() && r.is_integer()) || l.maybe_compatible(r, &[C::Integer]) {
                    return Ok(Nature::of(Ty::Int).make_array_of());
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
                if let Some(nt) = env_field(name) {
                    return Ok(nt);
                }
                if !optional {
                    let msg = format!("unknown name {name}");
                    return Ok(self.error(loc, msg));
                }
                return Ok(Nature::unknown());
            }
            return Ok(Nature::unknown());
        }
        let b = self.visit(base)?;
        let p = self.visit(prop)?;
        if b.is_unknown() {
            return Ok(Nature::unknown());
        }
        let prop_str = match &prop.kind {
            NodeKind::Str(s) => Some(s.clone()),
            _ => None,
        };
        if let Some(name) = &prop_str
            && b.nil
        {
            return Ok(self.error(loc, format!("type nil has no field {name}")));
        }
        match b.kind() {
            RKind::Map => {
                let key = Nature::of(match b.ty {
                    Some(Ty::MapIntSet) => Ty::Int,
                    _ => Ty::Str,
                });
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
                return Ok(b.elem_nature());
            }
            RKind::Slice => {
                if !p.is_integer() && !p.is_unknown() {
                    return Ok(self.error(
                        prop.loc,
                        format!(
                            "array elements can only be selected using an integer (got {})",
                            p.name()
                        ),
                    ));
                }
                return Ok(b.elem_nature());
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

    fn builtin(&mut self, name: &str, args: &mut [Node], loc: usize) -> CResult {
        match name {
            "len" | "int" | "float" => {
                // Validate-based builtins: visit all arguments first.
                let mut types: Vec<Option<Ty>> = Vec::with_capacity(args.len());
                for a in args.iter_mut() {
                    let n = self.visit(a)?;
                    if n.is_unknown() {
                        types.push(Some(Ty::Any));
                    } else {
                        types.push(n.ty);
                    }
                }
                if types.len() != 1 {
                    return Ok(self.error(
                        loc,
                        format!(
                            "invalid number of arguments (expected 1, got {})",
                            types.len()
                        ),
                    ));
                }
                let t = types[0];
                let kind = t.map_or(RKind::Invalid, Ty::kind);
                let tname = t.map_or("%!s(<nil>)", Ty::name);
                let ok = match name {
                    "len" => matches!(
                        kind,
                        RKind::Slice | RKind::Map | RKind::String | RKind::Interface
                    ),
                    _ => matches!(
                        kind,
                        RKind::Interface | RKind::Float64 | RKind::Int | RKind::String
                    ),
                };
                if !ok {
                    return Ok(
                        self.error(loc, format!("invalid argument for {name} (type {tname})"))
                    );
                }
                Ok(Nature::of(match name {
                    "float" => Ty::Float,
                    _ => Ty::Int,
                }))
            }
            "string" => self.overloads(name, args, loc, &[(&[Ty::Any], Ty::Str)]),
            "upper" | "lower" => self.overloads(name, args, loc, &[(&[Ty::Str], Ty::Str)]),
            "trim" => self.overloads(
                name,
                args,
                loc,
                &[(&[Ty::Str], Ty::Str), (&[Ty::Str, Ty::Str], Ty::Str)],
            ),
            "trimPrefix" | "trimSuffix" => self.overloads(
                name,
                args,
                loc,
                &[(&[Ty::Str, Ty::Str], Ty::Str), (&[Ty::Str], Ty::Str)],
            ),
            "split" => self.overloads(
                name,
                args,
                loc,
                &[
                    (&[Ty::Str, Ty::Str], Ty::ArrStr),
                    (&[Ty::Str, Ty::Str, Ty::Int], Ty::ArrStr),
                ],
            ),
            _ => self.unsup(&format!("builtin {name}")),
        }
    }

    /// `checkFunction` for builtins with `Types` (non-variadic overloads).
    fn overloads(
        &mut self,
        name: &str,
        args: &mut [Node],
        loc: usize,
        sigs: &[(&[Ty], Ty)],
    ) -> CResult {
        let mut last_err: Option<LocError> = None;
        for (ins, out) in sigs {
            match self.check_arguments(name, ins, args, loc)? {
                Ok(()) => return Ok(Nature::of(*out)),
                Err(e) => last_err = Some(e),
            }
        }
        if let Some(e) = last_err
            && self.err.is_none()
        {
            self.err = Some(e);
        }
        Ok(Nature::unknown())
    }

    fn check_arguments(
        &mut self,
        name: &str,
        ins: &[Ty],
        args: &mut [Node],
        loc: usize,
    ) -> Result<Result<(), LocError>, Unsup> {
        let mut err = None;
        if args.len() > ins.len() {
            err = Some(format!("too many arguments to call {name}"));
        }
        if args.len() < ins.len() {
            err = Some(format!("not enough arguments to call {name}"));
        }
        if let Some(msg) = err {
            for a in args.iter_mut() {
                self.visit(a)?;
            }
            return Ok(Err(LocError {
                from: loc,
                message: msg,
            }));
        }
        for (a, inty) in args.iter_mut().zip(ins.iter()) {
            let an = self.visit(a)?;
            let inn = Nature::of(*inty);
            if an.nil {
                if inty.kind() == RKind::Interface {
                    continue;
                }
                return Ok(Err(LocError {
                    from: a.loc,
                    message: format!(
                        "cannot use nil as argument (type {}) to call {name}",
                        inty.name()
                    ),
                }));
            }
            if !an.assignable_to(&inn) && !an.is_unknown() {
                return Ok(Err(LocError {
                    from: a.loc,
                    message: format!(
                        "cannot use {} as argument (type {}) to call {name} ",
                        an.name(),
                        inty.name()
                    ),
                }));
            }
        }
        Ok(Ok(()))
    }
}

/// `builtin.Function.Type()` of each builtin, as Go prints it.
fn builtin_type(name: &str) -> &'static str {
    const PRED: &str = "func([]interface {}, func(interface {}) bool) bool";
    const VAR: &str = "func(...interface {}) (interface {}, error)";
    match name {
        "all" | "none" | "any" | "one" => PRED,
        "filter" => "func([]interface {}, func(interface {}) bool) []interface {}",
        "map" => "func([]interface {}, func(interface {}) interface {}) []interface {}",
        "find" | "findLast" => "func([]interface {}, func(interface {}) bool) interface {}",
        "findIndex" | "findLastIndex" | "count" | "sum" => {
            "func([]interface {}, func(interface {}) bool) int"
        }
        "groupBy" => {
            "func([]interface {}, func(interface {}) interface {}) map[interface {}][]interface {}"
        }
        "sortBy" => "func([]interface {}, func(interface {}) bool, string) []interface {}",
        "reduce" => {
            "func([]interface {}, func(interface {}, interface {}) interface {}, interface {}) interface {}"
        }
        "type" | "string" | "toJSON" => "func(interface {}) string",
        "trim" | "upper" | "lower" | "toBase64" | "fromBase64" => "func(string) string",
        "trimPrefix" | "trimSuffix" => "func(string, string) string",
        "split" | "splitAfter" => "func(string, string) []string",
        "replace" => "func(string, string, string, int) string",
        "repeat" => "func(string, int) string",
        "join" => "func([]string, string) string",
        "indexOf" | "lastIndexOf" => "func(string, string) int",
        "hasPrefix" | "hasSuffix" => "func(string, string) bool",
        "fromJSON" => "func(string) interface {}",
        "duration" => "func(string) (time.Duration, error)",
        "timezone" => "func(string) (*time.Location, error)",
        "sort" => "func([]interface {}, string) []interface {}",
        "bitand" | "bitor" | "bitxor" | "bitnand" | "bitshl" | "bitshr" | "bitushr" => {
            "func(int, int) int"
        }
        "bitnot" => "func(int) int",
        _ => VAR,
    }
}

//! Tree-walking evaluation that mirrors the bytecode the expr compiler emits
//! for each node, including which instruction (and thus which node location)
//! a runtime panic is attributed to.

use crate::ast::{Node, NodeKind, RKind, Ty};
use crate::gofmt::{FloatParse, atoi, parse_float};
use crate::regex_go;
use crate::unicode::{is_space, to_lower, to_upper};
use crate::value::{
    ArrKind, Env, Fail, Value, arith, as_str, assert_fail, compare, equal, fmt_v, go_f64_to_int,
    to_float64, to_int,
};
use std::collections::BTreeMap;

const MEMORY_BUDGET: u64 = 1_000_000;

pub enum Fault {
    /// A Go panic recovered by the VM, attributed to a node location.
    Panic {
        loc: usize,
        msg: String,
    },
    Unsup(String),
    /// An optional member hit a nil base: jump to the end of the chain,
    /// leaving the (possibly typed) nil base value on the stack.
    ChainNil(Value),
}

type R = Result<Value, Fault>;

fn unsup<T>(why: &str) -> Result<T, Fault> {
    Err(Fault::Unsup(why.to_string()))
}

/// Attach a location to a runtime helper failure.
fn at<T>(loc: usize, r: Result<T, Fail>) -> Result<T, Fault> {
    r.map_err(|f| match f {
        Fail::Panic(msg) => Fault::Panic { loc, msg },
        Fail::Unsup(u) => Fault::Unsup(u),
    })
}

fn panic_at<T>(loc: usize, msg: String) -> Result<T, Fault> {
    Err(Fault::Panic { loc, msg })
}

pub struct Ctx<'a> {
    env: &'a Env,
    vars: Vec<(String, Value)>,
    memory: u64,
    chains: usize,
}

/// Run the program and apply the final `OpCast` to bool (location 0).
pub fn run(tree: &Node, env: &Env) -> Result<bool, Fault> {
    let mut c = Ctx {
        env,
        vars: Vec::new(),
        memory: 0,
        chains: 0,
    };
    let v = c.eval(tree)?;
    match v {
        Value::Nil => Ok(false),
        Value::Bool(b) => Ok(b),
        other => panic_at(0, format!("invalid operation: bool({})", other.type_name())),
    }
}

/// `derefInNeeded`: Ptr/Interface static types are dereferenced.
fn needs_deref(n: &Node) -> bool {
    if n.nat.nil {
        return false;
    }
    matches!(n.nat.type_kind(), RKind::Interface)
}

fn mapindex_panic(needle: &Value, key: &str) -> String {
    format!(
        "reflect.Value.MapIndex: value of type {} is not assignable to type {key}",
        needle.type_name()
    )
}

impl Ctx<'_> {
    fn mem_grow(&mut self, loc: usize, size: u64) -> Result<(), Fault> {
        self.memory = self.memory.saturating_add(size);
        if self.memory >= MEMORY_BUDGET {
            return panic_at(loc, "memory budget exceeded".into());
        }
        Ok(())
    }

    /// A chain without the trailing nil normalization (used when the
    /// parent is `??`).
    fn eval_chain(&mut self, inner: &Node) -> R {
        self.chains += 1;
        let r = self.eval(inner);
        self.chains -= 1;
        match r {
            Err(Fault::ChainNil(v)) => Ok(v),
            r => r,
        }
    }

    /// Operand of `??`: chains keep typed nils.
    fn eval_d_nullish(&mut self, n: &Node) -> R {
        let v = match &n.kind {
            NodeKind::Chain(inner) => self.eval_chain(inner)?,
            _ => self.eval(n)?,
        };
        if needs_deref(n) { Ok(v.deref()) } else { Ok(v) }
    }

    /// compile(node) followed by derefInNeeded(node).
    fn eval_d(&mut self, n: &Node) -> R {
        let v = self.eval(n)?;
        if needs_deref(n) { Ok(v.deref()) } else { Ok(v) }
    }

    fn eval(&mut self, node: &Node) -> R {
        let loc = node.loc;
        match &node.kind {
            NodeKind::Nil => Ok(Value::Nil),
            NodeKind::Bool(b) => Ok(Value::Bool(*b)),
            NodeKind::Int(i) => Ok(Value::Int(*i)),
            NodeKind::Float(f) => Ok(Value::Float(*f)),
            NodeKind::Str(s) => Ok(Value::s(s)),
            NodeKind::Const(v) => Ok(v.clone()),
            NodeKind::Ident(name) => {
                for (n, v) in self.vars.iter().rev() {
                    if n == name {
                        return Ok(v.clone());
                    }
                }
                match name.as_str() {
                    "$env" => Ok(Value::EnvPtr),
                    "Env" => Ok(Value::EnvMap),
                    // OpLoadConst: runtime.Fetch(env, name)
                    _ => panic_at(
                        loc,
                        format!("cannot fetch {name} from {}", Value::EnvPtr.type_name()),
                    ),
                }
            }
            NodeKind::Unary { op, node: inner } => {
                let v = self.eval_d(inner)?;
                match op.as_str() {
                    "!" | "not" => match v {
                        Value::Bool(b) => Ok(Value::Bool(!b)),
                        other => at(loc, Err(assert_fail(&other, "bool"))),
                    },
                    "+" => Ok(v),
                    "-" => match v {
                        Value::Int(i) => Ok(Value::Int(i.wrapping_neg())),
                        Value::U8(u) => Ok(Value::U8(u.wrapping_neg())),
                        Value::Float(f) => Ok(Value::Float(-f)),
                        other => {
                            panic_at(loc, format!("invalid operation: - {}", other.type_name()))
                        }
                    },
                    _ => unsup("unknown unary operator"),
                }
            }
            NodeKind::Binary { op, left, right } => self.binary(op, left, right, loc),
            NodeKind::Chain(inner) => {
                let v = self.eval_chain(inner)?;
                // OpJumpIfNotNil / OpPop / OpNil: typed nils become nil.
                if v.is_nil() { Ok(Value::Nil) } else { Ok(v) }
            }
            NodeKind::Member {
                node: base,
                prop,
                optional,
                ..
            } => {
                let b = self.eval(base)?;
                if *optional && self.chains > 0 && b.is_nil() {
                    return Err(Fault::ChainNil(b));
                }
                let p = self.eval(prop)?;
                let mut deref = true;
                if base.nat.kind() == RKind::Map {
                    let key = match base.nat.ty {
                        Some(Ty::MapIntSet) => Ty::Int,
                        _ => Ty::Str,
                    };
                    // prop.Type() (nil -> interface {}) AssignableTo key
                    let pt = prop.nat.ty.unwrap_or(Ty::Any);
                    if pt.assignable_to(key) {
                        deref = false;
                    }
                }
                let p = if deref && needs_deref(prop) {
                    p.deref()
                } else {
                    p
                };
                self.fetch(b, p, loc)
            }
            NodeKind::Slice {
                node: base,
                from,
                to,
            } => {
                let b = self.eval(base)?;
                let t = match to {
                    Some(t) => self.eval_d(t)?,
                    None => Value::Int(self.op_len(&b, loc)?),
                };
                let f = match from {
                    Some(f) => self.eval_d(f)?,
                    None => Value::Int(0),
                };
                self.slice(b, f, t, loc)
            }
            NodeKind::Call { callee, args } => {
                for a in args {
                    self.eval(a)?;
                }
                let f = self.eval(callee)?;
                if matches!(f, Value::Nil) {
                    return panic_at(loc, "invalid operation: cannot call nil".into());
                }
                panic_at(
                    loc,
                    format!(
                        "invalid operation: cannot call non-function of type {}",
                        f.type_name()
                    ),
                )
            }
            NodeKind::Builtin { name, args } => {
                let mut vals = Vec::with_capacity(args.len());
                for a in args {
                    let v = self.eval(a)?;
                    let d = a.nat.is_unknown();
                    vals.push(if d { v.deref() } else { v });
                }
                self.builtin(name, vals, loc)
            }
            NodeKind::VarDecl { name, value, expr } => {
                let v = self.eval(value)?;
                self.vars.push((name.clone(), v));
                let r = self.eval(expr);
                self.vars.pop();
                r
            }
            NodeKind::Seq(nodes) => {
                let mut last = Value::Nil;
                for n in nodes {
                    last = self.eval(n)?;
                }
                Ok(last)
            }
            NodeKind::Cond { cond, e1, e2 } => {
                let c = self.eval_d(cond)?;
                let b = match c {
                    Value::Bool(b) => b,
                    other => return at(loc, Err(assert_fail(&other, "bool"))),
                };
                if b { self.eval(e1) } else { self.eval(e2) }
            }
            NodeKind::Array(nodes) => {
                let mut items = Vec::with_capacity(nodes.len());
                for n in nodes {
                    items.push(self.eval(n)?);
                }
                self.mem_grow(loc, items.len() as u64)?;
                Ok(Value::Arr {
                    kind: ArrKind::Any,
                    items,
                    is_nil: false,
                })
            }
            NodeKind::Map(pairs) => {
                let mut kv = Vec::with_capacity(pairs.len());
                for p in pairs {
                    let NodeKind::Pair { key, value } = &p.kind else {
                        return unsup("non-pair in map");
                    };
                    let k = self.eval(key)?;
                    let v = self.eval(value)?;
                    kv.push((k, v));
                }
                self.mem_grow(loc, kv.len() as u64)?;
                let mut m = BTreeMap::new();
                for (k, v) in kv.into_iter().rev() {
                    match k {
                        Value::Str(s) => {
                            m.insert(s, v);
                        }
                        other => return at(loc, Err(assert_fail(&other, "string"))),
                    }
                }
                Ok(Value::MapAny(m))
            }
            NodeKind::Pair { .. } => unsup("pair outside map"),
        }
    }

    fn op_len(&self, v: &Value, loc: usize) -> Result<i64, Fault> {
        match v {
            Value::Str(s) => Ok(s.len() as i64),
            Value::Arr { items, .. } => Ok(items.len() as i64),
            Value::MapAny(m) => Ok(m.len() as i64),
            Value::EnvMap => Ok(self.env.len() as i64),
            Value::IntSet(s) => Ok(s.len() as i64),
            Value::StrSet(s) => Ok(s.len() as i64),
            other => panic_at(
                loc,
                format!("invalid argument for len (type {})", other.type_name()),
            ),
        }
    }

    fn fetch(&self, from: Value, i: Value, loc: usize) -> R {
        let cannot = |i: &Value, from: &Value| -> R {
            let iv = match fmt_v(i, self.env) {
                Ok(s) => s,
                Err(Fail::Unsup(u)) | Err(Fail::Panic(u)) => return Err(Fault::Unsup(u)),
            };
            panic_at(loc, format!("cannot fetch {iv} from {}", from.type_name()))
        };
        match &from {
            Value::Str(_) | Value::Arr { .. } => {
                let idx = at(loc, to_int(&i))?;
                let (l, item) = match &from {
                    Value::Str(s) => (s.len() as i64, None),
                    Value::Arr { items, .. } => (items.len() as i64, Some(items)),
                    _ => return unsup("unreachable"),
                };
                let mut index = idx;
                if index < 0 {
                    index = l.wrapping_add(index);
                }
                if index < 0 || index >= l {
                    return panic_at(
                        loc,
                        format!("index out of range: {index} (array length is {l})"),
                    );
                }
                let u = index as usize;
                match (&from, item) {
                    (Value::Str(s), _) => Ok(s.get(u).map_or(Value::Nil, |b| Value::U8(*b))),
                    (_, Some(items)) => Ok(items.get(u).cloned().unwrap_or(Value::Nil)),
                    _ => unsup("unreachable"),
                }
            }
            Value::MapAny(m) => match &i {
                Value::Nil => Ok(m.get(&Vec::new()).cloned().unwrap_or(Value::Nil)),
                Value::Str(k) => Ok(m.get(k).cloned().unwrap_or(Value::Nil)),
                other => panic_at(loc, mapindex_panic(other, "string")),
            },
            Value::EnvMap => {
                let key: &[u8] = match &i {
                    Value::Nil => b"",
                    Value::Str(k) => k,
                    other => return panic_at(loc, mapindex_panic(other, "string")),
                };
                match std::str::from_utf8(key) {
                    Ok(k) => Ok(self.env.get(k).map_or(Value::s(""), |v| Value::s(v))),
                    // Env keys come from a BTreeMap<String,_>: invalid UTF-8 never matches.
                    Err(_) => Ok(Value::s("")),
                }
            }
            Value::IntSet(_) | Value::StrSet(_) => unsup("fetch from optimizer constant"),
            Value::EnvPtr | Value::EnvStruct => match &i {
                // FieldByNameFunc matches the untagged field when the name is
                // empty (`Tag.Get("expr") == fieldName`).
                Value::Str(k) if k.as_slice() == b"Env" || k.is_empty() => Ok(Value::EnvMap),
                Value::Str(_) => cannot(&i, &from),
                other => at(loc, Err(assert_fail(other, "string"))),
            },
            _ => cannot(&i, &from),
        }
    }

    fn slice(&self, b: Value, f: Value, t: Value, loc: usize) -> R {
        let cannot = |f: &Value| -> R {
            let fv = match fmt_v(f, self.env) {
                Ok(s) => s,
                Err(Fail::Unsup(u)) | Err(Fail::Panic(u)) => return Err(Fault::Unsup(u)),
            };
            panic_at(loc, format!("cannot slice {fv}"))
        };
        let length = match &b {
            Value::Str(s) => s.len() as i64,
            Value::Arr { items, .. } => items.len() as i64,
            _ => return cannot(&f),
        };
        let mut a = at(loc, to_int(&f))?;
        let mut e = at(loc, to_int(&t))?;
        if a < 0 {
            a = length.wrapping_add(a);
        }
        if a < 0 {
            a = 0;
        }
        if e < 0 {
            e = length.wrapping_add(e);
        }
        if e < 0 {
            e = 0;
        }
        if e > length {
            e = length;
        }
        if a > e {
            a = e;
        }
        let (a, e) = (a as usize, e as usize);
        match b {
            Value::Str(s) => Ok(Value::Str(
                s.get(a..e).map(<[u8]>::to_vec).unwrap_or_default(),
            )),
            // Slicing a nil slice yields a nil slice (nil data pointer).
            Value::Arr {
                kind,
                items,
                is_nil,
            } => Ok(Value::Arr {
                kind,
                items: items.get(a..e).map(<[Value]>::to_vec).unwrap_or_default(),
                is_nil,
            }),
            _ => unsup("unreachable"),
        }
    }

    fn binary(&mut self, op: &str, left: &Node, right: &Node, loc: usize) -> R {
        match op {
            "==" | "!=" => {
                let a = self.eval_d(left)?;
                let b = self.eval_d(right)?;
                // equalBinaryNode: OpEqualInt / OpEqualString assert both sides.
                let lt = left.nat.ty;
                if lt.is_some() && lt == right.nat.ty && matches!(lt, Some(Ty::Int | Ty::Str)) {
                    let want = if lt == Some(Ty::Int) { "int" } else { "string" };
                    for v in [&a, &b] {
                        let ok = matches!(
                            (v, lt),
                            (Value::Int(_), Some(Ty::Int)) | (Value::Str(_), Some(Ty::Str))
                        );
                        if !ok {
                            return at(loc, Err(assert_fail(v, want)));
                        }
                    }
                }
                let r = equal(&a, &b);
                Ok(Value::Bool(if op == "==" { r } else { !r }))
            }
            "or" | "||" | "and" | "&&" => {
                let a = self.eval_d(left)?;
                let ab = match &a {
                    Value::Bool(x) => *x,
                    other => return at(loc, Err(assert_fail(other, "bool"))),
                };
                let is_or = op == "or" || op == "||";
                if ab == is_or {
                    return Ok(a);
                }
                self.eval_d(right)
            }
            "<" | ">" | "<=" | ">=" => {
                let a = self.eval_d(left)?;
                let b = self.eval_d(right)?;
                Ok(Value::Bool(at(loc, compare(op, &a, &b))?))
            }
            "+" | "-" | "*" | "/" | "%" | "**" | "^" => {
                let a = self.eval_d(left)?;
                let b = self.eval_d(right)?;
                at(loc, arith(op, &a, &b))
            }
            "in" => {
                let a = self.eval_d(left)?;
                let b = self.eval_d(right)?;
                Ok(Value::Bool(self.op_in(&a, &b, loc)?))
            }
            "matches" => {
                if let NodeKind::Str(pat) = &right.kind {
                    let re = match regex_go::compile(pat) {
                        Ok(re) => re,
                        Err(regex_go::Checked::Unsupported(u)) => return unsup(&u),
                        Err(_) => return unsup("regexp compile panic in compiler"),
                    };
                    let a = self.eval_d(left)?;
                    if a.is_nil() {
                        return Ok(Value::Bool(false));
                    }
                    return match &a {
                        Value::Str(s) => Ok(Value::Bool(re.is_match(&go_runes(s)))),
                        other => at(loc, Err(assert_fail(other, "[]uint8"))),
                    };
                }
                let a = self.eval_d(left)?;
                let b = self.eval_d(right)?;
                if a.is_nil() || b.is_nil() {
                    return Ok(Value::Bool(false));
                }
                let pat = at(loc, as_str(&b))?;
                let Ok(pat) = std::str::from_utf8(pat) else {
                    return unsup("regexp pattern with invalid UTF-8");
                };
                let subject = match &a {
                    Value::Str(s) => s,
                    other => return at(loc, Err(assert_fail(other, "[]uint8"))),
                };
                let re = match regex_go::compile(pat) {
                    Ok(re) => re,
                    Err(regex_go::Checked::Err(m)) => return panic_at(loc, m),
                    Err(regex_go::Checked::Unsupported(u)) => return unsup(&u),
                    Err(regex_go::Checked::Ok) => return unsup("unreachable"),
                };
                Ok(Value::Bool(re.is_match(&go_runes(subject))))
            }
            "contains" | "startsWith" | "endsWith" => {
                let a = self.eval_d(left)?;
                let b = self.eval_d(right)?;
                if a.is_nil() || b.is_nil() {
                    return Ok(Value::Bool(false));
                }
                let x = at(loc, as_str(&a))?;
                let y = at(loc, as_str(&b))?;
                let r = match op {
                    "contains" => contains(x, y),
                    "startsWith" => x.starts_with(y),
                    _ => x.ends_with(y),
                };
                Ok(Value::Bool(r))
            }
            ".." => {
                let a = self.eval_d(left)?;
                let b = self.eval_d(right)?;
                let min = at(loc, to_int(&a))?;
                let max = at(loc, to_int(&b))?;
                let size = max.wrapping_sub(min).wrapping_add(1);
                let size = if size <= 0 { 0 } else { size };
                self.mem_grow(loc, size as u64)?;
                let mut items = Vec::with_capacity(size as usize);
                let mut i = 0i64;
                while i < size {
                    items.push(Value::Int(min.wrapping_add(i)));
                    i += 1;
                }
                Ok(Value::Arr {
                    kind: ArrKind::Int,
                    items,
                    is_nil: false,
                })
            }
            "??" => {
                let a = self.eval_d_nullish(left)?;
                if !a.is_nil() {
                    return Ok(a);
                }
                self.eval_d_nullish(right)
            }
            _ => unsup("unknown binary operator"),
        }
    }

    fn op_in(&self, needle: &Value, array: &Value, loc: usize) -> Result<bool, Fault> {
        match array {
            Value::Nil => Ok(false),
            Value::Arr { items, .. } => Ok(items.iter().any(|v| equal(v, needle))),
            Value::MapAny(m) => match needle {
                Value::Nil => Ok(m.contains_key(&Vec::new())),
                Value::Str(k) => Ok(m.contains_key(k)),
                other => panic_at(loc, mapindex_panic(other, "string")),
            },
            Value::EnvMap => match needle {
                Value::Nil => Ok(self.env.contains_key("")),
                Value::Str(k) => Ok(std::str::from_utf8(k).is_ok_and(|k| self.env.contains_key(k))),
                other => panic_at(loc, mapindex_panic(other, "string")),
            },
            Value::StrSet(m) => match needle {
                Value::Nil => Ok(m.contains(&Vec::new())),
                Value::Str(k) => Ok(m.contains(k)),
                other => panic_at(loc, mapindex_panic(other, "string")),
            },
            Value::IntSet(m) => match needle {
                Value::Nil => Ok(m.contains(&0)),
                Value::Int(k) => Ok(m.contains(k)),
                other => panic_at(loc, mapindex_panic(other, "int")),
            },
            Value::EnvStruct | Value::EnvPtr => match needle {
                Value::Str(k) => Ok(k.as_slice() == b"Env"),
                other => panic_at(
                    loc,
                    format!(
                        "cannot use {} as field name of {}",
                        other.type_name(),
                        Value::EnvStruct.type_name()
                    ),
                ),
            },
            other => panic_at(
                loc,
                format!("operator \"in\" not defined on {}", other.type_name()),
            ),
        }
    }

    fn builtin(&mut self, name: &str, args: Vec<Value>, loc: usize) -> R {
        let arg = |i: usize| -> Result<&Value, Fault> {
            match args.get(i) {
                Some(v) => Ok(v),
                None => unsup("builtin arity"),
            }
        };
        let s_arg = |i: usize| -> Result<&[u8], Fault> { at(loc, as_str(arg(i)?)) };
        match name {
            "len" => {
                let v = arg(0)?;
                match v {
                    Value::Str(s) => Ok(Value::Int(go_runes(s).chars().count() as i64)),
                    Value::Arr { items, .. } => Ok(Value::Int(items.len() as i64)),
                    Value::MapAny(m) => Ok(Value::Int(m.len() as i64)),
                    Value::EnvMap => Ok(Value::Int(self.env.len() as i64)),
                    other => panic_at(
                        loc,
                        format!("invalid argument for len (type {})", other.type_name()),
                    ),
                }
            }
            "int" => match arg(0)? {
                Value::Int(i) => Ok(Value::Int(*i)),
                Value::U8(u) => Ok(Value::Int(i64::from(*u))),
                Value::Float(f) => Ok(Value::Int(at(loc, go_f64_to_int(*f))?)),
                Value::Str(s) => {
                    let Ok(s) = std::str::from_utf8(s) else {
                        return unsup("int of invalid UTF-8");
                    };
                    match atoi(s) {
                        Some(i) => Ok(Value::Int(i)),
                        None => panic_at(loc, format!("invalid operation: int({s})")),
                    }
                }
                Value::Nil => panic_at(
                    loc,
                    "reflect: call of reflect.Value.Type on zero Value".into(),
                ),
                other => panic_at(
                    loc,
                    format!("invalid operation: int({})", other.type_name()),
                ),
            },
            "float" => match arg(0)? {
                Value::Str(s) => {
                    let Ok(s) = std::str::from_utf8(s) else {
                        return unsup("float of invalid UTF-8");
                    };
                    match parse_float(s) {
                        FloatParse::Ok(f) => Ok(Value::Float(f)),
                        FloatParse::Syntax | FloatParse::Range => {
                            panic_at(loc, format!("invalid operation: float({s})"))
                        }
                        FloatParse::Unsupported => unsup("float() of hex float string"),
                    }
                }
                v @ (Value::Int(_) | Value::U8(_) | Value::Float(_)) => {
                    Ok(Value::Float(at(loc, to_float64(v))?))
                }
                other => panic_at(
                    loc,
                    format!("invalid operation: float({})", other.type_name()),
                ),
            },
            "string" => match fmt_v(arg(0)?, self.env) {
                Ok(s) => Ok(Value::s(&s)),
                Err(Fail::Unsup(u)) | Err(Fail::Panic(u)) => Err(Fault::Unsup(u)),
            },
            "upper" | "lower" => {
                // strings.ToUpper/ToLower map invalid bytes to U+FFFD.
                let s = go_runes(s_arg(0)?);
                let out: String = if name == "upper" {
                    s.chars().map(to_upper).collect()
                } else {
                    s.chars().map(to_lower).collect()
                };
                Ok(Value::s(&out))
            }
            "trim" => {
                if args.len() == 1 {
                    let s = s_arg(0)?;
                    let Ok(s) = std::str::from_utf8(s) else {
                        return unsup("trim of invalid UTF-8");
                    };
                    return Ok(Value::s(s.trim_matches(is_space)));
                }
                let s = s_arg(0)?;
                let cut = s_arg(1)?;
                let (Ok(s), Ok(cut)) = (std::str::from_utf8(s), std::str::from_utf8(cut)) else {
                    return unsup("trim of invalid UTF-8");
                };
                if s.is_empty() || cut.is_empty() {
                    return Ok(Value::s(s));
                }
                let set: Vec<char> = cut.chars().collect();
                Ok(Value::s(s.trim_matches(|c| set.contains(&c))))
            }
            "trimPrefix" | "trimSuffix" => {
                let cut: Vec<u8> = if args.len() == 2 {
                    s_arg(1)?.to_vec()
                } else {
                    b" ".to_vec()
                };
                let s = s_arg(0)?;
                let out = if name == "trimPrefix" {
                    s.strip_prefix(cut.as_slice()).unwrap_or(s)
                } else {
                    s.strip_suffix(cut.as_slice()).unwrap_or(s)
                };
                Ok(Value::Str(out.to_vec()))
            }
            "split" => {
                if args.len() == 3 {
                    let s = s_arg(0)?;
                    let sep = s_arg(1)?;
                    let n = at(loc, to_int(arg(2)?))?;
                    return split(s, sep, n);
                }
                let s = s_arg(0)?;
                let sep = s_arg(1)?;
                split(s, sep, -1)
            }
            _ => unsup("builtin not supported"),
        }
    }
}

/// Decode like Go's `range` over a string: each invalid byte is one U+FFFD.
fn go_runes(b: &[u8]) -> std::borrow::Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(b) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(b.len() + 8);
    for chunk in b.utf8_chunks() {
        out.push_str(chunk.valid());
        for _ in chunk.invalid() {
            out.push('\u{FFFD}');
        }
    }
    std::borrow::Cow::Owned(out)
}

fn contains(x: &[u8], y: &[u8]) -> bool {
    y.is_empty() || x.windows(y.len()).any(|w| w == y)
}

fn find(x: &[u8], y: &[u8]) -> Option<usize> {
    if y.is_empty() {
        return Some(0);
    }
    x.windows(y.len()).position(|w| w == y)
}

fn count(x: &[u8], y: &[u8]) -> usize {
    let mut n = 0;
    let mut rest = x;
    while let Some(i) = find(rest, y) {
        n += 1;
        rest = &rest[i + y.len()..];
    }
    n
}

fn str_arr(items: Vec<Vec<u8>>, is_nil: bool) -> Value {
    Value::Arr {
        kind: ArrKind::Str,
        items: items.into_iter().map(Value::Str).collect(),
        is_nil,
    }
}

/// `strings.SplitN` (`genSplit` with sepSave = 0).
fn split(s: &[u8], sep: &[u8], n: i64) -> R {
    if n == 0 {
        return Ok(str_arr(Vec::new(), true));
    }
    if sep.is_empty() {
        let Ok(st) = std::str::from_utf8(s) else {
            return unsup("split of invalid UTF-8");
        };
        let l = st.chars().count() as i64;
        let n = if n < 0 || n > l { l } else { n };
        let mut out = Vec::new();
        let mut rest = st;
        let mut i = 0i64;
        while i < n - 1 {
            let Some(c) = rest.chars().next() else { break };
            let w = c.len_utf8();
            out.push(rest.as_bytes()[..w].to_vec());
            rest = &rest[w..];
            i += 1;
        }
        if n > 0 {
            out.push(rest.as_bytes().to_vec());
        }
        return Ok(str_arr(out, false));
    }
    let mut n = if n < 0 { count(s, sep) as i64 + 1 } else { n };
    if n > s.len() as i64 + 1 {
        n = s.len() as i64 + 1;
    }
    let mut out = Vec::new();
    let mut rest = s;
    let mut i = 0i64;
    while i < n - 1 {
        let Some(m) = find(rest, sep) else { break };
        out.push(rest[..m].to_vec());
        rest = &rest[m + sep.len()..];
        i += 1;
    }
    out.push(rest.to_vec());
    Ok(str_arr(out, false))
}

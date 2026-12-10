//! Port of `expr/vm` (the bytecode interpreter) and the reflection-based
//! helpers of `vm/runtime` (Fetch, Slice, In, Len, method calls).

use crate::builtins;
use crate::compiler::{Const, Op, Program};
use crate::funcs;
use crate::gotime;
use crate::methods;
use crate::types::{Kind, Type};
use crate::value::{
    Env, Fail, FuncV, MapV, V, VResult, arith, as_bool, as_str, assert_fail, compare, equal,
    fmt_v_string, go_eq, hashable, negate, panic, to_int, unsup,
};
use std::sync::Arc;

pub const MEMORY_BUDGET: u64 = 1_000_000;

pub enum Fault {
    /// A Go panic recovered by the VM, attributed to a node location.
    Panic { loc: usize, msg: String },
    Unsup(String),
}

enum Acc {
    Value(V),
    GroupBy(Vec<(V, Vec<V>)>),
    SortBy {
        desc: bool,
        array: Vec<V>,
        values: Vec<V>,
    },
}

struct Scope {
    coll: V,
    index: i64,
    len: i64,
    count: i64,
    acc: Acc,
}

pub struct Vm<'a> {
    prog: &'a Program,
    pub env: &'a Env,
    stack: Vec<V>,
    scopes: Vec<Scope>,
    vars: Vec<V>,
    pub memory: u64,
    /// Accumulator created by OpCreate, installed by the next OpSetAcc.
    pending: Option<Acc>,
}

/// Run the program; the result of the final `OpCast` is a bool.
pub fn run(prog: &Program, env: &Env) -> Result<bool, Fault> {
    let mut vm = Vm {
        prog,
        env,
        stack: Vec::new(),
        scopes: Vec::new(),
        vars: vec![V::Nil; prog.variables],
        memory: 0,
        pending: None,
    };
    let mut ip = 0usize;
    match vm.exec(&mut ip) {
        Ok(()) => match vm.stack.pop() {
            Some(V::Bool(b)) => Ok(b),
            Some(V::Nil) | None => Ok(false),
            Some(_) => Err(Fault::Unsup("non-bool result after cast".into())),
        },
        Err(Fail::Panic(msg)) => {
            let loc = if ip >= 1 {
                prog.locs.get(ip - 1).copied().unwrap_or(0)
            } else {
                0
            };
            Err(Fault::Panic { loc, msg })
        }
        Err(Fail::Unsup(u)) => Err(Fault::Unsup(u)),
    }
}

fn mapindex_panic(needle: &V, key: &str) -> Fail {
    Fail::Panic(format!(
        "reflect.Value.MapIndex: value of type {} is not assignable to type {key}",
        needle.type_name()
    ))
}

fn reflect_err(method: &str, v: &V) -> Fail {
    match v.type_of() {
        None => Fail::Panic(format!("reflect: call of {method} on zero Value")),
        Some(t) => Fail::Panic(format!(
            "reflect: call of {method} on {} Value",
            t.kind().name()
        )),
    }
}

impl Vm<'_> {
    fn pop(&mut self) -> VResult<V> {
        match self.stack.pop() {
            Some(v) => Ok(v),
            None => panic("stack underflow".into()),
        }
    }

    fn current(&self) -> VResult<&V> {
        match self.stack.last() {
            Some(v) => Ok(v),
            None => panic("stack underflow".into()),
        }
    }

    fn push(&mut self, v: V) {
        self.stack.push(v);
    }

    fn mem_grow(&mut self, size: u64) -> VResult<()> {
        self.memory = self.memory.saturating_add(size);
        if self.memory >= MEMORY_BUDGET {
            return panic("memory budget exceeded".into());
        }
        Ok(())
    }

    fn scope(&mut self) -> VResult<&mut Scope> {
        match self.scopes.last_mut() {
            Some(s) => Ok(s),
            None => panic("runtime error: invalid memory address or nil pointer dereference".into()),
        }
    }

    fn item(&mut self) -> VResult<V> {
        let s = self.scope()?;
        let i = s.index;
        scope_item(&s.coll, i)
    }

    fn konst(&self, i: i64) -> VResult<&Const> {
        match self.prog.consts.get(i as usize) {
            Some(c) => Ok(c),
            None => unsup("bad constant index"),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn exec(&mut self, ip: &mut usize) -> VResult<()> {
        let prog = self.prog;
        while *ip < prog.ops.len() {
            let op = prog.ops[*ip];
            let arg = prog.args[*ip];
            *ip += 1;
            match op {
                Op::Push => {
                    let v = match self.konst(arg)? {
                        Const::Value(v) => v.clone(),
                        Const::Error(e) => {
                            // OpPush of an error constant is always followed by OpThrow.
                            return panic((*e).to_string());
                        }
                        Const::SafeFn(i) => V::Int(*i as i64),
                        _ => return unsup("unexpected constant"),
                    };
                    self.push(v);
                }
                Op::Int => self.push(V::Int(arg)),
                Op::Pop => {
                    self.pop()?;
                }
                Op::Store => {
                    let v = self.pop()?;
                    if let Some(slot) = self.vars.get_mut(arg as usize) {
                        *slot = v;
                    }
                }
                Op::LoadVar => {
                    let v = self.vars.get(arg as usize).cloned().unwrap_or(V::Nil);
                    self.push(v);
                }
                Op::LoadConst => {
                    let name = match self.konst(arg)? {
                        Const::Value(v) => v.clone(),
                        _ => return unsup("unexpected constant"),
                    };
                    let v = self.fetch(&V::EnvPtr, &name)?;
                    self.push(v);
                }
                Op::LoadEnv => self.push(V::EnvPtr),
                Op::Fetch => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    let v = self.fetch(&a, &b)?;
                    self.push(v);
                }
                Op::Method => {
                    let name = match self.konst(arg)? {
                        Const::Method(m) => *m,
                        _ => return unsup("unexpected constant"),
                    };
                    let a = self.pop()?;
                    let v = methods::bind(&a, name).ok_or_else(|| {
                        Fail::Panic(format!(
                            "cannot fetch {name} from {}",
                            a.type_name()
                        ))
                    })?;
                    self.push(v);
                }
                Op::True => self.push(V::Bool(true)),
                Op::False => self.push(V::Bool(false)),
                Op::Nil => self.push(V::Nil),
                Op::Negate => {
                    let v = self.pop()?;
                    let r = negate(v)?;
                    self.push(r);
                }
                Op::Not => {
                    let v = self.pop()?;
                    let b = as_bool(&v)?;
                    self.push(V::Bool(!b));
                }
                Op::Equal => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.push(V::Bool(equal(&a, &b)));
                }
                Op::EqualInt => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    let (V::Int(x), V::Int(y)) = (&a, &b) else {
                        if !matches!(a, V::Int(_)) {
                            return Err(assert_fail(&a, "int"));
                        }
                        return Err(assert_fail(&b, "int"));
                    };
                    self.push(V::Bool(x == y));
                }
                Op::EqualString => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    let x = as_str(&a)?.to_vec();
                    let y = as_str(&b)?;
                    self.push(V::Bool(x == y));
                }
                Op::Jump => *ip += arg as usize,
                Op::JumpIfTrue => {
                    if as_bool(self.current()?)? {
                        *ip += arg as usize;
                    }
                }
                Op::JumpIfFalse => {
                    if !as_bool(self.current()?)? {
                        *ip += arg as usize;
                    }
                }
                Op::JumpIfNil => {
                    if self.current()?.is_nil() {
                        *ip += arg as usize;
                    }
                }
                Op::JumpIfNotNil => {
                    if !self.current()?.is_nil() {
                        *ip += arg as usize;
                    }
                }
                Op::JumpIfEnd => {
                    let s = self.scope()?;
                    if s.index >= s.len {
                        *ip += arg as usize;
                    }
                }
                Op::JumpBackward => *ip -= arg as usize,
                Op::In => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    let r = self.op_in(&a, &b)?;
                    self.push(V::Bool(r));
                }
                Op::Less | Op::More | Op::LessOrEqual | Op::MoreOrEqual => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    let o = match op {
                        Op::Less => "<",
                        Op::More => ">",
                        Op::LessOrEqual => "<=",
                        _ => ">=",
                    };
                    let r = compare(o, &a, &b)?;
                    self.push(V::Bool(r));
                }
                Op::Add | Op::Subtract | Op::Multiply | Op::Divide | Op::Modulo | Op::Exponent => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    let o = match op {
                        Op::Add => "+",
                        Op::Subtract => "-",
                        Op::Multiply => "*",
                        Op::Divide => "/",
                        Op::Modulo => "%",
                        _ => "**",
                    };
                    let r = arith(o, &a, &b)?;
                    self.push(r);
                }
                Op::Range => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    let min = to_int(&a)?;
                    let max = to_int(&b)?;
                    let size = max.wrapping_sub(min).wrapping_add(1);
                    let size = if size <= 0 { 0 } else { size };
                    self.mem_grow(size as u64)?;
                    let items = (0..size).map(|i| V::Int(min.wrapping_add(i))).collect();
                    self.push(V::slice(Type::Int, items));
                }
                Op::Matches => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    if a.is_nil() || b.is_nil() {
                        self.push(V::Bool(false));
                        continue;
                    }
                    let pat = as_str(&b)?.to_vec();
                    let subject = subject_bytes(&a)?;
                    let re = match crate::regex_go::compile(&pat) {
                        Ok(re) => re,
                        Err(crate::regex_go::Checked::Err(m)) => return panic(m),
                        Err(crate::regex_go::Checked::Unsupported(u)) => return unsup(&u),
                        Err(crate::regex_go::Checked::Ok) => return unsup("unreachable"),
                    };
                    self.push(V::Bool(re.is_match(&subject)));
                }
                Op::MatchesConst => {
                    let a = self.pop()?;
                    if a.is_nil() {
                        self.push(V::Bool(false));
                        continue;
                    }
                    let pat = match self.konst(arg)? {
                        Const::Regex(p) => p.clone(),
                        _ => return unsup("unexpected constant"),
                    };
                    let subject = subject_bytes(&a)?;
                    let re = match crate::regex_go::compile(&pat) {
                        Ok(re) => re,
                        Err(crate::regex_go::Checked::Unsupported(u)) => return unsup(&u),
                        Err(_) => return unsup("regexp compile panic in compiler"),
                    };
                    self.push(V::Bool(re.is_match(&subject)));
                }
                Op::Contains | Op::StartsWith | Op::EndsWith => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    if a.is_nil() || b.is_nil() {
                        self.push(V::Bool(false));
                        continue;
                    }
                    let x = as_str(&a)?;
                    let y = as_str(&b)?;
                    let r = match op {
                        Op::Contains => funcs::index(x, y).is_some(),
                        Op::StartsWith => x.starts_with(y),
                        _ => x.ends_with(y),
                    };
                    self.push(V::Bool(r));
                }
                Op::Slice => {
                    let from = self.pop()?;
                    let to = self.pop()?;
                    let node = self.pop()?;
                    let r = self.slice(&node, &from, &to)?;
                    self.push(r);
                }
                Op::Call => {
                    let f = self.pop()?;
                    let n = arg as usize;
                    let r = self.op_call(f, n)?;
                    self.push(r);
                }
                Op::CallTyped => {
                    let f = self.pop()?;
                    let n = arg as usize;
                    let r = self.op_call_typed(f, n)?;
                    self.push(r);
                }
                Op::CallBuiltin1 => {
                    let a = self.pop()?;
                    let b = builtins::builtins()
                        .get(arg as usize)
                        .ok_or_else(|| Fail::Unsup("bad builtin".into()))?;
                    let r = funcs::fast(b.name, a, self.env)?;
                    self.push(r);
                }
                Op::CallFunc => {
                    let index = (arg >> 16) as usize;
                    let n = (arg & 0xFFFF) as usize;
                    let args = self.pop_n(n)?;
                    let b = builtins::builtins()
                        .get(index)
                        .ok_or_else(|| Fail::Unsup("bad builtin".into()))?;
                    let r = funcs::func(b.name, args, self.env)?;
                    self.push(r);
                }
                Op::CallSafe => {
                    let fv = self.pop()?;
                    let V::Int(index) = fv else {
                        return unsup("bad safe function");
                    };
                    let n = arg as usize;
                    let args = self.pop_n(n)?;
                    let b = builtins::builtins()
                        .get(index as usize)
                        .ok_or_else(|| Fail::Unsup("bad builtin".into()))?;
                    let (r, mem) = funcs::safe(b.name, args, self.memory)?;
                    self.mem_grow(mem)?;
                    self.push(r);
                }
                Op::Array => {
                    let size = self.pop()?;
                    let V::Int(size) = size else {
                        return Err(assert_fail(&size, "int"));
                    };
                    self.mem_grow(size.max(0) as u64)?;
                    let n = size.max(0) as usize;
                    let items = self.pop_n(n)?;
                    self.push(V::any_slice(items));
                }
                Op::Map => {
                    let size = self.pop()?;
                    let V::Int(size) = size else {
                        return Err(assert_fail(&size, "int"));
                    };
                    self.mem_grow(size.max(0) as u64)?;
                    let mut m = std::collections::BTreeMap::new();
                    for _ in 0..size.max(0) {
                        let value = self.pop()?;
                        let key = self.pop()?;
                        let k = as_str(&key)?.to_vec();
                        m.insert(k, value);
                    }
                    self.push(V::Map(Arc::new(MapV::StrAny(m))));
                }
                Op::Len => {
                    let v = self.current()?.clone();
                    let n = runtime_len(&v, self.env)?;
                    self.push(V::Int(n));
                }
                Op::Cast => {
                    let v = self.pop()?;
                    match v {
                        V::Nil => self.push(V::Bool(false)),
                        V::Bool(b) => self.push(V::Bool(b)),
                        other => {
                            return panic(format!(
                                "invalid operation: bool({})",
                                other.type_name()
                            ));
                        }
                    }
                }
                Op::Deref => {
                    let v = self.pop()?;
                    self.push(v.deref());
                }
                Op::IncrementIndex => self.scope()?.index += 1,
                Op::DecrementIndex => self.scope()?.index -= 1,
                Op::IncrementCount => self.scope()?.count += 1,
                Op::GetIndex => {
                    let i = self.scope()?.index;
                    self.push(V::Int(i));
                }
                Op::GetCount => {
                    let i = self.scope()?.count;
                    self.push(V::Int(i));
                }
                Op::GetLen => {
                    let i = self.scope()?.len;
                    self.push(V::Int(i));
                }
                Op::GetAcc => {
                    let v = match &self.scope()?.acc {
                        Acc::Value(v) => v.clone(),
                        Acc::GroupBy(entries) => V::Map(Arc::new(MapV::AnyKey {
                            elem: Type::any_slice(),
                            entries: entries
                                .iter()
                                .map(|(k, v)| (k.clone(), V::any_slice(v.clone())))
                                .collect(),
                        })),
                        Acc::SortBy { .. } => return unsup("sortBy accumulator read"),
                    };
                    self.push(v);
                }
                Op::SetAcc => {
                    let v = self.pop()?;
                    let pending = self.pending.take();
                    let s = self.scope()?;
                    s.acc = match pending {
                        Some(acc) => acc,
                        None => Acc::Value(v),
                    };
                }
                Op::SetIndex => {
                    let v = self.pop()?;
                    let V::Int(i) = v else {
                        return Err(assert_fail(&v, "int"));
                    };
                    self.scope()?.index = i;
                }
                Op::Pointer => {
                    let v = self.item()?;
                    self.push(v);
                }
                Op::Throw => {
                    let v = self.pop()?;
                    return panic(fmt_v_string(&v, self.env)?);
                }
                Op::Create => {
                    if arg == 1 {
                        self.pending = Some(Acc::GroupBy(Vec::new()));
                    } else {
                        let order = self.pop()?;
                        let desc = match &order {
                            V::Str(s) if &s[..] == b"asc" => false,
                            V::Str(s) if &s[..] == b"desc" => true,
                            V::Str(_) => return panic("unknown order, use asc or desc".into()),
                            _ => return panic("sortBy order argument must be a string".into()),
                        };
                        self.pending = Some(Acc::SortBy {
                            desc,
                            array: Vec::new(),
                            values: Vec::new(),
                        });
                    }
                    self.push(V::Nil);
                }
                Op::GroupBy => {
                    let key = self.pop()?;
                    let item = self.item()?;
                    hashable(&key)?;
                    let s = self.scope()?;
                    if let Acc::GroupBy(entries) = &mut s.acc {
                        match entries.iter_mut().find(|(k, _)| go_eq(k, &key)) {
                            Some((_, list)) => list.push(item),
                            None => entries.push((key, vec![item])),
                        }
                    }
                }
                Op::SortBy => {
                    let value = self.pop()?;
                    let item = self.item()?;
                    let s = self.scope()?;
                    if let Acc::SortBy { array, values, .. } = &mut s.acc {
                        array.push(item);
                        values.push(value);
                    }
                }
                Op::Sort => {
                    let s = self.scope()?;
                    let len = s.len;
                    let acc = std::mem::replace(&mut s.acc, Acc::Value(V::Nil));
                    let Acc::SortBy {
                        desc,
                        array,
                        values,
                    } = acc
                    else {
                        return unsup("sort without sortBy accumulator");
                    };
                    let mut d = SortByData {
                        desc,
                        array,
                        values,
                    };
                    crate::gosort::sort(&mut d)?;
                    self.mem_grow(len.max(0) as u64)?;
                    self.push(V::any_slice(d.array));
                }
                Op::Begin => {
                    let a = self.pop()?;
                    let len = match &a {
                        V::Slice(s) => s.items.len() as i64,
                        V::Pair(_) => 2,
                        V::Str(s) => s.len() as i64,
                        V::Map(_) | V::EnvMap => runtime_len(&a, self.env)?,
                        other => return Err(reflect_err("reflect.Value.Len", other)),
                    };
                    self.scopes.push(Scope {
                        coll: a,
                        index: 0,
                        len,
                        count: 0,
                        acc: Acc::Value(V::Nil),
                    });
                }
                Op::End => {
                    self.scopes.pop();
                }
            }
        }
        Ok(())
    }

    fn pop_n(&mut self, n: usize) -> VResult<Vec<V>> {
        if self.stack.len() < n {
            return panic("stack underflow".into());
        }
        let at = self.stack.len() - n;
        Ok(self.stack.split_off(at))
    }

    pub fn fetch(&self, from: &V, i: &V) -> VResult<V> {
        fetch(from, i, self.env)
    }


    /// `runtime.Slice`
    fn slice(&self, node: &V, from: &V, to: &V) -> VResult<V> {
        let length = match node {
            V::Str(s) => s.len() as i64,
            V::Slice(s) => s.items.len() as i64,
            V::Pair(_) => 2,
            V::EnvPtr => {
                return panic(format!("cannot slice {}", fmt_v_string(from, self.env)?));
            }
            _ => {
                return panic(format!("cannot slice {}", fmt_v_string(from, self.env)?));
            }
        };
        let mut a = to_int(from)?;
        let mut b = to_int(to)?;
        if a < 0 {
            a = length.wrapping_add(a);
        }
        if a < 0 {
            a = 0;
        }
        if b < 0 {
            b = length.wrapping_add(b);
        }
        if b < 0 {
            b = 0;
        }
        if b > length {
            b = length;
        }
        if a > b {
            a = b;
        }
        let (a, b) = (a as usize, b as usize);
        Ok(match node {
            V::Str(s) => V::b(&s[a..b]),
            V::Slice(s) => V::Slice(Arc::new(crate::value::SliceV {
                elem: s.elem.clone(),
                items: s.items[a..b].to_vec(),
                nil: s.nil,
            })),
            V::Pair(p) => V::any_slice(p[a..b].to_vec()),
            _ => return unsup("unreachable"),
        })
    }

    /// `runtime.In`
    fn op_in(&self, needle: &V, array: &V) -> VResult<bool> {
        match array {
            V::Nil => Ok(false),
            V::Slice(_) | V::Pair(_) => Ok(array
                .items()
                .is_some_and(|items| items.iter().any(|v| equal(v, needle)))),
            V::Map(m) => Ok(!matches!(map_index_opt(m, needle)?, None)),
            V::EnvMap => match needle {
                V::Nil => Ok(self.env.contains_key("")),
                V::Str(k) => Ok(std::str::from_utf8(k).is_ok_and(|k| self.env.contains_key(k))),
                other => Err(mapindex_panic(other, "string")),
            },
            V::EnvStruct | V::EnvPtr | V::Time(_) | V::LocStruct(_) | V::Loc(_) => {
                let target = match array {
                    V::EnvPtr => V::EnvStruct,
                    V::Loc(l) => V::LocStruct(l.clone()),
                    a => a.clone(),
                };
                match needle {
                    V::Str(k) => Ok(matches!(target, V::EnvStruct) && &k[..] == b"Env"),
                    other => panic(format!(
                        "cannot use {} as field name of {}",
                        other.type_name(),
                        target.type_name()
                    )),
                }
            }
            other => panic(format!(
                "operator \"in\" not defined on {}",
                other.type_name()
            )),
        }
    }

    fn op_call(&mut self, f: V, n: usize) -> VResult<V> {
        let fv = match f {
            V::Nil => return panic("invalid operation: cannot call nil".into()),
            V::Func(fv) => fv,
            other => {
                return panic(format!(
                    "invalid operation: cannot call non-function of type {}",
                    other.type_name()
                ));
            }
        };
        let Some(ft) = fv.ty.func_type() else {
            return unsup("func value without func type");
        };
        if n != ft.ins.len() {
            return panic(format!(
                "invalid number of arguments: expected {}, got {n}",
                ft.ins.len()
            ));
        }
        let raw = self.pop_n(n)?;
        let mut args = Vec::with_capacity(n);
        for (a, t) in raw.into_iter().zip(ft.ins.iter()) {
            if matches!(a, V::Nil) {
                args.push(zero_value(t));
                continue;
            }
            let at = a.type_of().unwrap_or(Type::Any);
            if !at.assignable_to(t) {
                return panic(format!(
                    "reflect: Call using {} as type {}",
                    at.name(),
                    t.name()
                ));
            }
            args.push(a);
        }
        methods::call(&fv, args)
    }

    fn op_call_typed(&mut self, f: V, n: usize) -> VResult<V> {
        let V::Func(fv) = f else {
            return unsup("typed call of a non-function");
        };
        let Some(ft) = fv.ty.func_type() else {
            return unsup("func value without func type");
        };
        let mut args = vec![V::Nil; n];
        for i in (0..n).rev() {
            let a = self.pop()?;
            let t = ft.ins.get(i).cloned().unwrap_or(Type::Any);
            let ok = a.type_of().is_some_and(|at| at == t);
            if !ok {
                return Err(assert_fail(&a, &t.name()));
            }
            args[i] = a;
        }
        methods::call(&fv, args)
    }
}

struct SortByData {
    desc: bool,
    array: Vec<V>,
    values: Vec<V>,
}

impl crate::gosort::SortData for SortByData {
    type E = Fail;
    fn len(&self) -> usize {
        self.array.len()
    }
    fn less(&mut self, i: usize, j: usize) -> Result<bool, Fail> {
        let (a, b) = (&self.values[i], &self.values[j]);
        if self.desc {
            compare("<", b, a)
        } else {
            compare("<", a, b)
        }
    }
    fn swap(&mut self, i: usize, j: usize) {
        self.array.swap(i, j);
        self.values.swap(i, j);
    }
}

/// Zero value of a parameter type (`reflect.Zero`).
pub fn zero_value(t: &Type) -> V {
    match t {
        Type::Bool => V::Bool(false),
        Type::Int => V::Int(0),
        Type::Int64 => V::Int64(0),
        Type::Uint8 => V::U8(0),
        Type::Float64 => V::Float(0.0),
        Type::String => V::s(""),
        Type::Slice(e) => V::nil_slice((**e).clone()),
        Type::Time => V::Time(gotime::Time::zero()),
        Type::Duration => V::Duration(0),
        Type::Month => V::Month(0),
        Type::Weekday => V::Weekday(0),
        _ => V::Nil,
    }
}

/// The subject of `matches`: a string or `[]byte`.
fn subject_bytes(a: &V) -> VResult<Vec<u8>> {
    match a {
        V::Str(s) => Ok(s.to_vec()),
        V::Slice(s) if s.elem == Type::Uint8 => Ok(s
            .items
            .iter()
            .map(|x| match x {
                V::U8(b) => *b,
                _ => 0,
            })
            .collect()),
        other => Err(assert_fail(other, "[]uint8")),
    }
}

/// `Scope.Item()`
fn scope_item(coll: &V, i: i64) -> VResult<V> {
    match coll {
        V::Slice(s) => match s.items.get(i as usize) {
            Some(v) if i >= 0 => Ok(v.clone()),
            _ => panic(format!(
                "runtime error: index out of range [{i}] with length {}",
                s.items.len()
            )),
        },
        V::Pair(p) => match p.get(i as usize) {
            Some(v) if i >= 0 => Ok(v.clone()),
            _ => panic("reflect: array index out of range".into()),
        },
        V::Str(s) => match s.get(i as usize) {
            Some(b) if i >= 0 => Ok(V::U8(*b)),
            _ => panic("reflect: string index out of range".into()),
        },
        other => Err(reflect_err("reflect.Value.Index", other)),
    }
}

/// `runtime.Len`
pub fn runtime_len(v: &V, env: &Env) -> VResult<i64> {
    match v {
        V::Str(s) => Ok(s.len() as i64),
        V::Slice(s) => Ok(s.items.len() as i64),
        V::Pair(_) => Ok(2),
        V::Map(m) => Ok(match &**m {
            MapV::StrAny(m) => m.len(),
            MapV::AnyKey { entries, .. } => entries.len(),
            MapV::IntSet(s) => s.len(),
            MapV::StrSet(s) => s.len(),
        } as i64),
        V::EnvMap => Ok(env.len() as i64),
        other => panic(format!(
            "invalid argument for len (type {})",
            other.type_name()
        )),
    }
}

/// `MapIndex` lookup: `Ok(None)` when absent; panics like `reflect` for
/// keys of the wrong type.
pub fn map_index_opt(m: &MapV, key: &V) -> VResult<Option<V>> {
    match m {
        MapV::StrAny(m) => match key {
            V::Nil => Ok(m.get(&Vec::new()).cloned()),
            V::Str(k) => Ok(m.get(&k[..]).cloned()),
            other => Err(mapindex_panic(other, "string")),
        },
        MapV::AnyKey { entries, .. } => {
            if matches!(key, V::Nil) {
                return Ok(entries
                    .iter()
                    .find(|(k, _)| matches!(k, V::Nil))
                    .map(|(_, v)| v.clone()));
            }
            hashable(key)?;
            Ok(entries
                .iter()
                .find(|(k, _)| go_eq(k, key))
                .map(|(_, v)| v.clone()))
        }
        MapV::IntSet(s) => match key {
            V::Nil => Ok(s.contains(&0).then_some(V::Nil)),
            V::Int(k) => Ok(s.contains(k).then_some(V::Nil)),
            other => Err(mapindex_panic(other, "int")),
        },
        MapV::StrSet(s) => match key {
            V::Nil => Ok(s.contains(&Vec::new()).then_some(V::Nil)),
            V::Str(k) => Ok(s.contains(&k[..]).then_some(V::Nil)),
            other => Err(mapindex_panic(other, "string")),
        },
    }
}

/// `runtime.Fetch` on a map: missing keys give the element type's zero value.
fn map_index(m: &MapV, key: &V, _zero: bool) -> VResult<V> {
    match map_index_opt(m, key)? {
        Some(v) => Ok(v),
        None => Ok(match m {
            MapV::AnyKey { elem, .. } => zero_value(elem),
            MapV::IntSet(_) | MapV::StrSet(_) => {
                return unsup("fetch from optimizer constant");
            }
            MapV::StrAny(_) => V::Nil,
        }),
    }
}

/// `reflect.ValueOf(v).Kind()` name.
pub fn kind_name(v: &V) -> &'static str {
    v.type_of().map_or("invalid", |t| t.kind().name())
}

pub fn func_value(recv: V, method: &'static str, ty: Type) -> V {
    V::Func(Arc::new(FuncV { recv, method, ty }))
}

pub fn is_kind(v: &V, k: Kind) -> bool {
    v.type_of().is_some_and(|t| t.kind() == k)
}

/// `runtime.Fetch`
pub fn fetch(from: &V, i: &V, env: &Env) -> VResult<V> {
    let cannot = || -> VResult<V> {
        panic(format!(
            "cannot fetch {} from {}",
            fmt_v_string(i, env)?,
            from.type_name()
        ))
    };
        if matches!(from, V::Nil) {
            return cannot();
        }
        if let V::Str(name) = i
            && let Ok(name) = std::str::from_utf8(name)
            && let Some(m) = methods::bind(from, name)
        {
            return Ok(m);
        }
        let d = from.clone().deref();
        match &d {
            V::Slice(_) | V::Pair(_) | V::Str(_) => {
                let index = to_int(i)?;
                let l = match &d {
                    V::Str(s) => s.len() as i64,
                    _ => d.items().map_or(0, |x| x.len() as i64),
                };
                let mut index = index;
                if index < 0 {
                    index = l.wrapping_add(index);
                }
                if index < 0 || index >= l {
                    return panic(format!(
                        "index out of range: {index} (array length is {l})"
                    ));
                }
                let u = index as usize;
                match &d {
                    V::Str(s) => Ok(V::U8(s[u])),
                    _ => Ok(d.items().and_then(|x| x.get(u)).cloned().unwrap_or(V::Nil)),
                }
            }
            V::Map(m) => map_index(m, i, true),
            V::EnvMap => {
                let key: &[u8] = match i {
                    V::Nil => b"",
                    V::Str(k) => k,
                    other => return Err(mapindex_panic(other, "string")),
                };
                match std::str::from_utf8(key) {
                    Ok(k) => Ok(env.get(k).map_or(V::s(""), |v| V::s(v))),
                    Err(_) => Ok(V::s("")),
                }
            }
            V::EnvStruct => match i {
                // FieldByNameFunc matches the untagged field when the name is
                // empty (`Tag.Get("expr") == fieldName`).
                V::Str(k) if &k[..] == b"Env" || k.is_empty() => Ok(V::EnvMap),
                V::Str(_) => cannot(),
                other => Err(assert_fail(other, "string")),
            },
            V::Time(_) | V::LocStruct(_) => match i {
                V::Str(k) if k.is_empty() => unsup("FieldByNameFunc with an empty name on a time struct"),
                V::Str(_) => cannot(),
                other => Err(assert_fail(other, "string")),
            },
            _ => cannot(),
        }
    }

//! Runtime values and ports of `vm/runtime` helpers (Equal, Less, Add, ...).

use crate::gofmt::format_float;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArrKind {
    /// `[]interface {}`
    Any,
    /// `[]int`
    Int,
    /// `[]string`
    Str,
}

#[derive(Clone, Debug)]
pub enum Value {
    Nil,
    Bool(bool),
    Int(i64),
    /// `uint8` (result of indexing a string)
    U8(u8),
    Float(f64),
    /// Go string (raw bytes).
    Str(Vec<u8>),
    Arr {
        kind: ArrKind,
        items: Vec<Value>,
        is_nil: bool,
    },
    /// `map[string]interface {}`
    MapAny(BTreeMap<Vec<u8>, Value>),
    /// The `Env` field (`map[string]string`).
    EnvMap,
    /// `*cmdutil.WhenEnv`
    EnvPtr,
    /// `cmdutil.WhenEnv`
    EnvStruct,
    /// `map[int]struct {}`
    IntSet(BTreeSet<i64>),
    /// `map[string]struct {}`
    StrSet(BTreeSet<Vec<u8>>),
}

/// A Go panic message, or "not reproduced".
pub enum Fail {
    Panic(String),
    Unsup(String),
}

pub type VResult<T> = Result<T, Fail>;

pub fn unsup<T>(why: &str) -> VResult<T> {
    Err(Fail::Unsup(why.to_string()))
}

pub fn panic<T>(msg: String) -> VResult<T> {
    Err(Fail::Panic(msg))
}

pub type Env = BTreeMap<String, String>;

impl Value {
    pub fn s(s: &str) -> Value {
        Value::Str(s.as_bytes().to_vec())
    }

    /// `%T`
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Nil => "<nil>",
            Value::Bool(_) => "bool",
            Value::Int(_) => "int",
            Value::U8(_) => "uint8",
            Value::Float(_) => "float64",
            Value::Str(_) => "string",
            Value::Arr { kind, .. } => match kind {
                ArrKind::Any => "[]interface {}",
                ArrKind::Int => "[]int",
                ArrKind::Str => "[]string",
            },
            Value::MapAny(_) => "map[string]interface {}",
            Value::EnvMap => "map[string]string",
            Value::EnvPtr => "*cmdutil.WhenEnv",
            Value::EnvStruct => "cmdutil.WhenEnv",
            Value::IntSet(_) => "map[int]struct {}",
            Value::StrSet(_) => "map[string]struct {}",
        }
    }

    /// Name used in `interface conversion: interface {} is X, not Y`.
    pub fn assert_name(&self) -> &'static str {
        match self {
            Value::Nil => "nil",
            v => v.type_name(),
        }
    }

    pub fn is_nil(&self) -> bool {
        match self {
            Value::Nil => true,
            Value::Arr { is_nil, .. } => *is_nil,
            _ => false,
        }
    }

    /// `deref.Interface`
    pub fn deref(self) -> Value {
        match self {
            Value::EnvPtr => Value::EnvStruct,
            v => v,
        }
    }

    fn int_like(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            Value::U8(u) => Some(i64::from(*u)),
            _ => None,
        }
    }

    fn num(&self) -> Option<Num> {
        match self {
            Value::Int(i) => Some(Num::I(*i)),
            Value::U8(u) => Some(Num::I(i64::from(*u))),
            Value::Float(f) => Some(Num::F(*f)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Num {
    I(i64),
    F(f64),
}

impl Num {
    fn f(self) -> f64 {
        match self {
            Num::I(i) => i as f64,
            Num::F(f) => f,
        }
    }
}

pub fn assert_fail(v: &Value, want: &str) -> Fail {
    Fail::Panic(format!(
        "interface conversion: interface {{}} is {}, not {want}",
        v.assert_name()
    ))
}

pub fn as_str<'a>(v: &'a Value) -> VResult<&'a [u8]> {
    match v {
        Value::Str(s) => Ok(s),
        _ => Err(assert_fail(v, "string")),
    }
}

pub fn as_bool(v: &Value) -> VResult<bool> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(assert_fail(v, "bool")),
    }
}

/// `fmt` `%v`.
pub fn fmt_v(v: &Value, env: &Env) -> VResult<String> {
    let mut out = String::new();
    write_v(&mut out, v, env, true)?;
    Ok(out)
}

fn write_v(out: &mut String, v: &Value, env: &Env, top: bool) -> VResult<()> {
    match v {
        Value::Nil => out.push_str("<nil>"),
        Value::Bool(b) => {
            let _ = write!(out, "{b}");
        }
        Value::Int(i) => {
            let _ = write!(out, "{i}");
        }
        Value::U8(u) => {
            let _ = write!(out, "{u}");
        }
        Value::Float(f) => out.push_str(&format_float(*f)),
        Value::Str(s) => match std::str::from_utf8(s) {
            Ok(s) => out.push_str(s),
            Err(_) => return unsup("non-UTF-8 string in message"),
        },
        Value::Arr { items, .. } => {
            out.push('[');
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                write_v(out, it, env, false)?;
            }
            out.push(']');
        }
        Value::MapAny(m) => {
            // fmt sorts string keys bytewise
            out.push_str("map[");
            for (i, (k, val)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                match std::str::from_utf8(k) {
                    Ok(s) => out.push_str(s),
                    Err(_) => return unsup("non-UTF-8 map key"),
                }
                out.push(':');
                write_v(out, val, env, false)?;
            }
            out.push(']');
        }
        Value::EnvMap => write_env(out, env),
        Value::EnvStruct => {
            out.push('{');
            write_env(out, env);
            out.push('}');
        }
        Value::EnvPtr => {
            if top {
                out.push_str("&{");
                write_env(out, env);
                out.push('}');
            } else {
                return unsup("pointer inside container");
            }
        }
        Value::IntSet(s) => {
            out.push_str("map[");
            for (i, k) in s.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                let _ = write!(out, "{k}:{{}}");
            }
            out.push(']');
        }
        Value::StrSet(s) => {
            out.push_str("map[");
            for (i, k) in s.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                match std::str::from_utf8(k) {
                    Ok(s) => out.push_str(s),
                    Err(_) => return unsup("non-UTF-8 map key"),
                }
                out.push_str(":{}");
            }
            out.push(']');
        }
    }
    Ok(())
}

fn write_env(out: &mut String, env: &Env) {
    out.push_str("map[");
    // BTreeMap<String,..> orders by bytes, like fmt's sorted map printing.
    for (i, (k, v)) in env.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(k);
        out.push(':');
        out.push_str(v);
    }
    out.push(']');
}

/// `runtime.Equal`.
pub fn equal(a: &Value, b: &Value) -> bool {
    if let (Some(x), Some(y)) = (a.num(), b.num()) {
        return match (x, y) {
            (Num::I(x), Num::I(y)) => x == y,
            _ => x.f() == y.f(),
        };
    }
    match (a, b) {
        (
            Value::Arr {
                kind: ka,
                items: xa,
                ..
            },
            Value::Arr {
                kind: kb,
                items: xb,
                ..
            },
        ) if *ka == ArrKind::Any || *kb == ArrKind::Any || ka == kb => {
            if xa.len() != xb.len() {
                return false;
            }
            return xa.iter().zip(xb.iter()).all(|(x, y)| equal(x, y));
        }
        (Value::Str(x), Value::Str(y)) => return x == y,
        (Value::Bool(x), Value::Bool(y)) => return x == y,
        _ => {}
    }
    if a.is_nil() && b.is_nil() {
        return true;
    }
    deep_equal(a, b)
}

/// `reflect.DeepEqual`.
pub fn deep_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Nil, Value::Nil) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Int(x), Value::Int(y)) => x == y,
        (Value::U8(x), Value::U8(y)) => x == y,
        (Value::Float(x), Value::Float(y)) => x == y,
        (Value::Str(x), Value::Str(y)) => x == y,
        (
            Value::Arr {
                kind: ka,
                items: xa,
                is_nil: na,
            },
            Value::Arr {
                kind: kb,
                items: xb,
                is_nil: nb,
            },
        ) => {
            ka == kb
                && na == nb
                && xa.len() == xb.len()
                && xa.iter().zip(xb.iter()).all(|(x, y)| deep_equal(x, y))
        }
        (Value::MapAny(x), Value::MapAny(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|w| deep_equal(v, w)))
        }
        (Value::EnvMap, Value::EnvMap) => true,
        (Value::EnvPtr, Value::EnvPtr) => true,
        (Value::EnvStruct, Value::EnvStruct) => true,
        (Value::IntSet(x), Value::IntSet(y)) => x == y,
        (Value::StrSet(x), Value::StrSet(y)) => x == y,
        _ => false,
    }
}

/// Comparison operators (`runtime.Less`, `More`, ...).
pub fn compare(op: &str, a: &Value, b: &Value) -> VResult<bool> {
    if let (Some(x), Some(y)) = (a.num(), b.num()) {
        let r = match (x, y) {
            (Num::I(x), Num::I(y)) => match op {
                "<" => x < y,
                ">" => x > y,
                "<=" => x <= y,
                _ => x >= y,
            },
            _ => {
                let (x, y) = (x.f(), y.f());
                match op {
                    "<" => x < y,
                    ">" => x > y,
                    "<=" => x <= y,
                    _ => x >= y,
                }
            }
        };
        return Ok(r);
    }
    if let (Value::Str(x), Value::Str(y)) = (a, b) {
        return Ok(match op {
            "<" => x < y,
            ">" => x > y,
            "<=" => x <= y,
            _ => x >= y,
        });
    }
    panic(format!(
        "invalid operation: {} {op} {}",
        a.type_name(),
        b.type_name()
    ))
}

/// `+ - * / % **`
pub fn arith(op: &str, a: &Value, b: &Value) -> VResult<Value> {
    if op == "**" || op == "^" {
        let x = to_float64(a)?;
        let y = to_float64(b)?;
        return Ok(Value::Float(crate::gomath::pow(x, y)?));
    }
    if let (Some(x), Some(y)) = (a.num(), b.num()) {
        match op {
            "/" => return Ok(Value::Float(x.f() / y.f())),
            "%" => {
                if let (Some(x), Some(y)) = (a.int_like(), b.int_like()) {
                    if y == 0 {
                        return panic("runtime error: integer divide by zero".to_string());
                    }
                    return Ok(Value::Int(x.wrapping_rem(y)));
                }
            }
            _ => {
                let r = match (x, y) {
                    (Num::I(x), Num::I(y)) => Value::Int(match op {
                        "+" => x.wrapping_add(y),
                        "-" => x.wrapping_sub(y),
                        _ => x.wrapping_mul(y),
                    }),
                    _ => {
                        let (x, y) = (x.f(), y.f());
                        Value::Float(match op {
                            "+" => x + y,
                            "-" => x - y,
                            _ => x * y,
                        })
                    }
                };
                return Ok(r);
            }
        }
    }
    if op == "+"
        && let (Value::Str(x), Value::Str(y)) = (a, b)
    {
        let mut v = x.clone();
        v.extend_from_slice(y);
        return Ok(Value::Str(v));
    }
    let sym = if op == "%" { "%" } else { op };
    panic(format!(
        "invalid operation: {} {sym} {}",
        a.type_name(),
        b.type_name()
    ))
}

/// `runtime.ToInt`
pub fn to_int(v: &Value) -> VResult<i64> {
    match v {
        Value::Int(i) => Ok(*i),
        Value::U8(u) => Ok(i64::from(*u)),
        Value::Float(f) => go_f64_to_int(*f),
        _ => panic(format!("invalid operation: int({})", v.type_name())),
    }
}

/// `runtime.ToFloat64`
pub fn to_float64(v: &Value) -> VResult<f64> {
    match v {
        Value::Int(i) => Ok(*i as f64),
        Value::U8(u) => Ok(f64::from(*u)),
        Value::Float(f) => Ok(*f),
        _ => panic(format!("invalid operation: float({})", v.type_name())),
    }
}

/// Go `int(f)` conversion; only the well-defined range is reproduced.
pub fn go_f64_to_int(f: f64) -> VResult<i64> {
    if f.is_finite() && f > -9.223_372_036_854_775_808e18 && f < 9.223_372_036_854_775_807e18 {
        Ok(f.trunc() as i64)
    } else {
        unsup("float to int conversion out of range")
    }
}

/// `runtime.IsNil`
pub fn is_nil(v: &Value) -> bool {
    v.is_nil()
}

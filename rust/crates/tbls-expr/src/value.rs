//! Runtime values (Go `any`) and ports of the `vm/runtime` helpers
//! (Equal, Less, Add, ...), `reflect.DeepEqual`, Go `==` on interface
//! values and `fmt`'s `%v`.

use crate::gofmt::format_float;
use crate::gotime::{self, Location, Time};
use crate::types::Type;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// A Go string (bytes, not necessarily UTF-8).
pub type GStr = Arc<[u8]>;

#[derive(Clone, Debug)]
pub struct SliceV {
    /// Element type (`[]interface {}`, `[]int`, `[]string`, `[]uint8`, `[][2]interface {}`).
    pub elem: Type,
    pub items: Vec<V>,
    /// A nil slice (`[]T(nil)`).
    pub nil: bool,
}

#[derive(Clone, Debug)]
pub enum MapV {
    /// `map[string]interface {}`
    StrAny(BTreeMap<Vec<u8>, V>),
    /// `map[interface {}]T` (insertion order kept; Go iterates randomly).
    AnyKey { elem: Type, entries: Vec<(V, V)> },
    /// `map[int]struct {}` (optimizer constant)
    IntSet(BTreeSet<i64>),
    /// `map[string]struct {}` (optimizer constant)
    StrSet(BTreeSet<Vec<u8>>),
}

/// A function value: a method bound to its receiver.
#[derive(Clone, Debug)]
pub struct FuncV {
    pub recv: V,
    pub method: &'static str,
    pub ty: Type,
}

#[derive(Clone, Debug)]
pub enum V {
    Nil,
    Bool(bool),
    Int(i64),
    Int64(i64),
    U8(u8),
    Float(f64),
    Str(GStr),
    Slice(Arc<SliceV>),
    /// `[2]interface {}` (from `toPairs`).
    Pair(Arc<[V; 2]>),
    Map(Arc<MapV>),
    /// The `Env` field (`map[string]string`).
    EnvMap,
    /// `*cmdutil.WhenEnv`
    EnvPtr,
    /// `cmdutil.WhenEnv`
    EnvStruct,
    Time(Time),
    Duration(i64),
    Month(i64),
    Weekday(i64),
    /// `*time.Location`
    Loc(Arc<Location>),
    /// `time.Location` (a dereferenced `*time.Location`).
    LocStruct(Arc<Location>),
    Func(Arc<FuncV>),
}

/// A Go panic message, or "not reproduced".
#[derive(Debug)]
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

impl V {
    pub fn s(s: &str) -> V {
        V::Str(Arc::from(s.as_bytes()))
    }
    pub fn b(s: &[u8]) -> V {
        V::Str(Arc::from(s))
    }
    /// The Go string of a message text carried with [`crate::gobytes`] escapes.
    pub fn m(s: &str) -> V {
        V::Str(Arc::from(crate::gobytes::unesc(s)))
    }
    pub fn slice(elem: Type, items: Vec<V>) -> V {
        V::Slice(Arc::new(SliceV {
            elem,
            items,
            nil: false,
        }))
    }
    pub fn any_slice(items: Vec<V>) -> V {
        V::slice(Type::Any, items)
    }
    pub fn nil_slice(elem: Type) -> V {
        V::Slice(Arc::new(SliceV {
            elem,
            items: Vec::new(),
            nil: true,
        }))
    }

    /// `reflect.TypeOf(v)`; `None` for nil.
    pub fn type_of(&self) -> Option<Type> {
        Some(match self {
            V::Nil => return None,
            V::Bool(_) => Type::Bool,
            V::Int(_) => Type::Int,
            V::Int64(_) => Type::Int64,
            V::U8(_) => Type::Uint8,
            V::Float(_) => Type::Float64,
            V::Str(_) => Type::String,
            V::Slice(s) => Type::slice(s.elem.clone()),
            V::Pair(_) => Type::Array(2, Arc::new(Type::Any)),
            V::Map(m) => match &**m {
                MapV::StrAny(_) => Type::map(Type::String, Type::Any),
                MapV::AnyKey { elem, .. } => Type::map(Type::Any, elem.clone()),
                MapV::IntSet(_) => Type::map(Type::Int, Type::EmptyStruct),
                MapV::StrSet(_) => Type::map(Type::String, Type::EmptyStruct),
            },
            V::EnvMap => Type::map(Type::String, Type::String),
            V::EnvPtr => Type::ptr(Type::WhenEnv),
            V::EnvStruct => Type::WhenEnv,
            V::Time(_) => Type::Time,
            V::Duration(_) => Type::Duration,
            V::Month(_) => Type::Month,
            V::Weekday(_) => Type::Weekday,
            V::Loc(_) => Type::ptr(Type::Location),
            V::LocStruct(_) => Type::Location,
            V::Func(f) => f.ty.clone(),
        })
    }

    /// `%T`
    pub fn type_name(&self) -> String {
        match self.type_of() {
            Some(t) => t.name(),
            None => "<nil>".into(),
        }
    }

    /// Name used in `interface conversion: interface {} is X, not Y`.
    pub fn assert_name(&self) -> String {
        match self {
            V::Nil => "nil".into(),
            v => v.type_name(),
        }
    }

    /// `runtime.IsNil`
    pub fn is_nil(&self) -> bool {
        match self {
            V::Nil => true,
            V::Slice(s) => s.nil,
            _ => false,
        }
    }

    /// `deref.Interface`
    pub fn deref(self) -> V {
        match self {
            V::EnvPtr => V::EnvStruct,
            V::Loc(l) => V::LocStruct(l),
            v => v,
        }
    }

    /// Integer value of the integer kinds `runtime` treats as numbers.
    fn int_like(&self) -> Option<i64> {
        match self {
            V::Int(i) | V::Int64(i) => Some(*i),
            V::U8(u) => Some(i64::from(*u)),
            _ => None,
        }
    }

    fn num(&self) -> Option<Num> {
        match self {
            V::Int(i) | V::Int64(i) => Some(Num::I(*i)),
            V::U8(u) => Some(Num::I(i64::from(*u))),
            V::Float(f) => Some(Num::F(*f)),
            _ => None,
        }
    }

    /// Items of a slice or array value.
    pub fn items(&self) -> Option<&[V]> {
        match self {
            V::Slice(s) => Some(&s.items),
            V::Pair(p) => Some(&p[..]),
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

pub fn assert_fail(v: &V, want: &str) -> Fail {
    Fail::Panic(format!(
        "interface conversion: interface {{}} is {}, not {want}",
        v.assert_name()
    ))
}

pub fn as_str(v: &V) -> VResult<&[u8]> {
    match v {
        V::Str(s) => Ok(s),
        _ => Err(assert_fail(v, "string")),
    }
}

pub fn as_bool(v: &V) -> VResult<bool> {
    match v {
        V::Bool(b) => Ok(*b),
        _ => Err(assert_fail(v, "bool")),
    }
}

/// `fmt` `%v`.
pub fn fmt_v(v: &V, env: &Env) -> VResult<Vec<u8>> {
    let mut out = Vec::new();
    write_v(&mut out, v, env, 0)?;
    Ok(out)
}

/// `fmt` `%v` as a Rust string (for messages).
pub fn fmt_v_string(v: &V, env: &Env) -> VResult<String> {
    Ok(crate::gobytes::esc(&fmt_v(v, env)?))
}

/// `reflect.Value.Interface` of an unexported field.
pub const UNEXPORTED_FIELD: &str =
    "reflect.Value.Interface: cannot return value obtained from unexported field or method";

/// Whether `name` is one of the (unexported) fields of the struct value `v` (`time.Time`,
/// `time.Location`): `FieldByNameFunc` finds it (no `expr` tags).
pub fn unexported_field(v: &V, name: &[u8]) -> bool {
    let fields: &[&[u8]] = match v {
        V::Time(_) => &[b"wall", b"ext", b"loc"],
        V::LocStruct(_) | V::Loc(_) => &[
            b"name",
            b"zone",
            b"tx",
            b"extend",
            b"cacheStart",
            b"cacheEnd",
            b"cacheZone",
        ],
        _ => &[],
    };
    fields.contains(&name)
}

/// What `%v` prints for a pointer below the top level (Go: its heap address, which differs
/// between runs and builds). Fixed and documented in the README.
pub const PTR_PLACEHOLDER: &str = "0xc000010000";

/// What `%v` prints for a func value. Every value `%v` can meet is a method value, which Go
/// prints as the code address of `reflect.methodValueCall`: fixed per binary, and this is
/// its address in the reference build of tbls (Go 1.27.3, `.goreleaser` flags).
pub const FUNC_PLACEHOLDER: &str = "0x4f8300";

fn push(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
}

fn write_v(out: &mut Vec<u8>, v: &V, env: &Env, depth: usize) -> VResult<()> {
    match v {
        V::Nil => push(out, "<nil>"),
        V::Bool(b) => push(out, if *b { "true" } else { "false" }),
        V::Int(i) | V::Int64(i) => push(out, &i.to_string()),
        V::U8(u) => push(out, &u.to_string()),
        V::Float(f) => push(out, &format_float(*f)),
        V::Str(s) => out.extend_from_slice(s),
        V::Slice(s) => {
            out.push(b'[');
            for (i, it) in s.items.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                write_v(out, it, env, depth + 1)?;
            }
            out.push(b']');
        }
        V::Pair(p) => {
            out.push(b'[');
            write_v(out, &p[0], env, depth + 1)?;
            out.push(b' ');
            write_v(out, &p[1], env, depth + 1)?;
            out.push(b']');
        }
        V::Map(m) => {
            push(out, "map[");
            match &**m {
                MapV::StrAny(m) => {
                    for (i, (k, val)) in m.iter().enumerate() {
                        if i > 0 {
                            out.push(b' ');
                        }
                        out.extend_from_slice(k);
                        out.push(b':');
                        write_v(out, val, env, depth + 1)?;
                    }
                }
                MapV::AnyKey { entries, .. } => {
                    let sorted = fmtsort(entries)?;
                    for (i, (k, val)) in sorted.iter().enumerate() {
                        if i > 0 {
                            out.push(b' ');
                        }
                        write_v(out, k, env, depth + 1)?;
                        out.push(b':');
                        write_v(out, val, env, depth + 1)?;
                    }
                }
                MapV::IntSet(s) => {
                    for (i, k) in s.iter().enumerate() {
                        if i > 0 {
                            out.push(b' ');
                        }
                        push(out, &format!("{k}:{{}}"));
                    }
                }
                MapV::StrSet(s) => {
                    for (i, k) in s.iter().enumerate() {
                        if i > 0 {
                            out.push(b' ');
                        }
                        out.extend_from_slice(k);
                        push(out, ":{}");
                    }
                }
            }
            out.push(b']');
        }
        V::EnvMap => write_env(out, env),
        V::EnvStruct => {
            out.push(b'{');
            write_env(out, env);
            out.push(b'}');
        }
        V::EnvPtr => {
            if depth == 0 {
                push(out, "&{");
                write_env(out, env);
                out.push(b'}');
            } else {
                // Go prints the heap address; a fixed placeholder keeps the output
                // deterministic (class G of the decline inventory).
                push(out, PTR_PLACEHOLDER);
            }
        }
        V::Time(t) => out.extend_from_slice(&crate::gobytes::unesc(&t.string())),
        V::Duration(d) => push(out, &gotime::duration_string(*d)),
        V::Month(m) => push(out, &gotime::month_string(*m)),
        V::Weekday(d) => push(out, &gotime::weekday_string(*d)),
        V::Loc(l) => out.extend_from_slice(&crate::gobytes::unesc(l.name())),
        V::LocStruct(l) => out.extend_from_slice(&crate::gobytes::unesc(&l.fmt_struct()?)),
        // Go prints the code address of the func value; fixed placeholder (class G).
        V::Func(_) => push(out, FUNC_PLACEHOLDER),
    }
    Ok(())
}

/// The environment's entries as Go's bytes, sorted by key bytes (fmt and encoding/json order
/// map[string]string keys that way). The map holds gobytes-escaped texts.
pub fn env_sorted(env: &Env) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut v: Vec<(Vec<u8>, Vec<u8>)> = env
        .iter()
        .map(|(k, x)| (crate::gobytes::unesc(k), crate::gobytes::unesc(x)))
        .collect();
    v.sort();
    v
}

fn write_env(out: &mut Vec<u8>, env: &Env) {
    push(out, "map[");
    for (i, (k, v)) in env_sorted(env).iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(k);
        out.push(b':');
        out.extend_from_slice(v);
    }
    out.push(b']');
}

/// `internal/fmtsort` ordering of interface-keyed map entries.
pub fn fmtsort(entries: &[(V, V)]) -> VResult<Vec<(V, V)>> {
    let mut v: Vec<(V, V)> = entries.to_vec();
    let mut err: Option<Fail> = None;
    // Keys of one dynamic type sort by value. Go sorts keys of different dynamic types by
    // the addresses of their type descriptors, which depend on the Go binary; this port
    // orders them by type name instead (deterministic; class G of the decline inventory).
    v.sort_by(|a, b| match fmt_compare(&a.0, &b.0) {
        Ok(o) => o,
        Err(e) => {
            if err.is_none() {
                err = Some(e);
            }
            std::cmp::Ordering::Equal
        }
    });
    if let Some(e) = err {
        return Err(e);
    }
    Ok(v)
}

/// The order of the type descriptors of the hashable types in the Go binary (fmtsort compares
/// interface keys of different dynamic types by `reflect.Type` address), as observed in the
/// reference tbls build: `*time.Location`, `[2]interface {}`, `string`, `uint8`, `int64`,
/// `int`, `float64`, `bool`, `time.Month`, `time.Weekday`, `time.Duration`, `time.Time`.
fn type_rank(v: &V) -> u8 {
    match v {
        V::Loc(_) => 0,
        V::Pair(_) => 1,
        V::Str(_) => 2,
        V::U8(_) => 3,
        V::Int64(_) => 4,
        V::Int(_) => 5,
        V::Float(_) => 6,
        V::Bool(_) => 7,
        V::Month(_) => 8,
        V::Weekday(_) => 9,
        V::Duration(_) => 10,
        V::Time(_) => 11,
        _ => 12,
    }
}

/// `fmtsort.compare` for values of the same type (interface level: nil first).
fn fmt_compare(a: &V, b: &V) -> VResult<std::cmp::Ordering> {
    use std::cmp::Ordering as O;
    match (a, b) {
        (V::Nil, V::Nil) => return Ok(O::Equal),
        (V::Nil, _) => return Ok(O::Less),
        (_, V::Nil) => return Ok(O::Greater),
        _ => {}
    }
    Ok(match (a, b) {
        (V::Int(x), V::Int(y))
        | (V::Int64(x), V::Int64(y))
        | (V::Duration(x), V::Duration(y))
        | (V::Month(x), V::Month(y))
        | (V::Weekday(x), V::Weekday(y)) => x.cmp(y),
        (V::U8(x), V::U8(y)) => x.cmp(y),
        (V::Str(x), V::Str(y)) => x.cmp(y),
        (V::Bool(x), V::Bool(y)) => x.cmp(y),
        (V::Float(x), V::Float(y)) => {
            if x < y {
                O::Less
            } else if x > y {
                O::Greater
            } else if x.is_nan() && !y.is_nan() {
                O::Less
            } else if !x.is_nan() && y.is_nan() {
                O::Greater
            } else {
                O::Equal
            }
        }
        (V::Pair(x), V::Pair(y)) => {
            for i in 0..2 {
                let c = fmt_compare(&x[i], &y[i])?;
                if c != O::Equal {
                    return Ok(c);
                }
            }
            O::Equal
        }
        // time.Time: fmtsort compares the struct fields in order (wall, ext, then the loc
        // pointer by address); the pointer step is replaced by the zone name (class G).
        (V::Time(x), V::Time(y)) => x
            .fmtsort_key()
            .cmp(&y.fmtsort_key())
            .then_with(|| x.location().name().cmp(y.location().name())),
        // *time.Location keys: Go orders by address; by name here (class G).
        (V::Loc(x), V::Loc(y)) => x.name().cmp(y.name()),
        // Different dynamic types: Go orders by the addresses of the type descriptors, a
        // layout fixed by the linker; `type_rank` is that order in the reference build
        // (the same in every build of this code observed).
        _ => type_rank(a)
            .cmp(&type_rank(b))
            .then_with(|| a.type_name().cmp(&b.type_name())),
    })
}

/// Go `==` on two interface values (map keys). `Err` for unhashable types.
pub fn go_eq(a: &V, b: &V) -> bool {
    match (a, b) {
        (V::Nil, V::Nil) => true,
        (V::Bool(x), V::Bool(y)) => x == y,
        (V::Int(x), V::Int(y))
        | (V::Int64(x), V::Int64(y))
        | (V::Duration(x), V::Duration(y))
        | (V::Month(x), V::Month(y))
        | (V::Weekday(x), V::Weekday(y)) => x == y,
        (V::U8(x), V::U8(y)) => x == y,
        (V::Float(x), V::Float(y)) => x == y,
        (V::Str(x), V::Str(y)) => x == y,
        (V::Pair(x), V::Pair(y)) => go_eq(&x[0], &y[0]) && go_eq(&x[1], &y[1]),
        (V::Time(x), V::Time(y)) => x.struct_eq(y),
        (V::Loc(x), V::Loc(y)) => Arc::ptr_eq(x, y),
        (V::EnvPtr, V::EnvPtr) => true,
        _ => false,
    }
}

/// Panic message when a value cannot be a map key.
pub fn hashable(v: &V) -> VResult<()> {
    match v {
        V::Slice(_) | V::Map(_) | V::EnvMap | V::Func(_) | V::EnvStruct => panic(format!(
            "runtime error: hash of unhashable type {}",
            v.type_name()
        )),
        V::Pair(p) => {
            hashable(&p[0])?;
            hashable(&p[1])
        }
        _ => Ok(()),
    }
}

/// `runtime.Equal`.
pub fn equal(a: &V, b: &V) -> bool {
    if let (Some(x), Some(y)) = (a.num(), b.num()) {
        return match (x, y) {
            (Num::I(x), Num::I(y)) => x == y,
            _ => x.f() == y.f(),
        };
    }
    match (a, b) {
        (V::Slice(x), V::Slice(y)) if array_equal_kinds(&x.elem, &y.elem) => {
            if x.items.len() != y.items.len() {
                return false;
            }
            return x.items.iter().zip(y.items.iter()).all(|(p, q)| {
                if x.elem == Type::Any || y.elem == Type::Any {
                    equal(p, q)
                } else {
                    go_eq(p, q)
                }
            });
        }
        (V::Str(x), V::Str(y)) => return x == y,
        (V::Bool(x), V::Bool(y)) => return x == y,
        (V::Time(x), V::Time(y)) => return x.equal(y),
        (V::Duration(x), V::Duration(y)) => return x == y,
        _ => {}
    }
    if a.is_nil() && b.is_nil() {
        return true;
    }
    deep_equal(a, b)
}

/// The typed-slice pairs `runtime.Equal` compares element by element.
fn array_equal_kinds(a: &Type, b: &Type) -> bool {
    let simple = |t: &Type| {
        matches!(
            t,
            Type::String | Type::Int | Type::Int64 | Type::Uint8 | Type::Float64
        )
    };
    match (a, b) {
        (Type::Any, Type::Any) => true,
        (Type::Any, t) | (t, Type::Any) => simple(t),
        (x, y) => x == y && simple(x),
    }
}

/// `reflect.DeepEqual`.
pub fn deep_equal(a: &V, b: &V) -> bool {
    match (a, b) {
        (V::Nil, V::Nil) => true,
        (V::Slice(x), V::Slice(y)) => {
            x.elem == y.elem
                && x.nil == y.nil
                && x.items.len() == y.items.len()
                && x.items
                    .iter()
                    .zip(y.items.iter())
                    .all(|(p, q)| deep_equal(p, q))
        }
        (V::Pair(x), V::Pair(y)) => deep_equal(&x[0], &y[0]) && deep_equal(&x[1], &y[1]),
        (V::Map(x), V::Map(y)) => match (&**x, &**y) {
            (MapV::StrAny(x), MapV::StrAny(y)) => {
                x.len() == y.len()
                    && x.iter()
                        .all(|(k, v)| y.get(k).is_some_and(|w| deep_equal(v, w)))
            }
            (
                MapV::AnyKey {
                    elem: ex,
                    entries: x,
                },
                MapV::AnyKey {
                    elem: ey,
                    entries: y,
                },
            ) => {
                ex == ey
                    && x.len() == y.len()
                    && x.iter().all(|(k, v)| {
                        y.iter()
                            .find(|(k2, _)| go_eq(k, k2))
                            .is_some_and(|(_, w)| deep_equal(v, w))
                    })
            }
            (MapV::IntSet(x), MapV::IntSet(y)) => x == y,
            (MapV::StrSet(x), MapV::StrSet(y)) => x == y,
            _ => false,
        },
        (V::EnvMap, V::EnvMap) | (V::EnvPtr, V::EnvPtr) | (V::EnvStruct, V::EnvStruct) => true,
        (V::Time(x), V::Time(y)) => x.deep_eq(y),
        (V::Loc(x), V::Loc(y)) => Arc::ptr_eq(x, y) || x.deep_eq(y),
        (V::LocStruct(x), V::LocStruct(y)) => x.deep_eq(y),
        // Func values are deeply equal only when both are nil.
        (V::Func(_), V::Func(_)) => false,
        _ => go_eq(a, b) && a.type_of() == b.type_of(),
    }
}

fn type_mismatch(op: &str, a: &V, b: &V) -> Fail {
    Fail::Panic(format!(
        "invalid operation: {} {op} {}",
        a.type_name(),
        b.type_name()
    ))
}

/// Comparison operators (`runtime.Less`, `More`, ...).
pub fn compare(op: &str, a: &V, b: &V) -> VResult<bool> {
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
    match (a, b) {
        (V::Str(x), V::Str(y)) => {
            return Ok(match op {
                "<" => x < y,
                ">" => x > y,
                "<=" => x <= y,
                _ => x >= y,
            });
        }
        (V::Time(x), V::Time(y)) => {
            return Ok(match op {
                "<" => x.before(y),
                ">" => x.after(y),
                "<=" => x.before(y) || x.equal(y),
                _ => x.after(y) || x.equal(y),
            });
        }
        (V::Duration(x), V::Duration(y)) => {
            return Ok(match op {
                "<" => x < y,
                ">" => x > y,
                "<=" => x <= y,
                _ => x >= y,
            });
        }
        _ => {}
    }
    Err(type_mismatch(op, a, b))
}

/// `+ - * / % **`
pub fn arith(op: &str, a: &V, b: &V) -> VResult<V> {
    match op {
        "**" | "^" => {
            let x = to_float64(a)?;
            let y = to_float64(b)?;
            return Ok(V::Float(crate::gomath::pow(x, y)?));
        }
        "/" => {
            if let (Some(x), Some(y)) = (a.num(), b.num()) {
                return Ok(V::Float(x.f() / y.f()));
            }
            return Err(type_mismatch("/", a, b));
        }
        "%" => {
            if let (Some(x), Some(y)) = (a.int_like(), b.int_like()) {
                if y == 0 {
                    return panic("runtime error: integer divide by zero".to_string());
                }
                return Ok(V::Int(x.wrapping_rem(y)));
            }
            return Err(type_mismatch("%", a, b));
        }
        _ => {}
    }
    if let (Some(x), Some(y)) = (a.num(), b.num()) {
        return Ok(match (x, y) {
            (Num::I(x), Num::I(y)) => V::Int(match op {
                "+" => x.wrapping_add(y),
                "-" => x.wrapping_sub(y),
                _ => x.wrapping_mul(y),
            }),
            _ => {
                let (x, y) = (x.f(), y.f());
                V::Float(match op {
                    "+" => x + y,
                    "-" => x - y,
                    _ => x * y,
                })
            }
        });
    }
    match (op, a, b) {
        ("+", V::Str(x), V::Str(y)) => {
            let mut v = x.to_vec();
            v.extend_from_slice(y);
            return Ok(V::b(&v));
        }
        ("+", V::Time(t), V::Duration(d)) | ("+", V::Duration(d), V::Time(t)) => {
            return Ok(V::Time(t.add(*d)));
        }
        ("+", V::Duration(x), V::Duration(y)) => return Ok(V::Duration(x.wrapping_add(*y))),
        ("-", V::Time(x), V::Time(y)) => return Ok(V::Duration(x.sub(y))),
        ("-", V::Time(t), V::Duration(d)) => return Ok(V::Time(t.add(d.wrapping_neg()))),
        ("-", V::Duration(x), V::Duration(y)) => return Ok(V::Duration(x.wrapping_sub(*y))),
        ("*", V::Duration(x), V::Duration(y)) => return Ok(V::Duration(x.wrapping_mul(*y))),
        ("*", V::Duration(x), other) | ("*", other, V::Duration(x)) => match other {
            V::Int(_) | V::Int64(_) | V::U8(_) => {
                let y = other.int_like().unwrap_or(0);
                return Ok(V::Duration(x.wrapping_mul(y)));
            }
            V::Float(f) => return Ok(V::Float(*x as f64 * f)),
            _ => {}
        },
        _ => {}
    }
    Err(type_mismatch(op, a, b))
}

/// `runtime.Negate`
pub fn negate(v: V) -> VResult<V> {
    match v {
        V::Int(i) => Ok(V::Int(i.wrapping_neg())),
        V::Int64(i) => Ok(V::Int64(i.wrapping_neg())),
        V::U8(u) => Ok(V::U8(u.wrapping_neg())),
        V::Float(f) => Ok(V::Float(-f)),
        other => panic(format!("invalid operation: - {}", other.type_name())),
    }
}

/// `runtime.ToInt`
pub fn to_int(v: &V) -> VResult<i64> {
    match v {
        V::Int(i) | V::Int64(i) => Ok(*i),
        V::U8(u) => Ok(i64::from(*u)),
        V::Float(f) => Ok(go_f64_to_int(*f)),
        _ => panic(format!("invalid operation: int({})", v.type_name())),
    }
}

/// `runtime.ToFloat64`
pub fn to_float64(v: &V) -> VResult<f64> {
    match v {
        V::Int(i) | V::Int64(i) => Ok(*i as f64),
        V::U8(u) => Ok(f64::from(*u)),
        V::Float(f) => Ok(*f),
        _ => panic(format!("invalid operation: float({})", v.type_name())),
    }
}

/// Go `int(f)`. In range it truncates; out-of-range values and NaN are
/// implementation-specific in Go and follow the CPU instruction Go emits:
/// amd64 (`CVTTSD2SQ`) gives the "integer indefinite" `math.MinInt64`,
/// arm64 (`FCVTZS`) saturates and maps NaN to 0. tbls is released for
/// these two architectures; the result matches Go on the platform this
/// runs on.
pub fn go_f64_to_int(f: f64) -> i64 {
    if f.is_finite() && f >= i64::MIN as f64 && f < -(i64::MIN as f64) {
        return f.trunc() as i64;
    }
    if cfg!(target_arch = "x86_64") {
        i64::MIN
    } else {
        // Rust's `as` saturates and maps NaN to 0, like arm64's FCVTZS.
        f as i64
    }
}

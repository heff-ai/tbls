//! `builtin.Builtins` of expr v1.17.8: the descriptors the checker and
//! compiler use (types, validators, deref rules) and the runtime
//! implementations (`Fast`, `Func`, `Safe`).

use crate::types::{Kind, Type};
use std::sync::OnceLock;

pub type Validate = fn(&[Option<Type>]) -> Result<Type, String>;

pub struct Builtin {
    pub name: &'static str,
    pub index: usize,
    pub fast: bool,
    pub safe: bool,
    pub types: Vec<Type>,
    pub validate: Option<Validate>,
    /// `Deref(i, argType)`; `None` means "always dereference".
    pub deref: Option<fn(usize, &Type) -> bool>,
}

impl std::fmt::Debug for Builtin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "builtin {}", self.name)
    }
}

impl Builtin {
    /// `Function.Type()`
    pub fn ty(&self) -> Type {
        match self.types.first() {
            Some(t) => t.clone(),
            None => variadic_any(),
        }
    }
}

/// `func(...interface {}) (interface {}, error)`
fn variadic_any() -> Type {
    Type::func(vec![Type::any_slice()], vec![Type::Any, Type::Error], true)
}

fn f(ins: Vec<Type>, out: Type) -> Type {
    Type::func(ins, vec![out], false)
}

fn pred1(out: Type) -> Type {
    f(vec![Type::Any], out)
}

fn any_s() -> Type {
    Type::any_slice()
}

fn loc_ptr() -> Type {
    Type::ptr(Type::Location)
}

/// `kind(t)`: Invalid for nil, else the kind after dereferencing pointers.
fn kind(t: &Option<Type>) -> Kind {
    let Some(mut t) = t.clone() else {
        return Kind::Invalid;
    };
    while let Type::Ptr(e) = t {
        t = (*e).clone();
    }
    t.kind()
}

/// `%s` of a `reflect.Type` (nil prints as `%!s(<nil>)`).
fn tname(t: &Option<Type>) -> String {
    match t {
        Some(t) => t.name(),
        None => "%!s(<nil>)".into(),
    }
}

fn is_num_kind(k: Kind) -> bool {
    matches!(k, Kind::Int | Kind::Int64 | Kind::Uint8 | Kind::Float64)
}

fn one(args: &[Option<Type>]) -> Result<&Option<Type>, String> {
    if args.len() != 1 {
        return Err(format!(
            "invalid number of arguments (expected 1, got {})",
            args.len()
        ));
    }
    Ok(&args[0])
}

fn v_len(args: &[Option<Type>]) -> Result<Type, String> {
    let a = one(args)?;
    match kind(a) {
        Kind::Array | Kind::Map | Kind::Slice | Kind::String | Kind::Interface => Ok(Type::Int),
        _ => Err(format!("invalid argument for len (type {})", tname(a))),
    }
}

fn v_abs(args: &[Option<Type>]) -> Result<Type, String> {
    let a = one(args)?;
    let k = kind(a);
    if is_num_kind(k) || k == Kind::Interface {
        return Ok(a.clone().unwrap_or(Type::Any));
    }
    Err(format!("invalid argument for abs (type {})", tname(a)))
}

fn v_round(name: &str, args: &[Option<Type>]) -> Result<Type, String> {
    let a = one(args)?;
    let k = kind(a);
    if is_num_kind(k) || k == Kind::Interface {
        return Ok(Type::Float64);
    }
    Err(format!("invalid argument for {name} (type {})", tname(a)))
}

fn v_conv(name: &str, out: Type, args: &[Option<Type>]) -> Result<Type, String> {
    let a = one(args)?;
    let k = kind(a);
    if is_num_kind(k) || k == Kind::Interface || k == Kind::String {
        return Ok(out);
    }
    Err(format!("invalid argument for {name} (type {})", tname(a)))
}

fn v_aggregate(name: &str, args: &[Option<Type>]) -> Result<Type, String> {
    if args.is_empty() {
        return Err(format!("not enough arguments to call {name}"));
    }
    for a in args {
        match kind(a) {
            Kind::Interface | Kind::Array | Kind::Slice => return Ok(Type::Any),
            k if is_num_kind(k) => {}
            _ => return Err(format!("invalid argument for {name} (type {})", tname(a))),
        }
    }
    Ok(args[0].clone().unwrap_or(Type::Any))
}

fn v_now(args: &[Option<Type>]) -> Result<Type, String> {
    if args.is_empty() {
        return Ok(Type::Time);
    }
    if args.len() == 1
        && let Some(t) = &args[0]
        && t.assignable_to(&loc_ptr())
    {
        return Ok(Type::Time);
    }
    Err(format!(
        "invalid number of arguments (expected 0, got {})",
        args.len()
    ))
}

fn v_date(args: &[Option<Type>]) -> Result<Type, String> {
    if args.is_empty() {
        return Err(format!(
            "invalid number of arguments (expected at least 1, got {})",
            args.len()
        ));
    }
    let mut args = args;
    if let Some(t) = &args[0]
        && t.assignable_to(&loc_ptr())
    {
        args = &args[1..];
    }
    if args.len() > 3 {
        return Err(format!(
            "invalid number of arguments (expected at most 3, got {})",
            args.len()
        ));
    }
    Ok(Type::Time)
}

fn v_first_last(what: &str, args: &[Option<Type>]) -> Result<Type, String> {
    let a = one(args)?;
    match kind(a) {
        Kind::Interface => Ok(Type::Any),
        Kind::Slice | Kind::Array => Ok(a
            .as_ref()
            .and_then(Type::elem)
            .cloned()
            .unwrap_or(Type::Any)),
        _ => Err(format!("cannot get {what} element from {}", tname(a))),
    }
}

fn v_take(args: &[Option<Type>]) -> Result<Type, String> {
    if args.len() != 2 {
        return Err(format!(
            "invalid number of arguments (expected 2, got {})",
            args.len()
        ));
    }
    match kind(&args[0]) {
        Kind::Interface | Kind::Slice | Kind::Array => {}
        _ => return Err(format!("cannot take from {}", tname(&args[0]))),
    }
    match kind(&args[1]) {
        Kind::Interface | Kind::Int | Kind::Int64 => {}
        _ => return Err(format!("cannot take {} elements", tname(&args[1]))),
    }
    Ok(args[0].clone().unwrap_or(Type::Any))
}

fn v_map_fn(msg: fn(&str) -> String, args: &[Option<Type>]) -> Result<Type, String> {
    let a = one(args)?;
    match kind(a) {
        Kind::Interface | Kind::Map => Ok(any_s()),
        _ => Err(msg(&tname(a))),
    }
}

fn v_array_fn(msg: fn(&str) -> String, out: Type, args: &[Option<Type>]) -> Result<Type, String> {
    let a = one(args)?;
    match kind(a) {
        Kind::Interface | Kind::Slice | Kind::Array => Ok(out),
        _ => Err(msg(&tname(a))),
    }
}

fn v_concat(args: &[Option<Type>]) -> Result<Type, String> {
    if args.is_empty() {
        return Err("invalid number of arguments (expected at least 1, got 0)".into());
    }
    for a in args {
        match kind(a) {
            Kind::Interface | Kind::Slice | Kind::Array => {}
            _ => return Err(format!("cannot concat {}", tname(a))),
        }
    }
    Ok(any_s())
}

fn v_flatten(args: &[Option<Type>]) -> Result<Type, String> {
    let a = one(args)?;
    match kind(a) {
        Kind::Interface | Kind::Slice | Kind::Array => Ok(any_s()),
        _ => Err(format!("cannot flatten {}", tname(a))),
    }
}

fn deref_never(_: usize, _: &Type) -> bool {
    false
}

fn deref_date(_: usize, t: &Type) -> bool {
    !t.assignable_to(&loc_ptr())
}

/// Mirrors `builtin.Function` (`func`/`predicate` document the Go kind).
#[allow(dead_code)]
struct Spec {
    name: &'static str,
    fast: bool,
    func: bool,
    safe: bool,
    predicate: bool,
    types: Vec<Type>,
    validate: Option<Validate>,
    deref: Option<fn(usize, &Type) -> bool>,
}

fn spec(name: &'static str) -> Spec {
    Spec {
        name,
        fast: false,
        func: false,
        safe: false,
        predicate: false,
        types: Vec::new(),
        validate: None,
        deref: None,
    }
}

#[allow(clippy::too_many_lines)]
fn table() -> Vec<Spec> {
    let s = || Type::String;
    let i = || Type::Int;
    let pred = |name, t: Type| Spec {
        predicate: true,
        types: vec![t],
        ..spec(name)
    };
    let bool_pred = || pred1(Type::Bool);
    let any_pred = || pred1(Type::Any);
    let fast_t = |name, types: Vec<Type>| Spec {
        fast: true,
        types,
        ..spec(name)
    };
    let fast_v = |name, v: Validate| Spec {
        fast: true,
        validate: Some(v),
        ..spec(name)
    };
    let func_t = |name, types: Vec<Type>| Spec {
        func: true,
        types,
        ..spec(name)
    };
    let func_v = |name, v: Validate| Spec {
        func: true,
        validate: Some(v),
        ..spec(name)
    };
    let safe_v = |name, v: Validate| Spec {
        safe: true,
        validate: Some(v),
        ..spec(name)
    };
    let bit = |name| func_t(name, vec![f(vec![i(), i()], i())]);
    vec![
        pred("all", f(vec![any_s(), bool_pred()], Type::Bool)),
        pred("none", f(vec![any_s(), bool_pred()], Type::Bool)),
        pred("any", f(vec![any_s(), bool_pred()], Type::Bool)),
        pred("one", f(vec![any_s(), bool_pred()], Type::Bool)),
        pred("filter", f(vec![any_s(), bool_pred()], any_s())),
        pred("map", f(vec![any_s(), any_pred()], any_s())),
        pred("find", f(vec![any_s(), bool_pred()], Type::Any)),
        pred("findIndex", f(vec![any_s(), bool_pred()], i())),
        pred("findLast", f(vec![any_s(), bool_pred()], Type::Any)),
        pred("findLastIndex", f(vec![any_s(), bool_pred()], i())),
        pred("count", f(vec![any_s(), bool_pred()], i())),
        pred("sum", f(vec![any_s(), bool_pred()], i())),
        pred(
            "groupBy",
            f(vec![any_s(), any_pred()], Type::map(Type::Any, any_s())),
        ),
        pred("sortBy", f(vec![any_s(), bool_pred(), s()], any_s())),
        pred(
            "reduce",
            f(
                vec![any_s(), f(vec![Type::Any, Type::Any], Type::Any), Type::Any],
                Type::Any,
            ),
        ),
        fast_v("len", v_len),
        fast_t("type", vec![f(vec![Type::Any], s())]),
        fast_v("abs", v_abs),
        fast_v("ceil", |a| v_round("ceil", a)),
        fast_v("floor", |a| v_round("floor", a)),
        fast_v("round", |a| v_round("round", a)),
        fast_v("int", |a| v_conv("int", Type::Int, a)),
        fast_v("float", |a| v_conv("float", Type::Float64, a)),
        fast_t("string", vec![f(vec![Type::Any], s())]),
        func_t("trim", vec![f(vec![s()], s()), f(vec![s(), s()], s())]),
        func_t(
            "trimPrefix",
            vec![f(vec![s(), s()], s()), f(vec![s()], s())],
        ),
        func_t(
            "trimSuffix",
            vec![f(vec![s(), s()], s()), f(vec![s()], s())],
        ),
        fast_t("upper", vec![f(vec![s()], s())]),
        fast_t("lower", vec![f(vec![s()], s())]),
        func_t(
            "split",
            vec![
                f(vec![s(), s()], Type::slice(s())),
                f(vec![s(), s(), i()], Type::slice(s())),
            ],
        ),
        func_t(
            "splitAfter",
            vec![
                f(vec![s(), s()], Type::slice(s())),
                f(vec![s(), s(), i()], Type::slice(s())),
            ],
        ),
        func_t(
            "replace",
            vec![
                f(vec![s(), s(), s(), i()], s()),
                f(vec![s(), s(), s()], s()),
            ],
        ),
        Spec {
            safe: true,
            types: vec![f(vec![s(), i()], s())],
            ..spec("repeat")
        },
        func_t(
            "join",
            vec![
                f(vec![Type::slice(s()), s()], s()),
                f(vec![any_s(), s()], s()),
                f(vec![any_s()], s()),
                f(vec![Type::slice(s()), s()], s()),
                f(vec![Type::slice(s())], s()),
            ],
        ),
        func_t("indexOf", vec![f(vec![s(), s()], i())]),
        func_t("lastIndexOf", vec![f(vec![s(), s()], i())]),
        func_t("hasPrefix", vec![f(vec![s(), s()], Type::Bool)]),
        func_t("hasSuffix", vec![f(vec![s(), s()], Type::Bool)]),
        func_v("max", |a| v_aggregate("max", a)),
        func_v("min", |a| v_aggregate("min", a)),
        func_v("mean", |a| v_aggregate("mean", a)),
        func_v("median", |a| v_aggregate("median", a)),
        func_t("toJSON", vec![f(vec![Type::Any], s())]),
        func_t("fromJSON", vec![f(vec![s()], Type::Any)]),
        func_t("toBase64", vec![f(vec![s()], s())]),
        func_t("fromBase64", vec![f(vec![s()], s())]),
        Spec {
            deref: Some(deref_never),
            ..func_v("now", v_now)
        },
        func_t(
            "duration",
            vec![Type::func(
                vec![s()],
                vec![Type::Duration, Type::Error],
                false,
            )],
        ),
        Spec {
            deref: Some(deref_date),
            ..func_v("date", v_date)
        },
        func_t(
            "timezone",
            vec![Type::func(vec![s()], vec![loc_ptr(), Type::Error], false)],
        ),
        func_v("first", |a| v_first_last("first", a)),
        func_v("last", |a| v_first_last("last", a)),
        Spec {
            func: true,
            ..spec("get")
        },
        func_v("take", v_take),
        func_v("keys", |a| {
            v_map_fn(|t| format!("cannot get keys from {t}"), a)
        }),
        func_v("values", |a| {
            v_map_fn(|t| format!("cannot get values from {t}"), a)
        }),
        func_v("toPairs", |a| {
            v_map_fn(|t| format!("cannot transform {t} to pairs"), a)
        }),
        func_v("fromPairs", |a| {
            v_array_fn(
                |t| format!("cannot transform {t} from pairs"),
                Type::map(Type::Any, Type::Any),
                a,
            )
        }),
        safe_v("reverse", |a| {
            v_array_fn(|t| format!("cannot reverse {t}"), any_s(), a)
        }),
        func_v("uniq", |a| {
            v_array_fn(|t| format!("cannot uniq {t}"), any_s(), a)
        }),
        safe_v("concat", v_concat),
        safe_v("flatten", v_flatten),
        Spec {
            safe: true,
            types: vec![
                f(vec![any_s(), s()], any_s()),
                f(vec![Type::slice(i()), s()], any_s()),
                f(vec![Type::slice(Type::Float64), s()], any_s()),
                f(vec![Type::slice(s()), s()], any_s()),
                f(vec![any_s()], any_s()),
                f(vec![Type::slice(Type::Float64)], any_s()),
                f(vec![Type::slice(s())], any_s()),
                f(vec![Type::slice(i())], any_s()),
            ],
            ..spec("sort")
        },
        bit("bitand"),
        bit("bitor"),
        bit("bitxor"),
        bit("bitnand"),
        bit("bitshl"),
        bit("bitshr"),
        bit("bitushr"),
        func_t("bitnot", vec![f(vec![i()], i())]),
    ]
}

pub fn builtins() -> &'static [Builtin] {
    static B: OnceLock<Vec<Builtin>> = OnceLock::new();
    B.get_or_init(|| {
        table()
            .into_iter()
            .enumerate()
            .map(|(index, s)| Builtin {
                name: s.name,
                index,
                fast: s.fast,
                safe: s.safe,
                types: s.types,
                validate: s.validate,
                deref: s.deref,
            })
            .collect()
    })
}

pub fn lookup(name: &str) -> Option<&'static Builtin> {
    builtins().iter().find(|b| b.name == name)
}

/// `base64.StdEncoding.EncodeToString`
pub fn base64_encode(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for chunk in b.chunks(3) {
        let n = match chunk.len() {
            1 => u32::from(chunk[0]) << 16,
            2 => u32::from(chunk[0]) << 16 | u32::from(chunk[1]) << 8,
            _ => u32::from(chunk[0]) << 16 | u32::from(chunk[1]) << 8 | u32::from(chunk[2]),
        };
        out.push(char::from(A[(n >> 18 & 63) as usize]));
        out.push(char::from(A[(n >> 12 & 63) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(A[(n >> 6 & 63) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(A[(n & 63) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

/// `base64.StdEncoding.DecodeString` (errors as `illegal base64 data at
/// input byte N`).
pub fn base64_decode(src: &[u8]) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        }))
    }
    let corrupt = |n: usize| format!("illegal base64 data at input byte {n}");
    let mut dst = Vec::new();
    let mut si = 0usize;
    // Go's decodeQuantum loop, skipping \r and \n.
    while si < src.len() {
        let mut dbuf = [0u32; 4];
        let mut dlen = 4usize;
        let mut j = 0usize;
        while j < 4 {
            if si == src.len() {
                if j == 0 {
                    return Ok(dst);
                }
                // StdEncoding pads: any partial quantum is corrupt.
                return Err(corrupt(si - j));
            }
            let in_ = src[si];
            si += 1;
            if in_ == b'\n' || in_ == b'\r' {
                continue;
            }
            if let Some(v) = val(in_) {
                dbuf[j] = v;
                j += 1;
                continue;
            }
            if in_ != b'=' {
                return Err(corrupt(si - 1));
            }
            // padding
            match j {
                0 | 1 => return Err(corrupt(si - 1)),
                2 => {
                    // skip over newlines
                    while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                        si += 1;
                    }
                    if si == src.len() {
                        return Err(corrupt(src.len()));
                    }
                    if src[si] != b'=' {
                        return Err(corrupt(si - 1));
                    }
                    si += 1;
                }
                _ => {}
            }
            // skip over newlines
            while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                si += 1;
            }
            if si < src.len() {
                return Err(corrupt(si));
            }
            dlen = j;
            break;
        }
        let val = dbuf[0] << 18 | dbuf[1] << 12 | dbuf[2] << 6 | dbuf[3];
        let (d0, d1, d2) = ((val >> 16) as u8, (val >> 8) as u8, val as u8);
        match dlen {
            4 => {
                dst.push(d0);
                dst.push(d1);
                dst.push(d2);
            }
            3 => {
                dst.push(d0);
                dst.push(d1);
                // strict mode is off: no check of the trailing bits
            }
            2 => dst.push(d0),
            _ => {}
        }
        if dlen < 4 {
            return Ok(dst);
        }
    }
    Ok(dst)
}

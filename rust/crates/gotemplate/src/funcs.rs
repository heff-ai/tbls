//! Port of `text/template/funcs.go`: the builtin functions, their signatures, truth,
//! comparison, indexing, slicing and `call`.

use crate::escape::{html_escape_string, js_escape_string, query_escape};
use crate::value::{
    CallErr, CallResult, Data, FuncSig, Kind, Slice, Type, V, Val, assignable, same_type, types,
};

const BUILTINS: &[&str] = &[
    "and", "call", "html", "index", "slice", "js", "len", "not", "or", "print", "printf",
    "println", "urlquery", "eq", "ge", "gt", "le", "lt", "ne",
];

pub(crate) fn is_builtin(name: &str) -> bool {
    BUILTINS.contains(&name)
}

/// The Go signature of a builtin.
pub(crate) fn builtin_sig(name: &str) -> FuncSig {
    let rv = types::reflect_value();
    let rvs = types::slice(&rv);
    let anys = types::slice(&types::any());
    let s = |ins: Vec<Type>, variadic: bool, outs: &[&str]| FuncSig {
        ins,
        variadic,
        outs: outs.iter().map(|s| s.to_string()).collect(),
    };
    match name {
        "and" | "or" | "call" => s(vec![rv, rvs], true, &["reflect.Value"]),
        "html" | "js" | "urlquery" | "print" | "println" => s(vec![anys], true, &["string"]),
        "printf" => s(vec![types::string(), anys], true, &["string"]),
        "index" | "slice" => s(vec![rv, rvs], true, &["reflect.Value", "error"]),
        "len" => s(vec![rv], false, &["int", "error"]),
        "not" => s(vec![rv], false, &["bool"]),
        "eq" => s(vec![rv, rvs], true, &["bool", "error"]),
        _ => s(vec![rv.clone(), rv], false, &["bool", "error"]),
    }
}

fn go(msg: impl Into<String>) -> CallErr {
    CallErr::Go(msg.into())
}

/// Go `indirectInterface`.
pub(crate) fn indirect_interface<'a>(v: V<'a>) -> V<'a> {
    match v {
        Some(v) if v.kind() == Kind::Interface => v.elem(),
        v => v,
    }
}

/// Go `indirect`: through pointers and interfaces; `true` if a nil was reached (the nil
/// pointer or interface is returned).
pub(crate) fn indirect<'a>(v: Val<'a>) -> (Val<'a>, bool) {
    let mut v = v;
    while matches!(v.kind(), Kind::Ptr | Kind::Interface) {
        match v.elem() {
            Some(e) => v = e,
            None => return (v, true),
        }
    }
    (v, false)
}

/// Go `isTrue`.
pub(crate) fn is_true(v: &V<'_>) -> (bool, bool) {
    let Some(v) = v else {
        return (false, true);
    };
    let t = match &v.data {
        Data::Str(_) | Data::Slice(_) | Data::Map(_) => !v.is_empty(),
        Data::Bool(b) => *b,
        Data::Complex(re, im) => *re != 0.0 || *im != 0.0,
        Data::Func(_) | Data::Ptr(_) | Data::Iface(_) => !v.is_nil(),
        Data::Int(i) => *i != 0,
        Data::Float(f) => *f != 0.0,
        Data::Uint(u) => *u != 0,
        Data::Struct(_) => true,
    };
    (t, true)
}

pub(crate) fn truth(v: &V<'_>) -> bool {
    is_true(&indirect_interface(v.clone())).0
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum BKind {
    Invalid,
    Bool,
    Complex,
    Int,
    Float,
    String,
    Uint,
}

fn basic_kind(v: &V<'_>) -> BKind {
    let Some(v) = v else {
        return BKind::Invalid;
    };
    let k = v.kind();
    if k == Kind::Bool {
        BKind::Bool
    } else if k.is_int() {
        BKind::Int
    } else if k.is_uint() {
        BKind::Uint
    } else if k.is_float() {
        BKind::Float
    } else if k.is_complex() {
        BKind::Complex
    } else if k == Kind::String {
        BKind::String
    } else {
        BKind::Invalid
    }
}

fn is_nil(v: &V<'_>) -> Result<bool, CallErr> {
    match v {
        None => Ok(true),
        Some(v) => {
            if let Data::Slice(Some(s)) = &v.data
                && s.maybe_nil
            {
                return Err(CallErr::Unsupported(
                    "comparing with nil an empty slice whose nil-ness is not known".into(),
                ));
            }
            Ok(v.kind().nillable() && v.is_nil())
        }
    }
}

fn type_name(v: &V<'_>) -> Result<String, CallErr> {
    match v {
        Some(v) => Ok(v.ty.name.clone()),
        None => Err(CallErr::Go(
            "reflect: call of reflect.Value.Type on zero Value".into(),
        )),
    }
}

fn sfmt(verb: &str, v: &V<'_>) -> Result<String, CallErr> {
    match v {
        None => Ok("<invalid reflect.Value>".into()),
        Some(v) => crate::fmt::sprintf(verb, &[Some(v.clone())]),
    }
}

/// Go `==` on two values of comparable types (`arg1.Interface() == arg.Interface()`).
fn go_equal(a: &Val<'_>, b: &Val<'_>) -> Result<bool, CallErr> {
    if !same_type(&a.ty, &b.ty) {
        return Ok(false);
    }
    match (&a.data, &b.data) {
        (Data::Bool(x), Data::Bool(y)) => Ok(x == y),
        (Data::Int(x), Data::Int(y)) => Ok(x == y),
        (Data::Uint(x), Data::Uint(y)) => Ok(x == y),
        (Data::Float(x), Data::Float(y)) => Ok(x == y),
        (Data::Complex(a1, b1), Data::Complex(a2, b2)) => Ok(a1 == a2 && b1 == b2),
        (Data::Str(x), Data::Str(y)) => Ok(x == y),
        (Data::Ptr(x), Data::Ptr(y)) => Ok(match (x, y) {
            (None, None) => true,
            (Some(x), Some(y)) => x.id() == y.id(),
            _ => false,
        }),
        (Data::Iface(x), Data::Iface(y)) => match (x, y) {
            (None, None) => Ok(true),
            (Some(x), Some(y)) => {
                // runtime.efaceeq: different dynamic types are unequal; the same uncomparable
                // dynamic type panics (recovered by safeCall into the call's error).
                if !same_type(&x.ty, &y.ty) {
                    return Ok(false);
                }
                if !x.ty.comparable {
                    return Err(CallErr::Go(format!(
                        "runtime error: comparing uncomparable type {}",
                        x.ty.name
                    )));
                }
                go_equal(x, y)
            }
            _ => Ok(false),
        },
        (Data::Struct(_), Data::Struct(_)) => {
            for i in 0..a.ty.fields.len() {
                if !go_equal(&a.field(i), &b.field(i))? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        // Callers reach here only for comparable kinds (the checks before go_equal reject
        // slices, maps and funcs), whose data always matches one arm above.
        _ => Err(CallErr::Go(format!(
            "internal error: comparing values of type {}",
            a.ty.name
        ))),
    }
}

/// Go `eq`.
pub(crate) fn eq(arg1: &V<'_>, arg2: &[V<'_>]) -> Result<bool, CallErr> {
    let arg1 = indirect_interface(arg1.clone());
    if arg2.is_empty() {
        return Err(go("missing argument for comparison"));
    }
    let k1 = basic_kind(&arg1);
    for arg in arg2 {
        let arg = indirect_interface(arg.clone());
        let k2 = basic_kind(&arg);
        let mut t = false;
        if k1 != k2 {
            match (k1, k2) {
                (BKind::Int, BKind::Uint) => {
                    let (a, b) = (val(&arg1).int_val(), val(&arg).uint_val());
                    t = a >= 0 && a as u64 == b;
                }
                (BKind::Uint, BKind::Int) => {
                    let (a, b) = (val(&arg1).uint_val(), val(&arg).int_val());
                    t = b >= 0 && a == b as u64;
                }
                _ => {
                    if arg1.is_some() && arg.is_some() {
                        return Err(go(format!(
                            "incompatible types for comparison: {} and {}",
                            type_name(&arg1)?,
                            type_name(&arg)?
                        )));
                    }
                }
            }
        } else {
            match k1 {
                BKind::Bool => t = val(&arg1).bool() == val(&arg).bool(),
                BKind::Complex => {
                    t = matches!((&val(&arg1).data, &val(&arg).data),
                        (Data::Complex(a, b), Data::Complex(c, d)) if a == c && b == d);
                }
                BKind::Float => t = val(&arg1).float_val() == val(&arg).float_val(),
                BKind::Int => t = val(&arg1).int_val() == val(&arg).int_val(),
                BKind::String => t = val(&arg1).str() == val(&arg).str(),
                BKind::Uint => t = val(&arg1).uint_val() == val(&arg).uint_val(),
                BKind::Invalid => {
                    let same_kind = match (&arg1, &arg) {
                        (Some(a), Some(b)) => a.kind() == b.kind(),
                        _ => true,
                    };
                    if !same_kind {
                        return Err(go(format!(
                            "non-comparable types {}: {}, {}: {}",
                            sfmt("%s", &arg1)?,
                            type_name(&arg1)?,
                            type_name(&arg)?,
                            sfmt("%v", &arg)?
                        )));
                    }
                    let (n1, n2) = (is_nil(&arg1)?, is_nil(&arg)?);
                    if n1 || n2 {
                        t = n1 == n2;
                    } else {
                        let b = val(&arg);
                        if !b.ty.comparable {
                            return Err(go(format!(
                                "non-comparable type {}: {}",
                                sfmt("%s", &arg)?,
                                b.ty.name
                            )));
                        }
                        t = go_equal(val(&arg1), b)?;
                    }
                }
            }
        }
        if t {
            return Ok(true);
        }
    }
    Ok(false)
}

fn val<'r, 'a>(v: &'r V<'a>) -> &'r Val<'a> {
    v.as_ref().expect("valid value")
}

/// Go `lt`.
pub(crate) fn lt(arg1: &V<'_>, arg2: &V<'_>) -> Result<bool, CallErr> {
    let arg1 = indirect_interface(arg1.clone());
    let k1 = basic_kind(&arg1);
    if k1 == BKind::Invalid {
        return Err(go("invalid type for comparison"));
    }
    let arg2 = indirect_interface(arg2.clone());
    let k2 = basic_kind(&arg2);
    if k2 == BKind::Invalid {
        return Err(go("invalid type for comparison"));
    }
    if k1 != k2 {
        return match (k1, k2) {
            (BKind::Int, BKind::Uint) => {
                let (a, b) = (val(&arg1).int_val(), val(&arg2).uint_val());
                Ok(a < 0 || (a as u64) < b)
            }
            (BKind::Uint, BKind::Int) => {
                let (a, b) = (val(&arg1).uint_val(), val(&arg2).int_val());
                Ok(b >= 0 && a < b as u64)
            }
            _ => Err(go(format!(
                "incompatible types for comparison: {} and {}",
                type_name(&arg1)?,
                type_name(&arg2)?
            ))),
        };
    }
    match k1 {
        BKind::Bool | BKind::Complex => Err(go("invalid type for comparison")),
        BKind::Float => Ok(val(&arg1).float_val() < val(&arg2).float_val()),
        BKind::Int => Ok(val(&arg1).int_val() < val(&arg2).int_val()),
        BKind::String => Ok(val(&arg1).str().as_bytes() < val(&arg2).str().as_bytes()),
        BKind::Uint => Ok(val(&arg1).uint_val() < val(&arg2).uint_val()),
        BKind::Invalid => Err(go("invalid type for comparison")),
    }
}

pub(crate) fn le(a: &V<'_>, b: &V<'_>) -> Result<bool, CallErr> {
    let l = lt(a, b)?;
    if l {
        return Ok(true);
    }
    eq(a, std::slice::from_ref(b))
}

/// Go `indexArg`.
fn index_arg(index: &V<'_>, cap: usize) -> Result<usize, CallErr> {
    let x: i64 = match index {
        None => return Err(go("cannot index slice/array with nil")),
        Some(v) if v.kind().is_int() => v.int_val(),
        Some(v) if v.kind().is_uint() => v.uint_val() as i64,
        Some(v) => {
            return Err(go(format!(
                "cannot index slice/array with type {}",
                v.ty.name
            )));
        }
    };
    if x < 0 || x as u64 > cap as u64 {
        return Err(go(format!("index out of range: {x}")));
    }
    Ok(x as usize)
}

fn can_be_nil(t: &Type) -> bool {
    match t.kind {
        Kind::Func | Kind::Interface | Kind::Map | Kind::Ptr | Kind::Slice => true,
        Kind::Struct => t.name == "reflect.Value",
        _ => false,
    }
}

/// Go `prepareArg`.
fn prepare_arg<'a>(value: V<'a>, arg_type: &Type) -> Result<Val<'a>, CallErr> {
    let value = match value {
        Some(v) => v,
        None => {
            if !can_be_nil(arg_type) {
                return Err(go(format!(
                    "value is nil; should be of type {}",
                    arg_type.name
                )));
            }
            return Val::zero(arg_type)
                .ok_or_else(|| CallErr::Unsupported(format!("zero value of {}", arg_type.name)));
        }
    };
    if assignable(&value.ty, arg_type) {
        return Ok(value);
    }
    let int_like = |k: Kind| k.is_int() || k.is_uint();
    if int_like(value.kind()) && int_like(arg_type.kind) {
        return Ok(convert_int(&value, arg_type));
    }
    Err(go(format!(
        "value has type {}; should be {}",
        value.ty.name, arg_type.name
    )))
}

/// Go integer conversion `T(v)` (wrapping to the target width).
pub(crate) fn convert_int<'a>(v: &Val<'a>, t: &Type) -> Val<'a> {
    let raw = v.uint_val();
    let data = match t.kind {
        Kind::Int8 => Data::Int(i64::from(raw as i8)),
        Kind::Int16 => Data::Int(i64::from(raw as i16)),
        Kind::Int32 => Data::Int(i64::from(raw as i32)),
        Kind::Int | Kind::Int64 => Data::Int(raw as i64),
        Kind::Uint8 => Data::Uint(u64::from(raw as u8)),
        Kind::Uint16 => Data::Uint(u64::from(raw as u16)),
        Kind::Uint32 => Data::Uint(u64::from(raw as u32)),
        _ => Data::Uint(raw),
    };
    Val::new(t.clone(), data)
}

/// Go `index`.
pub(crate) fn index<'a>(item: &V<'a>, indexes: &[V<'a>]) -> CallResult<'a> {
    let Some(mut item) = indirect_interface(item.clone()) else {
        return Err(go("index of untyped nil"));
    };
    for idx in indexes {
        let idx = indirect_interface(idx.clone());
        let (it, nil) = indirect(item);
        if nil {
            return Err(go("index of nil pointer"));
        }
        item = it;
        match item.kind() {
            Kind::Slice | Kind::String => {
                let x = index_arg(&idx, item.len())?;
                if x >= item.len() {
                    // reflect.Value.Index panics; safeCall reports the panic.
                    return Err(go(match item.kind() {
                        Kind::String => "reflect: string index out of range",
                        _ => "reflect: slice index out of range",
                    }));
                }
                item = item.index(x);
            }
            Kind::Map => {
                let key_t = item
                    .ty
                    .key
                    .clone()
                    .ok_or_else(|| go("map without key type"))?;
                let k = prepare_arg(idx, &key_t)?;
                let elem_t = item
                    .ty
                    .elem
                    .clone()
                    .ok_or_else(|| go("map without elem type"))?;
                match map_lookup(&item, &k)? {
                    Some(v) => item = v,
                    None => {
                        item = Val::zero(&elem_t).ok_or_else(|| {
                            CallErr::Unsupported(format!("zero value of {}", elem_t.name))
                        })?;
                    }
                }
            }
            _ => {
                return Err(go(format!("can't index item of type {}", item.ty.name)));
            }
        }
    }
    Ok(Some(item))
}

/// Go `MapIndex` (keys compared with `==`).
pub(crate) fn map_lookup<'a>(m: &Val<'a>, k: &Val<'a>) -> Result<V<'a>, CallErr> {
    for (mk, mv) in m.map_entries() {
        let mk2 = if mk.kind() == Kind::Interface {
            mk.elem()
        } else {
            Some(mk.clone())
        };
        let k2 = if k.kind() == Kind::Interface {
            k.elem()
        } else {
            Some(k.clone())
        };
        let eqv = match (&mk2, &k2) {
            (Some(a), Some(b)) => go_equal(a, b)?,
            (None, None) => true,
            _ => false,
        };
        if eqv {
            return Ok(Some(mv));
        }
    }
    Ok(None)
}

/// Go `slice`.
pub(crate) fn slice<'a>(item: &V<'a>, indexes: &[V<'a>]) -> CallResult<'a> {
    let Some(item) = indirect_interface(item.clone()) else {
        return Err(go("slice of untyped nil"));
    };
    let (item, nil) = indirect(item);
    if nil {
        return Err(go("slice of nil pointer"));
    }
    if indexes.len() > 3 {
        return Err(go(format!("too many slice indexes: {}", indexes.len())));
    }
    let cap = match item.kind() {
        Kind::String => {
            if indexes.len() == 3 {
                return Err(go("cannot 3-index slice a string"));
            }
            item.len()
        }
        Kind::Slice => match &item.data {
            Data::Slice(Some(s)) => match s.cap {
                Some(c) => c,
                None => {
                    // The capacity Go's append left is not modeled.
                    for i in indexes {
                        if let Some(v) = i
                            && (v.kind().is_int() || v.kind().is_uint())
                            && v.int_val() > item.len() as i64
                        {
                            return Err(CallErr::Unsupported(
                                "slice beyond the length of a slice with unknown capacity".into(),
                            ));
                        }
                    }
                    item.len()
                }
            },
            _ => 0,
        },
        _ => return Err(go(format!("can't slice item of type {}", item.ty.name))),
    };
    let mut idx = [0usize, item.len(), 0];
    for (i, index) in indexes.iter().enumerate() {
        idx[i] = index_arg(index, cap)?;
    }
    if idx[0] > idx[1] {
        return Err(go(format!("invalid slice index: {} > {}", idx[0], idx[1])));
    }
    if indexes.len() == 3 && idx[1] > idx[2] {
        return Err(go(format!("invalid slice index: {} > {}", idx[1], idx[2])));
    }
    match &item.data {
        Data::Str(s) => {
            let (a, b) = (idx[0], idx[1]);
            if b > s.len() {
                return Err(go("reflect.Value.Slice: string slice index out of bounds"));
            }
            if !s.is_char_boundary(a) || !s.is_char_boundary(b) {
                return Err(CallErr::Unsupported(
                    "slicing a string inside a UTF-8 sequence".into(),
                ));
            }
            // reflect keeps the flags (addressability) of a sliced string.
            let mut v = Val::new(item.ty.clone(), Data::Str(s[a..b].into()));
            v.addr = item.addr;
            Ok(Some(v))
        }
        Data::Slice(Some(sl)) => {
            let (a, b) = (idx[0], idx[1]);
            let newcap = if indexes.len() == 3 {
                idx[2] - a
            } else {
                cap - a
            };
            if sl.off + b > sl.items.len() {
                return Err(CallErr::Unsupported(
                    "reslicing a slice beyond its known backing array".into(),
                ));
            }
            Ok(Some(Val::new(
                item.ty.clone(),
                Data::Slice(Some(Slice {
                    items: sl.items.clone(),
                    off: sl.off + a,
                    len: b - a,
                    cap: sl.cap.map(|_| newcap),
                    maybe_nil: sl.maybe_nil && b - a == 0,
                })),
            )))
        }
        Data::Slice(None) => {
            // A nil slice sliced to [0:0] stays nil.
            Ok(Some(item.clone()))
        }
        _ => Err(go(format!("can't slice item of type {}", item.ty.name))),
    }
}

/// Go `length`.
pub(crate) fn length<'a>(item: &V<'a>) -> CallResult<'a> {
    let Some(item) = item.clone() else {
        return Err(go("reflect: call of reflect.Value.Type on zero Value"));
    };
    let (item, nil) = indirect(item);
    if nil {
        return Err(go("len of nil pointer"));
    }
    match item.kind() {
        Kind::Map | Kind::Slice | Kind::String => Ok(Some(Val::int(item.len() as i64))),
        _ => Err(go(format!("len of type {}", item.ty.name))),
    }
}

/// Go `printableValue`: the value `fmt` should print, or `Err` when Go cannot print it.
pub(crate) fn printable_value<'a>(v: &V<'a>) -> Result<V<'a>, ()> {
    let mut v = v.clone();
    if let Some(x) = &v
        && x.kind() == Kind::Ptr
    {
        v = Some(indirect(x.clone()).0);
    }
    let Some(x) = v else {
        return Ok(Some(Val::string("<no value>")));
    };
    let has = |t: &crate::value::TypeInfo| {
        crate::value::method_set_has(t, "Error") || crate::value::method_set_has(t, "String")
    };
    if !has(&x.ty) {
        let ptr_has = x.addr
            && (x.ty.method("Error", true).is_some() || x.ty.method("String", true).is_some());
        if ptr_has {
            return Ok(Some(Val::ptr_to(x)));
        }
        if x.kind() == Kind::Func {
            return Err(());
        }
    }
    // v.Interface(): an interface value yields its dynamic value.
    if x.kind() == Kind::Interface {
        return Ok(x.elem());
    }
    Ok(Some(x))
}

/// Go `evalArgs` (`html`, `js`, `urlquery`).
pub(crate) fn eval_args(args: &[V<'_>]) -> Result<String, CallErr> {
    if args.len() == 1
        && let Some(v) = &args[0]
        && v.ty.name == "string"
    {
        return Ok(v.str().to_string());
    }
    let mut a = Vec::with_capacity(args.len());
    for arg in args {
        // reflect.ValueOf(arg) of an interface value is never addressable.
        let arg = &arg.clone().map(|mut v| {
            v.addr = false;
            v
        });
        match printable_value(arg) {
            Ok(v) => a.push(v),
            Err(()) => a.push(arg.clone()),
        }
    }
    crate::fmt::sprint(&a)
}

/// Call a builtin (other than `and`, `or`, `call`) with its evaluated arguments.
pub(crate) fn call_builtin<'a>(name: &str, argv: &[V<'a>]) -> CallResult<'a> {
    let any_args =
        |a: &[V<'a>]| -> Vec<V<'a>> { a.iter().map(|v| indirect_interface(v.clone())).collect() };
    match name {
        "html" => Ok(Some(Val::string(&html_escape_string(&eval_args(
            &any_args(argv),
        )?)))),
        "js" => Ok(Some(Val::string(&js_escape_string(&eval_args(
            &any_args(argv),
        )?)))),
        "urlquery" => Ok(Some(Val::string(&query_escape(&eval_args(&any_args(
            argv,
        ))?)))),
        "print" => Ok(Some(Val::string(&crate::fmt::sprint(&any_args(argv))?))),
        "println" => Ok(Some(Val::string(&crate::fmt::sprintln(&any_args(argv))?))),
        "printf" => {
            let format = argv[0]
                .as_ref()
                .map(|v| v.str().to_string())
                .unwrap_or_default();
            Ok(Some(Val::string(&crate::fmt::sprintf(
                &format,
                &any_args(&argv[1..]),
            )?)))
        }
        "index" => index(&argv[0], &argv[1..]),
        "slice" => slice(&argv[0], &argv[1..]),
        "len" => length(&argv[0]),
        "not" => Ok(Some(Val::bool_(!truth(&argv[0])))),
        "eq" => Ok(Some(Val::bool_(eq(&argv[0], &argv[1..])?))),
        "ne" => Ok(Some(Val::bool_(!eq(&argv[0], &argv[1..2])?))),
        "lt" => Ok(Some(Val::bool_(lt(&argv[0], &argv[1])?))),
        "le" => Ok(Some(Val::bool_(le(&argv[0], &argv[1])?))),
        "gt" => Ok(Some(Val::bool_(!le(&argv[0], &argv[1])?))),
        "ge" => Ok(Some(Val::bool_(!lt(&argv[0], &argv[1])?))),
        // Only the names of Go's builtin FuncMap reach here (the parser resolves functions
        // against that table): an internal error, never a fallback.
        _ => Err(CallErr::Go(format!(
            "internal error: unknown builtin {name}"
        ))),
    }
}

/// Go `goodFunc`.
pub(crate) fn good_func(name: &str, sig: &FuncSig) -> Result<(), String> {
    match sig.outs.len() {
        1 => Ok(()),
        2 if sig.outs[1] == "error" => Ok(()),
        2 => Err(format!(
            "invalid function signature for {name}: second return value should be error; is {}",
            sig.outs[1]
        )),
        n => Err(format!(
            "function {name} has {n} return values; should be 1 or 2"
        )),
    }
}

/// Go `call` (the builtin's body, after the arguments are evaluated).
pub(crate) fn call<'a>(name: &str, f: &V<'a>, args: &[V<'a>]) -> CallResult<'a> {
    let Some(f) = indirect_interface(f.clone()) else {
        return Err(go("call of nil"));
    };
    let sig = match (&f.data, &f.ty.sig) {
        (Data::Func(_), Some(sig)) => sig.clone(),
        _ => {
            return Err(go(format!("non-function {name} of type {}", f.ty.name)));
        }
    };
    good_func(name, &sig).map_err(CallErr::Go)?;
    let num_in = sig.ins.len();
    let mut ddd: Option<Type> = None;
    if sig.variadic {
        if args.len() < num_in - 1 {
            return Err(go(format!(
                "wrong number of args for {name}: got {} want at least {}",
                args.len(),
                num_in - 1
            )));
        }
        ddd = sig.ins[num_in - 1].elem.clone();
    } else if args.len() != num_in {
        return Err(go(format!(
            "wrong number of args for {name}: got {} want {}",
            args.len(),
            num_in
        )));
    }
    let mut argv = Vec::with_capacity(args.len());
    for (i, arg) in args.iter().enumerate() {
        let arg = indirect_interface(arg.clone());
        let arg_type = if !sig.variadic || i < num_in - 1 {
            sig.ins[i].clone()
        } else {
            ddd.clone().unwrap_or_else(types::any)
        };
        match prepare_arg(arg, &arg_type) {
            Ok(v) => argv.push(Some(v)),
            Err(CallErr::Go(e)) => return Err(go(format!("arg {i}: {e}"))),
            Err(u) => return Err(u),
        }
    }
    let Data::Func(Some((imp, _))) = &f.data else {
        // A nil func value: reflect.Value.Call panics.
        return Err(go("reflect.Value.Call: call of nil function"));
    };
    imp(&argv)
}

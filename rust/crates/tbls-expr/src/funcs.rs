//! Runtime implementations of expr's builtins (`builtin/builtin.go`,
//! `builtin/lib.go`) over Go values.

use crate::gofmt::{FloatParse, atoi, parse_float};
use crate::gotime::{self, decode_rune};
use crate::types::{Kind, Type};
use crate::unicode::{is_space, to_lower, to_upper};
use crate::value::{
    Env, Fail, MapV, V, VResult, as_str, assert_fail, compare, equal, fmt_v, fmt_v_string, go_eq,
    go_f64_to_int, hashable, to_float64, to_int, unsup,
};
use crate::vm::{kind_name, map_index_opt, runtime_len};
use std::sync::Arc;

fn err<T>(msg: String) -> VResult<T> {
    Err(Fail::Panic(msg))
}

fn arg(args: &[V], i: usize) -> &V {
    args.get(i).unwrap_or(&V::Nil)
}

fn s_arg(args: &[V], i: usize) -> VResult<&[u8]> {
    as_str(arg(args, i))
}

/// Decode like Go's `range` over a string: each invalid byte is one U+FFFD.
pub fn go_runes(b: &[u8]) -> std::borrow::Cow<'_, str> {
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

/// `utf8.RuneCount`
fn rune_count(b: &[u8]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < b.len() {
        let (_, w) = decode_rune(&b[i..]);
        i += w.max(1);
        n += 1;
    }
    n
}

/// `strings.Index`
pub fn index(x: &[u8], y: &[u8]) -> Option<usize> {
    if y.is_empty() {
        return Some(0);
    }
    if y.len() > x.len() {
        return None;
    }
    x.windows(y.len()).position(|w| w == y)
}

fn last_index(x: &[u8], y: &[u8]) -> Option<usize> {
    if y.is_empty() {
        return Some(x.len());
    }
    if y.len() > x.len() {
        return None;
    }
    x.windows(y.len()).rposition(|w| w == y)
}

/// `strings.Count`
fn count(x: &[u8], y: &[u8]) -> usize {
    if y.is_empty() {
        return rune_count(x) + 1;
    }
    let mut n = 0;
    let mut rest = x;
    while let Some(i) = index(rest, y) {
        n += 1;
        rest = &rest[i + y.len()..];
    }
    n
}

fn str_slice(items: Vec<Vec<u8>>, nil: bool) -> V {
    if nil {
        return V::nil_slice(Type::String);
    }
    V::slice(Type::String, items.into_iter().map(|b| V::b(&b)).collect())
}

/// `strings.genSplit`
fn gen_split(s: &[u8], sep: &[u8], sep_save: usize, n: i64) -> V {
    if n == 0 {
        return str_slice(Vec::new(), true);
    }
    if sep.is_empty() {
        // explode
        let l = rune_count(s) as i64;
        let n = if n < 0 || n > l { l } else { n };
        let mut out = Vec::new();
        let mut rest = s;
        for _ in 0..(n - 1).max(0) {
            let (_, size) = decode_rune(rest);
            let size = size.max(1);
            out.push(rest[..size].to_vec());
            rest = &rest[size..];
        }
        if n > 0 {
            out.push(rest.to_vec());
        }
        return str_slice(out, false);
    }
    let mut n = if n < 0 { count(s, sep) as i64 + 1 } else { n };
    if n > s.len() as i64 + 1 {
        n = s.len() as i64 + 1;
    }
    let mut out = Vec::new();
    let mut rest = s;
    let mut i = 0i64;
    while i < n - 1 {
        let Some(m) = index(rest, sep) else { break };
        out.push(rest[..m + sep_save].to_vec());
        rest = &rest[m + sep.len()..];
        i += 1;
    }
    out.push(rest.to_vec());
    str_slice(out, false)
}

/// `strings.Replace`
fn replace(s: &[u8], old: &[u8], new: &[u8], n: i64) -> Vec<u8> {
    if old == new || n == 0 {
        return s.to_vec();
    }
    let m = count(s, old) as i64;
    if m == 0 {
        return s.to_vec();
    }
    let n = if n < 0 || m < n { m } else { n };
    let mut b = Vec::with_capacity(s.len());
    let mut start = 0usize;
    for i in 0..n {
        let mut j = start;
        if old.is_empty() {
            if i > 0 {
                let (_, wid) = decode_rune(&s[start..]);
                j += wid;
            }
        } else {
            j += index(&s[start..], old).unwrap_or(0);
        }
        b.extend_from_slice(&s[start..j]);
        b.extend_from_slice(new);
        start = j + old.len();
    }
    b.extend_from_slice(&s[start..]);
    b
}

/// `strings.ContainsRune` (with Go's handling of `utf8.RuneError`).
fn contains_rune(s: &[u8], r: u32) -> bool {
    if r < 0x80 {
        return s.contains(&(r as u8));
    }
    if r == 0xFFFD {
        let mut i = 0;
        while i < s.len() {
            let (c, w) = decode_rune(&s[i..]);
            if c == 0xFFFD {
                return true;
            }
            i += w.max(1);
        }
        return false;
    }
    match char::from_u32(r) {
        Some(c) => {
            let mut buf = [0u8; 4];
            index(s, c.encode_utf8(&mut buf).as_bytes()).is_some()
        }
        None => false,
    }
}

/// `utf8.DecodeLastRune`
fn decode_last_rune(s: &[u8]) -> (u32, usize) {
    let end = s.len();
    if end == 0 {
        return (0xFFFD, 0);
    }
    let start0 = end - 1;
    if s[start0] < 0x80 {
        return (u32::from(s[start0]), 1);
    }
    let lim = end.saturating_sub(4);
    let mut start = start0 as isize - 1;
    let mut st = start0;
    while start >= lim as isize {
        if s[start as usize] & 0xC0 != 0x80 {
            st = start as usize;
            break;
        }
        start -= 1;
    }
    if start < lim as isize {
        st = lim;
        if start < 0 {
            st = 0;
        }
    }
    let (r, size) = decode_rune(&s[st..end]);
    if st + size != end {
        return (0xFFFD, 1);
    }
    (r, size)
}

/// `strings.Trim`
fn trim(s: &[u8], cutset: &[u8]) -> Vec<u8> {
    if s.is_empty() || cutset.is_empty() {
        return s.to_vec();
    }
    let mut a = 0usize;
    let mut b = s.len();
    if cutset.len() == 1 && cutset[0] < 0x80 {
        let c = cutset[0];
        while a < b && s[a] == c {
            a += 1;
        }
        while b > a && s[b - 1] == c {
            b -= 1;
        }
        return s[a..b].to_vec();
    }
    if cutset.iter().all(|c| *c < 0x80) {
        while a < b && cutset.contains(&s[a]) {
            a += 1;
        }
        while b > a && cutset.contains(&s[b - 1]) {
            b -= 1;
        }
        return s[a..b].to_vec();
    }
    // trimLeftUnicode / trimRightUnicode
    let mut t = s;
    while !t.is_empty() {
        let (r, n) = if t[0] < 0x80 {
            (u32::from(t[0]), 1)
        } else {
            decode_rune(t)
        };
        if !contains_rune(cutset, r) {
            break;
        }
        t = &t[n.max(1)..];
    }
    while !t.is_empty() {
        let last = t[t.len() - 1];
        let (r, size) = if last < 0x80 {
            (u32::from(last), 1)
        } else {
            decode_last_rune(t)
        };
        if !contains_rune(cutset, r) {
            break;
        }
        t = &t[..t.len() - size.max(1)];
    }
    t.to_vec()
}

/// `strings.TrimSpace`
fn trim_space(s: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start < s.len() {
        let c = s[start];
        if c >= 0x80 {
            // TrimFunc(s[start:], unicode.IsSpace)
            let t = trim_func_space(&s[start..]);
            return t;
        }
        if !matches!(c, b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ') {
            break;
        }
        start += 1;
    }
    let mut stop = s.len();
    while stop > start {
        let c = s[stop - 1];
        if c >= 0x80 {
            return trim_right_func_space(&s[start..stop]);
        }
        if !matches!(c, b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ') {
            break;
        }
        stop -= 1;
    }
    s[start..stop].to_vec()
}

fn is_space_rune(r: u32) -> bool {
    char::from_u32(r).is_some_and(is_space)
}

fn trim_func_space(s: &[u8]) -> Vec<u8> {
    let mut a = 0;
    while a < s.len() {
        let (r, w) = decode_rune(&s[a..]);
        if !is_space_rune(r) {
            break;
        }
        a += w.max(1);
    }
    trim_right_func_space(&s[a..])
}

fn trim_right_func_space(s: &[u8]) -> Vec<u8> {
    let mut b = s.len();
    while b > 0 {
        let (r, size) = decode_last_rune(&s[..b]);
        if !is_space_rune(r) {
            break;
        }
        b -= size.max(1);
    }
    s[..b].to_vec()
}

fn upper_lower(s: &[u8], up: bool) -> Vec<u8> {
    if s.iter().all(|c| *c < 0x80) {
        return if up {
            s.to_ascii_uppercase()
        } else {
            s.to_ascii_lowercase()
        };
    }
    let rs = go_runes(s);
    let out: String = if up {
        rs.chars().map(to_upper).collect()
    } else {
        rs.chars().map(to_lower).collect()
    };
    out.into_bytes()
}

/// `builtin.Type`
fn type_of(v: &V) -> String {
    let Some(t) = v.type_of() else {
        return "nil".into();
    };
    if !t.type_name().is_empty() && !t.pkg_path().is_empty() {
        return format!("{}.{}", t.pkg_path(), t.type_name());
    }
    match t.kind() {
        Kind::Invalid => "invalid",
        Kind::Bool => "bool",
        Kind::Int | Kind::Int64 => "int",
        Kind::Uint8 => "uint",
        Kind::Float64 => "float",
        Kind::String => "string",
        Kind::Array | Kind::Slice => "array",
        Kind::Map => "map",
        Kind::Func => "func",
        Kind::Struct => "struct",
        _ => "unknown",
    }
    .into()
}

fn is_number(v: &V) -> bool {
    matches!(v, V::Int(_) | V::Int64(_) | V::U8(_) | V::Float(_))
}

/// Fast builtins (`OpCallBuiltin1`).
pub fn fast(name: &str, a: V, env: &Env) -> VResult<V> {
    match name {
        "len" => match &a {
            V::Str(s) => Ok(V::Int(rune_count(s) as i64)),
            V::Slice(_) | V::Pair(_) | V::Map(_) | V::EnvMap => Ok(V::Int(runtime_len(&a, env)?)),
            other => err(format!(
                "invalid argument for len (type {})",
                other.type_name()
            )),
        },
        "type" => Ok(V::s(&type_of(&a))),
        "abs" => match a {
            V::Float(f) => Ok(V::Float(if f < 0.0 { -f } else { f })),
            V::Int(i) => Ok(V::Int(if i < 0 { i.wrapping_neg() } else { i })),
            V::Int64(i) => Ok(V::Int64(if i < 0 { i.wrapping_neg() } else { i })),
            V::U8(u) => Ok(V::U8(u)),
            other => err(format!(
                "invalid argument for abs (type {})",
                other.type_name()
            )),
        },
        "ceil" | "floor" | "round" => match a {
            V::Float(f) => Ok(V::Float(match name {
                "ceil" => f.ceil(),
                "floor" => f.floor(),
                _ => f.round(),
            })),
            V::Int(_) | V::Int64(_) | V::U8(_) => Ok(V::Float(to_float64(&a)?)),
            other => err(format!(
                "invalid argument for {name} (type {})",
                other.type_name()
            )),
        },
        "int" => match &a {
            V::Int(i) | V::Int64(i) => Ok(V::Int(*i)),
            V::U8(u) => Ok(V::Int(i64::from(*u))),
            V::Float(f) => Ok(V::Int(go_f64_to_int(*f))),
            V::Str(s) => {
                let st = crate::gobytes::esc(s);
                match atoi(&st) {
                    Some(i) if std::str::from_utf8(s).is_ok() => Ok(V::Int(i)),
                    _ => err(format!("invalid operation: int({st})")),
                }
            }
            V::Duration(d) | V::Month(d) | V::Weekday(d) => Ok(V::Int(*d)),
            V::Nil => err("reflect: call of reflect.Value.Type on zero Value".into()),
            other => err(format!("invalid operation: int({})", other.type_name())),
        },
        "float" => match &a {
            V::Str(s) => {
                let st = crate::gobytes::esc(s);
                match std::str::from_utf8(s).map(parse_float) {
                    Ok(FloatParse::Ok(f)) => Ok(V::Float(f)),
                    _ => err(format!("invalid operation: float({st})")),
                }
            }
            v if is_number(v) => Ok(V::Float(to_float64(v)?)),
            other => err(format!("invalid operation: float({})", other.type_name())),
        },
        "string" => Ok(V::b(&fmt_v(&a, env)?)),
        "upper" | "lower" => {
            let s = as_str(&a)?;
            Ok(V::b(&upper_lower(s, name == "upper")))
        }
        _ => unsup("unknown fast builtin"),
    }
}

/// `Func` builtins (`OpCall0..N`).
#[allow(clippy::too_many_lines)]
pub fn func(name: &str, args: Vec<V>, env: &Env) -> VResult<V> {
    let n = args.len();
    match name {
        "trim" => {
            if n == 1 {
                return Ok(V::b(&trim_space(s_arg(&args, 0)?)));
            }
            if n == 2 {
                let s = s_arg(&args, 0)?;
                let c = s_arg(&args, 1)?;
                return Ok(V::b(&trim(s, c)));
            }
            err(format!(
                "invalid number of arguments for trim (expected 1 or 2, got {n})"
            ))
        }
        "trimPrefix" | "trimSuffix" => {
            let cut: Vec<u8> = if n == 2 {
                s_arg(&args, 1)?.to_vec()
            } else {
                b" ".to_vec()
            };
            let s = s_arg(&args, 0)?;
            let out = if name == "trimPrefix" {
                s.strip_prefix(cut.as_slice()).unwrap_or(s)
            } else {
                s.strip_suffix(cut.as_slice()).unwrap_or(s)
            };
            Ok(V::b(out))
        }
        "split" | "splitAfter" => {
            let save = |sep: &[u8]| if name == "split" { 0 } else { sep.len() };
            if n == 2 {
                let s = s_arg(&args, 0)?;
                let sep = s_arg(&args, 1)?;
                return Ok(gen_split(s, sep, save(sep), -1));
            }
            if n == 3 {
                let s = s_arg(&args, 0)?;
                let sep = s_arg(&args, 1)?;
                let k = to_int(arg(&args, 2))?;
                return Ok(gen_split(s, sep, save(sep), k));
            }
            err(format!(
                "invalid number of arguments for {name} (expected 2 or 3, got {n})"
            ))
        }
        "replace" => {
            if n == 4 {
                let s = s_arg(&args, 0)?;
                let o = s_arg(&args, 1)?;
                let w = s_arg(&args, 2)?;
                let k = to_int(arg(&args, 3))?;
                return Ok(V::b(&replace(s, o, w, k)));
            }
            if n == 3 {
                let s = s_arg(&args, 0)?;
                let o = s_arg(&args, 1)?;
                let w = s_arg(&args, 2)?;
                return Ok(V::b(&replace(s, o, w, -1)));
            }
            err(format!(
                "invalid number of arguments for replace (expected 3 or 4, got {n})"
            ))
        }
        "join" => {
            let glue: Vec<u8> = if n == 2 {
                s_arg(&args, 1)?.to_vec()
            } else {
                Vec::new()
            };
            match arg(&args, 0) {
                V::Slice(s) if s.elem == Type::String || s.elem == Type::Any => {
                    let mut out = Vec::new();
                    for (i, it) in s.items.iter().enumerate() {
                        let x = as_str(it)?;
                        if i > 0 {
                            out.extend_from_slice(&glue);
                        }
                        out.extend_from_slice(x);
                    }
                    Ok(V::b(&out))
                }
                other => err(format!(
                    "invalid argument for join (type {})",
                    other
                        .type_of()
                        .map_or("%!s(<nil>)".to_string(), |t| t.name())
                )),
            }
        }
        "indexOf" | "lastIndexOf" | "hasPrefix" | "hasSuffix" => {
            let s = s_arg(&args, 0)?;
            let t = s_arg(&args, 1)?;
            Ok(match name {
                "indexOf" => V::Int(index(s, t).map_or(-1, |i| i as i64)),
                "lastIndexOf" => V::Int(last_index(s, t).map_or(-1, |i| i as i64)),
                "hasPrefix" => V::Bool(s.starts_with(t)),
                _ => V::Bool(s.ends_with(t)),
            })
        }
        "max" | "min" => {
            let r = min_max(name, name == "max", 0, &args)?;
            Ok(r.unwrap_or(V::Nil))
        }
        "mean" => {
            let (count, sum) = mean(0, &args)?;
            if count == 0 {
                return Ok(V::Float(0.0));
            }
            Ok(V::Float(sum / count as f64))
        }
        "median" => {
            let mut values = median(0, &args)?;
            let n = values.len();
            if n > 0 {
                crate::gosort::sort_floats(&mut values);
                if n % 2 == 1 {
                    return Ok(V::Float(values[n / 2]));
                }
                return Ok(V::Float((values[n / 2 - 1] + values[n / 2]) / 2.0));
            }
            Ok(V::Float(0.0))
        }
        "toJSON" => match crate::gojson::marshal_env(arg(&args, 0), true, env) {
            Ok(b) => Ok(V::b(&b)),
            Err(e) => err(e),
        },
        "fromJSON" => match crate::gojson::unmarshal(s_arg(&args, 0)?) {
            Ok(v) => Ok(v),
            Err(e) => err(e),
        },
        "toBase64" => Ok(V::s(&crate::builtins::base64_encode(s_arg(&args, 0)?))),
        "fromBase64" => match crate::builtins::base64_decode(s_arg(&args, 0)?) {
            Ok(b) => Ok(V::b(&b)),
            Err(e) => err(e),
        },
        "now" => {
            if n == 0 {
                return Ok(V::Time(gotime::now()));
            }
            if n == 1
                && let V::Loc(l) = arg(&args, 0)
            {
                return Ok(V::Time(gotime::now().in_(l.clone())));
            }
            err(format!("invalid number of arguments (expected 0, got {n})"))
        }
        "duration" => match gotime::parse_duration(s_arg(&args, 0)?) {
            Ok(d) => Ok(V::Duration(d)),
            Err(e) => err(e),
        },
        "date" => date(&args),
        "timezone" => {
            let s = s_arg(&args, 0)?;
            match gotime::load_location_named(s) {
                Ok(l) => Ok(V::Loc(l)),
                Err(e) => err(e),
            }
        }
        "first" | "last" => {
            let i = if name == "first" { 0 } else { -1 };
            match fetch_recover(arg(&args, 0), &V::Int(i), env) {
                Ok(v) => Ok(v),
                Err(Fail::Panic(_)) => Ok(V::Nil),
                Err(u) => Err(u),
            }
        }
        "get" => get(&args, env),
        "take" => {
            if n != 2 {
                return err(format!("invalid number of arguments (expected 2, got {n})"));
            }
            let v = arg(&args, 0);
            if !matches!(v, V::Slice(_) | V::Pair(_)) {
                return err(format!("cannot take from {}", kind_name(v)));
            }
            let k = arg(&args, 1);
            let kn = match k {
                V::Int(i) | V::Int64(i) | V::Duration(i) | V::Month(i) | V::Weekday(i) => *i,
                other => return err(format!("cannot take {} elements", kind_name(other))),
            };
            let items = v.items().unwrap_or(&[]);
            let len = items.len() as i64;
            let to = if kn > len { len } else { kn };
            match v {
                V::Pair(_) => err("reflect.Value.Slice: slice of unaddressable array".into()),
                V::Slice(s) => {
                    if to < 0 {
                        return err("reflect.Value.Slice: slice index out of bounds".into());
                    }
                    Ok(V::Slice(Arc::new(crate::value::SliceV {
                        elem: s.elem.clone(),
                        items: s.items[..to as usize].to_vec(),
                        nil: s.nil,
                    })))
                }
                _ => unsup("unreachable"),
            }
        }
        "keys" | "values" | "toPairs" => {
            if n != 1 {
                return err(format!("invalid number of arguments (expected 1, got {n})"));
            }
            let v = arg(&args, 0);
            let entries: Vec<(V, V)> = match v {
                V::Map(m) => map_entries(m),
                V::EnvMap => env.iter().map(|(k, x)| (V::s(k), V::s(x))).collect(),
                other => {
                    return err(match name {
                        "keys" => format!("cannot get keys from {}", kind_name(other)),
                        "values" => format!("cannot get values from {}", kind_name(other)),
                        _ => format!("cannot transform {} to pairs", kind_name(other)),
                    });
                }
            };
            Ok(match name {
                "keys" => V::any_slice(entries.into_iter().map(|(k, _)| k).collect()),
                "values" => V::any_slice(entries.into_iter().map(|(_, x)| x).collect()),
                _ => V::slice(
                    Type::Array(2, std::sync::Arc::new(Type::Any)),
                    entries
                        .into_iter()
                        .map(|(k, x)| V::Pair(Arc::new([k, x])))
                        .collect(),
                ),
            })
        }
        "fromPairs" => from_pairs(&args, env),
        "uniq" => {
            if n != 1 {
                return err(format!("invalid number of arguments (expected 1, got {n})"));
            }
            let v = arg(&args, 0);
            let Some(items) = v.items() else {
                return err(format!("cannot uniq {}", kind_name(v)));
            };
            let mut ret: Vec<V> = Vec::new();
            for it in items {
                if ret.iter().any(|r| equal(it, r)) {
                    continue;
                }
                ret.push(it.clone());
            }
            Ok(V::any_slice(ret))
        }
        "bitand" | "bitor" | "bitxor" | "bitnand" | "bitshl" | "bitshr" | "bitushr" => {
            if n != 2 {
                return err(format!(
                    "invalid number of arguments for {name} (expected 2, got {n})"
                ));
            }
            let x = bit_int(arg(&args, 0), name)?;
            let y = bit_int(arg(&args, 1), name)?;
            let shift = |y: i64| -> VResult<u32> {
                if y < 0 {
                    return err(format!(
                        "invalid operation: negative shift count {y} (type int)"
                    ));
                }
                Ok(y.min(64) as u32)
            };
            Ok(V::Int(match name {
                "bitand" => x & y,
                "bitor" => x | y,
                "bitxor" => x ^ y,
                "bitnand" => x & !y,
                "bitshl" => {
                    let s = shift(y)?;
                    if s >= 64 { 0 } else { x << s }
                }
                "bitshr" => {
                    let s = shift(y)?;
                    if s >= 64 {
                        if x < 0 { -1 } else { 0 }
                    } else {
                        x >> s
                    }
                }
                _ => {
                    let s = shift(y)?;
                    if s >= 64 { 0 } else { ((x as u64) >> s) as i64 }
                }
            }))
        }
        "bitnot" => {
            if n != 1 {
                return err(format!(
                    "invalid number of arguments for bitnot (expected 1, got {n})"
                ));
            }
            Ok(V::Int(!bit_int(arg(&args, 0), "bitnot")?))
        }
        _ => unsup("unknown builtin function"),
    }
}

fn bit_int(v: &V, name: &str) -> VResult<i64> {
    match v {
        V::Int(i) | V::Int64(i) => Ok(*i),
        V::U8(u) => Ok(i64::from(*u)),
        other => err(format!(
            "cannot use {} as argument (type int) to call {name}",
            other.type_name()
        )),
    }
}

pub fn map_entries(m: &MapV) -> Vec<(V, V)> {
    match m {
        MapV::StrAny(m) => m.iter().map(|(k, v)| (V::b(k), v.clone())).collect(),
        MapV::AnyKey { entries, .. } => entries.clone(),
        MapV::IntSet(s) => s.iter().map(|k| (V::Int(*k), V::Nil)).collect(),
        MapV::StrSet(s) => s.iter().map(|k| (V::b(k), V::Nil)).collect(),
    }
}

/// `first`/`last`: `runtime.Fetch` with every panic recovered.
fn fetch_recover(from: &V, i: &V, env: &Env) -> VResult<V> {
    crate::vm::fetch(from, i, env)
}

/// `builtin.get`
fn get(args: &[V], env: &Env) -> VResult<V> {
    if args.len() < 2 {
        return err(format!(
            "invalid number of arguments (expected 2, got {})",
            args.len()
        ));
    }
    let from = &args[0];
    let i = &args[1];
    if matches!(from, V::Nil) {
        return Ok(V::Nil);
    }
    if let V::Str(name) = i
        && let Ok(name) = std::str::from_utf8(name)
        && let Some(m) = crate::methods::bind(from, name)
    {
        return Ok(m);
    }
    match from {
        V::Slice(_) | V::Pair(_) | V::Str(_) => {
            let index = to_int(i)?;
            let l = match from {
                V::Str(s) => s.len() as i64,
                _ => from.items().map_or(0, |x| x.len() as i64),
            };
            let index = if index < 0 {
                l.wrapping_add(index)
            } else {
                index
            };
            if 0 <= index && index < l {
                let u = index as usize;
                return Ok(match from {
                    V::Str(s) => V::U8(s[u]),
                    _ => from
                        .items()
                        .and_then(|x| x.get(u))
                        .cloned()
                        .unwrap_or(V::Nil),
                });
            }
            Ok(V::Nil)
        }
        V::Map(m) => Ok(map_index_opt(m, i)?.unwrap_or(V::Nil)),
        V::EnvMap => match i {
            V::Nil => Ok(env.get("").map_or(V::Nil, |v| V::s(v))),
            V::Str(k) => Ok(std::str::from_utf8(k)
                .ok()
                .and_then(|k| env.get(k))
                .map_or(V::Nil, |v| V::s(v))),
            other => err(format!(
                "reflect.Value.MapIndex: value of type {} is not assignable to type string",
                other.type_name()
            )),
        },
        V::EnvStruct | V::Time(_) | V::LocStruct(_) => match i {
            V::Str(k) => {
                if matches!(from, V::EnvStruct) && (&k[..] == b"Env" || k.is_empty()) {
                    return Ok(V::EnvMap);
                }
                // An empty name matches every untagged field (`Tag.Get("expr") == ""`); the
                // struct's several fields cancel out in FieldByNameFunc, so the value is
                // invalid and `get` returns nil. The name of one of the (unexported) fields
                // of time.Time / time.Location finds it, and `Interface()` panics.
                if crate::value::unexported_field(from, k) {
                    return crate::value::panic(crate::value::UNEXPORTED_FIELD.into());
                }
                Ok(V::Nil)
            }
            other => Err(assert_fail(other, "string")),
        },
        _ => Ok(V::Nil),
    }
}

/// `builtin.date`
fn date(args: &[V]) -> VResult<V> {
    let mut args: &[V] = args;
    let mut tz: Option<Arc<gotime::Location>> = None;
    if let Some(V::Loc(l)) = args.first() {
        tz = Some(l.clone());
        args = &args[1..];
    }
    let Some(d0) = args.first() else {
        return err("runtime error: index out of range [0] with length 0".into());
    };
    let date = as_str(d0)?;
    let to_err = |e: String| Fail::Panic(e);
    if args.len() == 2 {
        let layout = as_str(&args[1])?;
        let r = match &tz {
            Some(tz) => gotime::parse_in_location(layout, date, tz),
            None => gotime::parse(layout, date),
        };
        return r.map(V::Time).map_err(to_err);
    }
    if args.len() == 3 {
        let layout = as_str(&args[1])?;
        let tzname = as_str(&args[2])?;
        let loc = gotime::load_location_named(tzname).map_err(to_err)?;
        return gotime::parse_in_location(layout, date, &loc)
            .map(V::Time)
            .map_err(to_err);
    }
    const LAYOUTS: [&str; 7] = [
        "2006-01-02",
        "15:04:05",
        "2006-01-02 15:04:05",
        "2006-01-02T15:04:05Z07:00",
        "02 Jan 06 15:04 MST",
        "Monday, 02-Jan-06 15:04:05 MST",
        "Mon, 02 Jan 2006 15:04:05 MST",
    ];
    for layout in LAYOUTS {
        let r = match &tz {
            None => gotime::parse(layout.as_bytes(), date),
            Some(tz) => gotime::parse_in_location(layout.as_bytes(), date, tz),
        };
        if let Ok(t) = r {
            return Ok(V::Time(t));
        }
    }
    err(format!("invalid date {}", crate::gobytes::esc(date)))
}

/// `minMax`: `Ok(None)` is Go's nil result.
fn min_max(name: &str, is_max: bool, depth: usize, args: &[V]) -> VResult<Option<V>> {
    if depth > 10000 {
        return err("recursion depth exceeded".into());
    }
    // fn = runtime.Less (max) or runtime.More (min)
    let better = |val: &V, e: &V| -> VResult<bool> {
        if is_max {
            compare("<", val, e)
        } else {
            compare(">", val, e)
        }
    };
    let mut val: Option<V> = None;
    for a in args {
        match a {
            V::Slice(s) if matches!(s.elem, Type::Int | Type::Float64) => {
                if s.items.is_empty() {
                    continue;
                }
                let mut m = s.items[0].clone();
                for it in &s.items[1..] {
                    if better(&m, it)? {
                        m = it.clone();
                    }
                }
                if val.is_none() || better(val.as_ref().unwrap_or(&V::Nil), &m)? {
                    val = Some(m);
                }
                continue;
            }
            V::Slice(s) if s.elem == Type::Any => {
                for e in &s.items {
                    match e {
                        V::Int(_) | V::Int64(_) | V::U8(_) | V::Float(_) => {
                            if val.is_none() || better(val.as_ref().unwrap_or(&V::Nil), e)? {
                                val = Some(e.clone());
                            }
                        }
                        V::Slice(_) | V::Pair(_) => {
                            let nested = min_max(name, is_max, depth + 1, std::slice::from_ref(e))?;
                            if let Some(nv) = nested
                                && !nv.is_nil()
                                && (val.is_none() || better(val.as_ref().unwrap_or(&V::Nil), &nv)?)
                            {
                                val = Some(nv);
                            }
                        }
                        other => {
                            return err(format!(
                                "invalid argument for {name} (type {})",
                                other.type_name()
                            ));
                        }
                    }
                }
                continue;
            }
            _ => {}
        }
        match a {
            V::Slice(_) | V::Pair(_) => {
                let items = a.items().unwrap_or(&[]).to_vec();
                for it in &items {
                    let ev = min_max(name, is_max, depth + 1, std::slice::from_ref(it))?;
                    match &ev {
                        Some(e @ (V::Int(_) | V::Int64(_) | V::U8(_) | V::Float(_))) => {
                            if val.is_none() || better(val.as_ref().unwrap_or(&V::Nil), e)? {
                                val = Some(e.clone());
                            }
                        }
                        other => {
                            let tn = other.as_ref().map_or("<nil>".to_string(), V::type_name);
                            return err(format!("invalid argument for {name} (type {tn})"));
                        }
                    }
                }
            }
            V::Int(_)
            | V::Int64(_)
            | V::U8(_)
            | V::Float(_)
            | V::Duration(_)
            | V::Month(_)
            | V::Weekday(_) => {
                if val.is_none() || better(val.as_ref().unwrap_or(&V::Nil), a)? {
                    val = Some(a.clone());
                }
            }
            other => {
                if args.len() == 1 {
                    return Ok(Some(other.clone()).filter(|x| !matches!(x, V::Nil)));
                }
                return err(format!(
                    "invalid argument for {name} (type {})",
                    other.type_name()
                ));
            }
        }
    }
    Ok(val)
}

fn mean(depth: usize, args: &[V]) -> VResult<(i64, f64)> {
    if depth > 10000 {
        return err("recursion depth exceeded".into());
    }
    let mut total = 0.0f64;
    let mut count = 0i64;
    for a in args {
        match a {
            V::Slice(s) if s.elem == Type::Int || s.elem == Type::Float64 => {
                for it in &s.items {
                    total += to_float64(it)?;
                }
                count += s.items.len() as i64;
                continue;
            }
            V::Slice(s) if s.elem == Type::Any => {
                for e in &s.items {
                    match e {
                        V::Int(i) => {
                            total += *i as f64;
                            count += 1;
                        }
                        V::Float(f) => {
                            total += f;
                            count += 1;
                        }
                        V::Slice(_) | V::Pair(_) => {
                            let (c, t) = mean(depth + 1, std::slice::from_ref(e))?;
                            total += t;
                            count += c;
                        }
                        V::Int64(i) | V::Duration(i) | V::Month(i) | V::Weekday(i) => {
                            total += *i as f64;
                            count += 1;
                        }
                        V::U8(u) => {
                            total += f64::from(*u);
                            count += 1;
                        }
                        other => {
                            return err(format!(
                                "invalid argument for mean (type {})",
                                other.type_name()
                            ));
                        }
                    }
                }
                continue;
            }
            _ => {}
        }
        match a {
            V::Slice(_) | V::Pair(_) => {
                for it in a.items().unwrap_or(&[]) {
                    let (c, t) = mean(depth + 1, std::slice::from_ref(it))?;
                    total += t;
                    count += c;
                }
            }
            V::Int(i) | V::Int64(i) | V::Duration(i) | V::Month(i) | V::Weekday(i) => {
                total += *i as f64;
                count += 1;
            }
            V::U8(u) => {
                total += f64::from(*u);
                count += 1;
            }
            V::Float(f) => {
                total += f;
                count += 1;
            }
            other => {
                return err(format!(
                    "invalid argument for mean (type {})",
                    other.type_name()
                ));
            }
        }
    }
    Ok((count, total))
}

fn median(depth: usize, args: &[V]) -> VResult<Vec<f64>> {
    if depth > 10000 {
        return err("recursion depth exceeded".into());
    }
    let mut values = Vec::new();
    for a in args {
        match a {
            V::Slice(s) if s.elem == Type::Int || s.elem == Type::Float64 => {
                for it in &s.items {
                    values.push(to_float64(it)?);
                }
                continue;
            }
            V::Slice(s) if s.elem == Type::Any => {
                for e in &s.items {
                    match e {
                        V::Int(i) | V::Int64(i) | V::Duration(i) | V::Month(i) | V::Weekday(i) => {
                            values.push(*i as f64)
                        }
                        V::Float(f) => values.push(*f),
                        V::U8(u) => values.push(f64::from(*u)),
                        V::Slice(_) | V::Pair(_) => {
                            values.extend(median(depth + 1, std::slice::from_ref(e))?)
                        }
                        other => {
                            return err(format!(
                                "invalid argument for median (type {})",
                                other.type_name()
                            ));
                        }
                    }
                }
                continue;
            }
            _ => {}
        }
        match a {
            V::Slice(_) | V::Pair(_) => {
                for it in a.items().unwrap_or(&[]) {
                    values.extend(median(depth + 1, std::slice::from_ref(it))?);
                }
            }
            V::Int(i) | V::Int64(i) | V::Duration(i) | V::Month(i) | V::Weekday(i) => {
                values.push(*i as f64)
            }
            V::U8(u) => values.push(f64::from(*u)),
            V::Float(f) => values.push(*f),
            other => {
                return err(format!(
                    "invalid argument for median (type {})",
                    other.type_name()
                ));
            }
        }
    }
    Ok(values)
}

/// `fmt` `%s` of a `reflect.Value` operand (used by fromPairs messages).
fn fmt_s(v: &V, env: &Env) -> VResult<String> {
    if matches!(v, V::Nil) {
        return Ok("<invalid reflect.Value>".into());
    }
    let mut out = Vec::new();
    write_s(&mut out, v, env, 0)?;
    Ok(crate::gobytes::esc(&out))
}

/// `fmt`'s `%s` (`printArg`/`printValue` with verb `s`) of a value at `depth`: strings and
/// byte slices as their bytes, `Stringer`s (time values) by `String()`, other scalars as
/// `%!s(TYPE=VALUE)`, containers element by element (maps in `fmtsort` order).
fn write_s(out: &mut Vec<u8>, v: &V, env: &Env, depth: usize) -> VResult<()> {
    let bad = |out: &mut Vec<u8>, v: &V, shown: &[u8]| {
        out.extend_from_slice(b"%!s(");
        out.extend_from_slice(v.type_name().as_bytes());
        out.push(b'=');
        out.extend_from_slice(shown);
        out.push(b')');
    };
    match v {
        V::Nil => out.extend_from_slice(b"%!s(<nil>)"),
        V::Str(s) => out.extend_from_slice(s),
        V::Bool(_) | V::Int(_) | V::Int64(_) | V::U8(_) | V::Float(_) => {
            bad(out, v, &fmt_v(v, env)?);
        }
        // Stringers (handleMethods): time.Time, Duration, Month, Weekday, *Location.
        V::Time(_) | V::Duration(_) | V::Month(_) | V::Weekday(_) | V::Loc(_) => {
            out.extend_from_slice(&fmt_v(v, env)?);
        }
        V::Slice(sl) if matches!(sl.elem, Type::Uint8) => {
            // fmtBytes: a []byte prints as its bytes.
            for it in &sl.items {
                if let V::U8(b) = it {
                    out.push(*b);
                }
            }
        }
        V::Slice(sl) => {
            out.push(b'[');
            for (i, it) in sl.items.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                write_s(out, it, env, depth + 1)?;
            }
            out.push(b']');
        }
        V::Pair(p) => {
            out.push(b'[');
            write_s(out, &p[0], env, depth + 1)?;
            out.push(b' ');
            write_s(out, &p[1], env, depth + 1)?;
            out.push(b']');
        }
        V::Map(m) => {
            out.extend_from_slice(b"map[");
            let entries: Vec<(V, V)> = match &**m {
                MapV::StrAny(m) => m.iter().map(|(k, x)| (V::b(k), x.clone())).collect(),
                MapV::AnyKey { entries, .. } => crate::value::fmtsort(entries)?,
                MapV::IntSet(s) => s.iter().map(|k| (V::Int(*k), V::Nil)).collect(),
                MapV::StrSet(s) => s.iter().map(|k| (V::b(k), V::Nil)).collect(),
            };
            let set = matches!(&**m, MapV::IntSet(_) | MapV::StrSet(_));
            for (i, (k, x)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                write_s(out, k, env, depth + 1)?;
                out.push(b':');
                if set {
                    out.extend_from_slice(b"{}");
                } else {
                    write_s(out, x, env, depth + 1)?;
                }
            }
            out.push(b']');
        }
        V::EnvMap => out.extend_from_slice(&fmt_v(v, env)?),
        V::EnvStruct => {
            out.push(b'{');
            out.extend_from_slice(&fmt_v(&V::EnvMap, env)?);
            out.push(b'}');
        }
        V::EnvPtr if depth == 0 => out.extend_from_slice(&fmt_v(v, env)?),
        // A pointer below the top level, or a func: fmtPointer with verb 's' is a bad verb,
        // which prints the value again with %v (from depth 0: `&{...}`, or the address).
        V::EnvPtr | V::Func(_) => {
            let shown = fmt_v(v, env)?;
            bad(out, v, &shown);
        }
        V::LocStruct(l) => out.extend_from_slice(&crate::gobytes::unesc(&l.fmt_struct()?)),
    }
    Ok(())
}

fn from_pairs(args: &[V], env: &Env) -> VResult<V> {
    if args.len() != 1 {
        return err(format!(
            "invalid number of arguments (expected 1, got {})",
            args.len()
        ));
    }
    let v = &args[0];
    let Some(items) = v.items() else {
        return err(format!("cannot transform {} from pairs", fmt_s(v, env)?));
    };
    let mut entries: Vec<(V, V)> = Vec::new();
    for it in items {
        let Some(pair) = it.items() else {
            let shown = if matches!(it, V::Nil) {
                "<nil>".to_string()
            } else {
                fmt_v_string(it, env)?
            };
            return err(format!("invalid pair {shown}"));
        };
        if pair.len() != 2 {
            return err(format!("invalid pair length {}", fmt_v_string(it, env)?));
        }
        let key = pair[0].clone();
        let value = pair[1].clone();
        hashable(&key)?;
        match entries.iter_mut().find(|(k, _)| go_eq(k, &key)) {
            Some(e) => e.1 = value,
            None => entries.push((key, value)),
        }
    }
    Ok(V::Map(Arc::new(MapV::AnyKey {
        elem: Type::Any,
        entries,
    })))
}

/// `Safe` builtins: (result, memory used).
pub fn safe(name: &str, args: Vec<V>, memory: u64) -> VResult<(V, u64)> {
    let n = args.len();
    match name {
        "repeat" => {
            let s = s_arg(&args, 0)?.to_vec();
            let k = to_int(arg(&args, 1))?;
            if k < 0 {
                return err(format!(
                    "invalid argument for repeat (expected positive integer, got {k})"
                ));
            }
            if k > 1_000_000 {
                return err("memory budget exceeded".into());
            }
            let size = (s.len() as u64).saturating_mul(k as u64);
            if memory.saturating_add(size) >= crate::vm::MEMORY_BUDGET {
                // Go builds the string first and the VM then reports "memory budget
                // exceeded"; for a result of many GiB Go's allocation may instead die of
                // "out of memory", depending on the machine. The string is never used, so
                // this port does not build it and always gives the budget error (class G:
                // the same answer on every machine).
                return Ok((V::Nil, size));
            }
            Ok((V::b(&s.repeat(k as usize)), size))
        }
        "reverse" => {
            if n != 1 {
                return err(format!("invalid number of arguments (expected 1, got {n})"));
            }
            let v = arg(&args, 0);
            let Some(items) = v.items() else {
                return err(format!("cannot reverse {}", kind_name(v)));
            };
            let out: Vec<V> = items.iter().rev().cloned().collect();
            let size = out.len() as u64;
            Ok((V::any_slice(out), size))
        }
        "concat" => {
            if n == 0 {
                return err("invalid number of arguments (expected at least 1, got 0)".into());
            }
            let mut size = 0u64;
            let mut arr: Vec<V> = Vec::new();
            for a in &args {
                let Some(items) = a.items() else {
                    return err(format!("cannot concat {}", kind_name(a)));
                };
                size += items.len() as u64;
                arr.extend(items.iter().cloned());
            }
            if arr.is_empty() {
                return Ok((V::nil_slice(Type::Any), size));
            }
            Ok((V::any_slice(arr), size))
        }
        "flatten" => {
            if n != 1 {
                return err(format!("invalid number of arguments (expected 1, got {n})"));
            }
            let v = arg(&args, 0);
            if v.items().is_none() {
                return err(format!("cannot flatten {}", kind_name(v)));
            }
            let ret = flatten(v, 0)?;
            let size = ret.len() as u64;
            Ok((V::any_slice(ret), size))
        }
        "sort" => {
            if n != 1 && n != 2 {
                return err(format!(
                    "invalid number of arguments (expected 1 or 2, got {n})"
                ));
            }
            let mut array: Vec<V> = match arg(&args, 0) {
                V::Slice(s)
                    if matches!(s.elem, Type::Any | Type::Int | Type::Float64 | Type::String) =>
                {
                    s.items.clone()
                }
                _ => Vec::new(),
            };
            let mut desc = false;
            if n == 2 {
                let order = arg(&args, 1);
                let V::Str(o) = order else {
                    return err(format!(
                        "sort order argument must be a string (got {})",
                        order.type_name()
                    ));
                };
                match &o[..] {
                    b"asc" => desc = false,
                    b"desc" => desc = true,
                    _ => {
                        return err(format!(
                            "invalid order {}, expected asc or desc",
                            crate::gobytes::esc(o)
                        ));
                    }
                }
            }
            let mut d = SortData {
                desc,
                array: std::mem::take(&mut array),
            };
            crate::gosort::sort(&mut d)?;
            let size = d.array.len() as u64;
            Ok((V::any_slice(d.array), size))
        }
        _ => unsup("unknown safe builtin"),
    }
}

struct SortData {
    desc: bool,
    array: Vec<V>,
}

impl crate::gosort::SortData for SortData {
    type E = Fail;
    fn len(&self) -> usize {
        self.array.len()
    }
    fn less(&mut self, i: usize, j: usize) -> Result<bool, Fail> {
        let (a, b) = (&self.array[i], &self.array[j]);
        if self.desc {
            compare("<", b, a)
        } else {
            compare("<", a, b)
        }
    }
    fn swap(&mut self, i: usize, j: usize) {
        self.array.swap(i, j);
    }
}

fn flatten(v: &V, depth: usize) -> VResult<Vec<V>> {
    if depth > 10000 {
        return err("recursion depth exceeded".into());
    }
    let mut ret = Vec::new();
    for it in v.items().unwrap_or(&[]) {
        if it.items().is_some() {
            ret.extend(flatten(it, depth + 1)?);
        } else {
            ret.push(it.clone());
        }
    }
    Ok(ret)
}

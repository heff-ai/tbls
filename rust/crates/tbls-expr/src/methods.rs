//! Methods of the `time` types reachable from expressions (`now().Year()`,
//! `duration("1h").Hours()`, ...), as bound method values and calls.

use crate::gotime::{self, Time};
use crate::types::Type;
use crate::value::{FuncV, V, VResult, panic, unsup};
use std::sync::Arc;

/// The method value `recv.name` (`reflect.Value.MethodByName`), if the
/// receiver's type has such a method.
pub fn bind(recv: &V, name: &str) -> Option<V> {
    let t = recv.type_of()?;
    let m = t.method_by_name(name)?;
    let ft = m.ty.func_type()?;
    // The bound method's type drops the receiver.
    let ty = Type::func(ft.ins[1..].to_vec(), ft.outs.clone(), ft.variadic);
    Some(V::Func(Arc::new(FuncV {
        recv: recv.clone(),
        method: m.name,
        ty,
    })))
}

fn bytes_v(b: &[u8]) -> V {
    V::slice(Type::Uint8, b.iter().map(|x| V::U8(*x)).collect())
}

fn bytes_of(v: &V) -> Vec<u8> {
    match v {
        V::Slice(s) => s
            .items
            .iter()
            .map(|x| match x {
                V::U8(b) => *b,
                _ => 0,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn arg_t(args: &[V], i: usize) -> VResult<&Time> {
    match args.get(i) {
        Some(V::Time(t)) => Ok(t),
        _ => unsup("internal: method argument type"),
    }
}

fn arg_d(args: &[V], i: usize) -> VResult<i64> {
    match args.get(i) {
        Some(V::Duration(d)) => Ok(*d),
        _ => unsup("internal: method argument type"),
    }
}

fn arg_i(args: &[V], i: usize) -> VResult<i64> {
    match args.get(i) {
        Some(V::Int(d)) => Ok(*d),
        _ => unsup("internal: method argument type"),
    }
}

/// Call a bound method (arguments already converted/checked).
pub fn call(f: &FuncV, args: Vec<V>) -> VResult<V> {
    match &f.recv {
        V::Time(t) => time_method(t, f.method, &args),
        V::Duration(d) => duration_method(*d, f.method, &args),
        V::Month(m) => Ok(V::s(&gotime::month_string(*m))),
        V::Weekday(d) => Ok(V::s(&gotime::weekday_string(*d))),
        V::Loc(l) => Ok(V::m(l.name())),
        _ => unsup("internal: method on unexpected receiver"),
    }
}

fn result_bytes(r: Result<Vec<u8>, String>) -> VResult<V> {
    match r {
        Ok(b) => Ok(bytes_v(&b)),
        Err(e) => panic(e),
    }
}

fn time_method(t: &Time, name: &str, args: &[V]) -> VResult<V> {
    Ok(match name {
        "Add" => V::Time(t.add(arg_d(args, 0)?)),
        "AddDate" => V::Time(t.add_date(arg_i(args, 0)?, arg_i(args, 1)?, arg_i(args, 2)?)),
        "After" => V::Bool(t.after(arg_t(args, 0)?)),
        "AppendBinary" => {
            let b = bytes_of(args.first().unwrap_or(&V::Nil));
            return result_bytes(t.append_binary(b));
        }
        "AppendFormat" => {
            let mut b = bytes_of(args.first().unwrap_or(&V::Nil));
            let layout = match args.get(1) {
                Some(V::Str(s)) => s.to_vec(),
                _ => return unsup("internal: method argument type"),
            };
            t.append_format(&mut b, &layout);
            bytes_v(&b)
        }
        "AppendText" => {
            let b = bytes_of(args.first().unwrap_or(&V::Nil));
            return result_bytes(t.append_text(b, "Time.AppendText: "));
        }
        "Before" => V::Bool(t.before(arg_t(args, 0)?)),
        "Clock" => V::Int(t.clock().0),
        "Compare" => V::Int(t.compare(arg_t(args, 0)?)),
        "Date" => V::Int(t.date().0),
        "Day" => V::Int(t.day()),
        "Equal" => V::Bool(t.equal(arg_t(args, 0)?)),
        "Format" => {
            let layout = match args.first() {
                Some(V::Str(s)) => s.to_vec(),
                _ => return unsup("internal: method argument type"),
            };
            V::b(&t.format(&layout))
        }
        "GoString" => V::m(&t.go_string()),
        "GobEncode" | "MarshalBinary" => {
            let r = t.append_binary(Vec::new());
            return match r {
                Ok(b) => Ok(bytes_v(&b)),
                Err(e) => panic(e),
            };
        }
        "Hour" => V::Int(t.hour()),
        "ISOWeek" => V::Int(t.iso_week().0),
        "In" => match args.first() {
            Some(V::Loc(l)) => V::Time(t.in_(l.clone())),
            _ => return panic("time: missing Location in call to Time.In".into()),
        },
        "IsDST" => V::Bool(t.is_dst()),
        "IsZero" => V::Bool(t.is_zero()),
        "Local" => V::Time(t.local()),
        "Location" => V::Loc(t.location()),
        "MarshalJSON" => return result_bytes(t.marshal_json()),
        "MarshalText" => return result_bytes(t.append_text(Vec::new(), "Time.MarshalText: ")),
        "Minute" => V::Int(t.minute()),
        "Month" => V::Month(t.month()),
        "Nanosecond" => V::Int(t.nanosecond()),
        "Round" => V::Time(t.round(arg_d(args, 0)?)),
        "Second" => V::Int(t.second()),
        "String" => V::m(&t.string()),
        "Sub" => V::Duration(t.sub(arg_t(args, 0)?)),
        "Truncate" => V::Time(t.truncate(arg_d(args, 0)?)),
        "UTC" => V::Time(t.utc()),
        "Unix" => V::Int64(t.unix()),
        "UnixMicro" => V::Int64(t.unix_micro()),
        "UnixMilli" => V::Int64(t.unix_milli()),
        "UnixNano" => V::Int64(t.unix_nano()),
        "Weekday" => V::Weekday(t.weekday()),
        "Year" => V::Int(t.year()),
        "YearDay" => V::Int(t.year_day()),
        "Zone" => V::m(&t.zone().0),
        "ZoneBounds" => V::Time(t.zone_bounds().0),
        _ => return unsup("internal: unknown time.Time method"),
    })
}

fn duration_method(d: i64, name: &str, args: &[V]) -> VResult<V> {
    Ok(match name {
        "Abs" => V::Duration(gotime::duration_abs(d)),
        "Hours" => V::Float(gotime::duration_hours(d)),
        "Microseconds" => V::Int64(d / 1000),
        "Milliseconds" => V::Int64(d / 1_000_000),
        "Minutes" => V::Float(gotime::duration_minutes(d)),
        "Nanoseconds" => V::Int64(d),
        "Round" => V::Duration(gotime::duration_round(d, arg_d(args, 0)?)),
        "Seconds" => V::Float(gotime::duration_seconds(d)),
        "String" => V::s(&gotime::duration_string(d)),
        "Truncate" => V::Duration(gotime::duration_truncate(d, arg_d(args, 0)?)),
        _ => return unsup("internal: unknown time.Duration method"),
    })
}

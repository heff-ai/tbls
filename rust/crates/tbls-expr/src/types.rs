//! The subset of Go's `reflect.Type` that can occur in a tbls `--when`
//! program: builtin results, the `*cmdutil.WhenEnv` environment and the
//! `time` package types returned by `now()`, `date()`, `duration()` and
//! `timezone()`, with their method sets (as `reflect` lists them).

use std::sync::{Arc, OnceLock};

/// `reflect.Kind` (only the kinds that occur).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Invalid,
    Bool,
    Int,
    Int64,
    Uint8,
    Float64,
    String,
    Interface,
    Slice,
    Array,
    Map,
    Ptr,
    Func,
    Struct,
}

impl Kind {
    /// `reflect.Kind.String()`.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Invalid => "invalid",
            Kind::Bool => "bool",
            Kind::Int => "int",
            Kind::Int64 => "int64",
            Kind::Uint8 => "uint8",
            Kind::Float64 => "float64",
            Kind::String => "string",
            Kind::Interface => "interface",
            Kind::Slice => "slice",
            Kind::Array => "array",
            Kind::Map => "map",
            Kind::Ptr => "ptr",
            Kind::Func => "func",
            Kind::Struct => "struct",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FuncType {
    pub ins: Vec<Type>,
    pub outs: Vec<Type>,
    pub variadic: bool,
}

/// A Go type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Type {
    Bool,
    Int,
    Int64,
    Uint8,
    Float64,
    String,
    /// `interface {}`
    Any,
    /// `error`
    Error,
    Slice(Arc<Type>),
    Array(usize, Arc<Type>),
    Map(Arc<Type>, Arc<Type>),
    Ptr(Arc<Type>),
    Func(Arc<FuncType>),
    /// `struct {}`
    EmptyStruct,
    /// `cmdutil.WhenEnv`
    WhenEnv,
    Time,
    Location,
    Duration,
    Month,
    Weekday,
}

/// A method in a method set; `ty` has the receiver as first input.
pub struct Method {
    pub name: &'static str,
    pub index: usize,
    pub ty: Type,
}

impl Type {
    pub fn slice(elem: Type) -> Type {
        Type::Slice(Arc::new(elem))
    }
    pub fn map(k: Type, v: Type) -> Type {
        Type::Map(Arc::new(k), Arc::new(v))
    }
    pub fn ptr(t: Type) -> Type {
        Type::Ptr(Arc::new(t))
    }
    pub fn func(ins: Vec<Type>, outs: Vec<Type>, variadic: bool) -> Type {
        Type::Func(Arc::new(FuncType {
            ins,
            outs,
            variadic,
        }))
    }
    /// `[]interface {}`
    pub fn any_slice() -> Type {
        Type::slice(Type::Any)
    }

    pub fn kind(&self) -> Kind {
        match self {
            Type::Bool => Kind::Bool,
            Type::Int | Type::Month | Type::Weekday => Kind::Int,
            Type::Int64 | Type::Duration => Kind::Int64,
            Type::Uint8 => Kind::Uint8,
            Type::Float64 => Kind::Float64,
            Type::String => Kind::String,
            Type::Any | Type::Error => Kind::Interface,
            Type::Slice(_) => Kind::Slice,
            Type::Array(..) => Kind::Array,
            Type::Map(..) => Kind::Map,
            Type::Ptr(_) => Kind::Ptr,
            Type::Func(_) => Kind::Func,
            Type::EmptyStruct | Type::WhenEnv | Type::Time | Type::Location => Kind::Struct,
        }
    }

    /// `reflect.Type.String()`.
    pub fn name(&self) -> String {
        match self {
            Type::Bool => "bool".into(),
            Type::Int => "int".into(),
            Type::Int64 => "int64".into(),
            Type::Uint8 => "uint8".into(),
            Type::Float64 => "float64".into(),
            Type::String => "string".into(),
            Type::Any => "interface {}".into(),
            Type::Error => "error".into(),
            Type::Slice(e) => format!("[]{}", e.name()),
            Type::Array(n, e) => format!("[{n}]{}", e.name()),
            Type::Map(k, v) => format!("map[{}]{}", k.name(), v.name()),
            Type::Ptr(e) => format!("*{}", e.name()),
            Type::Func(f) => {
                let mut s = String::from("func(");
                for (i, t) in f.ins.iter().enumerate() {
                    if i > 0 {
                        s.push_str(", ");
                    }
                    if f.variadic && i + 1 == f.ins.len() {
                        s.push_str("...");
                        match t {
                            Type::Slice(e) => s.push_str(&e.name()),
                            other => s.push_str(&other.name()),
                        }
                    } else {
                        s.push_str(&t.name());
                    }
                }
                s.push(')');
                match f.outs.len() {
                    0 => {}
                    1 => {
                        s.push(' ');
                        s.push_str(&f.outs[0].name());
                    }
                    _ => {
                        s.push_str(" (");
                        for (i, t) in f.outs.iter().enumerate() {
                            if i > 0 {
                                s.push_str(", ");
                            }
                            s.push_str(&t.name());
                        }
                        s.push(')');
                    }
                }
                s
            }
            Type::EmptyStruct => "struct {}".into(),
            Type::WhenEnv => "cmdutil.WhenEnv".into(),
            Type::Time => "time.Time".into(),
            Type::Location => "time.Location".into(),
            Type::Duration => "time.Duration".into(),
            Type::Month => "time.Month".into(),
            Type::Weekday => "time.Weekday".into(),
        }
    }

    /// `reflect.Type.Name()` (empty for unnamed types).
    pub fn type_name(&self) -> &'static str {
        match self {
            Type::Bool => "bool",
            Type::Int => "int",
            Type::Int64 => "int64",
            Type::Uint8 => "uint8",
            Type::Float64 => "float64",
            Type::String => "string",
            Type::Error => "error",
            Type::WhenEnv => "WhenEnv",
            Type::Time => "Time",
            Type::Location => "Location",
            Type::Duration => "Duration",
            Type::Month => "Month",
            Type::Weekday => "Weekday",
            _ => "",
        }
    }

    /// `reflect.Type.PkgPath()`.
    pub fn pkg_path(&self) -> &'static str {
        match self {
            Type::WhenEnv => "github.com/k1LoW/tbls/cmdutil",
            Type::Time | Type::Location | Type::Duration | Type::Month | Type::Weekday => "time",
            _ => "",
        }
    }

    pub fn elem(&self) -> Option<&Type> {
        match self {
            Type::Slice(e) | Type::Array(_, e) | Type::Ptr(e) => Some(e),
            Type::Map(_, v) => Some(v),
            _ => None,
        }
    }

    pub fn key(&self) -> Option<&Type> {
        match self {
            Type::Map(k, _) => Some(k),
            _ => None,
        }
    }

    pub fn func_type(&self) -> Option<&FuncType> {
        match self {
            Type::Func(f) => Some(f),
            _ => None,
        }
    }

    /// `reflect.Type.AssignableTo` for the types above.
    pub fn assignable_to(&self, u: &Type) -> bool {
        if self == u {
            return true;
        }
        match u {
            Type::Any => true,
            Type::Error => *self == Type::Error,
            _ => false,
        }
    }

    /// `reflect.Type.Comparable`.
    pub fn comparable(&self) -> bool {
        match self {
            Type::Slice(_) | Type::Map(..) | Type::Func(_) => false,
            Type::Array(_, e) => e.comparable(),
            _ => true,
        }
    }

    pub fn num_method(&self) -> usize {
        self.methods().len()
    }

    /// Exported methods in `reflect` order (sorted by name).
    pub fn methods(&self) -> &'static [Method] {
        match self {
            Type::Time => time_methods(),
            Type::Duration => duration_methods(),
            Type::Month => month_methods(),
            Type::Weekday => weekday_methods(),
            Type::Ptr(e) if **e == Type::Location => location_methods(),
            Type::Error => error_methods(),
            _ => &[],
        }
    }

    pub fn method_by_name(&self, name: &str) -> Option<&'static Method> {
        self.methods().iter().find(|m| m.name == name)
    }
}

macro_rules! method_table {
    ($fn:ident, $recv:expr, [$(($name:expr, [$($in:expr),*], [$($out:expr),*])),* $(,)?]) => {
        fn $fn() -> &'static [Method] {
            static TABLE: OnceLock<Vec<Method>> = OnceLock::new();
            TABLE.get_or_init(|| {
                    let names: Vec<(&'static str, Vec<Type>, Vec<Type>)> = vec![
                        $(($name, vec![$($in),*], vec![$($out),*])),*
                    ];
                    let v: Vec<Method> = names
                        .into_iter()
                        .enumerate()
                        .map(|(index, (name, ins, outs))| {
                            let mut all = vec![$recv];
                            all.extend(ins);
                            Method { name, index, ty: Type::func(all, outs, false) }
                        })
                        .collect();
                    v
            })
        }
    };
}

fn bytes() -> Type {
    Type::slice(Type::Uint8)
}

fn loc_ptr() -> Type {
    Type::ptr(Type::Location)
}

method_table!(
    time_methods,
    Type::Time,
    [
        ("Add", [Type::Duration], [Type::Time]),
        ("AddDate", [Type::Int, Type::Int, Type::Int], [Type::Time]),
        ("After", [Type::Time], [Type::Bool]),
        ("AppendBinary", [bytes()], [bytes(), Type::Error]),
        ("AppendFormat", [bytes(), Type::String], [bytes()]),
        ("AppendText", [bytes()], [bytes(), Type::Error]),
        ("Before", [Type::Time], [Type::Bool]),
        ("Clock", [], [Type::Int, Type::Int, Type::Int]),
        ("Compare", [Type::Time], [Type::Int]),
        ("Date", [], [Type::Int, Type::Month, Type::Int]),
        ("Day", [], [Type::Int]),
        ("Equal", [Type::Time], [Type::Bool]),
        ("Format", [Type::String], [Type::String]),
        ("GoString", [], [Type::String]),
        ("GobEncode", [], [bytes(), Type::Error]),
        ("Hour", [], [Type::Int]),
        ("ISOWeek", [], [Type::Int, Type::Int]),
        ("In", [loc_ptr()], [Type::Time]),
        ("IsDST", [], [Type::Bool]),
        ("IsZero", [], [Type::Bool]),
        ("Local", [], [Type::Time]),
        ("Location", [], [loc_ptr()]),
        ("MarshalBinary", [], [bytes(), Type::Error]),
        ("MarshalJSON", [], [bytes(), Type::Error]),
        ("MarshalText", [], [bytes(), Type::Error]),
        ("Minute", [], [Type::Int]),
        ("Month", [], [Type::Month]),
        ("Nanosecond", [], [Type::Int]),
        ("Round", [Type::Duration], [Type::Time]),
        ("Second", [], [Type::Int]),
        ("String", [], [Type::String]),
        ("Sub", [Type::Time], [Type::Duration]),
        ("Truncate", [Type::Duration], [Type::Time]),
        ("UTC", [], [Type::Time]),
        ("Unix", [], [Type::Int64]),
        ("UnixMicro", [], [Type::Int64]),
        ("UnixMilli", [], [Type::Int64]),
        ("UnixNano", [], [Type::Int64]),
        ("Weekday", [], [Type::Weekday]),
        ("Year", [], [Type::Int]),
        ("YearDay", [], [Type::Int]),
        ("Zone", [], [Type::String, Type::Int]),
        ("ZoneBounds", [], [Type::Time, Type::Time]),
    ]
);

method_table!(
    duration_methods,
    Type::Duration,
    [
        ("Abs", [], [Type::Duration]),
        ("Hours", [], [Type::Float64]),
        ("Microseconds", [], [Type::Int64]),
        ("Milliseconds", [], [Type::Int64]),
        ("Minutes", [], [Type::Float64]),
        ("Nanoseconds", [], [Type::Int64]),
        ("Round", [Type::Duration], [Type::Duration]),
        ("Seconds", [], [Type::Float64]),
        ("String", [], [Type::String]),
        ("Truncate", [Type::Duration], [Type::Duration]),
    ]
);

method_table!(month_methods, Type::Month, [("String", [], [Type::String])]);
method_table!(weekday_methods, Type::Weekday, [("String", [], [Type::String])]);
method_table!(location_methods, loc_ptr(), [("String", [], [Type::String])]);

/// Interface methods have no receiver in `reflect`.
fn error_methods() -> &'static [Method] {
    static TABLE: OnceLock<Vec<Method>> = OnceLock::new();
    TABLE.get_or_init(|| {
        vec![Method {
            name: "Error",
            index: 0,
            ty: Type::func(vec![], vec![Type::String], false),
        }]
    })
}

//! Port of `checker/nature` (the parts reachable with the tbls environment).

use crate::builtins::Builtin;
use crate::types::{Kind, Type};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Bool,
    String,
    Integer,
    Number,
    Map,
    Array,
    Time,
    Duration,
}

#[derive(Clone, Debug, Default)]
pub struct Nature {
    pub ty: Option<Type>,
    pub kind: Kind,
    /// `TypeData.Func`
    pub func: Option<&'static Builtin>,
    /// Predicate out nature, or array element nature.
    pub ref_: Option<Arc<Nature>>,
    pub nil: bool,
    pub strict: bool,
    pub method: bool,
    pub method_index: usize,
    pub is_integer: bool,
    pub is_float: bool,
}

impl Default for Kind {
    fn default() -> Kind {
        Kind::Invalid
    }
}

impl Nature {
    /// `Nature{}`
    pub fn unknown() -> Nature {
        Nature::default()
    }

    /// `NatureOf(nil)`
    pub fn nil() -> Nature {
        Nature {
            nil: true,
            ..Nature::default()
        }
    }

    /// `FromType`
    pub fn of(t: Type) -> Nature {
        let kind = t.kind();
        let is_integer = matches!(t, Type::Int | Type::Int64 | Type::Uint8);
        let is_float = matches!(t, Type::Float64);
        Nature {
            ty: Some(t),
            kind,
            is_integer,
            is_float,
            ..Nature::default()
        }
    }

    pub fn of_opt(t: Option<Type>) -> Nature {
        match t {
            Some(t) => Nature::of(t),
            None => Nature::unknown(),
        }
    }

    /// `ArrayFromType`
    pub fn array_of_type(t: Type) -> Nature {
        let elem = Nature::of(t);
        let mut nt = Nature::of(Type::any_slice());
        nt.ref_ = Some(Arc::new(elem));
        nt
    }

    pub fn is_any(&self) -> bool {
        self.ty.is_some() && self.kind == Kind::Interface && self.num_methods() == 0
    }

    pub fn is_unknown(&self) -> bool {
        (self.ty.is_none() && !self.nil) || self.is_any()
    }

    /// `Nature.String()`
    pub fn name(&self) -> String {
        match &self.ty {
            Some(t) => t.name(),
            None => "unknown".into(),
        }
    }

    pub fn deref(&self) -> Nature {
        let mut t = match &self.ty {
            Some(t) => t.clone(),
            None => return self.clone(),
        };
        let mut changed = false;
        while let Type::Ptr(e) = &t {
            t = (**e).clone();
            changed = true;
        }
        if !changed {
            return self.clone();
        }
        Nature::of(t)
    }

    pub fn key(&self) -> Nature {
        if self.kind == Kind::Map
            && let Some(k) = self.ty.as_ref().and_then(Type::key)
        {
            return Nature::of(k.clone());
        }
        Nature::unknown()
    }

    pub fn elem(&self) -> Nature {
        match self.kind {
            Kind::Ptr | Kind::Map => {
                Nature::of_opt(self.ty.as_ref().and_then(Type::elem).cloned())
            }
            Kind::Slice | Kind::Array => {
                if let Some(r) = &self.ref_ {
                    return (**r).clone();
                }
                Nature::of_opt(self.ty.as_ref().and_then(Type::elem).cloned())
            }
            _ => Nature::unknown(),
        }
    }

    pub fn assignable_to(&self, nt: &Nature) -> bool {
        if self.nil
            && matches!(
                nt.kind,
                Kind::Ptr | Kind::Interface | Kind::Func | Kind::Map | Kind::Slice
            )
        {
            return true;
        }
        let (Some(a), Some(b)) = (&self.ty, &nt.ty) else {
            return false;
        };
        if self.kind != nt.kind && nt.kind != Kind::Interface {
            return false;
        }
        a.assignable_to(b)
    }

    pub fn num_methods(&self) -> usize {
        self.ty.as_ref().map_or(0, Type::num_method)
    }

    pub fn method_by_name(&self, name: &str) -> Option<Nature> {
        let t = self.ty.as_ref()?;
        let m = t.method_by_name(name)?;
        let mut nt = Nature::of(m.ty.clone());
        if t.kind() != Kind::Interface {
            nt.method = true;
            nt.method_index = m.index;
        }
        Some(nt)
    }

    fn func(&self) -> Option<&crate::types::FuncType> {
        self.ty.as_ref().and_then(Type::func_type)
    }

    pub fn num_in(&self) -> usize {
        self.func().map_or(0, |f| f.ins.len())
    }

    pub fn num_out(&self) -> usize {
        self.func().map_or(0, |f| f.outs.len())
    }

    pub fn is_variadic(&self) -> bool {
        self.func().is_some_and(|f| f.variadic)
    }

    pub fn in_(&self, i: usize) -> Nature {
        Nature::of_opt(self.func().and_then(|f| f.ins.get(i)).cloned())
    }

    pub fn in_elem(&self, i: usize) -> Nature {
        self.in_(i).elem()
    }

    pub fn out(&self, i: usize) -> Nature {
        Nature::of_opt(self.func().and_then(|f| f.outs.get(i)).cloned())
    }

    pub fn is_first_arg_unknown(&self) -> bool {
        if self.ty.is_some() {
            return self.in_(0).is_unknown();
        }
        false
    }

    pub fn is_number(&self) -> bool {
        self.is_integer || self.is_float
    }

    pub fn promote_numeric(&self, rhs: &Nature) -> Nature {
        if self.is_unknown() || rhs.is_unknown() {
            return Nature::unknown();
        }
        if self.is_float || rhs.is_float {
            return Nature::of(Type::Float64);
        }
        Nature::of(Type::Int)
    }

    pub fn is_time(&self) -> bool {
        self.ty == Some(Type::Time)
    }
    pub fn is_duration(&self) -> bool {
        self.ty == Some(Type::Duration)
    }
    pub fn is_bool(&self) -> bool {
        self.kind == Kind::Bool
    }
    pub fn is_string(&self) -> bool {
        self.kind == Kind::String
    }
    pub fn is_byte_slice(&self) -> bool {
        self.ty == Some(Type::slice(Type::Uint8))
    }
    pub fn is_array(&self) -> bool {
        matches!(self.kind, Kind::Slice | Kind::Array)
    }
    pub fn is_map(&self) -> bool {
        self.kind == Kind::Map
    }
    pub fn is_struct(&self) -> bool {
        self.kind == Kind::Struct
    }
    pub fn is_func(&self) -> bool {
        self.kind == Kind::Func
    }
    pub fn is_pointer(&self) -> bool {
        self.kind == Kind::Ptr
    }

    pub fn is_any_of(&self, cs: &[Check]) -> bool {
        cs.iter().any(|c| match c {
            Check::Bool => self.is_bool(),
            Check::String => self.is_string(),
            Check::Integer => self.is_integer,
            Check::Number => self.is_number(),
            Check::Map => self.is_map(),
            Check::Array => self.is_array(),
            Check::Time => self.is_time(),
            Check::Duration => self.is_duration(),
        })
    }

    pub fn comparable_to(&self, rhs: &Nature) -> bool {
        self.is_unknown()
            || rhs.is_unknown()
            || self.nil
            || rhs.nil
            || (self.is_number() && rhs.is_number())
            || (self.is_duration() && rhs.is_duration())
            || (self.is_time() && rhs.is_time())
            || (self.is_array() && rhs.is_array())
            || self.assignable_to(rhs)
    }

    pub fn maybe_compatible(&self, rhs: &Nature, cs: &[Check]) -> bool {
        let l = self.is_unknown();
        let r = rhs.is_unknown();
        (l && r) || (l && rhs.is_any_of(cs)) || (r && self.is_any_of(cs))
    }

    pub fn make_array_of(&self) -> Nature {
        let mut nt = Nature::of(Type::any_slice());
        nt.ref_ = Some(Arc::new(self.clone()));
        nt
    }

    /// `node.Type()`: unknown natures read as `interface {}`.
    pub fn node_type(&self) -> Type {
        self.ty.clone().unwrap_or(Type::Any)
    }

    /// `SetType(t)` round trip.
    pub fn retyped(&self) -> Nature {
        Nature::of(self.node_type())
    }

    /// Fields of a struct nature (exported only).
    pub fn field_by_name(&self, name: &str) -> Option<Nature> {
        if self.kind != Kind::Struct {
            return None;
        }
        struct_field(self.ty.as_ref()?, name)
    }

    /// `Nature.Get` (env lookup): methods, then struct fields through pointers.
    pub fn get(&self, name: &str) -> Option<Nature> {
        if let Some(m) = self.method_by_name(name) {
            return Some(m);
        }
        let t = self.deref();
        if t.kind == Kind::Struct {
            return struct_field(t.ty.as_ref()?, name);
        }
        None
    }
}

/// Exported fields of the struct types that occur (only `WhenEnv.Env`).
pub fn struct_field(t: &Type, name: &str) -> Option<Nature> {
    match (t, name) {
        (Type::WhenEnv, "Env") => Some(Nature::of(Type::map(Type::String, Type::String))),
        _ => None,
    }
}

/// The environment's nature: `*cmdutil.WhenEnv`, strict.
pub fn env_nature() -> Nature {
    let mut n = Nature::of(Type::ptr(Type::WhenEnv));
    n.strict = true;
    n
}

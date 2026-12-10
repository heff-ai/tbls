//! AST (port of `expr/ast`) plus the checker's `Nature`.

use crate::value::Value;

/// The reflect types that can appear statically in a tbls `--when` program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ty {
    Bool,
    Int,
    Float,
    Str,
    /// `interface {}`
    Any,
    /// `[]interface {}`
    ArrAny,
    /// `[]string`
    ArrStr,
    /// `map[string]interface {}`
    MapAny,
    /// `map[string]string`
    MapStr,
    /// `map[int]struct {}` (optimizer constant)
    MapIntSet,
    /// `map[string]struct {}` (optimizer constant)
    MapStrSet,
    /// A builtin function used as a value (its Go function type).
    Func(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RKind {
    Invalid,
    Bool,
    Int,
    Float64,
    String,
    Interface,
    Slice,
    Map,
    Func,
}

impl Ty {
    pub fn kind(self) -> RKind {
        match self {
            Ty::Bool => RKind::Bool,
            Ty::Int => RKind::Int,
            Ty::Float => RKind::Float64,
            Ty::Str => RKind::String,
            Ty::Any => RKind::Interface,
            Ty::ArrAny | Ty::ArrStr => RKind::Slice,
            Ty::MapAny | Ty::MapStr | Ty::MapIntSet | Ty::MapStrSet => RKind::Map,
            Ty::Func(_) => RKind::Func,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Ty::Bool => "bool",
            Ty::Int => "int",
            Ty::Float => "float64",
            Ty::Str => "string",
            Ty::Any => "interface {}",
            Ty::ArrAny => "[]interface {}",
            Ty::ArrStr => "[]string",
            Ty::MapAny => "map[string]interface {}",
            Ty::MapStr => "map[string]string",
            Ty::MapIntSet => "map[int]struct {}",
            Ty::MapStrSet => "map[string]struct {}",
            Ty::Func(name) => name,
        }
    }

    /// `reflect.Type.AssignableTo` restricted to the types above.
    pub fn assignable_to(self, other: Ty) -> bool {
        self == other || other == Ty::Any
    }
}

/// `nature.Nature` (only the parts that matter here).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Nature {
    pub ty: Option<Ty>,
    pub nil: bool,
    /// `Ref`: element nature of array natures.
    pub elem: Option<Box<Nature>>,
}

impl Nature {
    pub fn unknown() -> Nature {
        Nature::default()
    }
    pub fn nil() -> Nature {
        Nature {
            ty: None,
            nil: true,
            elem: None,
        }
    }
    pub fn of(t: Ty) -> Nature {
        Nature {
            ty: Some(t),
            nil: false,
            elem: None,
        }
    }
    pub fn kind(&self) -> RKind {
        self.ty.map_or(RKind::Invalid, Ty::kind)
    }
    pub fn is_unknown(&self) -> bool {
        (self.ty.is_none() && !self.nil) || self.ty == Some(Ty::Any)
    }
    pub fn name(&self) -> &'static str {
        self.ty.map_or("unknown", Ty::name)
    }
    pub fn is_integer(&self) -> bool {
        self.ty == Some(Ty::Int)
    }
    pub fn is_float(&self) -> bool {
        self.ty == Some(Ty::Float)
    }
    pub fn is_number(&self) -> bool {
        self.is_integer() || self.is_float()
    }
    pub fn is_bool(&self) -> bool {
        self.kind() == RKind::Bool
    }
    pub fn is_string(&self) -> bool {
        self.kind() == RKind::String
    }
    pub fn is_array(&self) -> bool {
        self.kind() == RKind::Slice
    }
    pub fn is_map(&self) -> bool {
        self.kind() == RKind::Map
    }
    pub fn assignable_to(&self, nt: &Nature) -> bool {
        if self.nil && matches!(nt.kind(), RKind::Interface | RKind::Map | RKind::Slice) {
            return true;
        }
        let (Some(a), Some(b)) = (self.ty, nt.ty) else {
            return false;
        };
        if a.kind() != b.kind() && b.kind() != RKind::Interface {
            return false;
        }
        a.assignable_to(b)
    }
    pub fn comparable_to(&self, rhs: &Nature) -> bool {
        self.is_unknown()
            || rhs.is_unknown()
            || self.nil
            || rhs.nil
            || (self.is_number() && rhs.is_number())
            || (self.is_array() && rhs.is_array())
            || self.assignable_to(rhs)
    }
    pub fn is_any_of(&self, cs: &[Check]) -> bool {
        cs.iter().any(|c| match c {
            Check::Bool => self.is_bool(),
            Check::String => self.is_string(),
            Check::Integer => self.is_integer(),
            Check::Number => self.is_number(),
            Check::Map => self.is_map(),
            Check::Array => self.is_array(),
            // time.Time / time.Duration never occur here
            Check::Time | Check::Duration => false,
        })
    }
    pub fn maybe_compatible(&self, rhs: &Nature, cs: &[Check]) -> bool {
        let l = self.is_unknown();
        let r = rhs.is_unknown();
        (l && r) || (l && rhs.is_any_of(cs)) || (r && self.is_any_of(cs))
    }
    pub fn promote_numeric(&self, rhs: &Nature) -> Nature {
        if self.is_unknown() || rhs.is_unknown() {
            return Nature::unknown();
        }
        if self.is_float() || rhs.is_float() {
            return Nature::of(Ty::Float);
        }
        Nature::of(Ty::Int)
    }
    /// `Elem()`
    pub fn elem_nature(&self) -> Nature {
        match self.ty {
            Some(Ty::ArrAny) => match &self.elem {
                Some(e) => (**e).clone(),
                None => Nature::of(Ty::Any),
            },
            Some(Ty::ArrStr) => match &self.elem {
                Some(e) => (**e).clone(),
                None => Nature::of(Ty::Str),
            },
            Some(Ty::MapAny) => Nature::of(Ty::Any),
            Some(Ty::MapStr) => Nature::of(Ty::Str),
            _ => Nature::unknown(),
        }
    }
    /// `MakeArrayOf()`
    pub fn make_array_of(&self) -> Nature {
        Nature {
            ty: Some(Ty::ArrAny),
            nil: false,
            elem: Some(Box::new(self.clone())),
        }
    }
    /// `node.Type()` kind: nil types read as `interface {}`.
    pub fn type_kind(&self) -> RKind {
        self.ty.map_or(RKind::Interface, Ty::kind)
    }
    /// `SetType(node.Type())` round trip.
    pub fn retyped(&self) -> Nature {
        Nature::of(self.ty.unwrap_or(Ty::Any))
    }
}

#[derive(Clone, Copy)]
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

#[derive(Clone, Debug)]
pub struct Node {
    /// `Location.From` (rune offset).
    pub loc: usize,
    pub kind: NodeKind,
    pub nat: Nature,
}

#[derive(Clone, Debug)]
pub enum NodeKind {
    Nil,
    Ident(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    Const(Value),
    Unary {
        op: String,
        node: Box<Node>,
    },
    Binary {
        op: String,
        left: Box<Node>,
        right: Box<Node>,
    },
    Chain(Box<Node>),
    Member {
        node: Box<Node>,
        prop: Box<Node>,
        optional: bool,
        method: bool,
    },
    Slice {
        node: Box<Node>,
        from: Option<Box<Node>>,
        to: Option<Box<Node>>,
    },
    Call {
        callee: Box<Node>,
        args: Vec<Node>,
    },
    Builtin {
        name: String,
        args: Vec<Node>,
    },
    VarDecl {
        name: String,
        value: Box<Node>,
        expr: Box<Node>,
    },
    Seq(Vec<Node>),
    Cond {
        cond: Box<Node>,
        e1: Box<Node>,
        e2: Box<Node>,
    },
    Array(Vec<Node>),
    Map(Vec<Node>),
    Pair {
        key: Box<Node>,
        value: Box<Node>,
    },
}

impl Node {
    pub fn new(kind: NodeKind, loc: usize) -> Node {
        Node {
            loc,
            kind,
            nat: Nature::unknown(),
        }
    }
}

/// Post-order walk (`ast.Walk`).
pub fn walk(node: &mut Node, f: &mut dyn FnMut(&mut Node)) {
    match &mut node.kind {
        NodeKind::Nil
        | NodeKind::Ident(_)
        | NodeKind::Int(_)
        | NodeKind::Float(_)
        | NodeKind::Bool(_)
        | NodeKind::Str(_)
        | NodeKind::Const(_) => {}
        NodeKind::Unary { node, .. } => walk(node, f),
        NodeKind::Binary { left, right, .. } => {
            walk(left, f);
            walk(right, f);
        }
        NodeKind::Chain(n) => walk(n, f),
        NodeKind::Member { node, prop, .. } => {
            walk(node, f);
            walk(prop, f);
        }
        NodeKind::Slice { node, from, to } => {
            walk(node, f);
            if let Some(n) = from {
                walk(n, f);
            }
            if let Some(n) = to {
                walk(n, f);
            }
        }
        NodeKind::Call { callee, args } => {
            walk(callee, f);
            for a in args {
                walk(a, f);
            }
        }
        NodeKind::Builtin { args, .. } => {
            for a in args {
                walk(a, f);
            }
        }
        NodeKind::VarDecl { value, expr, .. } => {
            walk(value, f);
            walk(expr, f);
        }
        NodeKind::Seq(v) | NodeKind::Array(v) | NodeKind::Map(v) => {
            for a in v {
                walk(a, f);
            }
        }
        NodeKind::Cond { cond, e1, e2 } => {
            walk(cond, f);
            walk(e1, f);
            walk(e2, f);
        }
        NodeKind::Pair { key, value } => {
            walk(key, f);
            walk(value, f);
        }
    }
    f(node);
}

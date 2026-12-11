//! A small model of Go's `reflect`: typed values as `text/template` and `fmt` see them.
//!
//! A [`Val`] is a valid `reflect.Value` (a type, the data, and whether it is addressable);
//! [`V`] (`Option<Val>`) adds the zero `reflect.Value` (`None`, "invalid"). Types are
//! described by [`TypeInfo`]: the name Go's `reflect.Type.String()` prints, the kind, element
//! and key types, struct fields and the method set. Type identity is name identity (the
//! values built by the callers use the names Go would print).
//!
//! Struct values and pointees can be lazy ([`StructData`], [`Pointee`]), so a cyclic Go
//! pointer graph (tbls' schema) is materialized only as far as a template walks it.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt as stdfmt;
use std::rc::Rc;

/// Go `reflect.Kind` (the kinds this port models).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Bool,
    Int,
    Int8,
    Int16,
    Int32,
    Int64,
    Uint,
    Uint8,
    Uint16,
    Uint32,
    Uint64,
    Uintptr,
    Float32,
    Float64,
    Complex64,
    Complex128,
    String,
    Slice,
    Map,
    Struct,
    Ptr,
    Interface,
    Func,
}

impl Kind {
    /// Signed integer kinds.
    pub fn is_int(self) -> bool {
        matches!(
            self,
            Kind::Int | Kind::Int8 | Kind::Int16 | Kind::Int32 | Kind::Int64
        )
    }
    /// Unsigned integer kinds.
    pub fn is_uint(self) -> bool {
        matches!(
            self,
            Kind::Uint | Kind::Uint8 | Kind::Uint16 | Kind::Uint32 | Kind::Uint64 | Kind::Uintptr
        )
    }
    /// Float kinds.
    pub fn is_float(self) -> bool {
        matches!(self, Kind::Float32 | Kind::Float64)
    }
    /// Complex kinds.
    pub fn is_complex(self) -> bool {
        matches!(self, Kind::Complex64 | Kind::Complex128)
    }
    /// Kinds whose zero value is nil.
    pub fn nillable(self) -> bool {
        matches!(
            self,
            Kind::Slice | Kind::Map | Kind::Ptr | Kind::Interface | Kind::Func
        )
    }
    /// Go's `reflect.Kind.String()`.
    pub fn go_name(self) -> &'static str {
        match self {
            Kind::Bool => "bool",
            Kind::Int => "int",
            Kind::Int8 => "int8",
            Kind::Int16 => "int16",
            Kind::Int32 => "int32",
            Kind::Int64 => "int64",
            Kind::Uint => "uint",
            Kind::Uint8 => "uint8",
            Kind::Uint16 => "uint16",
            Kind::Uint32 => "uint32",
            Kind::Uint64 => "uint64",
            Kind::Uintptr => "uintptr",
            Kind::Float32 => "float32",
            Kind::Float64 => "float64",
            Kind::Complex64 => "complex64",
            Kind::Complex128 => "complex128",
            Kind::String => "string",
            Kind::Slice => "slice",
            Kind::Map => "map",
            Kind::Struct => "struct",
            Kind::Ptr => "ptr",
            Kind::Interface => "interface",
            Kind::Func => "func",
        }
    }
}

/// A Go type.
pub type Type = Rc<TypeInfo>;

/// An error from a called function or method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallErr {
    /// The Go error's `Error()` text (the call returned a non-nil error, or panicked).
    Go(String),
    /// Not reproduced; the caller must fall back.
    Unsupported(String),
}

/// What a function or method returns: its first result (possibly invalid for
/// `reflect.Value` results), or the error.
pub type CallResult<'a> = Result<V<'a>, CallErr>;

/// The implementation of a method: receiver (the value, or a pointer to it), arguments.
pub type MethodImpl = for<'a> fn(&Val<'a>, &[V<'a>]) -> CallResult<'a>;

/// A function signature (`reflect.Type` of a func): parameter types, variadic flag
/// (the last parameter is then a slice type) and the names of the result types.
#[derive(Clone)]
pub struct FuncSig {
    pub ins: Vec<Type>,
    pub variadic: bool,
    pub outs: Vec<String>,
}

impl FuncSig {
    /// Go's `reflect.Type.String()` of the function type.
    pub fn go_string(&self) -> String {
        let mut s = String::from("func(");
        for (i, t) in self.ins.iter().enumerate() {
            if i > 0 {
                s.push_str(", ");
            }
            if self.variadic && i + 1 == self.ins.len() {
                s.push_str("...");
                s.push_str(&t.elem.as_ref().map_or_else(String::new, |e| e.name.clone()));
            } else {
                s.push_str(&t.name);
            }
        }
        s.push(')');
        match self.outs.len() {
            0 => {}
            1 => {
                s.push(' ');
                s.push_str(&self.outs[0]);
            }
            _ => {
                s.push_str(" (");
                s.push_str(&self.outs.join(", "));
                s.push(')');
            }
        }
        s
    }
}

/// A method in a type's method set.
#[derive(Clone)]
pub struct MethodInfo {
    pub name: String,
    /// Declared with a pointer receiver (only in the method set of `*T`).
    pub ptr_recv: bool,
    pub sig: FuncSig,
    pub imp: MethodImpl,
}

/// A struct field.
#[derive(Debug, Clone)]
pub struct FieldInfo {
    pub name: String,
    pub exported: bool,
}

/// A Go type description.
pub struct TypeInfo {
    /// `reflect.Type.String()`.
    pub name: String,
    /// The name of the underlying type (equal to `name` for unnamed types).
    pub underlying: String,
    /// A defined (named) type.
    pub named: bool,
    pub kind: Kind,
    /// Element type: slices, pointers, maps.
    pub elem: Option<Type>,
    /// Key type: maps.
    pub key: Option<Type>,
    /// Struct fields in declaration order.
    pub fields: Vec<FieldInfo>,
    /// Struct field types, parallel to `fields` (needed only for the struct's zero value;
    /// empty when the caller does not describe them).
    pub field_types: Vec<Type>,
    /// Declared methods (value and pointer receivers).
    pub methods: Vec<MethodInfo>,
    /// Function types: the signature.
    pub sig: Option<FuncSig>,
    /// Interface types: the method names.
    pub iface: Vec<String>,
    /// `reflect.Type.Comparable()`.
    pub comparable: bool,
}

impl stdfmt::Debug for TypeInfo {
    fn fmt(&self, f: &mut stdfmt::Formatter<'_>) -> stdfmt::Result {
        f.write_str(&self.name)
    }
}

impl TypeInfo {
    /// A bare type with no fields, methods or element types.
    pub fn new(name: &str, kind: Kind) -> TypeInfo {
        TypeInfo {
            name: name.to_string(),
            underlying: name.to_string(),
            named: false,
            kind,
            elem: None,
            key: None,
            fields: Vec::new(),
            field_types: Vec::new(),
            methods: Vec::new(),
            sig: None,
            iface: Vec::new(),
            comparable: !matches!(kind, Kind::Slice | Kind::Map | Kind::Func),
        }
    }

    /// Index of a struct field by name.
    pub fn field_index(&self, name: &str) -> Option<usize> {
        self.fields.iter().position(|f| f.name == name)
    }

    /// The method set entry `name` of `T` (`ptr == false`) or `*T` (`ptr == true`).
    pub fn method(&self, name: &str, ptr: bool) -> Option<&MethodInfo> {
        self.methods
            .iter()
            .find(|m| m.name == name && (ptr || !m.ptr_recv))
    }
}

/// Identity of two types.
pub fn same_type(a: &TypeInfo, b: &TypeInfo) -> bool {
    a.name == b.name
}

/// Go `reflect.Type.AssignableTo(t)` for the types modeled here.
pub fn assignable(v: &TypeInfo, t: &TypeInfo) -> bool {
    if same_type(v, t) {
        return true;
    }
    if t.kind == Kind::Interface {
        return implements(v, t);
    }
    v.underlying == t.underlying && (!v.named || !t.named) && v.kind == t.kind
}

/// Whether type `v`'s method set has every method of interface `t`.
pub fn implements(v: &TypeInfo, t: &TypeInfo) -> bool {
    if t.kind != Kind::Interface {
        return false;
    }
    t.iface.iter().all(|m| method_set_has(v, m))
}

/// Whether `name` is in the method set of `v` (for a pointer type: of its element too).
pub fn method_set_has(v: &TypeInfo, name: &str) -> bool {
    match v.kind {
        Kind::Ptr => {
            v.method(name, true).is_some()
                || v.elem.as_ref().is_some_and(|e| {
                    e.kind != Kind::Ptr
                        && e.kind != Kind::Interface
                        && e.method(name, true).is_some()
                })
        }
        Kind::Interface => v.iface.iter().any(|m| m == name),
        _ => v.method(name, false).is_some(),
    }
}

/// A lazily materialized struct value.
pub trait StructData<'a> {
    /// The value of field `i` (Go `Value.Field(i)`), addressability not set.
    fn field(&self, i: usize) -> Val<'a>;
    /// Field `i`, or why reading it is not reproduced.
    fn try_field(&self, i: usize) -> Result<Val<'a>, String> {
        Ok(self.field(i))
    }
    /// A method of the struct's method set implemented by the data itself (called with
    /// the evaluated arguments); `None` defers to the type's [`MethodInfo::imp`].
    fn call_method(&self, _name: &str, _args: &[V<'a>]) -> Option<CallResult<'a>> {
        None
    }
}

/// A struct value held as a vector of field values.
pub struct EagerStruct<'a>(pub Vec<Val<'a>>);

impl<'a> StructData<'a> for EagerStruct<'a> {
    fn field(&self, i: usize) -> Val<'a> {
        self.0[i].clone()
    }
}

/// What a non-nil pointer points to.
pub trait Pointee<'a> {
    /// The pointed-to value (addressable).
    fn load(&self) -> Val<'a>;
    /// Identity of the pointer (equal ids are equal pointers).
    fn id(&self) -> usize;
}

/// A pointer to a value held in memory.
pub struct BoxPointee<'a>(pub Val<'a>);

impl<'a> Pointee<'a> for BoxPointee<'a> {
    fn load(&self) -> Val<'a> {
        let mut v = self.0.clone();
        v.addr = true;
        v
    }
    fn id(&self) -> usize {
        std::ptr::from_ref(self) as usize
    }
}

/// A function value.
pub type FuncImpl<'a> = Rc<dyn Fn(&[V<'a>]) -> CallResult<'a> + 'a>;

/// A slice header.
#[derive(Clone)]
pub struct Slice<'a> {
    pub items: Rc<Vec<Val<'a>>>,
    pub off: usize,
    pub len: usize,
    /// The capacity when known (Go composite literals: equal to the length).
    pub cap: Option<usize>,
    /// An empty slice whose nil-ness is not known (Go nil or empty).
    pub maybe_nil: bool,
}

/// Map entries in insertion order (Go maps are unordered; ranging and printing sort).
pub type MapData<'a> = Rc<Vec<(Val<'a>, Val<'a>)>>;

/// The data of a value.
#[derive(Clone)]
pub enum Data<'a> {
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Complex(f64, f64),
    Str(Rc<str>),
    Slice(Option<Slice<'a>>),
    Map(Option<MapData<'a>>),
    Struct(Rc<dyn StructData<'a> + 'a>),
    Ptr(Option<Rc<dyn Pointee<'a> + 'a>>),
    Iface(Option<Box<Val<'a>>>),
    Func(Option<(FuncImpl<'a>, usize)>),
}

/// A valid `reflect.Value`.
#[derive(Clone)]
pub struct Val<'a> {
    pub ty: Type,
    pub data: Data<'a>,
    /// `reflect.Value.CanAddr()`.
    pub addr: bool,
}

/// A possibly invalid `reflect.Value` (`None` is the zero `reflect.Value`).
pub type V<'a> = Option<Val<'a>>;

thread_local! {
    static TYPES: RefCell<HashMap<String, Type>> = RefCell::new(HashMap::new());
}

/// Intern a type by name: the first registration wins.
pub fn intern(t: TypeInfo) -> Type {
    TYPES.with(|m| {
        let mut m = m.borrow_mut();
        if let Some(t0) = m.get(&t.name) {
            return t0.clone();
        }
        let name = t.name.clone();
        let t = Rc::new(t);
        m.insert(name, t.clone());
        t
    })
}

/// Look an interned type up by name.
pub fn lookup_type(name: &str) -> Option<Type> {
    TYPES.with(|m| m.borrow().get(name).cloned())
}

/// Common types.
pub mod types {
    use super::*;

    fn basic(name: &str, kind: Kind) -> Type {
        intern(TypeInfo::new(name, kind))
    }
    pub fn bool_() -> Type {
        basic("bool", Kind::Bool)
    }
    pub fn int() -> Type {
        basic("int", Kind::Int)
    }
    pub fn int8() -> Type {
        basic("int8", Kind::Int8)
    }
    pub fn int16() -> Type {
        basic("int16", Kind::Int16)
    }
    pub fn int32() -> Type {
        basic("int32", Kind::Int32)
    }
    pub fn int64() -> Type {
        basic("int64", Kind::Int64)
    }
    pub fn uint() -> Type {
        basic("uint", Kind::Uint)
    }
    pub fn uint8() -> Type {
        basic("uint8", Kind::Uint8)
    }
    pub fn uint16() -> Type {
        basic("uint16", Kind::Uint16)
    }
    pub fn uint32() -> Type {
        basic("uint32", Kind::Uint32)
    }
    pub fn uint64() -> Type {
        basic("uint64", Kind::Uint64)
    }
    pub fn float32() -> Type {
        basic("float32", Kind::Float32)
    }
    pub fn float64() -> Type {
        basic("float64", Kind::Float64)
    }
    pub fn complex128() -> Type {
        basic("complex128", Kind::Complex128)
    }
    pub fn string() -> Type {
        basic("string", Kind::String)
    }
    /// `interface {}`.
    pub fn any() -> Type {
        basic("interface {}", Kind::Interface)
    }
    /// `error`.
    pub fn error() -> Type {
        let mut t = TypeInfo::new("error", Kind::Interface);
        t.named = true;
        t.underlying = "interface { Error() string }".into();
        t.iface = vec!["Error".into()];
        intern(t)
    }
    /// `reflect.Value` (the parameter type of the builtins).
    pub fn reflect_value() -> Type {
        let mut t = TypeInfo::new("reflect.Value", Kind::Struct);
        t.named = true;
        t.underlying = "struct { typ_ *abi.Type; ptr unsafe.Pointer; flag }".into();
        intern(t)
    }
    /// `[]E`.
    pub fn slice(e: &Type) -> Type {
        let name = format!("[]{}", e.name);
        if let Some(t) = lookup_type(&name) {
            return t;
        }
        let mut t = TypeInfo::new(&name, Kind::Slice);
        t.elem = Some(e.clone());
        intern(t)
    }
    /// `*E`.
    pub fn ptr(e: &Type) -> Type {
        let name = format!("*{}", e.name);
        if let Some(t) = lookup_type(&name) {
            return t;
        }
        let mut t = TypeInfo::new(&name, Kind::Ptr);
        t.elem = Some(e.clone());
        intern(t)
    }
    /// `map[K]E`.
    pub fn map(k: &Type, e: &Type) -> Type {
        let name = format!("map[{}]{}", k.name, e.name);
        if let Some(t) = lookup_type(&name) {
            return t;
        }
        let mut t = TypeInfo::new(&name, Kind::Map);
        t.key = Some(k.clone());
        t.elem = Some(e.clone());
        intern(t)
    }
    /// A func type.
    pub fn func(sig: FuncSig) -> Type {
        let name = sig.go_string();
        if let Some(t) = lookup_type(&name) {
            return t;
        }
        let mut t = TypeInfo::new(&name, Kind::Func);
        t.sig = Some(sig);
        intern(t)
    }
}

impl<'a> Val<'a> {
    /// A non-addressable value.
    pub fn new(ty: Type, data: Data<'a>) -> Val<'a> {
        Val {
            ty,
            data,
            addr: false,
        }
    }
    pub fn string(s: &str) -> Val<'a> {
        Val::new(types::string(), Data::Str(Rc::from(s)))
    }
    pub fn typed_string(ty: Type, s: &str) -> Val<'a> {
        Val::new(ty, Data::Str(Rc::from(s)))
    }
    pub fn bool_(b: bool) -> Val<'a> {
        Val::new(types::bool_(), Data::Bool(b))
    }
    pub fn int(i: i64) -> Val<'a> {
        Val::new(types::int(), Data::Int(i))
    }
    pub fn float64(f: f64) -> Val<'a> {
        Val::new(types::float64(), Data::Float(f))
    }
    /// A slice literal (capacity = length).
    pub fn slice(ty: Type, items: Vec<Val<'a>>) -> Val<'a> {
        let len = items.len();
        Val::new(
            ty,
            Data::Slice(Some(Slice {
                items: Rc::new(items),
                off: 0,
                len,
                cap: Some(len),
                maybe_nil: false,
            })),
        )
    }
    /// A slice built by appending (capacity unknown).
    pub fn slice_unknown_cap(ty: Type, items: Vec<Val<'a>>) -> Val<'a> {
        let len = items.len();
        Val::new(
            ty,
            Data::Slice(Some(Slice {
                items: Rc::new(items),
                off: 0,
                len,
                cap: None,
                maybe_nil: false,
            })),
        )
    }
    /// The zero value (nil) of a nillable type, or of a basic type.
    pub fn zero(ty: &Type) -> Option<Val<'a>> {
        let data = match ty.kind {
            Kind::Bool => Data::Bool(false),
            k if k.is_int() => Data::Int(0),
            k if k.is_uint() => Data::Uint(0),
            k if k.is_float() => Data::Float(0.0),
            k if k.is_complex() => Data::Complex(0.0, 0.0),
            Kind::String => Data::Str(Rc::from("")),
            Kind::Slice => Data::Slice(None),
            Kind::Map => Data::Map(None),
            Kind::Ptr => Data::Ptr(None),
            Kind::Interface => Data::Iface(None),
            Kind::Func => Data::Func(None),
            // A zero struct: every field's zero value (needs the field types).
            Kind::Struct if ty.field_types.len() == ty.fields.len() => {
                let fields = ty
                    .field_types
                    .iter()
                    .map(Val::zero)
                    .collect::<Option<Vec<_>>>()?;
                return Some(Val::struct_(ty.clone(), fields));
            }
            _ => return None,
        };
        Some(Val::new(ty.clone(), data))
    }
    /// A map value.
    pub fn map(ty: Type, entries: Vec<(Val<'a>, Val<'a>)>) -> Val<'a> {
        Val::new(ty, Data::Map(Some(Rc::new(entries))))
    }
    /// A struct value.
    pub fn struct_(ty: Type, fields: Vec<Val<'a>>) -> Val<'a> {
        Val::new(ty, Data::Struct(Rc::new(EagerStruct(fields))))
    }
    /// A pointer to a copy of `v`.
    pub fn ptr_to(v: Val<'a>) -> Val<'a> {
        let ty = types::ptr(&v.ty);
        Val::new(ty, Data::Ptr(Some(Rc::new(BoxPointee(v)))))
    }
    /// `v` stored in an interface of type `ty` (`None`: a nil interface).
    pub fn iface(ty: Type, v: V<'a>) -> Val<'a> {
        Val::new(ty, Data::Iface(v.map(Box::new)))
    }

    pub fn kind(&self) -> Kind {
        self.ty.kind
    }

    /// `reflect.Value.IsNil()` (false for non-nillable kinds).
    pub fn is_nil(&self) -> bool {
        match &self.data {
            Data::Slice(s) => s.is_none(),
            Data::Map(m) => m.is_none(),
            Data::Ptr(p) => p.is_none(),
            Data::Iface(i) => i.is_none(),
            Data::Func(f) => f.is_none(),
            _ => false,
        }
    }

    /// `Elem()` of a pointer or interface (`None` when nil).
    pub fn elem(&self) -> V<'a> {
        match &self.data {
            Data::Ptr(Some(p)) => Some(p.load()),
            Data::Iface(Some(v)) => Some((**v).clone()),
            _ => None,
        }
    }

    /// `Len()` of a string, slice or map.
    pub fn len(&self) -> usize {
        match &self.data {
            Data::Str(s) => s.len(),
            Data::Slice(Some(s)) => s.len,
            Data::Map(Some(m)) => m.len(),
            _ => 0,
        }
    }

    /// True when `len()` is 0.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Element `i` of a slice (addressable) or the byte `i` of a string.
    pub fn index(&self, i: usize) -> Val<'a> {
        match &self.data {
            Data::Slice(Some(s)) => {
                let mut v = s.items[s.off + i].clone();
                v.addr = true;
                v
            }
            Data::Str(s) => Val::new(types::uint8(), Data::Uint(u64::from(s.as_bytes()[i]))),
            _ => unreachable!("index of a non-indexable value"),
        }
    }

    /// Field `i` of a struct.
    pub fn field(&self, i: usize) -> Val<'a> {
        match &self.data {
            Data::Struct(s) => {
                let mut v = s.field(i);
                v.addr = self.addr;
                v
            }
            _ => unreachable!("field of a non-struct value"),
        }
    }

    /// Field `i` of a struct, or why reading it is not reproduced.
    pub fn try_field(&self, i: usize) -> Result<Val<'a>, String> {
        match &self.data {
            Data::Struct(s) => {
                let mut v = s.try_field(i)?;
                v.addr = self.addr;
                Ok(v)
            }
            _ => Err("field of a non-struct value".into()),
        }
    }

    /// Field by name (`None` if there is no such field).
    pub fn field_by_name(&self, name: &str) -> Option<Val<'a>> {
        let i = self.ty.field_index(name)?;
        Some(self.field(i))
    }

    /// The string data.
    pub fn str(&self) -> &str {
        match &self.data {
            Data::Str(s) => s,
            _ => "",
        }
    }

    /// The bool data.
    pub fn bool(&self) -> bool {
        matches!(self.data, Data::Bool(true))
    }

    /// Signed integer data.
    pub fn int_val(&self) -> i64 {
        match self.data {
            Data::Int(i) => i,
            Data::Uint(u) => u as i64,
            _ => 0,
        }
    }

    /// Unsigned integer data.
    pub fn uint_val(&self) -> u64 {
        match self.data {
            Data::Uint(u) => u,
            Data::Int(i) => i as u64,
            _ => 0,
        }
    }

    /// Float data.
    pub fn float_val(&self) -> f64 {
        match self.data {
            Data::Float(f) => f,
            _ => 0.0,
        }
    }

    /// Map entries (empty for nil).
    pub fn map_entries(&self) -> Vec<(Val<'a>, Val<'a>)> {
        match &self.data {
            Data::Map(Some(m)) => (**m).clone(),
            _ => Vec::new(),
        }
    }

    /// The slice elements in order.
    pub fn slice_items(&self) -> Vec<Val<'a>> {
        (0..self.len()).map(|i| self.index(i)).collect()
    }
}

/// Fully dereference a pointer to a struct field: `p.Field` with `p` a pointer or value.
pub fn deref_field<'a>(v: &Val<'a>, name: &str) -> Option<Val<'a>> {
    let mut v = v.clone();
    while matches!(v.kind(), Kind::Ptr | Kind::Interface) {
        v = v.elem()?;
    }
    v.field_by_name(name)
}

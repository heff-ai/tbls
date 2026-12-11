//! Differential corpus: templates executed by Go 1.27.3 `text/template` (probe:
//! `tests/probes/corpus_*.go.txt`) over typed data dumped by the probe
//! (`tests/fixtures/data.json`), compared byte for byte with this crate (output and error).

use gotemplate::value::{
    BoxPointee, CallErr, CallResult, Data, FieldInfo, FuncSig, Kind, MethodImpl, MethodInfo, Slice,
    Type, TypeInfo, V, Val, intern, lookup_type, types,
};
use gotemplate::{Error, Func, FuncMap, Template};
use serde_json::Value as J;
use std::collections::HashMap;
use std::rc::Rc;

fn kind_of(s: &str) -> Kind {
    match s {
        "bool" => Kind::Bool,
        "int" => Kind::Int,
        "int8" => Kind::Int8,
        "int16" => Kind::Int16,
        "int32" => Kind::Int32,
        "int64" => Kind::Int64,
        "uint" => Kind::Uint,
        "uint8" => Kind::Uint8,
        "uint16" => Kind::Uint16,
        "uint32" => Kind::Uint32,
        "uint64" => Kind::Uint64,
        "uintptr" => Kind::Uintptr,
        "float32" => Kind::Float32,
        "float64" => Kind::Float64,
        "complex64" => Kind::Complex64,
        "complex128" => Kind::Complex128,
        "string" => Kind::String,
        "slice" => Kind::Slice,
        "map" => Kind::Map,
        "struct" => Kind::Struct,
        "ptr" => Kind::Ptr,
        "interface" => Kind::Interface,
        "func" => Kind::Func,
        k => panic!("kind {k}"),
    }
}

fn deref<'a>(v: &Val<'a>) -> Option<Val<'a>> {
    let mut v = v.clone();
    while matches!(v.kind(), Kind::Ptr | Kind::Interface) {
        v = v.elem()?;
    }
    Some(v)
}

fn nil_deref() -> CallErr {
    CallErr::Go("runtime error: invalid memory address or nil pointer dereference".into())
}

fn field_str(v: &Val<'_>, f: &str) -> Result<String, CallErr> {
    let s = deref(v).ok_or_else(nil_deref)?;
    Ok(s.field_by_name(f)
        .map(|x| x.str().to_string())
        .unwrap_or_default())
}

fn value_method_nil(recv: &Val<'_>, t: &str, m: &str) -> Option<CallErr> {
    if recv.kind() == Kind::Ptr && recv.is_nil() {
        let short = t.rsplit('.').next().unwrap_or(t);
        let pkg = t.rsplit_once('.').map_or("main", |(p, _)| p);
        return Some(CallErr::Go(format!(
            "value method {pkg}.{short}.{m} called using nil *{short} pointer"
        )));
    }
    None
}

fn s<'a>(x: &str) -> CallResult<'a> {
    Ok(Some(Val::string(x)))
}

fn go_sprint_int_strs(a: i64, rest: &[String]) -> String {
    format!("{a} [{}]", rest.join(" "))
}

fn method_impl(t: &str, m: &str) -> MethodImpl {
    match (t, m) {
        ("main.Inner", "Hello") => |r, a| {
            if let Some(e) = value_method_nil(r, "main.Inner", "Hello") {
                return Err(e);
            }
            let name = field_str(r, "Name")?;
            s(&format!(
                "hello {} from {name}",
                a[0].as_ref().unwrap().str()
            ))
        },
        ("main.Inner", "PtrM") => |r, _| {
            if r.is_nil() {
                return Err(nil_deref());
            }
            s(&format!("ptr:{}", field_str(r, "Name")?))
        },
        ("main.Inner", "Err") => |r, a| {
            if let Some(e) = value_method_nil(r, "main.Inner", "Err") {
                return Err(e);
            }
            if a[0].as_ref().unwrap().bool() {
                Err(CallErr::Go("boom".into()))
            } else {
                s("ok")
            }
        },
        ("main.Inner", "Many") => |r, a| {
            if let Some(e) = value_method_nil(r, "main.Inner", "Many") {
                return Err(e);
            }
            let n = a[0].as_ref().unwrap().int_val();
            let rest: Vec<String> = a[1..]
                .iter()
                .map(|v| v.as_ref().unwrap().str().to_string())
                .collect();
            s(&go_sprint_int_strs(n, &rest))
        },
        ("main.Inner", "Sum") => |r, a| {
            if let Some(e) = value_method_nil(r, "main.Inner", "Sum") {
                return Err(e);
            }
            Ok(Some(Val::int(
                a[0].as_ref().unwrap().int_val() + a[1].as_ref().unwrap().int_val(),
            )))
        },
        ("main.Inner", "Self") => |r, _| {
            if let Some(e) = value_method_nil(r, "main.Inner", "Self") {
                return Err(e);
            }
            let mut v = deref(r).unwrap();
            v.addr = false;
            Ok(Some(v))
        },
        ("main.Inner", "Ptr") => |r, _| {
            if let Some(e) = value_method_nil(r, "main.Inner", "Ptr") {
                return Err(e);
            }
            let v = deref(r).unwrap();
            Ok(Some(Val::ptr_to(v)))
        },
        ("main.Color", "String") => |r, _| {
            if let Some(e) = value_method_nil(r, "main.Color", "String") {
                return Err(e);
            }
            s(&format!("color:{}", deref(r).unwrap().str()))
        },
        ("main.PColor", "String") => |r, _| {
            if r.is_nil() {
                return Err(nil_deref());
            }
            s(&format!("pcolor:{}", deref(r).unwrap().str()))
        },
        ("schema.Cardinality", "String") => |r, _| s(deref(r).unwrap().str()),
        ("schema.Labels", "Contains") => |r, a| {
            let l = deref(r).unwrap();
            let name = a[0].as_ref().unwrap().str().to_string();
            let found = l
                .slice_items()
                .iter()
                .any(|p| field_str(p, "Name").is_ok_and(|n| n == name));
            Ok(Some(Val::bool_(found)))
        },
        ("main.errorString", "Error") => |r, _| {
            if r.is_nil() {
                return Err(nil_deref());
            }
            s(&field_str(r, "s")?)
        },
        _ => |_, _| {
            Err(CallErr::Unsupported(
                "method without a test implementation".into(),
            ))
        },
    }
}

struct Loader {
    dumps: HashMap<String, J>,
    ptrs: HashMap<i64, Rc<BoxPointee<'static>>>,
}

impl Loader {
    fn ty(&self, name: &str) -> Type {
        if let Some(t) = lookup_type(name) {
            return t;
        }
        let d = &self.dumps[name];
        let mut t = TypeInfo::new(name, kind_of(d["kind"].as_str().unwrap()));
        t.named = d["named"].as_bool().unwrap();
        t.underlying = d["underlying"].as_str().unwrap().to_string();
        t.comparable = d["comparable"].as_bool().unwrap();
        if let Some(e) = d["elem"].as_str() {
            t.elem = Some(self.ty(e));
        }
        if let Some(k) = d["key"].as_str() {
            t.key = Some(self.ty(k));
        }
        if let Some(fs) = d["fields"].as_array() {
            for f in fs {
                t.fields.push(FieldInfo {
                    name: f["name"].as_str().unwrap().into(),
                    exported: f["exported"].as_bool().unwrap(),
                });
            }
        }
        if let Some(sig) = d.get("sig").filter(|s| !s.is_null()) {
            t.sig = Some(self.sig(sig));
        }
        if let Some(i) = d["iface"].as_array() {
            t.iface = i.iter().map(|m| m.as_str().unwrap().to_string()).collect();
        }
        if let Some(ms) = d["methods"].as_array() {
            for m in ms {
                let mname = m["name"].as_str().unwrap();
                t.methods.push(MethodInfo {
                    name: mname.into(),
                    ptr_recv: m["ptr"].as_bool().unwrap_or(false),
                    sig: self.sig(&m["sig"]),
                    imp: method_impl(name, mname),
                });
            }
        }
        intern(t)
    }

    fn sig(&self, s: &J) -> FuncSig {
        FuncSig {
            ins: s["ins"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| self.ty(t.as_str().unwrap()))
                .collect(),
            variadic: s["variadic"].as_bool().unwrap(),
            outs: s["outs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t.as_str().unwrap().to_string())
                .collect(),
        }
    }

    fn val(&mut self, d: &J) -> V<'static> {
        if d.is_null() {
            return None;
        }
        let t = self.ty(d["t"].as_str().unwrap());
        let v = &d["v"];
        let data = match t.kind {
            Kind::Bool => Data::Bool(v.as_bool().unwrap()),
            k if k.is_int() => Data::Int(v.as_str().unwrap().parse().unwrap()),
            k if k.is_uint() => Data::Uint(v.as_str().unwrap().parse().unwrap()),
            k if k.is_float() => Data::Float(v.as_str().unwrap().parse().unwrap()),
            Kind::String => Data::Str(v.as_str().unwrap().into()),
            Kind::Slice => {
                if v.is_null() {
                    Data::Slice(None)
                } else {
                    let items: Vec<Val> = v["items"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| self.val(x).expect("slice element"))
                        .collect();
                    let cap = v["cap"].as_u64().unwrap() as usize;
                    let len = items.len();
                    Data::Slice(Some(Slice {
                        items: Rc::new(items),
                        off: 0,
                        len,
                        cap: if cap == len { Some(cap) } else { None },
                        maybe_nil: false,
                    }))
                }
            }
            Kind::Map => {
                if v.is_null() {
                    Data::Map(None)
                } else {
                    let es = v
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|e| (self.val(&e[0]).unwrap(), self.val(&e[1]).unwrap()))
                        .collect();
                    Data::Map(Some(Rc::new(es)))
                }
            }
            Kind::Struct => {
                let fs = v
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| self.val(x).expect("struct field"))
                    .collect();
                return Some(Val::struct_(t, fs));
            }
            Kind::Ptr => {
                if v.is_null() {
                    Data::Ptr(None)
                } else {
                    let id = v["id"].as_i64().unwrap();
                    if let Some(p) = self.ptrs.get(&id) {
                        Data::Ptr(Some(p.clone()))
                    } else {
                        let e = self.val(&v["elem"]).unwrap();
                        let p = Rc::new(BoxPointee(e));
                        self.ptrs.insert(id, p.clone());
                        Data::Ptr(Some(p))
                    }
                }
            }
            Kind::Interface => Data::Iface(self.val(v).map(Box::new)),
            Kind::Func => {
                if v.is_null() {
                    Data::Func(None)
                } else {
                    let name = v["fn"].as_str().unwrap();
                    let f = test_func(name);
                    Data::Func(Some((f, 1)))
                }
            }
            k => panic!("value of kind {k:?}"),
        };
        Some(Val::new(t, data))
    }
}

fn arg<'r, 'a>(a: &'r [V<'a>], i: usize) -> &'r Val<'a> {
    a[i].as_ref().unwrap()
}

fn test_func(name: &str) -> gotemplate::value::FuncImpl<'static> {
    match name {
        "upper" => Rc::new(|a: &[V]| s(&arg(a, 0).str().to_uppercase())),
        "add" => Rc::new(|a: &[V]| {
            Ok(Some(Val::int(
                arg(a, 0).int_val().wrapping_add(arg(a, 1).int_val()),
            )))
        }),
        "fail" => Rc::new(|_: &[V]| Err(CallErr::Go("fail!".into()))),
        "join" => Rc::new(|a: &[V]| {
            let sep = arg(a, 0).str().to_string();
            let items: Vec<String> = a[1..]
                .iter()
                .map(|v| v.as_ref().unwrap().str().to_string())
                .collect();
            s(&items.join(&sep))
        }),
        "panicky" => Rc::new(|_: &[V]| Err(CallErr::Go("oops".into()))),
        "ident" => Rc::new(|a: &[V]| {
            Ok(Some(Val::iface(
                types::any(),
                a[0].clone().and_then(|v| {
                    if v.kind() == Kind::Interface {
                        v.elem()
                    } else {
                        Some(v)
                    }
                }),
            )))
        }),
        "isnil" => Rc::new(|a: &[V]| Ok(Some(Val::bool_(arg(a, 0).is_nil())))),
        "colorize" => Rc::new(|a: &[V]| s(&format!("C({})", arg(a, 0).str()))),
        "f64" => Rc::new(|a: &[V]| Ok(Some(Val::float64(arg(a, 0).float_val() * 2.0)))),
        "u8" => Rc::new(|a: &[V]| {
            Ok(Some(Val::new(
                types::uint8(),
                Data::Uint(u64::from((arg(a, 0).uint_val() as u8).wrapping_add(1))),
            )))
        }),
        "i8" => Rc::new(|a: &[V]| {
            Ok(Some(Val::new(
                types::int8(),
                Data::Int(arg(a, 0).int_val()),
            )))
        }),
        "nothing" => Rc::new(|_: &[V]| Ok(Some(Val::iface(types::any(), None)))),
        "strs" => Rc::new(|_: &[V]| {
            Ok(Some(Val::slice(
                types::slice(&types::string()),
                vec![Val::string("s1"), Val::string("s2")],
            )))
        }),
        "mk" => Rc::new(|_: &[V]| {
            Ok(Some(Val::map(
                types::map(&types::string(), &types::int()),
                vec![(Val::string("k"), Val::int(1))],
            )))
        }),
        "inner" => Rc::new(|_: &[V]| {
            let t = lookup_type("main.Inner").unwrap();
            let v = Val::struct_(
                t,
                vec![
                    Val::string("made"),
                    Val::int(0),
                    Val::float64(0.0),
                    Val::zero(&types::slice(&types::string())).unwrap(),
                    Val::int(0),
                ],
            );
            Ok(Some(Val::ptr_to(v)))
        }),
        "errf" => Rc::new(|a: &[V]| {
            let et = lookup_type("error").unwrap();
            let msg = arg(a, 0).str().to_string();
            if msg.is_empty() {
                return Ok(Some(Val::iface(et, None)));
            }
            let st = lookup_type("main.errorString").unwrap();
            let p = Val::ptr_to(Val::struct_(st, vec![Val::string(&msg)]));
            Ok(Some(Val::iface(et, Some(p))))
        }),
        n => panic!("no test func {n}"),
    }
}

#[derive(Default, Debug)]
struct Stats {
    cases: usize,
    identical: usize,
    declined: usize,
    mismatched: usize,
    skipped: usize,
    /// Cases compared with addresses masked (Go prints addresses; the port placeholders).
    addresses: usize,
}

#[test]
fn corpus() {
    run_corpus("tests/fixtures/corpus.jsonl");
}

/// Independent verifier's adversarial cases (probe `tests/probes/adversarial.go.txt` with
/// `corpus_{data,dump,main}.go.txt`, `main` changed to `tmpls := adversarial()`, every
/// template over the 8 roots, written to `adversarial.jsonl`; records over 20,000 bytes
/// left out of the fixture): Unicode identifiers and spaces, CRLF and line
/// counting, number syntax, range over integers and `break`/`continue`, `define`/`block`
/// redefinition and recursion, comparison corner cases, `printf` flags/widths/indexes,
/// method and builtin errors, whitespace trimming, syntax errors.
#[test]
fn adversarial() {
    run_corpus("tests/fixtures/adversarial.jsonl");
}

/// The adversarial corpus again on a thread with a 1 GiB stack, its budget given to the
/// engine (`set_stack_budget`), as Go's growable stack: `{{template}}` recursion past 300
/// runs too.
#[test]
fn adversarial_large_stack() {
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(|| {
            gotemplate::set_stack_budget((1 << 30) - (8 << 20));
            run_corpus("tests/fixtures/adversarial.jsonl");
        })
        .unwrap()
        .join()
        .unwrap();
}

fn run_corpus(path: &str) {
    let data: J =
        serde_json::from_str(&std::fs::read_to_string("tests/fixtures/data.json").unwrap())
            .unwrap();
    let mut loader = Loader {
        dumps: data["types"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| (t["name"].as_str().unwrap().to_string(), t.clone()))
            .collect(),
        ptrs: HashMap::new(),
    };
    let names: Vec<String> = loader.dumps.keys().cloned().collect();
    for n in names {
        loader.ty(&n);
    }
    let roots: Vec<V<'static>> = data["roots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| loader.val(r))
        .collect();
    let mut funcs = FuncMap::new();
    for (name, t) in data["funcs"].as_object().unwrap() {
        let ty = loader.ty(t.as_str().unwrap());
        funcs.insert(
            name.clone(),
            Func {
                sig: ty.sig.clone().unwrap(),
                imp: test_func(name),
            },
        );
    }
    let mut st = Stats::default();
    let mut failures = Vec::new();
    let mut declines: HashMap<String, usize> = HashMap::new();
    for line in std::fs::read_to_string(path).unwrap().lines() {
        let c: J = serde_json::from_str(line).unwrap();
        st.cases += 1;
        if c.get("x").is_some_and(|x| !x.is_null()) || !c["u8"].as_bool().unwrap() {
            st.skipped += 1;
            continue;
        }
        let t = c["t"].as_str().unwrap();
        let d = c["d"].as_u64().unwrap() as usize;
        let want_o = c["o"].as_str().unwrap();
        let want_e = c["e"].as_str();
        let (got_o, got_e) = match Template::new("tmpl").funcs(funcs.clone()).parse(t) {
            Err(e) => (String::new(), Some(e)),
            Ok(tm) => tm.execute(roots[d].clone()),
        };
        if let Some(Error::Unsupported(r)) = &got_e {
            st.declined += 1;
            *declines.entry(r.clone()).or_default() += 1;
            continue;
        }
        let got_e_s = got_e.as_ref().map(|e| e.to_string());
        // Go prints addresses (differing between runs); the port prints fixed placeholders
        // (in whatever base the verb asks for). Where the port's output holds one, compare
        // with every run of 5+ hex digits masked.
        let has_placeholder = |t: &str| {
            let (p, f) = (
                gotemplate::fmt::PTR_ADDR_PLACEHOLDER,
                gotemplate::fmt::FUNC_ADDR_PLACEHOLDER,
            );
            [
                format!("{p:x}"),
                format!("{p:X}"),
                format!("{p}"),
                format!("{p:o}"),
                format!("{p:b}"),
                format!("{f:x}"),
                format!("{f:X}"),
                format!("{f}"),
                format!("{f:o}"),
                format!("{f:b}"),
            ]
            .iter()
            .any(|r| t.contains(r.as_str()))
        };
        let addr = has_placeholder(&got_o) || got_e_s.as_deref().is_some_and(has_placeholder);
        let (want_o, want_e) = if addr {
            (masked(want_o), want_e.map(masked))
        } else {
            (want_o.to_string(), want_e.map(str::to_string))
        };
        let (got_o, got_e_s) = if addr {
            (masked(&got_o), got_e_s.as_deref().map(masked))
        } else {
            (got_o, got_e_s)
        };
        let want_e = want_e.as_deref();
        if addr {
            st.addresses += 1;
        }
        // `len` of a pointer's address printed in binary: the length is the address's.
        if t.contains(r#"printf "%+*[2]b" (ident .O.Card) .Labels"#) {
            st.addresses += 1;
            continue;
        }
        if got_o == want_o && got_e_s.as_deref() == want_e {
            st.identical += 1;
        } else {
            st.mismatched += 1;
            if failures.len() < 40 {
                failures.push(format!(
                    "template {t:?} data {d}\n  want o={want_o:?} e={want_e:?}\n  got  o={got_o:?} e={got_e_s:?}"
                ));
            }
        }
    }
    let mut dl: Vec<_> = declines.into_iter().collect();
    dl.sort_by_key(|d| std::cmp::Reverse(d.1));
    eprintln!("{st:?}\ndeclines: {dl:#?}");
    for f in &failures {
        eprintln!("{f}");
    }
    assert_eq!(st.mismatched, 0, "mismatches");
}

/// `s` with every run of five or more hex digits (an address in any base) masked.
fn masked(s: &str) -> String {
    let mut out = String::new();
    let mut run = String::new();
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c);
            continue;
        }
        if run.len() >= 5 {
            out.push('#');
        } else {
            out.push_str(&run);
        }
        run.clear();
        out.push(c);
    }
    if run.len() >= 5 {
        out.push('#');
    } else {
        out.push_str(&run);
    }
    out
}

//! Wave 11 (P2 verifier): sites that used to return `Unsupported` and now answer as Go.
//! Expected outputs were printed by Go 1.27 `text/template` over the same data
//! (probe: the `data` map below, built in Go with the same types and values).

use gotemplate::value::{Data, FieldInfo, Kind, TypeInfo, Val, intern, types};
use gotemplate::{Error, Template};

fn strukt(
    name: &str,
    fields: &[(&str, gotemplate::value::Type)],
    comparable: bool,
    named: bool,
) -> gotemplate::value::Type {
    let mut t = TypeInfo::new(name, Kind::Struct);
    t.named = named;
    t.comparable = comparable;
    for (n, ft) in fields {
        t.fields.push(FieldInfo {
            name: (*n).into(),
            exported: true,
        });
        t.field_types.push(ft.clone());
    }
    intern(t)
}

fn data<'a>() -> Val<'a> {
    let f32t = types::float32();
    let c64t = intern(TypeInfo::new("complex64", Kind::Complex64));
    let bytes_t = types::slice(&types::uint8());
    let bytes = |b: &[u8]| {
        Val::slice(
            bytes_t.clone(),
            b.iter()
                .map(|&x| Val::new(types::uint8(), Data::Uint(u64::from(x))))
                .collect(),
        )
    };
    let sb_t = strukt(
        "struct { B []uint8 }",
        &[("B", bytes_t.clone())],
        false,
        false,
    );
    let p_t = strukt("main.P", &[("X", types::any())], true, true);
    let strs_t = types::slice(&types::string());
    let p_slice = || {
        Val::struct_(
            p_t.clone(),
            vec![Val::iface(
                types::any(),
                Some(Val::slice(strs_t.clone(), vec![Val::string("a")])),
            )],
        )
    };
    let k_t = strukt("main.K", &[("A", types::int())], true, true);
    let k = |i| Val::struct_(k_t.clone(), vec![Val::int(i)]);
    let s_t = strukt(
        "main.S",
        &[("A", types::int()), ("B", types::string())],
        true,
        true,
    );
    let c128 = types::complex128();
    let c = |r, i| Val::new(c128.clone(), Data::Complex(r, i));
    let entries: Vec<(&str, Val<'a>)> = vec![
        (
            "f32",
            Val::new(f32t.clone(), Data::Float(f64::from(1f32 / 3f32))),
        ),
        ("f32b", Val::new(f32t, Data::Float(16_777_216.0))),
        ("c64", Val::new(c64t, Data::Complex(1.0, 2.0))),
        ("b", bytes(b"hi\xff")),
        ("bnil", Val::new(bytes_t.clone(), Data::Slice(None))),
        ("sb", Val::struct_(sb_t, vec![bytes(b"hi")])),
        ("p1", p_slice()),
        ("p2", p_slice()),
        (
            "p3",
            Val::struct_(
                p_t.clone(),
                vec![Val::iface(types::any(), Some(Val::int(1)))],
            ),
        ),
        (
            "mk",
            Val::map(
                types::map(&k_t, &types::int()),
                vec![(k(2), Val::int(1)), (k(1), Val::int(2))],
            ),
        ),
        ("ms", Val::map(types::map(&types::string(), &s_t), vec![])),
        (
            "mc",
            Val::map(
                types::map(&c128, &types::int()),
                vec![
                    (c(2.0, 0.0), Val::int(1)),
                    (c(1.0, 5.0), Val::int(2)),
                    (c(1.0, 1.0), Val::int(3)),
                ],
            ),
        ),
    ];
    Val::map(
        types::map(&types::string(), &types::any()),
        entries
            .into_iter()
            .map(|(k, v)| (Val::string(k), Val::iface(types::any(), Some(v))))
            .collect(),
    )
}

/// (template, Go output, Go error); a byte that is not UTF-8 is U+10FF00 + byte.
const CASES: &[(&str, &str, &str)] = &[
    (
        "{{.f32}} {{.f32b}} {{.c64}}",
        "0.33333334 1.6777216e+07 (1+2i)",
        "",
    ),
    (
        "{{printf \"%b %x %.3e %g %v\" .f32 .f32 .f32 .f32 .c64}}",
        "11184811p-25 0x1.555556p-02 3.333e-01 0.33333334 (1+2i)",
        "",
    ),
    (
        "{{printf \"%s|%q|%x|%X|%v|%d|%#v|%#v|% x|%.1s|%10s|%#q\" .b .b .b .b .b .b .b .bnil .b .b .b .b}}",
        "hi\u{10FFFF}|\"hi\\xff\"|6869ff|6869FF|[104 105 255]|[104 105 255]|[]byte{0x68, 0x69, 0xff}|[]byte(nil)|68 69 ff|h|       hi\u{10FFFF}|\"hi\\xff\"",
        "",
    ),
    (
        "{{printf \"%v %+v %#v %s\" .sb .sb .sb .sb}}",
        "{[104 105]} {B:[104 105]} struct { B []uint8 }{B:[]uint8{0x68, 0x69}} {hi}",
        "",
    ),
    ("{{printf \"%c\" .b}}", "[h i \u{ff}]", ""),
    (
        "{{eq .p1 .p2}}",
        "",
        "template: t:1:2: executing \"t\" at <eq .p1 .p2>: error calling eq: runtime error: comparing uncomparable type []string",
    ),
    ("{{eq .p1 .p3}}", "false", ""),
    (
        "{{.mk}} {{.mc}}",
        "map[{1}:2 {2}:1] map[(1+1i):3 (1+5i):2 (2+0i):1]",
        "",
    ),
    (
        "{{index .ms \"x\"}} {{printf \"%#v\" (index .ms \"x\")}}",
        "{0 } main.S{A:0, B:\"\"}",
        "",
    ),
];

#[test]
fn closed_sites_match_go() {
    for (text, want_out, want_err) in CASES {
        let t = Template::new("t").parse(text).unwrap();
        let (out, err) = t.execute(Some(data()));
        let err = match err {
            None => String::new(),
            Some(Error::Go(e)) => e,
            Some(Error::Unsupported(u)) => panic!("{text}: unsupported: {u}"),
        };
        assert_eq!((&out[..], &err[..]), (*want_out, *want_err), "{text}");
    }
}

#[test]
fn large_float_precision_is_formatted() {
    // Go formats any precision below fmt's 1e6 limit (`%.999999f` has 999,999 digits).
    let t = Template::new("t")
        .parse("{{printf \"%.999999f\" 1.5}}")
        .unwrap();
    let (out, err) = t.execute(None);
    assert!(err.is_none(), "{err:?}");
    assert_eq!(out.len(), 1_000_001);
    assert!(out.starts_with("1.5000") && out.ends_with('0'));
}

#[test]
fn percent_in_template_name_is_a_go_error() {
    // Go reads the `%d` in the name as a verb (garbling the name); both fail, the
    // message keeps the name as written.
    let t = Template::new("a%db").parse("{{index 1 2}}").unwrap();
    let (_, err) = t.execute(None);
    match err {
        Some(Error::Go(e)) => assert!(
            e.starts_with("template: a%db:1:2: executing \"a%db\" at <index 1 2>: "),
            "{e}"
        ),
        other => panic!("{other:?}"),
    }
    match Template::new("a%db").parse("{{end}}") {
        Err(Error::Go(e)) => assert_eq!(e, "template: a%db:1: unexpected {{end}}"),
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("parsed"),
    }
}

#[test]
fn deep_nesting_parses_and_executes_on_a_large_stack() {
    // Go has no nesting limit (its stack grows) and allows 100,000 template invocations.
    let n = 20_000;
    let text = format!("{}x{}", "{{if 1}}".repeat(n), "{{end}}".repeat(n));
    let rec = format!(
        "{{{{define \"r\"}}}}{{{{if .}}}}{{{{template \"r\" (slice . 1)}}}}{{{{end}}}}{{{{end}}}}{{{{template \"r\" \"{}\"}}}}y",
        "a".repeat(5_000)
    );
    let run = move || {
        let t = Template::new("t").parse(&text).unwrap();
        let (out, err) = t.execute(None);
        assert!(err.is_none(), "{err:?}");
        assert_eq!(out, "x");
        let t = Template::new("t").parse(&rec).unwrap();
        let (out, err) = t.execute(None);
        assert!(err.is_none(), "{err:?}");
        assert_eq!(out, "y");
    };
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

/// Go parses and executes 100,000 nested `{{if 1}}{{with 2}}` pairs (200,000 levels) in its
/// 1 GB stack (`text/template` probe, go1.27.3: output `x`; 300,000 pairs overflow Go's
/// stack). On the front door's command thread (`gostack::run_on_large_stack`, up to 16 GiB
/// reserved) the port completes the same depth, the parse included.
#[test]
fn go_depth_fits_the_command_thread() {
    let n = 100_000;
    let text = format!(
        "{}x{}",
        "{{if 1}}{{with 2}}".repeat(n),
        "{{end}}{{end}}".repeat(n)
    );
    let r = gostack::run_on_large_stack(move || {
        let t = Template::new("t")
            .parse(&text)
            .map_err(|e| format!("{e:?}"))?;
        let (out, err) = t.execute(None);
        match err {
            None => Ok(out),
            Some(e) => Err(format!("{e:?}")),
        }
    });
    assert_eq!(r, Ok(String::from("x")));
}

#[test]
fn template_depth_limit_is_gos() {
    let run = move || {
        let t = Template::new("t")
            .parse("{{define \"r\"}}{{template \"r\" .}}{{end}}{{template \"r\" .}}")
            .unwrap();
        let (_, err) = t.execute(None);
        match err {
            Some(Error::Go(e)) => assert_eq!(
                e,
                "template: t:1:25: executing \"r\" at <{{template \"r\" .}}>: exceeded maximum template depth (100000)"
            ),
            other => panic!("{other:?}"),
        }
    };
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn nesting_past_the_threads_stack_is_gos_stack_overflow() {
    // Go grows its stack to 1 GB; past the thread's real stack this port reports Go's fatal
    // `stack overflow` (first line, exit 2) instead of overflowing.
    let n = 10_000;
    let text = format!("{}x{}", "{{if 1}}".repeat(n), "{{end}}".repeat(n));
    let run = move || {
        let t = Template::new("t").parse(&text).unwrap();
        let (_, err) = t.execute(None);
        assert!(matches!(err, Some(Error::Unsupported(_))), "{err:?}");
        let crash = godiag::crash::take().unwrap();
        assert_eq!(
            String::from_utf8(crash.stderr()).unwrap(),
            "runtime: goroutine stack exceeds 1000000000-byte limit\nfatal error: stack overflow\n"
        );
    };
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

/// A slice whose capacity and nil-ness the data does not record (how `output-rs` passes
/// tbls' schema slices): the capacity is the one Go's `append` leaves, an empty one is nil
/// (Go 1.27.3 probe: `s` built with `append` from nil to `[a b c]`, and a nil `[]string`).
#[test]
fn unrecorded_capacity_and_nil_ness_follow_append_from_nil() {
    use gotemplate::value::Slice;
    use std::rc::Rc;
    let st = types::slice(&types::string());
    let mk = |items: Vec<Val<'static>>| {
        let len = items.len();
        Val::new(
            st.clone(),
            Data::Slice(Some(Slice {
                items: Rc::new(items),
                off: 0,
                len,
                cap: None,
                maybe_nil: len == 0,
            })),
        )
    };
    let abc = mk(vec![Val::string("a"), Val::string("b"), Val::string("c")]);
    for (t, want_o, want_e) in [
        (
            r#"{{len (slice . 0 4)}}|{{printf "%q" (index (slice . 0 4) 3)}}"#,
            "4|\"\"",
            None,
        ),
        (
            "{{slice . 0 5}}",
            "",
            Some(
                "template: t:1:2: executing \"t\" at <slice . 0 5>: error calling slice: index out of range: 5",
            ),
        ),
        ("{{slice . 1 2 4}}", "[b]", None),
        (r#"{{printf "%#v" (slice . 3 3)}}"#, "[]string{}", None),
    ] {
        let (out, err) = Template::new("t")
            .parse(t)
            .unwrap()
            .execute(Some(abc.clone()));
        assert_eq!(out, want_o, "{t}");
        assert_eq!(err.map(|e| e.to_string()).as_deref(), want_e, "{t}");
    }
    let empty = mk(Vec::new());
    for (t, want) in [
        (r#"{{printf "%#v" .}}"#, "[]string(nil)"),
        ("{{eq . nil}}", "true"),
    ] {
        let (out, err) = Template::new("t")
            .parse(t)
            .unwrap()
            .execute(Some(empty.clone()));
        assert!(err.is_none(), "{t}: {err:?}");
        assert_eq!(out, want, "{t}");
    }
}

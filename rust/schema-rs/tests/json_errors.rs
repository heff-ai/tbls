//! Mutation corpus for `json://` schema files: Go 1.27.3 `json.NewDecoder(r).Decode(&schema.Schema{})`
//! (encoding/json v1 API on json/v2, as tbls is built) + `Repair` + `output/json`, against
//! `Schema::load_json` + `Schema::to_json_output`. Truncations, byte substitutions, bad
//! escapes, invalid UTF-8, wrong types at every path, case-folded and duplicate keys, unknown
//! fields, trailing data, huge numbers and nesting depth. Fixture format and generator:
//! `tests/fixtures/jsonerr/README.md`.

mod common;
use common::*;
use schema_rs::*;
use std::fs;

fn unesc(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some(o) => out.push(o),
            None => {}
        }
    }
    out
}

/// Fixture bytes: printable ASCII, `\\`, `\xNN`, `\r<count>*<byte>` (empty: no bytes).
fn bytes(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let one = |i: &mut usize| -> u8 {
        if b[*i] == b'\\' && b[*i + 1] == b'\\' {
            *i += 2;
            b'\\'
        } else if b[*i] == b'\\' && b[*i + 1] == b'x' {
            let v =
                u8::from_str_radix(std::str::from_utf8(&b[*i + 2..*i + 4]).unwrap(), 16).unwrap();
            *i += 4;
            v
        } else {
            *i += 1;
            b[*i - 1]
        }
    };
    while i < b.len() {
        if b[i] == b'\\' && b[i + 1] == b'r' {
            let star = i + 2 + b[i + 2..].iter().position(|&c| c == b'*').unwrap();
            let n: usize = std::str::from_utf8(&b[i + 2..star])
                .unwrap()
                .parse()
                .unwrap();
            i = star + 1;
            let v = one(&mut i);
            out.extend(std::iter::repeat_n(v, n));
        } else {
            let v = one(&mut i);
            out.push(v);
        }
    }
    out
}

#[test]
fn json_error_corpus_matches_go() {
    let dir = fixtures().join("jsonerr");
    let bases_text = fs::read(dir.join("bases.json")).unwrap();
    let bases: Vec<Vec<u8>> = bases_text
        .split(|&c| c == b'\n')
        .take(2)
        .map(|l| {
            let s = String::from_utf8(l.to_vec()).unwrap();
            s.replace("\\n", "\n").into_bytes()
        })
        .collect();
    let text = fs::read_to_string(dir.join("cases.tsv")).unwrap();
    let mut msgs: Vec<String> = Vec::new();
    let (mut total, mut same, mut declined, mut mismatches) = (0, 0, 0, Vec::new());
    let mut declined_kinds: std::collections::BTreeMap<String, usize> = Default::default();
    for line in text.lines() {
        if let Some(m) = line.strip_prefix('@') {
            msgs.push(unesc(m));
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let (name, base, splice, kind, want) = (f[0], f[1], f[2], f[3], f[4]);
        let input = if base == "-" {
            bytes(splice)
        } else {
            let mut b = bases[base.parse::<usize>().unwrap()].clone();
            if splice != "_" {
                let mut parts = splice.splitn(3, ':');
                let st: usize = parts.next().unwrap().parse().unwrap();
                let en: usize = parts.next().unwrap().parse().unwrap();
                b.splice(st..en, bytes(parts.next().unwrap()));
            }
            b
        };
        let want_msg = |w: &str| msgs[w[1..].parse::<usize>().unwrap()].clone();
        total += 1;
        let got = Schema::load_json(&input);
        let ok = match (kind, &got) {
            (_, Err(Error::Unsupported(r))) => {
                declined += 1;
                let key = format!("{kind}: {}", r.chars().take(60).collect::<String>());
                *declined_kinds.entry(key).or_default() += 1;
                continue;
            }
            ("ok", Ok(s)) => fnv(&s.to_json_output(true)) == want,
            ("decode" | "repair", Err(Error::Go(g))) => *g == want_msg(want),
            _ => false,
        };
        if ok {
            same += 1;
        } else {
            let w = if kind == "decode" || kind == "repair" {
                want_msg(want)
            } else {
                want.to_string()
            };
            mismatches.push(format!(
                "{name}: input {:?}\n   go {kind} {w:?}\n   rust {:?}",
                String::from_utf8_lossy(&input[..input.len().min(300)]),
                got.as_ref()
                    .map(|s| String::from_utf8_lossy(&s.to_json_output(true)).into_owned())
            ));
        }
    }
    eprintln!(
        "json errors: {total} cases, {same} identical, {declined} declined, {} mismatched",
        mismatches.len()
    );
    for (k, n) in &declined_kinds {
        eprintln!("  declined {n}: {k}");
    }
    for m in mismatches.iter().take(40) {
        eprintln!("{m}");
    }
    assert!(mismatches.is_empty(), "{} mismatches", mismatches.len());
    assert!(total > 12000);
}

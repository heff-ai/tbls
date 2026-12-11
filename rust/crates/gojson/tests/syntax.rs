//! `json.Unmarshal(b, &raw)` and `json.NewDecoder(r).Decode(&raw)` of Go 1.27.3 (as tbls is
//! built: the v1 API on json/v2; the Decoder over a `bytes.Reader` and over a `bytes.Buffer`)
//! against [`gojson::check_valid`] and [`gojson::decoder_first_value`]: truncations, byte substitutions and insertions, bad
//! escapes, invalid UTF-8, control characters, every byte value, non-Latin-1 runes, trailing
//! data and nesting depth. Fixture `tests/fixtures/syntax.tsv`, written by `syntax.go.txt`
//! (probe), `syntax_gen.py.txt` and `syntax_pack.py.txt`.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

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

fn want(field: &str) -> Result<Option<(usize, usize)>, Vec<u8>> {
    if let Some(e) = field.strip_prefix("err ") {
        return Err(bytes(e));
    }
    let f: Vec<&str> = field.split(' ').collect();
    if f.len() == 3 {
        Ok(Some((f[1].parse().unwrap(), f[2].parse().unwrap())))
    } else {
        Ok(None)
    }
}

#[test]
fn syntax_errors_match_go() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/syntax.tsv"),
    )
    .unwrap();
    let (mut n, mut mismatches) = (0, Vec::new());
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let input = bytes(f[0]);
        n += 1;
        let u = gojson::check_valid(&input).map_err(String::into_bytes);
        let wu = want(f[1]).map(|_| ());
        if u != wu {
            mismatches.push(format!(
                "Unmarshal {:?}: go {:?} rust {:?}",
                String::from_utf8_lossy(&input),
                wu.map_err(|e| String::from_utf8_lossy(&e).into_owned()),
                u.map_err(|e| String::from_utf8_lossy(&e).into_owned())
            ));
        }
        let d = gojson::decoder_first_value(&input)
            .map(Some)
            .map_err(String::into_bytes);
        // Columns 2 and 3: a bytes.Reader and a bytes.Buffer (read the same way).
        for col in [2, 3] {
            let wd = want(f[col]);
            if d != wd {
                mismatches.push(format!(
                    "Decoder({col}) {:?}: go {:?} rust {:?}",
                    String::from_utf8_lossy(&input),
                    wd.map_err(|e| String::from_utf8_lossy(&e).into_owned()),
                    d.clone()
                        .map_err(|e| String::from_utf8_lossy(&e).into_owned())
                ));
            }
        }
    }
    eprintln!(
        "syntax: {n} inputs x 3 entry points, {} mismatches",
        mismatches.len()
    );
    for m in mismatches.iter().take(30) {
        eprintln!("{m}");
    }
    assert!(mismatches.is_empty());
    assert!(n > 2000);
}

/// Wave 11 (P2): every syntax error is Go's text; the former "unsupported" marker for runes
/// beyond Latin-1 is never produced (invalid_char / invalid_escape quote with Go's tables).
#[test]
fn never_unsupported_beyond_latin1() {
    assert_eq!(
        gojson::check_valid("日".as_bytes()).unwrap_err(),
        "invalid character '日' looking for beginning of value"
    );
    assert_eq!(
        gojson::check_valid("[1\u{2028}]".as_bytes()).unwrap_err(),
        "invalid character '\\u2028' after array element"
    );
    assert_eq!(
        gojson::check_valid(b"\"\\\xe6\x97\xa5\"").unwrap_err(),
        "invalid escape sequence \"\\\\\\xe6\" in string"
    );
    assert_eq!(
        gojson::check_valid("\u{10FFFF}".as_bytes()).unwrap_err(),
        "invalid character '\\U0010ffff' looking for beginning of value"
    );
    for s in ["\u{10FFFF}", "\u{E0001}", "\u{1F600}x", "{\"a\"\u{3000}:1}"] {
        let e = gojson::check_valid(s.as_bytes()).unwrap_err();
        assert_ne!(e, gojson::UNSUPPORTED_SYNTAX, "{s:?}");
    }
}

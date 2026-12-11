//! Go strings that are not UTF-8 (wave 11, P2R): constants with `\xNN`, slicing inside a
//! UTF-8 sequence, template text that is not UTF-8, and data holding such bytes. Expected
//! bytes were printed by Go 1.27.3 `text/template` (probe `tests/probes/bytes.go.txt`, hex in
//! `tests/fixtures/bytes_cases.tsv`: template, output, error).

use gotemplate::Template;
use gotemplate::value::{Val, types};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn byte_strings_match_go() {
    let text = std::fs::read_to_string("tests/fixtures/bytes_cases.tsv").unwrap();
    let mut n = 0;
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let (t, want_o, want_e) = (unhex(f[0]), unhex(f[1]), unhex(f[2]));
        let data = if t == br#"{{printf "%s" .}}"# {
            Val::go_bytes_string(b"\xff\xfe")
        } else {
            let st = types::string();
            Val::map(
                types::map(&st, &st),
                vec![(
                    Val::go_bytes_string(b"\xff"),
                    Val::go_bytes_string(b"v\xfe"),
                )],
            )
        };
        let (out, err) = match Template::new("t").parse_go_bytes(&t) {
            Err(e) => (Vec::new(), Some(e)),
            Ok(tm) => tm.execute_bytes(Some(data)),
        };
        let err = err
            .map(|e| gotemplate::gobytes::to_bytes(&e.to_string()).into_owned())
            .unwrap_or_default();
        assert_eq!(
            (String::from_utf8_lossy(&out), String::from_utf8_lossy(&err)),
            (
                String::from_utf8_lossy(&want_o),
                String::from_utf8_lossy(&want_e)
            ),
            "{}",
            String::from_utf8_lossy(&t)
        );
        assert_eq!((out, err), (want_o, want_e));
        n += 1;
    }
    assert_eq!(n, 20);
}

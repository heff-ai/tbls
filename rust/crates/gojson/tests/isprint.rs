//! `strconv.IsPrint` over every rune and `strconv.QuoteRune` at every printability edge,
//! against Go 1.27.3 (`tests/fixtures/isprint.txt`, written by `isprint.go.txt`).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

#[test]
fn is_print_and_quote_rune_match_go() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/isprint.txt"),
    )
    .unwrap();
    let mut edges = Vec::new();
    let mut quotes = 0;
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let r = u32::from_str_radix(f[1], 16).unwrap();
        match f[0] {
            "E" => edges.push(r),
            _ => {
                let want: Vec<u8> = (0..f[2].len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&f[2][i..i + 2], 16).unwrap())
                    .collect();
                let c = char::from_u32(r).unwrap();
                assert_eq!(
                    gojson::quote::quote_rune(c).unwrap().as_bytes(),
                    &want[..],
                    "QuoteRune({r:x})"
                );
                quotes += 1;
            }
        }
    }
    let mut got = Vec::new();
    let mut prev = false;
    for r in 0..=0x10FFFFu32 {
        let p = char::from_u32(r).is_some_and(|c| gojson::quote::is_print(c) == Some(true));
        if p != prev {
            got.push(r);
            prev = p;
        }
    }
    assert_eq!(got, edges);
    assert!(edges.len() > 1000 && quotes > 2000);
}

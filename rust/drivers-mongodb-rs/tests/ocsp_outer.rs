//! `ocsp::outer_tag_error` (the error Go's `ocsp.ParseResponseForCert` gives for a response
//! that does not start with a SEQUENCE tag) against `tests/fixtures/ocsp_outer/go.tsv`,
//! recorded with the probe `tests/fixtures/generator/ocsp_outer.go.txt` (Go 1.27.3,
//! golang.org/x/crypto v0.58.0).

use drivers_mongodb_rs::ocsp::outer_tag_error;

const P: &str = "{optional:false explicit:false application:false private:false defaultValue:<nil> tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false}";

#[test]
fn outer_tag_errors_match_go() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ocsp_outer/go.tsv"),
    )
    .unwrap();
    let mut n = 0;
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let (hex, want) = line.split_once('\t').unwrap();
        let b: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        assert_eq!(
            outer_tag_error(&b).as_deref(),
            Some(want.replace("{P}", P).as_str()),
            "{hex}"
        );
        n += 1;
    }
    assert!(n > 6000, "{n}");
    assert_eq!(outer_tag_error(b"0\x03abc"), None);
    assert_eq!(outer_tag_error(b""), None);
}

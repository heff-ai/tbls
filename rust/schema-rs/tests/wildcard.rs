//! go-wildcard v2.1.1 `Match` vs this port: every pattern over {a,b,*,?,.} up to length 4
//! against every string over {a,b,é} up to 4 bytes, recorded from the Go library.

mod common;
use schema_rs::go_wildcard_match;
use std::fs;

#[test]
fn wildcard_matches_go() {
    let tsv = fs::read_to_string(common::fixtures().join("wildcard.tsv")).unwrap();
    let mut lines = tsv.lines();
    let strings: Vec<&str> = lines.next().unwrap().split('\t').collect();
    let (mut checks, mut mismatches) = (0, Vec::new());
    for line in lines {
        let (pattern, bits) = line.split_once('\t').unwrap();
        for (s, bit) in strings.iter().zip(bits.bytes()) {
            checks += 1;
            if go_wildcard_match(pattern, s) != (bit == b'1') {
                mismatches.push(format!("Match({pattern:?}, {s:?}) go {}", bit == b'1'));
            }
        }
    }
    eprintln!("wildcard: {checks} checks, {} mismatches", mismatches.len());
    assert!(checks > 30000);
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! ghfs' `base64.StdEncoding.DecodeString` against Go: `tests/fixtures/b64_corpus.jsonl`
//! (`tests/probes/gen_b64.py 1 3000`) through `tests/probes/b64check.go.txt`.

fn field(line: &str, name: &str) -> String {
    let node = gojson::parse(line.as_bytes()).unwrap();
    let gojson::Kind::Object(m) = node.kind else {
        panic!("not an object")
    };
    for (k, v) in m {
        if k == name
            && let gojson::Kind::String(s) = v.kind
        {
            return s;
        }
    }
    panic!("no {name}")
}

#[test]
fn base64_matches_go() {
    let docs = std::fs::read_to_string("tests/fixtures/b64_corpus.jsonl").unwrap();
    let want = std::fs::read_to_string("tests/fixtures/b64_corpus_go.jsonl").unwrap();
    let mut n = 0;
    for (d, w) in docs.lines().zip(want.lines()) {
        let s = field(d, "s");
        assert_eq!(
            datasource_github_rs::base64_probe(&s),
            field(w, "out"),
            "{s:?}"
        );
        n += 1;
    }
    assert_eq!(n, 3000);
}

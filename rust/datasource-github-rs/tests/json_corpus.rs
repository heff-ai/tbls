#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! go-github response decoding against Go: `tests/fixtures/json_corpus.jsonl` (made by
//! `tests/probes/gen_corpus.py 1 1500`) decoded by `tests/probes/jsoncheck.go.txt` (Go
//! 1.27.3, go-github v90.0.0) into `json_corpus_go.jsonl`. Every case is identical or
//! declined (`unsupported`); none differs.

#[test]
fn corpus_matches_go() {
    // GH_JSON_CORPUS=<corpus.jsonl>:<go.jsonl> checks another corpus (scratch seeds).
    let (a, b) = match std::env::var("GH_JSON_CORPUS") {
        Ok(v) => {
            let (a, b) = v.split_once(':').unwrap();
            (a.to_string(), b.to_string())
        }
        Err(_) => (
            "tests/fixtures/json_corpus.jsonl".to_string(),
            "tests/fixtures/json_corpus_go.jsonl".to_string(),
        ),
    };
    let docs = std::fs::read_to_string(a).unwrap();
    let want = std::fs::read_to_string(b).unwrap();
    let (mut same, mut declined, mut diff) = (0, 0, Vec::new());
    for (i, (d, w)) in docs.lines().zip(want.lines()).enumerate() {
        let d: serde_like::Line = serde_like::parse(d);
        let w = serde_like::out(w);
        let got = datasource_github_rs::decode_probe(&d.root, d.doc.as_bytes());
        if got == "unsupported" {
            declined += 1;
        } else if got == w {
            same += 1;
        } else {
            diff.push(format!(
                "#{i} {} {:?}\n  go:   {w}\n  rust: {got}",
                d.root, d.doc
            ));
        }
    }
    eprintln!(
        "identical {same}, declined {declined}, different {}",
        diff.len()
    );
    assert!(diff.is_empty(), "{}", diff.join("\n"));
    assert!(
        same > 1400 || std::env::var("GH_JSON_CORPUS").is_ok(),
        "{same}"
    );
}

/// The two JSONL shapes, read with the crate's own JSON parser (no serde dependency).
mod serde_like {
    pub struct Line {
        pub root: String,
        pub doc: String,
    }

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

    pub fn parse(line: &str) -> Line {
        Line {
            root: field(line, "root"),
            doc: field(line, "doc"),
        }
    }

    pub fn out(line: &str) -> String {
        field(line, "out")
    }
}

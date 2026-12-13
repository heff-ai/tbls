//! Offline: SASLprep (`src/saslprep.rs`) against xdg-go/stringprep v1.0.4
//! (`generator/saslprep.go.txt`, Go 1.27.3, golang.org/x/text v0.44.0). `fixtures/saslprep/
//! go.jsonl` holds `[input, output, error]` from Go for a sample of the full sweep (every
//! scalar value alone and between two letters, 200,000 random strings over Latin, combining,
//! Hebrew/Arabic, Hangul, space, compatibility and private-use characters): every
//! error kind once per input length, plus every 600th case. The port must give the same output
//! or error (nothing is declined).

use drivers_mongodb_rs::saslprep::{Failure, prepare};

#[test]
fn saslprep_matches_xdg_stringprep() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/saslprep/go.jsonl"),
    )
    .unwrap();
    let mut same = 0;
    for line in text.split('\n').filter(|l| !l.is_empty()) {
        let v: Vec<String> = serde_json::from_str(line).unwrap();
        // The DSN's strings carry Go's bytes (characters of the escape range escaped byte by
        // byte, ADR-018), as the port's password does.
        let input = schema_rs::gostr::from_go_bytes(v[0].as_bytes());
        match prepare(&input) {
            Ok(o) => {
                let o = String::from_utf8_lossy(&schema_rs::gostr::unescape(&o)).into_owned();
                assert_eq!(
                    (o.as_str(), ""),
                    (v[1].as_str(), v[2].as_str()),
                    "{:?}",
                    v[0]
                );
                same += 1;
            }
            Err(Failure::Go(e)) => {
                assert_eq!(
                    ("", e.as_str()),
                    (v[1].as_str(), v[2].as_str()),
                    "{:?}",
                    v[0]
                );
                same += 1;
            }
        }
    }
    eprintln!("{same} identical to Go, none declined");
}

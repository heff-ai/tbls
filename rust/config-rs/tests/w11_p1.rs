//! Wave 11 P1 (no Go fallback): go-pluralize on runes whose Rust case mapping is several
//! runes or that title-casing cuts (byte slicing as Go), and `MaskedDSN` of IP-literal hosts
//! (`netip.ParseAddr` texts) and non-ASCII URLs, against Go 1.27.3 (`tests/fixtures/
//! w11_p1_go.jsonl`, recorded by the probe in `tests/fixtures/generator/w11_p1_probe.go.txt`).

fn b64(s: &str) -> Vec<u8> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes().filter(|&c| c != b'=') {
        let v = T.iter().position(|&t| t == c).unwrap_or(0) as u32;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn field(v: &serde_json::Value, k: &str) -> Option<Vec<u8>> {
    v.get(k).and_then(|x| x.as_str()).map(b64)
}

#[test]
fn pluralize_and_masked_dsn_match_go() {
    let text = std::fs::read_to_string("tests/fixtures/w11_p1_go.jsonl").unwrap_or_default();
    let (mut n, mut bad) = (0, Vec::new());
    for line in text.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
        let input = v["in"].as_str().unwrap_or_default();
        if let Some(w) = input.strip_prefix("p:") {
            n += 1;
            let plural = config_rs::pluralize::plural(w).map(String::into_bytes);
            let singular = config_rs::pluralize::singular(w).map(String::into_bytes);
            if plural.ok() != field(&v, "plural") || singular.ok() != field(&v, "singular") {
                bad.push(input.to_string());
            }
        } else if let Some(u) = input.strip_prefix("u:") {
            n += 1;
            let mut c = config_rs::Config::new().unwrap_or_default();
            c.dsn.url = u.to_string();
            let got = match c.masked_dsn() {
                Ok(m) => (Some(m.into_bytes()), None),
                Err(e) => (None, Some(e.to_string().into_bytes())),
            };
            let want_err = field(&v, "err");
            let ok = match &want_err {
                Some(e) => got.1.as_ref() == Some(e),
                None => got.0 == field(&v, "masked"),
            };
            if !ok {
                bad.push(format!("{input}: got {got:?}"));
            }
        }
    }
    assert!(n > 2000, "{n} cases");
    assert!(
        bad.is_empty(),
        "{} of {n} differ: {:#?}",
        bad.len(),
        &bad[..bad.len().min(20)]
    );
}

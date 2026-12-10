#[test]
fn deep_nesting() {
    for (n, want) in [
        (10000usize, Ok(())),
        (10001, Err("exceeded max depth".to_string())),
    ] {
        let mut b = vec![b'['; n];
        b.extend(vec![b']'; n]);
        assert_eq!(gojson::check_valid(&b), want, "{n}");
        let mut o = Vec::new();
        for _ in 0..n {
            o.extend_from_slice(b"{\"a\":");
        }
        o.extend_from_slice(b"1");
        o.extend(vec![b'}'; n]);
        assert_eq!(gojson::check_valid(&o), want, "obj {n}");
    }
}

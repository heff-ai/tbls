mod common;

#[test]
#[ignore]
fn list_unsupported() {
    let dir = common::fixtures_dir();
    let cases = common::read_jsonl(&dir.join("cases.jsonl"));
    for (id, r) in common::unsupported_ids(&dir, &cases) {
        let c = cases.iter().find(|c| c["id"] == id.as_str()).unwrap();
        println!("{id}\t{:?}\t{r}", c["value"]);
    }
}

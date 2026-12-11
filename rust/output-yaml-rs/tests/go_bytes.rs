//! ADR-018 (D3), `tbls out -t config` of a schema holding text that is not UTF-8: the
//! `columnComments` keys are sorted as Go's bytes (goccy sorts `map[string]V` keys as Go
//! strings), and a key that needs quoting is `strconv.Quote` of the bytes (`\xNN`). Expected
//! bytes recorded with Go `./tbls out -t config` on a SQLite table with these column names.

use config_rs::Config;
use output_yaml_rs::output_config;
use schema_rs::gostr::from_go_bytes;
use schema_rs::{Column, Schema, Table};

#[test]
fn config_keys_as_go_bytes() {
    let names: [&[u8]; 9] = [
        b"id",
        b"x\xc3",
        "xé".as_bytes(),
        b"x\xc3z",
        "x\u{10ff41}".as_bytes(),
        b"'lit\xf4\x90\x80\x80'",
        b"`\xc3`",
        b"a\\\xff",
        b"x\xc0\xaf",
    ];
    let mut s = Schema::new();
    s.name = "x".into();
    let t = s.push_table(Table {
        name: "t".into(),
        r#type: "table".into(),
        ..Default::default()
    });
    for n in names {
        s.push_column(
            t,
            Column {
                name: from_go_bytes(n).into_owned(),
                r#type: "TEXT".into(),
                nullable: true,
                ..Default::default()
            },
        );
    }
    s.set_holds_go_bytes(true);
    let c = Config::new().expect("config");
    let got = output_config(&c, &s).expect("output");
    let at = got
        .windows(15)
        .position(|w| w == b"columnComments:")
        .expect("columnComments");
    let want: &[u8] = b"columnComments:\n    \"'lit\\xf4\\x90\\x80\\x80'\": column comment required.\n    \"`\\xc3`\": column comment required.\n    \"a\\\\\\xff\": column comment required.\n    id: column comment required.\n    x\xc0\xaf: column comment required.\n    x\xc3: column comment required.\n    x\xc3z: column comment required.\n    x\xc3\xa9: column comment required.\n    x\xf4\x8f\xbd\x81: column comment required.\n";
    assert_eq!(
        String::from_utf8_lossy(&got[at..]),
        String::from_utf8_lossy(want)
    );
    assert_eq!(&got[at..], want);
}

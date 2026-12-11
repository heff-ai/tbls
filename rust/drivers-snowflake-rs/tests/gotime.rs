//! `gotime` against Go 1.27's `time.Unix(...).In(FixedZone).Format(RFC3339Nano)` and
//! `time.Time{}.Add(d)` (fixture `tests/fixtures/gotime_ref.txt`, made by
//! `tests/fixtures/generator/gotime.go.txt`).

use drivers_snowflake_rs::gotime::GoTime;

#[test]
fn matches_go() {
    let data = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/gotime_ref.txt"
    ))
    .unwrap();
    let mut n = 0;
    for line in data.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "U" => {
                let (s, ns, o): (i64, i64, i64) = (
                    f[1].parse().unwrap(),
                    f[2].parse().unwrap(),
                    f[3].parse().unwrap(),
                );
                assert_eq!(GoTime::unix(s, ns).rfc3339_nano(o), f[4], "{line}");
            }
            "A" => {
                let d: i64 = f[1].parse().unwrap();
                assert_eq!(GoTime::default().add(d).rfc3339_nano(0), f[2], "{line}");
            }
            _ => unreachable!(),
        }
        n += 1;
    }
    assert!(n > 1000);
}

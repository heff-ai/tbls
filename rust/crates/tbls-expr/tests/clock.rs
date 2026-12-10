//! `now()` reads the real clock by default (with a monotonic reading, like
//! Go's `time.Now()`); tests inject a fixed clock. Expected values were
//! checked against Go with the probe's `-now` flag.

use std::collections::BTreeMap;
use tbls_expr::{ClockReading, Options, Outcome, is_allowed_to_execute_with};

fn fixed() -> ClockReading {
    // 2026-03-08T06:59:59.123456789Z
    ClockReading {
        sec: 1_772_953_199,
        nsec: 123_456_789,
        mono: None,
    }
}

fn eval(when: &str, opts: &Options) -> Outcome {
    is_allowed_to_execute_with(when, &BTreeMap::new(), opts)
}

#[test]
fn injected_clock_is_exact() {
    let opts = Options {
        clock: Some(fixed),
        tz: Some(Some("America/New_York".into())),
    };
    for when in [
        r#"string(now()) == "2026-03-08 01:59:59.123456789 -0500 EST""#,
        "now().Unix() == 1772953199",
        "now().Nanosecond() == 123456789",
        r#"now().Location().String() == "America/New_York""#,
        r#"now(timezone("Asia/Tokyo")).Format("2006-01-02 15:04 MST") == "2026-03-08 15:59 JST""#,
        r#"string(now() - date("2026-03-08T00:00:00Z")) == "6h59m59.123456789s""#,
        r#"now().Add(duration("2h")).IsDST()"#,
    ] {
        assert_eq!(eval(when, &opts), Outcome::Bool(true), "{when}");
    }
}

#[test]
fn real_clock_has_a_monotonic_reading() {
    let opts = Options {
        clock: None,
        tz: Some(Some("UTC".into())),
    };
    for when in [
        r#"now() > date("2026-01-01")"#,
        r#"now() < date("2200-01-01")"#,
        r#"string(now()) contains " m=+""#,
        r#"now() - now() <= duration("0s")"#,
        r#"now().Location().String() == "UTC""#,
        r#"now(timezone("UTC")).String() endsWith "+0000 UTC""#,
        r#"now().Round(duration("0s")).String() endsWith "+0000 UTC""#,
    ] {
        assert_eq!(eval(when, &opts), Outcome::Bool(true), "{when}");
    }
}

#[test]
fn local_follows_tz_like_go() {
    let unset = Options {
        clock: Some(fixed),
        tz: Some(Some(String::new())),
    };
    assert_eq!(
        eval(r#"now().Location().String() == "UTC""#, &unset),
        Outcome::Bool(true)
    );
    let bogus = Options {
        clock: Some(fixed),
        tz: Some(Some("No/Such_Zone".into())),
    };
    assert_eq!(
        eval(r#"now().Location().String() == "UTC""#, &bogus),
        Outcome::Bool(true)
    );
}

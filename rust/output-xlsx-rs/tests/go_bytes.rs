//! ADR-018 (D3): excl's `OpenSheet` key is `strings.ToLower(NFKC(name))`; Go's NFKC passes
//! bytes that are not UTF-8 through and `strings.ToLower` turns each into U+FFFD, so tables
//! named `a\xc3`, `a\xff` and `a\u{fffd}` share one sheet in Go (`tbls out -t xlsx`, recorded
//! with `./tbls` on a SQLite database holding such table names: they share sheets).

use output_xlsx_rs::excl::Workbook;
use schema_rs::gostr::{Scope, from_go_bytes};

#[test]
fn sheet_keys_of_go_bytes() {
    let _go_bytes = Scope::new(true);
    let mut wb = Workbook::create();
    let open = |wb: &mut Workbook, b: &[u8]| wb.open_sheet(&from_go_bytes(b)).expect("sheet");
    let a = open(&mut wb, b"a\xc3");
    assert_eq!(open(&mut wb, b"a\xff"), a);
    assert_eq!(open(&mut wb, b"a\xc2"), a);
    assert_eq!(open(&mut wb, "a\u{fffd}".as_bytes()), a);
    assert_eq!(open(&mut wb, b"A\x80"), a);
    let az = open(&mut wb, b"a\xc3z");
    assert_ne!(az, a);
    let two = open(&mut wb, b"a\xc0\xaf");
    assert_ne!(two, a);
    assert_eq!(open(&mut wb, b"a\xe2\x82"), two);
    // A valid character keeps its own key.
    let e = open(&mut wb, "a\u{e9}".as_bytes());
    assert!(e != a && e != az && e != two);
}

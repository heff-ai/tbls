//! go-sql-driver's default logger: `log.New(os.Stderr, "[mysql] ", log.Ldate|log.Ltime)`,
//! i.e. `[mysql] 2006/01/02 15:04:05 <message>` in Go's `time.Local`, written to stderr as
//! Go writes it (`gostdio`).

use schema_rs::Result;

/// One log line (without the newline) for `msg`, timestamped now.
pub(crate) fn line(msg: &str) -> Result<String> {
    let t = tbls_expr::gotime::now();
    let stamp = String::from_utf8_lossy(&t.format(b"2006/01/02 15:04:05")).into_owned();
    Ok(format!("[mysql] {stamp} {msg}"))
}

/// `Logger.Print`: the line and a newline on stderr, after Go's init-time lines.
pub(crate) fn print(line: &str) {
    goslog::prelude::flush();
    let mut b = schema_rs::gostr::unescape(line).into_owned();
    b.push(b'\n');
    gostdio::print(gostdio::Stream::Stderr, &b);
}

#[cfg(test)]
mod tests {
    #[test]
    fn stamps() {
        let l = super::line("x").unwrap_or_default();
        // [mysql] 2006/01/02 15:04:05 x
        assert_eq!(l.len(), "[mysql] 2006/01/02 15:04:05 x".len(), "{l}");
        assert!(l.starts_with("[mysql] ") && l.ends_with(" x"));
        assert_eq!(&l[12..13], "/");
    }
}

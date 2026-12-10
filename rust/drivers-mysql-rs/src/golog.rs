//! go-sql-driver's default logger: `log.New(os.Stderr, "[mysql] ", log.Ldate|log.Ltime)`,
//! i.e. `[mysql] 2006/01/02 15:04:05 <message>` in Go's `time.Local`.

use std::time::{SystemTime, UNIX_EPOCH};

use schema_rs::{Error, Result};

/// One log line (without the newline) for `msg`, timestamped now.
pub(crate) fn line(msg: &str) -> Result<String> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| Error::Unsupported(format!("clock before 1970: {e}")))?
        .as_secs();
    let secs = i64::try_from(secs).map_err(|_| Error::Unsupported("clock overflow".into()))?;
    let t = gohttp::gotime::format_local_rfc3339(secs).map_err(crate::tls::from_http)?;
    Ok(format!("[mysql] {} {msg}", stamp(&t)?))
}

/// `2006-01-02T15:04:05Z07:00` to `2006/01/02 15:04:05`.
fn stamp(rfc3339: &str) -> Result<String> {
    let bad = || Error::Unsupported(format!("unexpected time {rfc3339:?}"));
    let (date, rest) = rfc3339.split_once('T').ok_or_else(bad)?;
    let time = rest.get(..8).ok_or_else(bad)?;
    if date.len() != 10 {
        return Err(bad());
    }
    Ok(format!("{} {time}", date.replace('-', "/")))
}

#[cfg(test)]
mod tests {
    #[test]
    fn stamps() {
        assert_eq!(
            super::stamp("2026-12-10T21:30:45+09:00").ok().as_deref(),
            Some("2026/12/10 21:30:45")
        );
        assert_eq!(
            super::stamp("2026-12-10T01:02:03Z").ok().as_deref(),
            Some("2026/12/10 01:02:03")
        );
    }
}

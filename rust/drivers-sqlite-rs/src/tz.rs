//! Go 1.27.3's `time.LoadLocation` (go-sqlite3 validates `_loc` with it), with the zone
//! names of the embedded tzdata of the `timetzdata` builds (`tznames.txt`, the same list as
//! `drivers-mysql-rs`).

use schema_rs::{Error, Result};

const EMBEDDED_ZONES: &str = include_str!("tznames.txt");

fn go(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

/// Go `time.LoadLocation(name)`: `Ok` where Go returns a location, Go's error otherwise.
pub(crate) fn load_location(name: &str) -> Result<()> {
    if name.is_empty() || name == "UTC" || name == "Local" {
        return Ok(());
    }
    if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
        return Err(go("time: invalid location name"));
    }
    if std::env::var_os("ZONEINFO").is_some_and(|v| !v.is_empty()) {
        return Err(Error::Unsupported(
            "time.LoadLocation with ZONEINFO set".into(),
        ));
    }
    let mut first_err: Option<String> = None;
    for dir in [
        "/usr/share/zoneinfo/",
        "/usr/share/lib/zoneinfo/",
        "/usr/lib/locale/TZ/",
        "/etc/zoneinfo",
    ] {
        let path = format!("{dir}/{name}");
        let err = if name.contains('\0') {
            "invalid argument".to_string()
        } else {
            match std::fs::read(&path) {
                Ok(data) => {
                    if data.len() > 10 << 20 {
                        return Err(Error::Unsupported(format!("zone file {path} too large")));
                    }
                    if data.starts_with(b"TZif") {
                        return Ok(());
                    }
                    "malformed time zone information".to_string()
                }
                Err(e) => match e.raw_os_error() {
                    Some(2) => continue, // ENOENT
                    Some(n) => gosys::errno::errno_text(i64::from(n)).ok_or_else(|| {
                        Error::Unsupported(format!("no Go text for errno {n}"))
                    })?,
                    None => {
                        return Err(Error::Unsupported(format!("reading {path}: {e}")));
                    }
                },
            }
        };
        if first_err.is_none() {
            first_err = Some(err);
        }
    }
    if EMBEDDED_ZONES.lines().any(|l| l == name) {
        return Ok(());
    }
    if let Some(e) = first_err {
        return Err(go(e));
    }
    if std::env::var_os("GOROOT").is_some() {
        return Err(Error::Unsupported(
            "time.LoadLocation reads $GOROOT/lib/time/zoneinfo.zip".into(),
        ));
    }
    Err(go(format!("unknown time zone {name}")))
}

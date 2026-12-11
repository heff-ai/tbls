//! Go 1.27.3's `time.LoadLocation` (go-sqlite3 validates `_loc` with it), with the zone
//! names of the embedded tzdata of the `timetzdata` builds (`tznames.txt`, the same list as
//! `drivers-mysql-rs`): `$ZONEINFO` (a zip file), the system zoneinfo directories, the
//! embedded tzdata, then `$GOROOT/lib/time/zoneinfo.zip`.

use schema_rs::{Error, Result};

const EMBEDDED_ZONES: &str = include_str!("tznames.txt");

/// `maxFileSize` of time/sys_unix.go.
const MAX_FILE_SIZE: usize = 10 << 20;

const ENOENT: i32 = 2;

fn go(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

/// Why a zone source gave no data: not there (`syscall.ENOENT`, skipped), or Go's error text.
enum Miss {
    NotFound,
    Err(String),
}

fn errno_miss(e: &std::io::Error) -> Miss {
    match e.raw_os_error() {
        Some(ENOENT) => Miss::NotFound,
        Some(n) => Miss::Err(crate::open::go_errno(n)),
        None => Miss::Err(e.to_string()),
    }
}

/// `readFile`: the whole file, `time: file X is too large` past 10 MiB.
/// The file name of `path`, whose escapes (`schema_rs::gostr`, from a DSN value that is not
/// UTF-8) are Go's bytes.
fn os_path(path: &str) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&schema_rs::gostr::unescape(
            path,
        )))
    }
    #[cfg(not(unix))]
    {
        std::path::PathBuf::from(path)
    }
}

fn read_file(path: &str) -> std::result::Result<Vec<u8>, Miss> {
    use std::io::Read;
    let mut f = std::fs::File::open(os_path(path)).map_err(|e| errno_miss(&e))?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match f.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                out.extend_from_slice(buf.get(..n).unwrap_or_default());
                if out.len() > MAX_FILE_SIZE {
                    return Err(Miss::Err(format!("time: file {path} is too large")));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(errno_miss(&e)),
        }
    }
}

/// `LoadLocationFromTZData`'s acceptance of the data (`malformed time zone information`).
fn tz_data(data: &[u8]) -> std::result::Result<(), Miss> {
    if data.starts_with(b"TZif") {
        Ok(())
    } else {
        Err(Miss::Err("malformed time zone information".into()))
    }
}

/// `loadTzinfoFromZip`: the stored (uncompressed) entry `name` of the zip file `zip`.
fn zip_entry(zip: &str, name: &str) -> std::result::Result<Vec<u8>, Miss> {
    use std::io::{Read, Seek, SeekFrom};
    let corrupt = || Miss::Err(format!("corrupt zip file {zip}"));
    let mut f = std::fs::File::open(zip).map_err(|e| errno_miss(&e))?;
    let mut pread = |off: SeekFrom, n: usize| -> std::result::Result<Vec<u8>, Miss> {
        let mut b = vec![0u8; n];
        f.seek(off)
            .and_then(|_| f.read_exact(&mut b))
            .map_err(|_| corrupt())?;
        Ok(b)
    };
    let get2 = |b: &[u8], at: usize| -> usize {
        b.get(at..at + 2)
            .map(|x| usize::from(u16::from_le_bytes([x[0], x[1]])))
            .unwrap_or(0)
    };
    let get4 = |b: &[u8], at: usize| -> u64 {
        b.get(at..at + 4)
            .map(|x| u64::from(u32::from_le_bytes([x[0], x[1], x[2], x[3]])))
            .unwrap_or(0)
    };
    let tail = pread(SeekFrom::End(-22), 22)?;
    if get4(&tail, 0) != 0x0605_4b50 {
        return Err(corrupt());
    }
    let n = get2(&tail, 10);
    let size = usize::try_from(get4(&tail, 12)).map_err(|_| corrupt())?;
    let off = get4(&tail, 16);
    let mut buf = pread(SeekFrom::Start(off), size)?;
    for _ in 0..n {
        if get4(&buf, 0) != 0x0201_4b50 {
            break;
        }
        let meth = get2(&buf, 10);
        let size = usize::try_from(get4(&buf, 24)).map_err(|_| corrupt())?;
        let namelen = get2(&buf, 28);
        let xlen = get2(&buf, 30);
        let fclen = get2(&buf, 32);
        let off = get4(&buf, 42);
        let zname = buf.get(46..46 + namelen).unwrap_or_default().to_vec();
        buf = buf
            .get(46 + namelen + xlen + fclen..)
            .unwrap_or_default()
            .to_vec();
        if *zname != *schema_rs::gostr::unescape(name) {
            continue;
        }
        if meth != 0 {
            return Err(Miss::Err(format!(
                "unsupported compression for {name} in {zip}"
            )));
        }
        let h = pread(SeekFrom::Start(off), 30 + namelen)?;
        if get4(&h, 0) != 0x0403_4b50
            || get2(&h, 8) != meth
            || get2(&h, 26) != namelen
            || h.get(30..30 + namelen) != Some(&*schema_rs::gostr::unescape(name))
        {
            return Err(corrupt());
        }
        let xlen = get2(&h, 28);
        let start = off + 30 + u64::try_from(namelen + xlen).map_err(|_| corrupt())?;
        return pread(SeekFrom::Start(start), size);
    }
    Err(Miss::NotFound)
}

/// Go `time.LoadLocation(name)`: `Ok` where Go returns a location, Go's error otherwise.
pub(crate) fn load_location(name: &str) -> Result<()> {
    if name.is_empty() || name == "UTC" || name == "Local" {
        return Ok(());
    }
    if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
        return Err(go("time: invalid location name"));
    }
    let mut first_err: Option<String> = None;
    // $ZONEINFO (read once per process in Go; the environment does not change here).
    if let Some(zi) = std::env::var_os("ZONEINFO").filter(|v| !v.is_empty()) {
        let zi = zi.to_string_lossy().into_owned();
        match zip_entry(&zi, name).and_then(|d| tz_data(&d)) {
            Ok(()) => return Ok(()),
            Err(Miss::Err(e)) => first_err = Some(e),
            Err(Miss::NotFound) => {}
        }
    }
    // loadLocation(name, platformZoneSources).
    let mut source_err: Option<String> = None;
    for dir in [
        "/usr/share/zoneinfo/",
        "/usr/share/lib/zoneinfo/",
        "/usr/lib/locale/TZ/",
        "/etc/zoneinfo",
    ] {
        let path = format!("{dir}/{name}");
        let r = if name.contains('\0') {
            Err(Miss::Err(crate::open::go_errno(22)))
        } else {
            read_file(&path).and_then(|d| tz_data(&d))
        };
        match r {
            Ok(()) => return Ok(()),
            Err(Miss::NotFound) => {}
            Err(Miss::Err(e)) => {
                if source_err.is_none() {
                    source_err = Some(e);
                }
            }
        }
    }
    if EMBEDDED_ZONES.lines().any(|l| l == name) {
        return Ok(());
    }
    // gorootZoneSource: runtime.GOROOT() is $GOROOT (the release builds use -trimpath).
    if let Some(root) = std::env::var_os("GOROOT").filter(|v| !v.is_empty()) {
        let zip = format!("{}/lib/time/zoneinfo.zip", root.to_string_lossy());
        match zip_entry(&zip, name).and_then(|d| tz_data(&d)) {
            Ok(()) => return Ok(()),
            Err(Miss::Err(e)) => {
                if source_err.is_none() {
                    source_err = Some(e);
                }
            }
            Err(Miss::NotFound) => {}
        }
    }
    let err = source_err.unwrap_or_else(|| format!("unknown time zone {name}"));
    Err(go(first_err.unwrap_or(err)))
}

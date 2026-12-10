//! What gosnowflake reports about the client in the login request's `CLIENT_ENVIRONMENT`
//! (`newAuthRequestClientEnvironment`, `internal/os`, `internal/compilation`), computed the
//! same way Go does on Linux.

use std::collections::BTreeMap;

use crate::errors::{Result, unsupported};

/// The fields that do not depend on the configuration.
#[derive(Debug, Clone, Default)]
pub struct ClientEnv {
    pub os: String,
    pub os_version: String,
    pub os_details: Option<BTreeMap<String, String>>,
    pub isa: String,
    pub linking_mode: String,
    pub libc_family: String,
    pub libc_version: String,
}

pub fn client_env() -> Result<ClientEnv> {
    if std::env::consts::OS != "linux" {
        // internal/os and internal/compilation report nothing outside Linux (no OS
        // details, no libc, `unknown` linking).
        return Ok(ClientEnv {
            os: crate::rest::goos().to_string(),
            os_version: os_version()?,
            os_details: None,
            isa: crate::rest::goarch().to_string(),
            linking_mode: "unknown".to_string(),
            libc_family: String::new(),
            libc_version: String::new(),
        });
    }
    let (family, version) = libc_info();
    Ok(ClientEnv {
        os: crate::rest::goos().to_string(),
        os_version: os_version()?,
        os_details: read_os_release("/etc/os-release"),
        isa: crate::rest::goarch().to_string(),
        linking_mode: linking_mode(),
        libc_family: family,
        libc_version: version,
    })
}

/// `getOSVersion` on Linux: `uname` sysname + "-" + release (Go panics if uname fails),
/// read from procfs (the kernel's `utsname` fields).
#[cfg(target_os = "linux")]
fn os_version() -> Result<String> {
    let read = |p: &str| -> Result<String> {
        std::fs::read_to_string(p)
            .map(|s| s.trim_end_matches('\n').to_string())
            .map_err(|e| unsupported(format!("reading {p}: {e}")))
    };
    Ok(format!(
        "{}-{}",
        read("/proc/sys/kernel/ostype")?,
        read("/proc/sys/kernel/osrelease")?
    ))
}

/// `getOSVersion` on other Unix systems (`unix.Uname`, through rustix: libc on macOS).
#[cfg(all(unix, not(target_os = "linux")))]
fn os_version() -> Result<String> {
    let u = rustix::system::uname();
    // unix.ByteSliceToString: up to the first NUL (CStr), bytes as they are.
    let s = |c: &std::ffi::CStr| String::from_utf8_lossy(c.to_bytes()).into_owned();
    Ok(format!("{}-{}", s(u.sysname()), s(u.release())))
}

/// `getWindowsOSVersion`: the `CurrentVersion` registry key's values.
#[cfg(windows)]
fn os_version() -> Result<String> {
    Ok(crate::winreg::windows_os_version())
}

#[cfg(not(any(unix, windows)))]
fn os_version() -> Result<String> {
    Err(unsupported("CLIENT_ENVIRONMENT OS_VERSION on this OS"))
}

const OS_RELEASE_KEYS: [&str; 8] = [
    "NAME",
    "PRETTY_NAME",
    "ID",
    "IMAGE_ID",
    "IMAGE_VERSION",
    "BUILD_ID",
    "VERSION",
    "VERSION_ID",
];

/// `readOsRelease`.
pub fn read_os_release(path: &str) -> Option<BTreeMap<String, String>> {
    let data = std::fs::read(path).ok()?;
    let text = String::from_utf8_lossy(&data);
    let mut out = BTreeMap::new();
    // bufio.Scanner splits on '\n' and drops a trailing '\r'.
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw).trim();
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        if !OS_RELEASE_KEYS.contains(&k) {
            continue;
        }
        out.insert(k.to_string(), unquote_os_release_value(v));
    }
    if out.is_empty() { None } else { Some(out) }
}

fn unquote_os_release_value(s: &str) -> String {
    let b = s.as_bytes();
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') {
        let q = b[0] as char;
        if let Some(end) = s[1..].find(q) {
            return s[1..1 + end].to_string();
        }
    }
    s.to_string()
}

/// `CheckDynamicLinking` on `/proc/self/exe`: an error leaves the zero value
/// (`static`).
fn linking_mode() -> String {
    let Ok(data) = std::fs::read("/proc/self/exe") else {
        return "static".to_string();
    };
    match elf_has_interp(&data) {
        Some(true) => "dynamic".to_string(),
        _ => "static".to_string(),
    }
}

struct Elf<'a> {
    d: &'a [u8],
    is64: bool,
    le: bool,
}

impl Elf<'_> {
    fn u16(&self, at: usize) -> Option<u64> {
        let s = self.d.get(at..at + 2)?;
        Some(u64::from(if self.le {
            u16::from_le_bytes([s[0], s[1]])
        } else {
            u16::from_be_bytes([s[0], s[1]])
        }))
    }
    fn u32(&self, at: usize) -> Option<u64> {
        let s = self.d.get(at..at + 4)?;
        let a = [s[0], s[1], s[2], s[3]];
        Some(u64::from(if self.le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }))
    }
    fn u64(&self, at: usize) -> Option<u64> {
        let s = self.d.get(at..at + 8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Some(if self.le {
            u64::from_le_bytes(a)
        } else {
            u64::from_be_bytes(a)
        })
    }
    fn addr(&self, at: usize) -> Option<u64> {
        if self.is64 {
            self.u64(at)
        } else {
            self.u32(at)
        }
    }
}

fn elf(d: &[u8]) -> Option<Elf<'_>> {
    if d.get(0..4)? != b"\x7fELF" {
        return None;
    }
    Some(Elf {
        d,
        is64: *d.get(4)? == 2,
        le: *d.get(5)? == 1,
    })
}

fn elf_has_interp(d: &[u8]) -> Option<bool> {
    let e = elf(d)?;
    let (phoff, phentsize, phnum) = if e.is64 {
        (e.u64(0x20)?, e.u16(0x36)?, e.u16(0x38)?)
    } else {
        (e.u32(0x1c)?, e.u16(0x2a)?, e.u16(0x2c)?)
    };
    for i in 0..phnum {
        let at = usize::try_from(phoff + i * phentsize).ok()?;
        if e.u32(at)? == 3 {
            return Some(true);
        }
    }
    Some(false)
}

/// `GetLibcInfo` (Linux).
fn libc_info() -> (String, String) {
    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
        return (String::new(), String::new());
    };
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let path = fields[fields.len() - 1];
        if path.contains("musl") {
            return ("musl".to_string(), musl_version(path));
        }
        if path.contains("libc.so.6") {
            return ("glibc".to_string(), glibc_version(path));
        }
    }
    (String::new(), String::new())
}

fn musl_version(path: &str) -> String {
    let Ok(data) = std::fs::read(path) else {
        return String::new();
    };
    let data = &data[..data.len().min(1 << 20)];
    let text = String::from_utf8_lossy(data);
    let mut rest: &str = &text;
    while let Some(i) = rest.find("Version ") {
        let tail = &rest[i + 8..];
        let ver: String = tail
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let parts: Vec<&str> = ver.split('.').collect();
        if parts.len() >= 3 && parts[..3].iter().all(|p| !p.is_empty()) {
            return parts[..3].join(".");
        }
        rest = tail;
    }
    String::new()
}

fn glibc_version(path: &str) -> String {
    let Ok(data) = std::fs::read(path) else {
        return String::new();
    };
    let names = elf_verdef_names(&data).unwrap_or_default();
    let mut best = String::new();
    for n in names {
        let Some(v) = n.strip_prefix("GLIBC_") else {
            continue;
        };
        let parts: Vec<&str> = v.split('.').collect();
        let ok = (parts.len() == 2 || parts.len() == 3)
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()));
        if ok && (best.is_empty() || compare_versions(v, &best) > 0) {
            best = v.to_string();
        }
    }
    best
}

fn compare_versions(a: &str, b: &str) -> i32 {
    let pa: Vec<i64> = a.split('.').map(|x| x.parse().unwrap_or(0)).collect();
    let pb: Vec<i64> = b.split('.').map(|x| x.parse().unwrap_or(0)).collect();
    for i in 0..pa.len().max(pb.len()) {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        if va != vb {
            return if va < vb { -1 } else { 1 };
        }
    }
    0
}

/// The names `(*elf.File).DynamicVersions` returns (first auxiliary name of every
/// `SHT_GNU_verdef` entry).
fn elf_verdef_names(d: &[u8]) -> Option<Vec<String>> {
    let e = elf(d)?;
    let (shoff, shentsize, shnum) = if e.is64 {
        (e.u64(0x28)?, e.u16(0x3a)?, e.u16(0x3c)?)
    } else {
        (e.u32(0x20)?, e.u16(0x2e)?, e.u16(0x30)?)
    };
    let sh = |i: u64| -> Option<(u64, u64, u64, u64)> {
        let at = usize::try_from(shoff + i * shentsize).ok()?;
        let ty = e.u32(at + 4)?;
        let (off, size, link) = if e.is64 {
            (e.u64(at + 0x18)?, e.u64(at + 0x20)?, e.u32(at + 0x28)?)
        } else {
            (e.u32(at + 0x10)?, e.u32(at + 0x14)?, e.u32(at + 0x18)?)
        };
        Some((ty, off, size, link))
    };
    for i in 0..shnum {
        let (ty, off, size, link) = sh(i)?;
        if ty != 0x6fff_fffd {
            continue;
        }
        let (_, str_off, str_size, _) = sh(link)?;
        let strtab =
            d.get(usize::try_from(str_off).ok()?..usize::try_from(str_off + str_size).ok()?)?;
        let name_at = |o: u64| -> Option<String> {
            let s = strtab.get(usize::try_from(o).ok()?..)?;
            let end = s.iter().position(|&b| b == 0)?;
            Some(String::from_utf8_lossy(&s[..end]).into_owned())
        };
        let mut names = Vec::new();
        let mut p = off;
        let end = off + size;
        while p < end {
            let at = usize::try_from(p).ok()?;
            let cnt = e.u16(at + 6)?;
            let aux = e.u32(at + 12)?;
            let next = e.u32(at + 16)?;
            if cnt > 0 {
                let a = usize::try_from(p + aux).ok()?;
                names.push(name_at(e.u32(a)?)?);
            }
            if next == 0 {
                break;
            }
            p += next;
        }
        let _ = e.addr(0);
        return Some(names);
    }
    Some(Vec::new())
}

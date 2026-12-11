//! What `db.Ping()` does with go-sqlite3 v1.14.53 before the driver's first query:
//! `SQLiteDriver.Open` (the DSN parameters, their validation errors and the pragmas it runs)
//! and SQLite 3.54.1's `sqlite3_open_v2(dsn, FULLMUTEX | READWRITE | CREATE | URI, vfs)`
//! with the unix VFS (`sqlite3ParseUri`, `unixFullPathname`, `unixOpen`, and the read-only
//! and locking rules the first read applies).
//!
//! Every error is Go's `err.Error()`: SQLite's message, plus `": "` and the OS errno text
//! where go-sqlite3 appends `sqlite3_system_errno` (`SQLITE_CANTOPEN`, `SQLITE_IOERR`).
//! What this module cannot be sure to answer like go-sqlite3 is `Unsupported`; in particular
//! everything that would make SQLite write to the database (a journal mode change, an
//! auto-vacuum change) or wait on another process's lock.

use std::path::PathBuf;

use datasource_rs::neturl::{self, Values};
use schema_rs::{Error, Result};
use sqlite_catalog::OpenOptions;

fn go(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

/// Where the opened connection reads from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// An in-memory or temporary database (`:memory:`, `""`, `mode=memory`, `vfs=memdb`): it
    /// is empty when the driver first reads it.
    Memory,
    /// A database file (the full path SQLite opened, symbolic links resolved).
    File(PathBuf),
}

/// The result of a successful open.
#[derive(Debug, Clone)]
pub(crate) struct Opened {
    pub(crate) target: Target,
    pub(crate) opts: OpenOptions,
}

/// Go's `strings.ToUpper` for matching against ASCII words: besides ASCII, only `ı` and `ſ`
/// upper-case to ASCII letters (Unicode simple case mapping).
fn go_upper(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'ı' => 'I',
            'ſ' => 'S',
            c => c.to_ascii_uppercase(),
        })
        .collect()
}

/// Go's `strings.ToLower` for matching against ASCII words: besides ASCII, only `K` (Kelvin
/// sign) and `İ` lower-case to ASCII letters.
fn go_lower(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\u{212A}' => 'k',
            'İ' => 'i',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// Go `strconv.ParseInt(s, 10, 64)` / `strconv.Atoi(s)`; the error is Go's text
/// (`strconv.ParseInt: parsing "x": invalid syntax`). Like Go's `ParseUint`, the digits
/// are read left to right and an overflow is reported as soon as it happens, before a later
/// byte that is not a digit (`99999999999999999999x` is out of range, not a syntax error).
fn parse_int(s: &str, func: &str) -> Result<i64> {
    let quoted = gojson::quote::quote(s).ok_or_else(|| unsupported("strconv.Quote"))?;
    let syntax = || format!("strconv.{func}: parsing {quoted}: invalid syntax");
    let range = || format!("strconv.{func}: parsing {quoted}: value out of range");
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'+') => (false, &s[1..]),
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() {
        return Err(Error::Go(syntax()));
    }
    // ParseUint(digits, 10, 64): cutoff = maxUint64/10 + 1.
    const CUTOFF: u64 = u64::MAX / 10 + 1;
    let mut n: u64 = 0;
    for b in digits.bytes() {
        if !b.is_ascii_digit() {
            return Err(Error::Go(syntax()));
        }
        if n >= CUTOFF {
            return Err(Error::Go(range()));
        }
        n *= 10;
        let Some(n1) = n.checked_add(u64::from(b - b'0')) else {
            return Err(Error::Go(range()));
        };
        n = n1;
    }
    // ParseInt's range check on the unsigned value.
    const INT_CUTOFF: u64 = 1 << 63;
    if (!neg && n >= INT_CUTOFF) || (neg && n > INT_CUTOFF) {
        return Err(Error::Go(range()));
    }
    let v = i128::from(n);
    i64::try_from(if neg { -v } else { v }).map_err(|_| Error::Go(range()))
}

/// The tri-state boolean parameters (`-1` unset, `0`, `1`).
fn go_bool(params: &Values, key: &str, name: &str) -> Result<i32> {
    let val = neturl::values_get(params, key);
    if val.is_empty() {
        return Ok(-1);
    }
    match go_lower(val).as_str() {
        "0" | "no" | "false" | "off" => Ok(0),
        "1" | "yes" | "true" | "on" => Ok(1),
        _ => Err(go(format!(
            "Invalid {name}: {val}, expecting boolean value of '0 1 false true no yes off on'"
        ))),
    }
}

/// go-sqlite3's `pkey` dance: the alias wins when both are present; `params.Get("")` when
/// neither is (a `=value` pair in the query has the empty key).
fn pkey<'a>(params: &Values, long: &'a str, short: &'a str) -> &'a str {
    if params.contains_key(short) {
        short
    } else if params.contains_key(long) {
        long
    } else {
        ""
    }
}

/// The parameters of `SQLiteDriver.Open` that change what this port does.
#[derive(Debug, Default)]
struct GoParams {
    auth_create: bool,
    auth_user: String,
    auth_pass: String,
    auth_crypt: String,
    auth_salt: String,
    /// `-1` unset, else 0, 1 or 2.
    auto_vacuum: i32,
    /// `""` unset, else the upper-cased mode.
    journal_mode: String,
    locking_exclusive: bool,
    vfs: String,
}

/// `SQLiteDriver.Open` up to `sqlite3_open_v2`: the parameters and their errors, and the
/// name SQLite opens.
fn go_params(dsn: &str) -> Result<(GoParams, &str)> {
    let mut p = GoParams {
        auto_vacuum: -1,
        ..GoParams::default()
    };
    let Some(pos) = dsn.find('?').filter(|&pos| pos >= 1) else {
        return Ok((p, dsn));
    };
    let (params, err) = neturl::parse_query(&dsn[pos + 1..]).map_err(|e| match e {
        datasource_rs::Error::Go(m) | datasource_rs::Error::Unsupported(m) => unsupported(m),
    })?;
    if let Some(e) = err {
        return Err(go(e));
    }
    let get = |k: &str| neturl::values_get(&params, k);

    p.auth_create = params.contains_key("_auth");
    p.auth_user = get("_auth_user").to_string();
    p.auth_pass = get("_auth_pass").to_string();
    p.auth_crypt = get("_auth_crypt").to_string();
    p.auth_salt = get("_auth_salt").to_string();

    let val = get("_loc");
    if !val.is_empty() && go_lower(val) != "auto" {
        crate::tz::load_location(val).map_err(|e| match e {
            Error::Go(m) => go(format!("Invalid _loc: {val}: {m}")),
            other => other,
        })?;
    }
    let val = get("_mutex");
    if !val.is_empty() && !matches!(go_lower(val).as_str(), "no" | "full") {
        return Err(go(format!("Invalid _mutex: {val}")));
    }
    let val = get("_txlock");
    if !val.is_empty()
        && !matches!(
            go_lower(val).as_str(),
            "immediate" | "exclusive" | "deferred"
        )
    {
        return Err(go(format!("Invalid _txlock: {val}")));
    }
    let val = get(pkey(&params, "_auto_vacuum", "_vacuum"));
    if !val.is_empty() {
        p.auto_vacuum = match go_lower(val).as_str() {
            "0" | "none" => 0,
            "1" | "full" => 1,
            "2" | "incremental" => 2,
            _ => {
                return Err(go(format!(
                    "Invalid _auto_vacuum: {val}, expecting value of '0 NONE 1 FULL 2 INCREMENTAL'"
                )));
            }
        };
    }
    let val = get(pkey(&params, "_busy_timeout", "_timeout"));
    if !val.is_empty() {
        parse_int(val, "ParseInt")
            .map_err(|e| prefix_go(e, &format!("Invalid _busy_timeout: {val}: ")))?;
    }
    go_bool(
        &params,
        pkey(&params, "_case_sensitive_like", "_cslike"),
        "_case_sensitive_like",
    )?;
    go_bool(
        &params,
        pkey(&params, "_defer_foreign_keys", "_defer_fk"),
        "_defer_foreign_keys",
    )?;
    go_bool(
        &params,
        pkey(&params, "_foreign_keys", "_fk"),
        "_foreign_keys",
    )?;
    go_bool(
        &params,
        "_ignore_check_constraints",
        "_ignore_check_constraints",
    )?;
    let val = get(pkey(&params, "_journal_mode", "_journal"));
    if !val.is_empty() {
        let up = go_upper(val);
        match up.as_str() {
            "DELETE" | "TRUNCATE" | "PERSIST" | "MEMORY" | "OFF" | "WAL" => p.journal_mode = up,
            _ => {
                return Err(go(format!(
                    "Invalid _journal: {val}, expecting value of 'DELETE TRUNCATE PERSIST MEMORY WAL OFF'"
                )));
            }
        }
    }
    let val = get(pkey(&params, "_locking_mode", "_locking"));
    if !val.is_empty() {
        match go_upper(val).as_str() {
            "NORMAL" => {}
            "EXCLUSIVE" => p.locking_exclusive = true,
            _ => {
                return Err(go(format!(
                    "Invalid _locking_mode: {val}, expecting value of 'NORMAL EXCLUSIVE"
                )));
            }
        }
    }
    go_bool(&params, "_query_only", "_query_only")?;
    go_bool(
        &params,
        pkey(&params, "_recursive_triggers", "_rt"),
        "_recursive_triggers",
    )?;
    let val = get("_secure_delete");
    if !val.is_empty()
        && !matches!(
            go_lower(val).as_str(),
            "0" | "no" | "false" | "off" | "1" | "yes" | "true" | "on" | "fast"
        )
    {
        return Err(go(format!(
            "Invalid _secure_delete: {val}, expecting boolean value of '0 1 false true no yes off on fast'"
        )));
    }
    let val = get(pkey(&params, "_synchronous", "_sync"));
    if !val.is_empty()
        && !matches!(
            go_upper(val).as_str(),
            "0" | "OFF" | "1" | "NORMAL" | "2" | "FULL" | "3" | "EXTRA"
        )
    {
        return Err(go(format!(
            "Invalid _synchronous: {val}, expecting value of '0 OFF 1 NORMAL 2 FULL 3 EXTRA'"
        )));
    }
    go_bool(&params, "_writable_schema", "_writable_schema")?;
    let val = get("_cache_size");
    if !val.is_empty() {
        parse_int(val, "ParseInt")
            .map_err(|e| prefix_go(e, &format!("Invalid _cache_size: {val}: ")))?;
    }
    let val = get("_stmt_cache_size");
    if !val.is_empty() {
        let n = parse_int(val, "Atoi")
            .map_err(|e| prefix_go(e, &format!("Invalid _stmt_cache_size: {val}: ")))?;
        if n < 0 {
            return Err(go(format!(
                "Invalid _stmt_cache_size: {val}, expecting non-negative integer"
            )));
        }
    }
    p.vfs = get("vfs").to_string();
    let name = if dsn.starts_with("file:") {
        dsn
    } else {
        &dsn[..pos]
    };
    Ok((p, name))
}

fn prefix_go(e: Error, prefix: &str) -> Error {
    match e {
        Error::Go(m) => go(format!("{prefix}{m}")),
        other => other,
    }
}

/// The VFSes of the Go build on unix (`sqlite3_os_init` without
/// `SQLITE_ENABLE_LOCKING_STYLE`, plus `memdb`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Vfs {
    Unix,
    UnixNone,
    UnixDotfile,
    UnixExcl,
    Memdb,
}

fn find_vfs(name: Option<&[u8]>) -> Option<Vfs> {
    match name {
        None => Some(Vfs::Unix),
        Some(b"unix") => Some(Vfs::Unix),
        Some(b"unix-none") => Some(Vfs::UnixNone),
        Some(b"unix-dotfile") => Some(Vfs::UnixDotfile),
        Some(b"unix-excl") => Some(Vfs::UnixExcl),
        Some(b"memdb") => Some(Vfs::Memdb),
        Some(_) => None,
    }
}

const OPEN_READONLY: u32 = 0x1;
const OPEN_READWRITE: u32 = 0x2;
const OPEN_CREATE: u32 = 0x4;
const OPEN_MEMORY: u32 = 0x80;

/// What `sqlite3ParseUri` makes of the name.
struct Uri {
    /// The file name (percent-decoded).
    file: Vec<u8>,
    /// The query parameters in order (percent-decoded).
    params: Vec<(Vec<u8>, Vec<u8>)>,
    flags: u32,
    /// `vfs=` from the URI.
    vfs: Option<Vec<u8>>,
}

impl Uri {
    /// `sqlite3_uri_parameter`: the first parameter of that name.
    fn param(&self, name: &str) -> Option<&[u8]> {
        self.params
            .iter()
            .find(|(k, _)| k.as_slice() == name.as_bytes())
            .map(|(_, v)| v.as_slice())
    }

    /// `sqlite3_uri_boolean(z, name, 0)`.
    fn boolean(&self, name: &str) -> Result<bool> {
        let Some(z) = self.param(name) else {
            return Ok(false);
        };
        get_boolean(z)
    }
}

/// `sqlite3GetBoolean(z, 0)` (`getSafetyLevel(z, 1, 0) != 0`): a value starting with a
/// digit is `sqlite3Atoi(z) != 0` (SQLite 3.54.1 compares the whole `int`, so `256` is
/// true), otherwise one of the words `on`, `yes`, `true`.
fn get_boolean(z: &[u8]) -> Result<bool> {
    if z.first().is_some_and(u8::is_ascii_digit) {
        return Ok(sqlite3_atoi(z) != 0);
    }
    let lower = z.to_ascii_lowercase();
    Ok(matches!(lower.as_slice(), b"on" | b"yes" | b"true"))
}

/// `sqlite3Atoi`: `sqlite3GetInt32` (decimal or `0x` hexadecimal, 0 when it fails).
fn sqlite3_atoi(z: &[u8]) -> i32 {
    let at = |i: usize| z.get(i).copied().unwrap_or(0);
    let mut i = 0;
    let mut neg = false;
    if at(0) == b'-' {
        neg = true;
        i = 1;
    } else if at(0) == b'+' {
        i = 1;
    } else if at(0) == b'0' && matches!(at(1), b'x' | b'X') && at(2).is_ascii_hexdigit() {
        i = 2;
        while at(i) == b'0' {
            i += 1;
        }
        let mut u: u32 = 0;
        let mut k = 0;
        while k < 8 && at(i + k).is_ascii_hexdigit() {
            u = u * 16 + u32::from(hexval(at(i + k)).unwrap_or(0));
            k += 1;
        }
        if u & 0x8000_0000 == 0 && !at(i + k).is_ascii_hexdigit() {
            return i32::try_from(u).unwrap_or(0);
        }
        return 0;
    }
    if !at(i).is_ascii_digit() {
        return 0;
    }
    while at(i) == b'0' {
        i += 1;
    }
    let mut v: i64 = 0;
    let mut k = 0;
    while k < 11 && at(i + k).is_ascii_digit() {
        v = v * 10 + i64::from(at(i + k) - b'0');
        k += 1;
    }
    if k > 10 || v - i64::from(neg) > 2_147_483_647 {
        return 0;
    }
    i32::try_from(if neg { -v } else { v }).unwrap_or(0)
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// `sqlite3ParseUri` (without `SQLITE_ALLOW_URI_AUTHORITY`).
fn parse_uri(z: &[u8]) -> Result<Uri> {
    let mut flags = OPEN_READWRITE | OPEN_CREATE;
    if !z.starts_with(b"file:") {
        return Ok(Uri {
            file: z.to_vec(),
            params: Vec::new(),
            flags,
            vfs: None,
        });
    }
    let at = |i: usize| z.get(i).copied().unwrap_or(0);
    let mut i = 5;
    if at(5) == b'/' && at(6) == b'/' {
        i = 7;
        while at(i) != 0 && at(i) != b'/' {
            i += 1;
        }
        if i != 7 && (i != 16 || z.get(7..16) != Some(b"localhost".as_slice())) {
            let auth = String::from_utf8_lossy(&z[7..i]).into_owned();
            return Err(go(format!("invalid uri authority: {auth}")));
        }
    }
    // The decoded output: name, then NUL-separated key/value pairs (as in zFile).
    let mut out: Vec<u8> = Vec::new();
    let mut state = 0;
    loop {
        let c0 = at(i);
        if c0 == 0 || c0 == b'#' {
            break;
        }
        i += 1;
        let mut c = c0;
        if c == b'%' && hexval(at(i)).is_some() && hexval(at(i + 1)).is_some() {
            let octet = (hexval(at(i)).unwrap_or(0) << 4) | hexval(at(i + 1)).unwrap_or(0);
            i += 2;
            if octet == 0 {
                loop {
                    let c = at(i);
                    if c == 0
                        || c == b'#'
                        || (state == 0 && c == b'?')
                        || (state == 1 && (c == b'=' || c == b'&'))
                        || (state == 2 && c == b'&')
                    {
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            c = octet;
        } else if state == 1 && (c == b'&' || c == b'=') {
            if out.last() == Some(&0) {
                // An empty option name: skip the option.
                while at(i) != 0 && at(i) != b'#' && at(i.wrapping_sub(1)) != b'&' {
                    i += 1;
                }
                continue;
            }
            if c == b'&' {
                out.push(0);
            } else {
                state = 2;
            }
            c = 0;
        } else if (state == 0 && c == b'?') || (state == 2 && c == b'&') {
            c = 0;
            state = 1;
        }
        out.push(c);
    }
    if state == 1 {
        out.push(0);
    }
    // Split: name NUL (key NUL value NUL)*
    let mut parts = out.split(|&c| c == 0);
    let file = parts.next().unwrap_or_default().to_vec();
    let rest: Vec<&[u8]> = parts.collect();
    let mut params = Vec::new();
    let mut k = 0;
    while let Some(key) = rest.get(k) {
        if key.is_empty() {
            break;
        }
        let val = rest.get(k + 1).copied().unwrap_or_default();
        params.push((key.to_vec(), val.to_vec()));
        k += 2;
    }
    let mut vfs = None;
    for (key, val) in &params {
        let v = String::from_utf8_lossy(val);
        match key.as_slice() {
            b"vfs" => vfs = Some(val.clone()),
            b"cache" => {
                if !matches!(val.as_slice(), b"shared" | b"private") {
                    return Err(go(format!("no such cache mode: {v}")));
                }
            }
            b"mode" => {
                let mask = OPEN_READONLY | OPEN_READWRITE | OPEN_CREATE | OPEN_MEMORY;
                let mode = match val.as_slice() {
                    b"ro" => OPEN_READONLY,
                    b"rw" => OPEN_READWRITE,
                    b"rwc" => OPEN_READWRITE | OPEN_CREATE,
                    b"memory" => OPEN_MEMORY,
                    _ => return Err(go(format!("no such access mode: {v}"))),
                };
                // The limit is the flags as the earlier `mode=` options left them:
                // `mode=ro&mode=rw` is SQLITE_PERM.
                if mode & !OPEN_MEMORY > (mask & flags) {
                    return Err(go(format!("access mode not allowed: {v}")));
                }
                flags = (flags & !mask) | mode;
            }
            _ => {}
        }
    }
    Ok(Uri {
        file,
        params,
        flags,
        vfs,
    })
}

/// `SQLiteDriver.Open` + `db.Ping()`: open `dsn` as go-sqlite3 does.
pub(crate) fn open(dsn: &str) -> Result<Opened> {
    let (p, name) = go_params(dsn)?;
    if name.contains('\0') {
        return Err(unsupported("NUL in a SQLite DSN"));
    }
    let uri = parse_uri(name.as_bytes())?;
    let vfs_name: Option<Vec<u8>> = match &uri.vfs {
        Some(v) => Some(v.clone()),
        // C.CString(vfsName): SQLite sees the name up to its first NUL.
        None if !p.vfs.is_empty() => Some(
            p.vfs
                .as_bytes()
                .split(|&c| c == 0)
                .next()
                .unwrap_or_default()
                .to_vec(),
        ),
        None => None,
    };
    let Some(vfs) = find_vfs(vfs_name.as_deref()) else {
        let v = String::from_utf8_lossy(vfs_name.as_deref().unwrap_or_default()).into_owned();
        return Err(go(format!("no such vfs: {v}")));
    };
    if vfs == Vfs::UnixDotfile {
        // Each of database/sql's connections takes the dot-file lock; tbls' nested queries
        // then wait for the busy timeout ("database is locked").
        return Err(unsupported("vfs=unix-dotfile"));
    }
    for unported in ["modeof", "readonly_shm"] {
        if uri.param(unported).is_some() {
            return Err(unsupported(format!("URI parameter {unported}")));
        }
    }
    let immutable = uri.boolean("immutable")?;
    let nolock = uri.boolean("nolock")?;

    // sqlite3BtreeOpen: in-memory and temporary databases.
    let memory = uri.file.is_empty()
        || uri.file.as_slice() == b":memory:"
        || uri.flags & OPEN_MEMORY != 0
        || vfs == Vfs::Memdb;
    if memory {
        if vfs == Vfs::Memdb && uri.file.len() + 8 > 1024 {
            return Err(unsupported("memdb file name too long"));
        }
        let read_only = uri.flags & OPEN_READONLY != 0;
        if p.auto_vacuum > 0 && read_only {
            return Err(unsupported(
                "_auto_vacuum on a read-only in-memory database",
            ));
        }
        crypt_error(&p)?;
        auth_error(&p)?;
        return Ok(Opened {
            target: Target::Memory,
            opts: OpenOptions::default(),
        });
    }
    file_open(&p, &uri, vfs, immutable, nolock)
}

/// go-sqlite3's `_auth_crypt` registration errors (right after the open).
fn crypt_error(p: &GoParams) -> Result<()> {
    if p.auth_crypt.is_empty() {
        return Ok(());
    }
    let up = go_upper(&p.auth_crypt);
    if let Some(bits) = up.strip_prefix("SSHA")
        && matches!(bits, "1" | "256" | "384" | "512")
        && p.auth_salt.is_empty()
    {
        return Err(go(format!("_auth_crypt=ssha{bits}, requires _auth_salt")));
    }
    Ok(())
}

/// go-sqlite3's `_auth` checks (user authentication is not compiled in: once user and
/// password are given, nothing happens).
fn auth_error(p: &GoParams) -> Result<()> {
    if p.auth_create {
        if p.auth_user.is_empty() {
            return Err(go(
                "Missing '_auth_user' while user authentication was requested with '_auth'",
            ));
        }
        if p.auth_pass.is_empty() {
            return Err(go(
                "Missing '_auth_pass' while user authentication was requested with '_auth'",
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;

    const ENOENT: i32 = 2;
    const EISDIR: i32 = 21;

    /// `MAX_PATHNAME + 1`, the output buffer of `unixFullPathname`.
    const N_OUT: usize = 513;
    /// `SQLITE_MAX_SYMLINK` (200 in SQLite 3.54.1's `sqliteLimit.h`).
    const MAX_SYMLINK: u32 = 200;

    pub(super) fn errno_text(n: i32) -> Result<String> {
        gosys::errno::errno_text(i64::from(n))
            .ok_or_else(|| unsupported(format!("no Go text for errno {n}")))
    }

    fn os_errno(e: &std::io::Error) -> Result<i32> {
        e.raw_os_error()
            .ok_or_else(|| unsupported(format!("I/O error without errno: {e}")))
    }

    /// `unixFullPathname` failed.
    pub(super) enum PathError {
        /// `SQLITE_CANTOPEN` with this errno.
        Errno(i32),
        /// `SQLITE_CANTOPEN` whose errno is whatever an earlier call left (not reproduced).
        Other(&'static str),
    }

    struct DbPath {
        out: Vec<u8>,
        err: Option<PathError>,
        n_symlink: u32,
    }

    impl DbPath {
        /// `appendOnePathElement`.
        fn append_one(&mut self, name: &[u8]) {
            if name == b"." {
                return;
            }
            if name == b".." {
                if self.out.len() > 1 {
                    while let Some(c) = self.out.pop() {
                        if c == b'/' {
                            break;
                        }
                    }
                }
                return;
            }
            if self.out.len() + name.len() + 2 >= N_OUT {
                if self.err.is_none() {
                    self.err = Some(PathError::Other("path too long"));
                }
                return;
            }
            self.out.push(b'/');
            self.out.extend_from_slice(name);
            if self.err.is_some() {
                return;
            }
            let path = Path::new(OsStr::from_bytes(&self.out));
            match std::fs::symlink_metadata(path) {
                Err(e) => match e.raw_os_error() {
                    Some(ENOENT) => {}
                    Some(n) => self.err = Some(PathError::Errno(n)),
                    None => self.err = Some(PathError::Other("lstat")),
                },
                Ok(m) if m.file_type().is_symlink() => {
                    self.n_symlink += 1;
                    if self.n_symlink > MAX_SYMLINK + 1 {
                        self.err = Some(PathError::Other("too many symbolic links"));
                        return;
                    }
                    let link = match std::fs::read_link(path) {
                        Ok(l) => l.into_os_string().into_vec_bytes(),
                        Err(e) => {
                            self.err = Some(match e.raw_os_error() {
                                Some(n) => PathError::Errno(n),
                                None => PathError::Other("readlink"),
                            });
                            return;
                        }
                    };
                    if link.is_empty() || link.len() >= 4096 {
                        self.err = Some(PathError::Other("readlink length"));
                        return;
                    }
                    if link.first() == Some(&b'/') {
                        self.out.clear();
                    } else {
                        let keep = self.out.len() - name.len() - 1;
                        self.out.truncate(keep);
                    }
                    self.append_all(&link);
                }
                Ok(_) => {}
            }
        }

        /// `appendAllPathElements`.
        fn append_all(&mut self, path: &[u8]) {
            for elem in path.split(|&c| c == b'/') {
                if !elem.is_empty() {
                    self.append_one(elem);
                }
            }
        }
    }

    trait IntoVecBytes {
        fn into_vec_bytes(self) -> Vec<u8>;
    }

    impl IntoVecBytes for std::ffi::OsString {
        fn into_vec_bytes(self) -> Vec<u8> {
            use std::os::unix::ffi::OsStringExt;
            self.into_vec()
        }
    }

    /// `unixFullPathname`.
    pub(super) fn full_pathname(z: &[u8]) -> std::result::Result<Vec<u8>, PathError> {
        let mut p = DbPath {
            out: Vec::new(),
            err: None,
            n_symlink: 0,
        };
        if z.first() != Some(&b'/') {
            let cwd = std::env::current_dir().map_err(|e| match e.raw_os_error() {
                Some(n) => PathError::Errno(n),
                None => PathError::Other("getcwd"),
            })?;
            let cwd = cwd.into_os_string().into_vec_bytes();
            if cwd.len() >= 4096 {
                return Err(PathError::Other("getcwd length"));
            }
            p.append_all(&cwd);
        }
        p.append_all(z);
        if let Some(e) = p.err {
            return Err(e);
        }
        if p.out.len() < 2 {
            return Err(PathError::Other("path shorter than two bytes"));
        }
        Ok(p.out)
    }

    /// `PENDING_BYTE` and the lock bytes after it (`os_unix.c`).
    const PENDING_BYTE: i64 = 0x4000_0000;
    const RESERVED_BYTE: i64 = PENDING_BYTE + 1;
    const SHARED_FIRST: i64 = PENDING_BYTE + 2;
    const SHARED_SIZE: i64 = 510;

    /// `F_GETLK`: does another process hold a lock that conflicts with `kind` on
    /// `[start, start + len)` (`len` 0: to the end of the file)?
    fn conflicting_lock(f: &File, write: bool, start: i64, len: i64) -> Result<bool> {
        use nix::fcntl::{FcntlArg, fcntl};
        use nix::libc::{F_RDLCK, F_UNLCK, F_WRLCK, SEEK_SET, c_short};
        fn short<T: TryInto<c_short>>(v: T) -> Result<c_short> {
            v.try_into()
                .map_err(|_| unsupported("lock constant out of range"))
        }
        let mut fl: nix::libc::flock = zero_flock();
        fl.l_type = short(if write { F_WRLCK } else { F_RDLCK })?;
        fl.l_whence = short(SEEK_SET)?;
        fl.l_start = start;
        fl.l_len = len;
        fcntl(f, FcntlArg::F_GETLK(&mut fl)).map_err(|e| unsupported(format!("F_GETLK: {e}")))?;
        Ok(i64::from(fl.l_type) != i64::from(F_UNLCK))
    }

    /// A zeroed `struct flock` built field by field (no `unsafe` `mem::zeroed`).
    fn zero_flock() -> nix::libc::flock {
        nix::libc::flock {
            l_type: 0,
            l_whence: 0,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        }
    }

    /// The database is in use by another process in a way that makes SQLite wait (the busy
    /// handler, then `database is locked`) or read something else than the files hold.
    pub(super) fn check_locks(
        f: &File,
        path: &Path,
        excl: bool,
        journal_exists: bool,
    ) -> Result<()> {
        let busy = || Err(unsupported("another process holds a lock on the database"));
        if excl {
            // unix-excl: an exclusive lock, which any other process's lock blocks.
            if conflicting_lock(f, true, PENDING_BYTE, 512)? {
                return busy();
            }
        } else {
            // A writer in PENDING or EXCLUSIVE state blocks the SHARED lock.
            if conflicting_lock(f, false, PENDING_BYTE, 1)?
                || conflicting_lock(f, false, SHARED_FIRST, SHARED_SIZE)?
            {
                return busy();
            }
            // With a RESERVED lock held elsewhere a -journal is not hot (hasHotJournal).
            if journal_exists && conflicting_lock(f, true, RESERVED_BYTE, 1)? {
                return busy();
            }
        }
        let shm = side(path, "-shm");
        if let Ok(s) = File::open(&shm)
            && conflicting_lock(&s, true, 0, 0)?
        {
            // Another connection has the WAL database open: its wal-index is live.
            return busy();
        }
        Ok(())
    }

    /// `unixCheckReservedLock` for a `nolock=1` connection that found a `-journal`: another
    /// process's RESERVED lock makes the journal not hot (decline, as `check_locks` does).
    pub(super) fn check_reserved(f: &File) -> Result<()> {
        if conflicting_lock(f, true, RESERVED_BYTE, 1)? {
            return Err(unsupported("another process holds a lock on the database"));
        }
        Ok(())
    }

    pub(super) fn side(path: &Path, suffix: &str) -> PathBuf {
        let mut p = path.as_os_str().to_os_string();
        p.push(suffix);
        PathBuf::from(p)
    }

    fn writable(path: &Path) -> bool {
        nix::unistd::access(path, nix::unistd::AccessFlags::W_OK).is_ok()
    }

    fn readable(path: &Path) -> bool {
        nix::unistd::access(path, nix::unistd::AccessFlags::R_OK).is_ok()
    }

    /// What the opened file holds that decides the pragma rules.
    pub(super) struct FileState {
        pub(super) len: u64,
        pub(super) header: Vec<u8>,
        pub(super) wal_exists: bool,
        /// `unixAccess(SQLITE_ACCESS_EXISTS)` of the `-journal`: a regular file counts only
        /// when it is not empty.
        pub(super) journal_exists: bool,
    }

    /// `unixOpen` of the main database file, then the checks of the first read.
    pub(super) fn open_file(path: &Path, flags: u32, immutable: bool) -> Result<(File, bool)> {
        let mut read_only = flags & OPEN_READONLY != 0 || immutable;
        let create = flags & OPEN_CREATE != 0 && !immutable;
        let nofollow = nix::fcntl::OFlag::O_NOFOLLOW.bits();
        let try_open = |ro: bool, create: bool| {
            let mut o = std::fs::OpenOptions::new();
            o.read(true).custom_flags(nofollow);
            if !ro {
                o.write(true);
            }
            if create && !ro {
                o.create(true).mode(0o644);
            }
            o.open(path)
        };
        let f = match try_open(read_only, create) {
            Ok(f) => f,
            Err(e) => {
                let n = os_errno(&e)?;
                if n != EISDIR && !read_only {
                    read_only = true;
                    try_open(true, false).map_err(|e| match os_errno(&e) {
                        Ok(n) => match errno_text(n) {
                            Ok(t) => go(format!("unable to open database file: {t}")),
                            Err(e) => e,
                        },
                        Err(e) => e,
                    })?
                } else {
                    return Err(go(format!(
                        "unable to open database file: {}",
                        errno_text(n)?
                    )));
                }
            }
        };
        let m = f
            .metadata()
            .map_err(|e| unsupported(format!("fstat: {e}")))?;
        if m.is_dir() {
            // sqlite3PagerReadFileheader: read() fails with EISDIR (SQLITE_IOERR_READ).
            return Err(go(format!("disk I/O error: {}", errno_text(EISDIR)?)));
        }
        if !m.is_file() {
            return Err(unsupported("not a regular file"));
        }
        Ok((f, read_only))
    }

    pub(super) fn file_state(f: &mut File, path: &Path) -> Result<FileState> {
        let len = f
            .metadata()
            .map_err(|e| unsupported(format!("fstat: {e}")))?
            .len();
        let mut header = vec![0u8; 100];
        let mut got = 0;
        while got < header.len() {
            match f.read(&mut header[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) => return Err(unsupported(format!("read: {e}"))),
            }
        }
        let meta = |s: &str| std::fs::symlink_metadata(side(path, s)).ok();
        let wal = meta("-wal");
        let journal = meta("-journal");
        if wal.as_ref().is_some_and(|m| !m.is_file()) {
            return Err(unsupported("the -wal is not a regular file"));
        }
        if journal.as_ref().is_some_and(|m| !m.is_file()) {
            return Err(unsupported("the -journal is not a regular file"));
        }
        Ok(FileState {
            len,
            header,
            wal_exists: wal.is_some(),
            journal_exists: journal.is_some_and(|m| m.len() > 0),
        })
    }

    /// `hasHotJournal` for a non-empty database whose `-journal` is a non-empty regular file and that
    /// no other process holds a RESERVED lock on (`check_locks` declines that): the journal
    /// is hot when its first byte is not zero, and also when SQLite cannot open it read-only
    /// (`SQLITE_CANTOPEN` is taken as hot).
    pub(super) fn journal_is_hot(path: &Path) -> Result<bool> {
        let journal = side(path, "-journal");
        let Ok(mut f) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(&journal)
        else {
            return Ok(true);
        };
        let mut b = [0u8; 1];
        match f.read(&mut b) {
            Ok(1) => Ok(b[0] != 0),
            Ok(_) => Ok(false),
            Err(e) => Err(unsupported(format!("reading the -journal: {e}"))),
        }
    }

    /// What `pagerSharedLock` does with a hot journal, as far as it decides the answer:
    /// a read-only connection fails (`SQLITE_READONLY_ROLLBACK`); a read/write one opens the
    /// journal for read/write, and when only a read-only open (or no open) succeeds the
    /// first read fails with `SQLITE_CANTOPEN` and the errno of the failed open. Otherwise the
    /// journal is played back and deleted: when SQLite could not delete it
    /// (`SQLITE_IOERR_DELETE`), this port declines.
    pub(super) fn hot_journal_error(path: &Path, read_only: bool) -> Result<Option<Error>> {
        if read_only {
            return Ok(Some(go("attempt to write a readonly database")));
        }
        let journal = side(path, "-journal");
        let rw = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(&journal);
        let e = match rw {
            Ok(_) => {
                journal_deletable(&journal)?;
                return super_journal_error(&journal);
            }
            Err(e) => e,
        };
        let n = os_errno(&e)?;
        if n == EISDIR {
            return Err(unsupported("the -journal is a directory"));
        }
        let n = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(&journal)
        {
            Ok(_) => n,
            Err(e2) => os_errno(&e2)?,
        };
        Ok(Some(go(format!(
            "unable to open database file: {}",
            errno_text(n)?
        ))))
    }

    /// `pager_delsuper`, read-only: after a hot journal that names an existing super-journal
    /// (a multi-database commit) is played back and deleted, SQLite reads the super-journal's
    /// list of child journals, and deletes it unless a child that still exists names it. The
    /// reads can fail (a super-journal or child that is a directory: `disk I/O error: is a
    /// directory`, Go exit 1 after the rollback); the delete itself is left undone (D10: the
    /// user's files are never modified), and declined like the journal's when SQLite could not
    /// do it.
    fn super_journal_error(journal: &Path) -> Result<Option<Error>> {
        use std::io::{Seek, SeekFrom};
        use std::os::unix::fs::MetadataExt;
        let Ok(j) = std::fs::read(journal) else {
            return Ok(None);
        };
        let Some(name) = sqlite_catalog::super_journal_name(&j) else {
            return Ok(None);
        };
        let sup = Path::new(OsStr::from_bytes(&name));
        // unixAccess(SQLITE_ACCESS_EXISTS): a missing (or empty) super-journal means the
        // transaction committed: no playback, no delsuper.
        let exists = |p: &Path| std::fs::metadata(p).is_ok_and(|m| !m.is_file() || m.len() > 0);
        if !exists(sup) {
            return Ok(None);
        }
        let read_err = |e: &std::io::Error| -> Result<Option<Error>> {
            Ok(Some(go(format!(
                "disk I/O error: {}",
                errno_text(os_errno(e)?)?
            ))))
        };
        // unixOpen(SQLITE_OPEN_READONLY) + unixFileSize + unixRead of the whole file.
        let open = |p: &Path| -> Result<File> {
            let m = std::fs::metadata(p).map_err(|e| unsupported(format!("stat: {e}")))?;
            if !m.is_file() && !m.is_dir() {
                // A FIFO or device: SQLite's open/read would block or read a device.
                return Err(unsupported("a super-journal that is not a regular file"));
            }
            File::open(p)
                .map_err(|e| unsupported(format!("opening a super-journal or child journal: {e}")))
        };
        let mut f = open(sup)?;
        let n = f
            .metadata()
            .map_err(|e| unsupported(format!("fstat: {e}")))?
            .len();
        let mut list = Vec::new();
        if n > 0
            && let Err(e) = (&mut f).take(n).read_to_end(&mut list)
        {
            return read_err(&e);
        }
        // The journal played back is already deleted when SQLite walks the children.
        let me = std::fs::metadata(journal).ok().map(|m| (m.dev(), m.ino()));
        for child in list.split(|&c| c == 0) {
            if child.is_empty() {
                continue;
            }
            let cp = Path::new(OsStr::from_bytes(child));
            if !exists(cp) {
                continue;
            }
            let cm = std::fs::metadata(cp).ok().map(|m| (m.dev(), m.ino()));
            if cm.is_some() && cm == me {
                continue;
            }
            let mut c = open(cp)?;
            let sz = c
                .metadata()
                .map_err(|e| unsupported(format!("fstat: {e}")))?
                .len();
            // readSuperJournal: the first read is the 4-byte length at szJ-16.
            if sz >= 16 {
                let mut b = [0u8; 4];
                if let Err(e) = c
                    .seek(SeekFrom::Start(sz - 16))
                    .and_then(|_| c.read_exact(&mut b))
                {
                    return read_err(&e);
                }
            }
            let mut cj = Vec::new();
            if let Err(e) = c
                .seek(SeekFrom::Start(0))
                .and_then(|_| c.read_to_end(&mut cj))
            {
                return read_err(&e);
            }
            if sqlite_catalog::super_journal_name(&cj).is_some_and(|s| s == name) {
                // A live child still names it: SQLite keeps the super-journal.
                return Ok(None);
            }
        }
        // SQLite would unlink the super-journal here.
        if std::fs::metadata(sup).is_ok_and(|m| m.is_dir()) {
            return Ok(Some(go(format!("disk I/O error: {}", errno_text(EISDIR)?))));
        }
        journal_deletable(sup)?;
        Ok(None)
    }

    /// Whether `unlink(2)` of the played-back journal would succeed: write and search
    /// permission on its directory, and, in a sticky directory, owning the file or the
    /// directory (or being root). Anything else (`disk I/O error: permission denied` /
    /// `operation not permitted` in Go, after SQLite wrote the rolled-back pages) declines.
    fn journal_deletable(journal: &Path) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let dir = match journal.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("/"),
        };
        let cannot = || Err(unsupported("a hot journal SQLite could not delete"));
        if nix::unistd::access(
            dir,
            nix::unistd::AccessFlags::W_OK | nix::unistd::AccessFlags::X_OK,
        )
        .is_err()
        {
            return cannot();
        }
        let (Ok(dm), Ok(jm)) = (std::fs::metadata(dir), std::fs::symlink_metadata(journal)) else {
            return cannot();
        };
        let euid = nix::unistd::geteuid().as_raw();
        if dm.mode() & 0o1000 != 0 && euid != 0 && euid != dm.uid() && euid != jm.uid() {
            return cannot();
        }
        Ok(())
    }

    /// A WAL database needs its `-wal` and `-shm` files: SQLite creates the missing ones
    /// (and leaves them for a read-only connection). Decline what this port does not model:
    /// files it could not create, a `-shm` it may not write, a `-wal` it may not read.
    pub(super) fn wal_files_usable(path: &Path) -> bool {
        let wal = side(path, "-wal");
        let shm = side(path, "-shm");
        let dir = path.parent().unwrap_or(Path::new("/"));
        let wal_ok = if wal.exists() {
            readable(&wal)
        } else {
            writable(dir)
        };
        let shm_ok = if shm.exists() {
            writable(&shm) && readable(&shm)
        } else {
            writable(dir)
        };
        wal_ok && shm_ok
    }
}

#[cfg(unix)]
fn file_open(p: &GoParams, uri: &Uri, vfs: Vfs, immutable: bool, nolock: bool) -> Result<Opened> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let full = match unix::full_pathname(&uri.file) {
        Ok(f) => f,
        Err(unix::PathError::Errno(n)) => {
            return Err(go(format!(
                "unable to open database file: {}",
                unix::errno_text(n)?
            )));
        }
        Err(unix::PathError::Other(why)) => return Err(unsupported(why)),
    };
    // sqlite3PagerOpen: `nPathname+8 > mxPathname` is SQLITE_CANTOPEN with a stale errno.
    if full.len() + 8 > 512 {
        return Err(unsupported("database path too long"));
    }
    let path = PathBuf::from(OsStr::from_bytes(&full));
    let (mut f, read_only) = unix::open_file(&path, uri.flags, immutable)?;
    crypt_error(p)?;

    let st = unix::file_state(&mut f, &path)?;
    // lockBtree: the WAL bit of page 1 (as the file holds it; a hot journal or the WAL
    // could hold another page 1, which the checks below decline).
    let wal_mode = st.len >= 100 && st.header.get(19) == Some(&2);
    let auto_vacuum_hdr = st
        .header
        .get(52..56)
        .is_some_and(|b| b.iter().any(|&c| c != 0));

    if (wal_mode || st.wal_exists) && st.len > 0 && (nolock || vfs == Vfs::UnixNone) && !immutable {
        // sqlite3PagerWalSupported is false without locks: SQLITE_CANTOPEN with a stale errno.
        return Err(unsupported(
            "WAL database without locking (nolock or unix-none)",
        ));
    }
    // A hot journal: a read-only connection, or one that SQLite could only open read-only,
    // fails at the first read.
    let journal_error =
        if !immutable && st.journal_exists && st.len > 0 && unix::journal_is_hot(&path)? {
            unix::hot_journal_error(&path, read_only)?
        } else {
            None
        };
    if !immutable {
        if matches!(vfs, Vfs::Unix | Vfs::UnixExcl) {
            if !nolock {
                unix::check_locks(&f, &path, vfs == Vfs::UnixExcl, st.journal_exists)?;
            } else if st.journal_exists {
                // nolock=1 takes no locks, but hasHotJournal still asks
                // unixCheckReservedLock (F_GETLK): a RESERVED lock elsewhere means the
                // journal is not hot.
                unix::check_reserved(&f)?;
            }
        }
        if (wal_mode || st.wal_exists) && st.len > 0 && !unix::wal_files_usable(&path) {
            return Err(unsupported(
                "WAL database whose -wal/-shm files SQLite could not create or use",
            ));
        }
    }
    let opts = OpenOptions {
        read_only,
        immutable,
    };
    let load_error = || -> Result<()> {
        if let Some(e) = &journal_error {
            return Err(e.clone());
        }
        sqlite_catalog::Database::open_with(&path, opts)
            .map(|_| ())
            .map_err(crate::goscan::catalog_error)
    };

    if p.auto_vacuum > 0 {
        // PRAGMA auto_vacuum = 1|2 runs a write transaction: it writes page 1 of an empty
        // file, changes the incremental-vacuum flag of an auto-vacuum database, fails on a
        // read-only connection, and waits on tbls' other connection.
        if read_only
            || immutable
            || st.len == 0
            || auto_vacuum_hdr
            || wal_mode
            || st.wal_exists
            || st.journal_exists
        {
            return Err(unsupported("_auto_vacuum on this database"));
        }
    }
    if p.auto_vacuum >= 0 {
        // The pragma loads the schema before the _auth checks.
        load_error()?;
    }
    auth_error(p)?;
    if let Some(e) = journal_error {
        // The schema is first read by the pragmas below (and every query after them).
        return Err(e);
    }
    if p.locking_exclusive && (wal_mode || st.wal_exists || st.journal_exists) {
        return Err(unsupported(
            "_locking_mode=EXCLUSIVE on a WAL database or with a journal",
        ));
    }
    if !p.journal_mode.is_empty() {
        if immutable || st.journal_exists || st.wal_exists != wal_mode {
            return Err(unsupported("_journal_mode with this database state"));
        }
        let want_wal = p.journal_mode == "WAL";
        if st.len == 0 {
            if want_wal {
                return Err(unsupported("_journal_mode=WAL on an empty database file"));
            }
        } else if want_wal != wal_mode {
            if want_wal && read_only {
                // The schema is read first (PRAGMA journal_mode needs it).
                load_error()?;
                return Err(go("attempt to write a readonly database"));
            }
            return Err(unsupported(
                "_journal_mode changes the database's journal mode",
            ));
        }
    }
    Ok(Opened {
        target: Target::File(path),
        opts,
    })
}

#[cfg(not(unix))]
fn file_open(p: &GoParams, uri: &Uri, vfs: Vfs, immutable: bool, nolock: bool) -> Result<Opened> {
    // winOpen / winFullPathname and Windows file locking are not ported: only a plain path
    // to an existing regular file with no parameters that need them is answered.
    let _ = (vfs, nolock);
    if immutable
        || uri.flags != (OPEN_READWRITE | OPEN_CREATE)
        || p.auto_vacuum >= 0
        || !p.journal_mode.is_empty()
        || p.locking_exclusive
        || p.auth_create
        || !p.auth_crypt.is_empty()
    {
        return Err(unsupported("SQLite open parameters on this platform"));
    }
    let path = PathBuf::from(String::from_utf8_lossy(&uri.file).into_owned());
    match std::fs::metadata(&path) {
        Ok(m) if m.is_file() => Ok(Opened {
            target: Target::File(path),
            opts: OpenOptions::default(),
        }),
        _ => Err(unsupported("SQLite open errors on this platform")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_parsing() {
        let u = parse_uri(b"file:/a%20b.db?mode=ro&x=%41&&=y&vfs=unix#frag").unwrap();
        assert_eq!(u.file, b"/a b.db");
        assert_eq!(u.flags, OPEN_READONLY);
        assert_eq!(u.param("x"), Some(b"A".as_slice()));
        assert_eq!(u.vfs.as_deref(), Some(b"unix".as_slice()));
        assert!(
            matches!(parse_uri(b"file://host/x"), Err(Error::Go(m)) if m == "invalid uri authority: host")
        );
        assert!(parse_uri(b"file://localhost/x").is_ok());
        assert!(
            matches!(parse_uri(b"file:x?mode=r"), Err(Error::Go(m)) if m == "no such access mode: r")
        );
        assert!(
            matches!(parse_uri(b"file:x?mode=ro&mode=rw"), Err(Error::Go(m)) if m == "access mode not allowed: rw")
        );
        assert!(parse_uri(b"file:x?mode=memory&mode=rwc").is_ok());
    }

    #[test]
    fn booleans() {
        for (z, b) in [
            ("1", true),
            ("0", false),
            ("256", true),
            ("0256", true),
            ("4294967296", false),
            ("2147483648", false),
            ("2147483647", true),
            ("00000000000", false),
            ("0x100", true),
            ("0x0", false),
            ("0x80000000", false),
            ("0x", false),
            ("0xg", false),
            ("0x1g", true),
            ("0x123456789", false),
            ("yes", true),
            ("ON", true),
            ("x", false),
            ("2abc", true),
        ] {
            assert_eq!(get_boolean(z.as_bytes()).unwrap(), b, "{z}");
        }
    }

    #[test]
    fn ints() {
        assert_eq!(parse_int("-5", "ParseInt").unwrap(), -5);
        assert!(
            matches!(parse_int("x", "Atoi"), Err(Error::Go(m)) if m == "strconv.Atoi: parsing \"x\": invalid syntax")
        );
        assert!(
            matches!(parse_int("9223372036854775808", "ParseInt"), Err(Error::Go(m)) if m.ends_with("value out of range"))
        );
        assert_eq!(
            parse_int("-9223372036854775808", "ParseInt").unwrap(),
            i64::MIN
        );
        // Go reports the overflow before the byte that is not a digit.
        assert!(
            matches!(parse_int("99999999999999999999x", "ParseInt"), Err(Error::Go(m)) if m.ends_with("value out of range"))
        );
        assert!(
            matches!(parse_int("9999999999999999999x", "ParseInt"), Err(Error::Go(m)) if m.ends_with("invalid syntax"))
        );
        assert!(
            matches!(parse_int("-18446744073709551616", "Atoi"), Err(Error::Go(m)) if m.ends_with("value out of range"))
        );
    }
}

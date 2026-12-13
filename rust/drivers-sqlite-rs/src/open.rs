//! What `db.Ping()` does with go-sqlite3 v1.14.53 before the driver's first query:
//! `SQLiteDriver.Open` (the DSN parameters, their validation errors and the pragmas it runs)
//! and SQLite 3.54.1's `sqlite3_open_v2(dsn, FULLMUTEX | READWRITE | CREATE | URI, vfs)`
//! with the unix VFS (`sqlite3ParseUri`, `unixFullPathname`, `unixOpen`, and the read-only
//! and locking rules the first read applies).
//!
//! Every error is Go's `err.Error()`: SQLite's message, plus `": "` and the OS errno text
//! where go-sqlite3 appends `sqlite3_system_errno` (`SQLITE_CANTOPEN`, `SQLITE_IOERR`).
//! Nothing here declines: the journal mode and auto-vacuum pragmas, other processes' locks
//! (SQLite's busy handler) and the odd journal and WAL files are answered as go-sqlite3
//! answers them; the writes the pragmas make go through `crate::write` (ADR-029 point 3, see
//! the README's "Files SQLite writes").

use std::path::PathBuf;

use datasource_rs::neturl::{self, Values};
use schema_rs::{Error, Result};
use sqlite_catalog::OpenOptions;

fn go(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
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

/// A lock the analysis runs into: tbls' nested queries take a second database/sql
/// connection while the first still holds the database (go-sqlite3 waits for the busy
/// timeout, then reports `database is locked`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wait {
    None,
    /// The second connection cannot read (or, for its own `PRAGMA auto_vacuum`, write) while
    /// the first holds its lock: the first nested query (after a first table or view row)
    /// waits this many milliseconds, then fails.
    Nested(i64),
}

/// The result of a successful open.
#[derive(Debug, Clone)]
pub(crate) struct Opened {
    pub(crate) target: Target,
    pub(crate) opts: OpenOptions,
    pub(crate) wait: Wait,
    /// What tbls' later connections write when they open (ADR-029 point 3).
    pub(crate) nested: NestedWrites,
}

/// The writes of the connections database/sql opens while tbls' nested queries run (each
/// runs go-sqlite3's open-time pragmas again).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct NestedWrites {
    /// `PRAGMA auto_vacuum = N` commits again on a WAL auto-vacuum database (every new
    /// connection moves the change counter).
    pub(crate) wal_auto_vacuum: Option<i32>,
    /// The busy timeout those connections wait with.
    pub(crate) busy_timeout: i64,
    /// Without locking (`nolock=1`, `unix-none`, dot-file locks): no byte-range locks.
    pub(crate) no_locks: bool,
    /// The failing nested connection had begun its own auto-vacuum write in rollback mode:
    /// its rollback deletes the `-journal` (also one an earlier commit left behind).
    pub(crate) failure_deletes_journal: bool,
}

/// SQLite's busy handler (`sqliteDefaultBusyCallback`): sleep in growing steps while `blocked`
/// says the lock is still held, up to `timeout` ms in all. Ok when the lock was released,
/// `database is locked` otherwise.
pub(crate) fn busy_wait(timeout: i64, mut blocked: impl FnMut() -> Result<bool>) -> Result<()> {
    const DELAYS: [i64; 12] = [1, 2, 5, 10, 15, 20, 25, 25, 25, 50, 50, 100];
    let mut count = 0usize;
    let mut prior: i64 = 0;
    loop {
        if !blocked()? {
            return Ok(());
        }
        let mut delay = DELAYS.get(count).copied().unwrap_or(100);
        if prior + delay > timeout {
            delay = timeout - prior;
            if delay <= 0 {
                return Err(go("database is locked"));
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(
            u64::try_from(delay).unwrap_or(0),
        ));
        prior += delay;
        count += 1;
    }
}

/// Go's `syscall.Errno(n).Error()` on this platform (`errno N` for a number without text).
pub(crate) fn go_errno(n: i32) -> String {
    gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| format!("errno {n}"))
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
    // A DSN value's escapes are Go's bytes (`go_parse_query`): `strconv.Quote` writes `\xNN`.
    let quoted = gojson::quote::quote_bytes_str(&schema_rs::gostr::unescape(s));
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
    /// `_busy_timeout` / `_timeout` in milliseconds (go-sqlite3's default 5000).
    busy_timeout: i64,
}

/// Go `url.ParseQuery` as go-sqlite3 calls it: the values and the first error. A pair that
/// decodes to bytes that are not UTF-8 is kept (Go strings hold any bytes), as Go's bytes
/// escaped by `schema_rs::gostr` (an unknown key is ignored; a known key's value reaches its
/// check and error text, like Go's).
fn go_parse_query(query: &str) -> (Values, Option<String>) {
    let mut m = Values::new();
    let mut err: Option<String> = None;
    if query.matches('&').count() + 1 > 10000 {
        return (
            m,
            Some("number of URL query parameters exceeded limit".to_string()),
        );
    }
    let unescape = |x: &str| -> std::result::Result<String, String> {
        match neturl::query_unescape(x) {
            // A real character of the escape range is carried byte by byte too.
            Ok(v) => Ok(schema_rs::gostr::from_go_bytes(v.as_bytes()).into_owned()),
            Err(datasource_rs::Error::Go(e)) => Err(e),
            // Every escape is valid (that is checked first); the bytes are not UTF-8.
            Err(datasource_rs::Error::Unsupported(_)) => {
                let b = x.as_bytes();
                let mut out = Vec::with_capacity(b.len());
                let mut i = 0;
                while let Some(&c) = b.get(i) {
                    let hex = |at: usize| {
                        b.get(at)
                            .and_then(|&h| char::from(h).to_digit(16))
                            .and_then(|d| u8::try_from(d).ok())
                    };
                    match c {
                        b'%' => {
                            let (Some(hi), Some(lo)) = (hex(i + 1), hex(i + 2)) else {
                                return Err(format!("invalid URL escape {:?}", x));
                            };
                            out.push(hi << 4 | lo);
                            i += 3;
                        }
                        b'+' => {
                            out.push(b' ');
                            i += 1;
                        }
                        _ => {
                            out.push(c);
                            i += 1;
                        }
                    }
                }
                Ok(schema_rs::gostr::from_go_bytes(&out).into_owned())
            }
        }
    };
    for key in query.split('&') {
        if key.contains(';') {
            err = Some("invalid semicolon separator in query".to_string());
            continue;
        }
        if key.is_empty() {
            continue;
        }
        let (k, v) = key.split_once('=').unwrap_or((key, ""));
        let (k, v) = match (unescape(k), unescape(v)) {
            (Ok(k), Ok(v)) => (k, v),
            (Err(e), _) | (_, Err(e)) => {
                if err.is_none() {
                    err = Some(e);
                }
                continue;
            }
        };
        m.entry(k).or_default().push(v);
    }
    (m, err)
}

/// `SQLiteDriver.Open` up to `sqlite3_open_v2`: the parameters and their errors, and the
/// name SQLite opens.
fn go_params(dsn: &str) -> Result<(GoParams, &str)> {
    let mut p = GoParams {
        auto_vacuum: -1,
        busy_timeout: 5000,
        ..GoParams::default()
    };
    let Some(pos) = dsn.find('?').filter(|&pos| pos >= 1) else {
        return Ok((p, dsn));
    };
    let (params, err) = go_parse_query(&dsn[pos + 1..]);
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
        p.busy_timeout = parse_int(val, "ParseInt")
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
            let auth = schema_rs::gostr::from_go_bytes(&z[7..i]).into_owned();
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
        let v = schema_rs::gostr::from_go_bytes(val);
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
    // C.CString(dsn): SQLite sees the name up to its first NUL.
    let name = name.split('\0').next().unwrap_or_default();
    // Go's bytes of the name (an escaped run carries bytes that are not UTF-8 as
    // `schema_rs::gostr` escapes): SQLite opens exactly those bytes.
    let uri = parse_uri(&schema_rs::gostr::unescape(name))?;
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
        let v =
            schema_rs::gostr::from_go_bytes(vfs_name.as_deref().unwrap_or_default()).into_owned();
        return Err(go(format!("no such vfs: {v}")));
    };
    let immutable = uri.boolean("immutable")?;
    let nolock = uri.boolean("nolock")?;

    // sqlite3BtreeOpen: in-memory and temporary databases.
    let memory = uri.file.is_empty()
        || uri.file.as_slice() == b":memory:"
        || uri.flags & OPEN_MEMORY != 0
        || vfs == Vfs::Memdb;
    if memory {
        if vfs == Vfs::Memdb && uri.file.len() + 8 > 1024 {
            // memdbFullPathname: SQLITE_CANTOPEN; go-sqlite3 appends the thread's errno
            // (EINVAL, observed with the Go build).
            return Err(go(format!(
                "unable to open database file: {}",
                go_errno(22)
            )));
        }
        let read_only = uri.flags & OPEN_READONLY != 0;
        crypt_error(&p)?;
        if p.auto_vacuum > 0 && read_only {
            // PRAGMA auto_vacuum on an empty database starts a write transaction.
            return Err(go("attempt to write a readonly database"));
        }
        auth_error(&p)?;
        return Ok(Opened {
            target: Target::Memory,
            opts: OpenOptions::default(),
            wait: Wait::None,
            nested: NestedWrites::default(),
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
    const ELOOP: i32 = 40;
    const ESPIPE: i32 = 29;

    /// `MAX_PATHNAME + 1`, the output buffer of `unixFullPathname`.
    const N_OUT: usize = 513;
    /// `SQLITE_MAX_SYMLINK` (200 in SQLite 3.54.1's `sqliteLimit.h`).
    const MAX_SYMLINK: u32 = 200;

    pub(super) fn errno_text(n: i32) -> Result<String> {
        Ok(go_errno(n))
    }

    /// The errno of a failed system call (every error of `std::fs` on this platform carries
    /// one; EIO for one that would not).
    fn os_errno(e: &std::io::Error) -> Result<i32> {
        Ok(e.raw_os_error().unwrap_or(EIO))
    }

    const EIO: i32 = 5;

    /// `unixFullPathname` failed.
    pub(super) enum PathError {
        /// `SQLITE_CANTOPEN` with this errno.
        Errno(i32),
        /// `SQLITE_CANTOPEN` whose errno is whatever an earlier call left (EINVAL observed).
        Other,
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
                    self.err = Some(PathError::Other);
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
                    None => self.err = Some(PathError::Other),
                },
                Ok(m) if m.file_type().is_symlink() => {
                    self.n_symlink += 1;
                    if self.n_symlink > MAX_SYMLINK + 1 {
                        self.err = Some(PathError::Other);
                        return;
                    }
                    let link = match std::fs::read_link(path) {
                        Ok(l) => l.into_os_string().into_vec_bytes(),
                        Err(e) => {
                            self.err = Some(match e.raw_os_error() {
                                Some(n) => PathError::Errno(n),
                                None => PathError::Other,
                            });
                            return;
                        }
                    };
                    if link.is_empty() || link.len() >= 4096 {
                        self.err = Some(PathError::Other);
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
                None => PathError::Other,
            })?;
            let cwd = cwd.into_os_string().into_vec_bytes();
            if cwd.len() >= 4096 {
                return Err(PathError::Other);
            }
            p.append_all(&cwd);
        }
        p.append_all(z);
        if let Some(e) = p.err {
            return Err(e);
        }
        if p.out.len() < 2 {
            return Err(PathError::Other);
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
                .map_err(|_| go("sqlite: internal error: lock constant out of range"))
        }
        let mut fl: nix::libc::flock = zero_flock();
        fl.l_type = short(if write { F_WRLCK } else { F_RDLCK })?;
        fl.l_whence = short(SEEK_SET)?;
        fl.l_start = start;
        fl.l_len = len;
        // unixCheckReservedLock / unixFileLock: a failing fcntl is SQLITE_IOERR with its errno.
        fcntl(f, FcntlArg::F_GETLK(&mut fl))
            .map_err(|e| go(format!("disk I/O error: {}", go_errno(e as i32))))?;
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

    /// Whether another process's lock keeps this connection from reading (its SHARED lock):
    /// a PENDING or EXCLUSIVE lock (any lock at all for `unix-excl`, which locks exclusively).
    pub(super) fn read_blocked(f: &File, excl: bool) -> Result<bool> {
        if excl {
            return conflicting_lock(f, true, PENDING_BYTE, 512);
        }
        Ok(conflicting_lock(f, false, PENDING_BYTE, 1)?
            || conflicting_lock(f, false, SHARED_FIRST, SHARED_SIZE)?)
    }

    /// `unixCheckReservedLock`: another process holds the RESERVED lock (a writer is in a
    /// transaction; its `-journal` is not hot).
    pub(super) fn reserved_elsewhere(f: &File) -> Result<bool> {
        conflicting_lock(f, true, RESERVED_BYTE, 1)
    }

    pub(super) fn side(path: &Path, suffix: &str) -> PathBuf {
        let mut p = path.as_os_str().to_os_string();
        p.push(suffix);
        PathBuf::from(p)
    }

    fn writable(path: &Path) -> bool {
        nix::unistd::access(path, nix::unistd::AccessFlags::W_OK).is_ok()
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
    /// `findCreateFileMode` with the `modeof=` URI parameter: the permission bits of that
    /// file (`disk I/O error: <errno>` when it cannot be stat'ed).
    pub(super) fn modeof(file: &[u8]) -> Result<u32> {
        use std::os::unix::fs::PermissionsExt;
        let p = Path::new(OsStr::from_bytes(file));
        match std::fs::metadata(p) {
            Ok(m) => Ok(m.permissions().mode() & 0o777),
            Err(e) => Err(go(format!("disk I/O error: {}", go_errno(os_errno(&e)?)))),
        }
    }

    pub(super) fn open_file(
        path: &Path,
        flags: u32,
        immutable: bool,
        mode: Option<u32>,
    ) -> Result<(File, bool)> {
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
                o.create(true).mode(mode.unwrap_or(0o644));
            }
            let f = o.open(path)?;
            // robust_open: an empty file gets exactly the requested mode (umask aside).
            if let Some(m) = mode {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(md) = f.metadata()
                    && md.len() == 0
                    && md.permissions().mode() & 0o777 != m
                {
                    let _ = f.set_permissions(std::fs::Permissions::from_mode(m));
                }
            }
            Ok::<File, std::io::Error>(f)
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
        let m = f.metadata().map_err(|e| {
            go(format!(
                "disk I/O error: {}",
                go_errno(e.raw_os_error().unwrap_or(EIO))
            ))
        })?;
        if m.is_dir() {
            // sqlite3PagerReadFileheader: read() fails with EISDIR (SQLITE_IOERR_READ).
            return Err(go(format!("disk I/O error: {}", errno_text(EISDIR)?)));
        }
        {
            use std::os::unix::fs::FileTypeExt;
            let ft = m.file_type();
            if ft.is_fifo() || ft.is_socket() {
                // sqlite3PagerReadFileheader: pread() on a pipe fails with ESPIPE.
                return Err(go(format!("disk I/O error: {}", go_errno(ESPIPE))));
            }
        }
        // A device: fstat reports size 0, so SQLite sees an empty database.
        Ok((f, read_only))
    }

    pub(super) fn file_state(f: &mut File, path: &Path) -> Result<FileState> {
        let md = f.metadata().map_err(|e| {
            go(format!(
                "disk I/O error: {}",
                go_errno(os_errno(&e).unwrap_or(EIO))
            ))
        })?;
        let len = if md.is_file() { md.len() } else { 0 };
        let mut header = vec![0u8; 100];
        let mut got = 0;
        // Only what the file holds (a FIFO or device reports size 0 and is never read).
        let want = usize::try_from(len.min(100)).unwrap_or(100);
        while got < want {
            match f.read(header.get_mut(got..want).unwrap_or_default()) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) => {
                    return Err(go(format!("disk I/O error: {}", go_errno(os_errno(&e)?))));
                }
            }
        }
        let wal = std::fs::symlink_metadata(side(path, "-wal")).ok();
        if let Some(m) = &wal
            && !m.is_file()
            && len > 0
        {
            // sqlite3WalOpen (O_NOFOLLOW): a directory fails with EISDIR, a symbolic link
            // with ELOOP. A FIFO or device would block or be read as an endless WAL.
            let ft = m.file_type();
            let why = if ft.is_dir() {
                go_errno(EISDIR)
            } else if ft.is_symlink() {
                go_errno(ELOOP)
            } else {
                "the -wal file is not a regular file".to_string()
            };
            return Err(go(format!("unable to open database file: {why}")));
        }
        // unixAccess(SQLITE_ACCESS_EXISTS) follows links: a regular file counts only when it
        // is not empty, anything else always.
        let journal = std::fs::metadata(side(path, "-journal")).ok();
        Ok(FileState {
            len,
            header,
            wal_exists: wal.is_some(),
            journal_exists: journal.is_some_and(|m| !m.is_file() || m.len() > 0),
        })
    }

    /// `hasHotJournal` for a non-empty database whose `-journal` is a non-empty regular file and that
    /// no other process holds a RESERVED lock on (`check_locks` answers that case: the journal is not hot): the journal
    /// is hot when its first byte is not zero, and also when SQLite cannot open it read-only
    /// (`SQLITE_CANTOPEN` is taken as hot).
    pub(super) fn journal_is_hot(path: &Path) -> Result<bool> {
        let journal = side(path, "-journal");
        if let Ok(m) = std::fs::symlink_metadata(&journal) {
            use std::os::unix::fs::FileTypeExt;
            let ft = m.file_type();
            if ft.is_fifo() || ft.is_socket() {
                // SQLite's read-only open of a FIFO blocks until a writer appears (the Go
                // build hangs here): answer instead of waiting forever.
                return Err(go(
                    "disk I/O error: the -journal file is a named pipe or socket",
                ));
            }
        }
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
            // hasHotJournal: the first read fails (a directory: EISDIR), SQLITE_IOERR_READ.
            Err(e) => Err(go(format!("disk I/O error: {}", go_errno(os_errno(&e)?)))),
        }
    }

    /// What `pagerSharedLock` does with a hot journal, as far as it decides the answer:
    /// a read-only connection fails (`SQLITE_READONLY_ROLLBACK`); a read/write one opens the
    /// journal for read/write, and when only a read-only open (or no open) succeeds the
    /// first read fails with `SQLITE_CANTOPEN` and the errno of the failed open. Otherwise the
    /// journal is played back and deleted: when SQLite could not delete it
    /// (`SQLITE_IOERR_DELETE`), Go's `disk I/O error: <errno>`.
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
            // A directory was already reported by hasHotJournal's read (EISDIR).
            return Ok(Some(go(format!("disk I/O error: {}", go_errno(EISDIR)))));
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
    /// user's files are never modified).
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
            let io = |e: std::io::Error| {
                go(format!(
                    "disk I/O error: {}",
                    go_errno(e.raw_os_error().unwrap_or(EIO))
                ))
            };
            let m = std::fs::metadata(p).map_err(io)?;
            if !m.is_file() && !m.is_dir() {
                // A FIFO or device: SQLite's open/read would block (the Go build hangs).
                return Err(go(
                    "disk I/O error: a super-journal or child journal that is not a regular file",
                ));
            }
            File::open(p).map_err(io)
        };
        let mut f = open(sup)?;
        let n = f
            .metadata()
            .map_err(|e| {
                go(format!(
                    "disk I/O error: {}",
                    go_errno(e.raw_os_error().unwrap_or(EIO))
                ))
            })?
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
                .map_err(|e| {
                    go(format!(
                        "disk I/O error: {}",
                        go_errno(e.raw_os_error().unwrap_or(EIO))
                    ))
                })?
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
    /// `operation not permitted` in Go, after SQLite wrote the rolled-back pages) is that error.
    fn journal_deletable(journal: &Path) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let dir = match journal.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("/"),
        };
        // unlink(2) fails: SQLITE_IOERR_DELETE with its errno (after SQLite rolled the pages
        // back; this reader rolls back in memory only, D10).
        let cannot = |errno: i32| Err(go(format!("disk I/O error: {}", go_errno(errno))));
        const EACCES: i32 = 13;
        const EPERM: i32 = 1;
        if let Err(e) = nix::unistd::access(
            dir,
            nix::unistd::AccessFlags::W_OK | nix::unistd::AccessFlags::X_OK,
        ) {
            return cannot(e as i32);
        }
        let (Ok(dm), Ok(jm)) = (std::fs::metadata(dir), std::fs::symlink_metadata(journal)) else {
            return cannot(EACCES);
        };
        let euid = nix::unistd::geteuid().as_raw();
        if dm.mode() & 0o1000 != 0 && euid != 0 && euid != dm.uid() && euid != jm.uid() {
            return cannot(EPERM);
        }
        Ok(())
    }

    /// `unixOpen` of a WAL side file as `sqlite3WalOpen` / `unixOpenSharedMemory` do it:
    /// read/write (creating a missing file: the directory must be writable), else read-only;
    /// the errno of the last failed open makes `unable to open database file: <errno>`.
    /// `rw_first` false: only the read-only open (`readonly_shm=1`).
    fn side_open_error(p: &Path, rw_first: bool, new_jrnl: bool) -> Option<Error> {
        const EACCES: i32 = 13;
        let nofollow = nix::fcntl::OFlag::O_NOFOLLOW.bits();
        let open = |rw: bool| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(rw)
                .custom_flags(nofollow)
                .open(p)
                .map(|_| ())
        };
        let exists = std::fs::symlink_metadata(p).is_ok();
        if rw_first {
            let rw = if exists {
                open(true).map_err(|e| e.raw_os_error().unwrap_or(EIO))
            } else {
                let dir = match p.parent() {
                    Some(d) if !d.as_os_str().is_empty() => d,
                    _ => Path::new("/"),
                };
                // O_CREAT succeeds where the directory may be written (SQLite then creates
                // the file; this reader leaves it uncreated, see the README).
                if writable(dir) {
                    Ok(())
                } else if new_jrnl {
                    // unixOpen: a new journal or WAL in a directory that may not be written
                    // is SQLITE_READONLY_DIRECTORY.
                    return Some(go("attempt to write a readonly database"));
                } else {
                    Err(EACCES)
                }
            };
            match rw {
                Ok(()) => return None,
                Err(EISDIR) => {
                    return Some(go(format!(
                        "unable to open database file: {}",
                        go_errno(EISDIR)
                    )));
                }
                Err(_) => {}
            }
        }
        match open(false) {
            Ok(()) => None,
            Err(e) => Some(go(format!(
                "unable to open database file: {}",
                go_errno(e.raw_os_error().unwrap_or(EIO))
            ))),
        }
    }

    /// The `-wal` and `-shm` files of a WAL database as SQLite opens them on the first read.
    pub(super) fn wal_open_error(path: &Path, readonly_shm: bool) -> Option<Error> {
        side_open_error(&side(path, "-wal"), true, true)
            .or_else(|| side_open_error(&side(path, "-shm"), !readonly_shm, false))
    }
}

#[cfg(unix)]
fn file_open(p: &GoParams, uri: &Uri, vfs: Vfs, immutable: bool, nolock: bool) -> Result<Opened> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    const EINVAL: i32 = 22;
    const ENOENT: i32 = 2;
    let cantopen = |n: i32| go(format!("unable to open database file: {}", go_errno(n)));

    let full = match unix::full_pathname(&uri.file) {
        Ok(f) => f,
        Err(unix::PathError::Errno(n)) => return Err(cantopen(n)),
        // SQLITE_CANTOPEN with the errno an earlier call left: EINVAL (observed with the Go
        // build for symbolic link chains past SQLITE_MAX_SYMLINK and overlong paths).
        Err(unix::PathError::Other) => return Err(cantopen(EINVAL)),
    };
    // sqlite3PagerOpen: `nPathname+8 > mxPathname` is SQLITE_CANTOPEN (errno EINVAL, observed).
    if full.len() + 8 > 512 {
        return Err(cantopen(EINVAL));
    }
    let path = PathBuf::from(OsStr::from_bytes(&full));
    // findCreateFileMode: `modeof=` is stat'ed before the open.
    let mode = match uri.param("modeof") {
        Some(f) => Some(unix::modeof(f)?),
        None => None,
    };
    let readonly_shm = uri.boolean("readonly_shm")?;
    let (mut f, read_only) = unix::open_file(&path, uri.flags, immutable, mode)?;
    crypt_error(p)?;

    let st = unix::file_state(&mut f, &path)?;
    // lockBtree: the WAL bit of page 1 as the file holds it, or a -wal file next to a
    // non-empty database (pagerOpenWalIfPresent).
    let wal_mode = st.len >= 100 && st.header.get(19) == Some(&2);
    let wal = (wal_mode || st.wal_exists) && st.len > 0;
    let excl_vfs = vfs == Vfs::UnixExcl;
    let dotfile = vfs == Vfs::UnixDotfile && !immutable;
    let no_locking = !immutable && (nolock || vfs == Vfs::UnixNone);
    let posix_locks = !immutable && !nolock && matches!(vfs, Vfs::Unix | Vfs::UnixExcl);
    // The first read happens before `PRAGMA locking_mode` when another pragma reads first.
    let pragma_reads_first = p.auto_vacuum >= 0 || !p.journal_mode.is_empty();
    let heap_wal = p.locking_exclusive && !pragma_reads_first;

    if wal && (no_locking || (dotfile && !nolock)) && !heap_wal {
        // sqlite3PagerWalSupported is false without shared-memory locks: SQLITE_CANTOPEN with
        // the ENOENT of SQLite's earlier probe (observed with the Go build).
        return Err(cantopen(ENOENT));
    }

    // Other processes' locks.
    let mut journal_not_hot = false;
    if posix_locks {
        if unix::read_blocked(&f, excl_vfs)? {
            busy_wait(p.busy_timeout, || unix::read_blocked(&f, excl_vfs))?;
        }
        // hasHotJournal: with a RESERVED lock held elsewhere the -journal is a live writer's.
        if st.journal_exists && unix::reserved_elsewhere(&f)? {
            journal_not_hot = true;
        }
    } else if nolock && !immutable && st.journal_exists && matches!(vfs, Vfs::Unix | Vfs::UnixExcl)
    {
        // nolock=1 takes no locks, but hasHotJournal still asks unixCheckReservedLock.
        journal_not_hot = unix::reserved_elsewhere(&f)?;
    }
    if dotfile && !nolock {
        // dotlockLock: another holder's `<db>.lock` makes SQLite wait, then give up; with it
        // present the journal is not hot (dotlockCheckReservedLock).
        let lock = unix::side(&path, ".lock");
        if std::fs::symlink_metadata(&lock).is_ok() {
            busy_wait(p.busy_timeout, || {
                Ok(std::fs::symlink_metadata(&lock).is_ok())
            })?;
        }
    }

    // A hot journal: a read-only connection, or one that SQLite could only open read-only,
    // fails at the first read.
    let hot = !immutable
        && !journal_not_hot
        && st.journal_exists
        && st.len > 0
        && unix::journal_is_hot(&path)?;
    let mut first_read_error = if hot {
        unix::hot_journal_error(&path, read_only)?
    } else {
        None
    };
    if first_read_error.is_none() && wal && !immutable && !no_locking && !dotfile {
        first_read_error = unix::wal_open_error(&path, readonly_shm);
    }
    let opts = OpenOptions {
        read_only,
        immutable,
        journal_not_hot,
    };
    finish_open(
        p,
        path,
        opts,
        wal,
        hot,
        no_locking,
        dotfile && !nolock,
        first_read_error,
    )
}

/// What the first connection's open-time pragmas do (`_auto_vacuum`, `_journal_mode`,
/// `_locking_mode`, in go-sqlite3's order), including the writes they make (ADR-029 point 3,
/// `crate::write`), and what tbls' later connections then run into.
#[allow(clippy::too_many_arguments)]
fn finish_open(
    p: &GoParams,
    path: PathBuf,
    opts: OpenOptions,
    wal: bool,
    hot: bool,
    no_locking: bool,
    dotfile: bool,
    first_read_error: Option<Error>,
) -> Result<Opened> {
    use crate::write::{self, Change, JournalMode};
    const EBADF: i32 = 9;
    let OpenOptions {
        read_only,
        immutable,
        ..
    } = opts;
    let no_locks = no_locking || dotfile;
    // (auto-vacuum database, page count) of the database as the next read loads it; a write
    // makes the next read load it again.
    let mut loaded: Option<std::result::Result<(bool, u32), Error>> = None;
    let load = |loaded: &mut Option<std::result::Result<(bool, u32), Error>>,
                opts: OpenOptions|
     -> Result<(bool, u32)> {
        if let Some(e) = &first_read_error {
            return Err(e.clone());
        }
        loaded
            .get_or_insert_with(|| {
                sqlite_catalog::Database::open_with(&path, opts)
                    .map(|db| (db.is_auto_vacuum(), db.page_count()))
                    .map_err(crate::goscan::catalog_error)
            })
            .clone()
    };
    let mut opts = opts;
    let mut hot = hot;
    let mut wal = wal;
    // A WAL database read by a pragma before `PRAGMA locking_mode` has its WAL open with the
    // shared-memory index; exclusive locking mode then takes the EXCLUSIVE lock only at a
    // write (`sqlite3PagerBegin`), which none of the later statements make.
    let wal_open_shared = wal && (p.auto_vacuum >= 0 || !p.journal_mode.is_empty());

    let mut conn_writes = false;
    let mut av_written = false;
    if p.auto_vacuum >= 0 {
        // PRAGMA auto_vacuum loads the schema (before the _auth checks).
        let (is_av, n_pages) = load(&mut loaded, opts)?;
        if p.auto_vacuum > 0 {
            // sqlite3BtreeSetAutoVacuum refuses (silently) to switch a non-empty database
            // on or off; an empty or auto-vacuum database gets a write transaction.
            let empty = n_pages == 0;
            if empty || is_av {
                if read_only {
                    return Err(go("attempt to write a readonly database"));
                }
                let change = Change::AutoVacuum(p.auto_vacuum);
                if wal {
                    write::wal_txn(&path, p.busy_timeout, no_locks, change)?;
                } else {
                    write::rollback_txn(
                        &path,
                        p.busy_timeout,
                        no_locks,
                        hot,
                        JournalMode::Delete,
                        change,
                    )?;
                }
                hot = false;
                opts.journal_not_hot = false;
                loaded = None;
                av_written = true;
                // A second connection then waits for the first one's SHARED lock in rollback
                // mode.
                conn_writes = is_av;
            }
        }
    }
    auth_error(p)?;
    if let Some(e) = &first_read_error {
        // The schema is first read by the pragmas below (and every query after them).
        return Err(e.clone());
    }
    let mut wal_after = wal;
    if !p.journal_mode.is_empty() && !immutable {
        // PRAGMA journal_mode reads the schema first.
        load(&mut loaded, opts)?;
        let want_wal = p.journal_mode == "WAL";
        if want_wal && !wal {
            if read_only {
                return Err(go("attempt to write a readonly database"));
            }
            // sqlite3BtreeSetVersion(2), committed with the rollback journal.
            write::rollback_txn(
                &path,
                p.busy_timeout,
                no_locks,
                hot,
                JournalMode::Delete,
                Change::Version(2),
            )?;
            hot = false;
            opts.journal_not_hot = false;
            loaded = None;
            wal_after = true;
            wal = true;
            conn_writes = conn_writes || p.locking_exclusive;
        } else if !want_wal && wal {
            if read_only {
                // Leaving WAL takes an exclusive lock: F_SETLK(F_WRLCK) on a read-only
                // descriptor fails with EBADF.
                return Err(go(format!("disk I/O error: {}", go_errno(EBADF))));
            }
            let mode = JournalMode::from_go(&p.journal_mode).unwrap_or(JournalMode::Delete);
            // Checkpointed, -wal/-shm removed, header back to a rollback journal.
            write::leave_wal(&path, p.busy_timeout, no_locks, mode)?;
            loaded = None;
            wal_after = false;
        }
    }
    let _ = (wal, hot);
    let mut wait = Wait::None;
    if p.locking_exclusive && !immutable && !no_locking {
        if wal_after && wal_open_shared {
            // No exclusive lock is taken (see above).
        } else if wal_after {
            if read_only {
                // pagerExclusiveLock on a read-only descriptor: EBADF at the first read.
                load(&mut loaded, opts)?;
                return Err(go(format!("disk I/O error: {}", go_errno(EBADF))));
            }
            // WAL in exclusive locking mode holds the EXCLUSIVE lock from the first read on.
            wait = Wait::Nested(p.busy_timeout);
        } else if conn_writes || (hot && !read_only) {
            // A write (or a hot journal's rollback) leaves the EXCLUSIVE lock held.
            wait = Wait::Nested(p.busy_timeout);
        }
    }
    let av_rollback_nested = conn_writes && av_written && !wal_after && !read_only;
    if av_rollback_nested {
        // The second connection's own PRAGMA auto_vacuum must commit while the first one
        // holds SHARED (rollback mode).
        wait = Wait::Nested(p.busy_timeout);
    }
    if dotfile {
        // The dot-file lock is the only lock level: the first connection holds it while the
        // table list is read, the second cannot read.
        wait = Wait::Nested(p.busy_timeout);
    }
    let mut nested = NestedWrites {
        busy_timeout: p.busy_timeout,
        no_locks,
        failure_deletes_journal: av_rollback_nested,
        ..NestedWrites::default()
    };
    if p.auto_vacuum > 0 && wait == Wait::None && wal_after && !read_only {
        // Every later connection's PRAGMA auto_vacuum commits again in WAL mode when the
        // database is an auto-vacuum one by then.
        if load(&mut loaded, opts)
            .map(|(is_av, _)| is_av)
            .unwrap_or(false)
        {
            nested.wal_auto_vacuum = Some(p.auto_vacuum);
        }
    }
    Ok(Opened {
        target: Target::File(path.clone()),
        opts,
        wait,
        nested,
    })
}

#[cfg(not(unix))]
fn file_open(p: &GoParams, uri: &Uri, vfs: Vfs, immutable: bool, nolock: bool) -> Result<Opened> {
    // The win32 VFS (winFullPathname, winOpen with its read-only retry); the error text is
    // go-sqlite3's `<SQLite message>: <syscall.Errno text>` with Windows' FormatMessage text.
    // Lock state of other processes is not probed (LockFileEx): the files are read as they
    // are (see the README's list of what needs a live Windows check).
    let _ = vfs;
    let cantopen = |e: &std::io::Error| {
        go(format!(
            "unable to open database file: {}",
            e.raw_os_error()
                .map(go_errno)
                .unwrap_or_else(|| e.to_string())
        ))
    };
    let name = String::from_utf8_lossy(&uri.file).into_owned();
    let path = std::path::absolute(&name).map_err(|e| cantopen(&e))?;
    let mut read_only = uri.flags & OPEN_READONLY != 0 || immutable;
    let create = uri.flags & OPEN_CREATE != 0 && !immutable;
    let try_open = |ro: bool| {
        let mut o = std::fs::OpenOptions::new();
        o.read(true);
        if !ro {
            o.write(true);
            if create {
                o.create(true);
            }
        }
        o.open(&path)
    };
    let f = match try_open(read_only) {
        Ok(f) => f,
        Err(e) if !read_only => {
            let _ = e;
            read_only = true;
            try_open(true).map_err(|e| cantopen(&e))?
        }
        Err(e) => return Err(cantopen(&e)),
    };
    crypt_error(p)?;
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut header = [0u8; 100];
    {
        use std::io::Read;
        let mut r = &f;
        let _ = r.read(&mut header);
    }
    let side = |sfx: &str| {
        let mut s = path.as_os_str().to_os_string();
        s.push(sfx);
        PathBuf::from(s)
    };
    let wal_exists = std::fs::metadata(side("-wal")).is_ok();
    let wal = (len >= 100 && header[19] == 2 || wal_exists) && len > 0;
    let journal = std::fs::read(side("-journal")).ok();
    let hot = !immutable
        && len > 0
        && journal
            .as_ref()
            .is_some_and(|j| j.first().is_some_and(|&b| b != 0));
    let first_read_error = (hot && read_only).then(|| go("attempt to write a readonly database"));
    let opts = OpenOptions {
        read_only,
        immutable,
        journal_not_hot: false,
    };
    finish_open(
        p,
        path,
        opts,
        wal,
        hot,
        nolock && !immutable,
        false,
        first_read_error,
    )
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
    fn query_values_that_are_not_utf8() {
        let esc = |b: &[u8]| schema_rs::gostr::from_go_bytes(b).into_owned();
        // An unknown key or value that is not UTF-8 is ignored, as in Go (no decline).
        let (p, name) = go_params("/x.db?foo=%ff&%fe=1").unwrap();
        assert_eq!((name, p.busy_timeout), ("/x.db", 5000));
        let (q, err) = go_parse_query("a=%ff&b=%zz&c=x+%c3%a9");
        assert_eq!(err.as_deref(), Some("invalid URL escape \"%zz\""));
        assert_eq!(q.get("a"), Some(&vec![esc(b"\xff")]));
        assert_eq!(q.get("c"), Some(&vec!["x \u{e9}".to_string()]));
        // Known keys reach their checks; Go's texts hold the bytes (`./tbls` 2026-12-11).
        let msg = |dsn: &str| match go_params(dsn) {
            Err(Error::Go(m)) => schema_rs::gostr::unescape(&m).into_owned(),
            other => panic!("{other:?}"),
        };
        assert_eq!(msg("/x.db?_mutex=%fe"), b"Invalid _mutex: \xfe");
        assert_eq!(
            msg("/x.db?_busy_timeout=9%c3"),
            b"Invalid _busy_timeout: 9\xc3: strconv.ParseInt: parsing \"9\\xc3\": invalid syntax"
        );
        assert_eq!(
            msg("/x.db?_loc=a%c3%a9%ff"),
            b"Invalid _loc: a\xc3\xa9\xff: unknown time zone a\xc3\xa9\xff"
        );
        assert!(msg("/x.db?_fk=%ff").starts_with(b"Invalid _foreign_keys: \xff, expecting"));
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

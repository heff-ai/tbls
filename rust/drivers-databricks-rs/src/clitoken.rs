//! The CLI token sources of databricks-sdk-go v0.199.0's default credential chain
//! (ADR-020 item 3): `databricks-cli` (`config/cli_token_source.go`: `findDatabricksCli`,
//! `getCliVersion`, `buildCliCommand`, `CliTokenSource.Token`) and `azure-cli`
//! (`config/auth_azure_cli.go`: `azureCliTokenSource`). The programs are the ones the user
//! installed (`databricks` / `databricks_cli_path`, `az` on `PATH`), run as Go runs them
//! (argv without a shell, stdin `/dev/null`, stdout and stderr captured, the environment
//! inherited); tokens are read from their stdout and only kept in memory.

use crate::env::{CmdResult, Env};
use crate::gojson::{self, JValue};

/// `golang.org/x/mod/semver`: a parsed version.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Semver {
    major: String,
    minor: String,
    patch: String,
    prerelease: String,
}

fn parse_int(v: &str) -> Option<(&str, &str)> {
    let end = v
        .bytes()
        .position(|c| !c.is_ascii_digit())
        .unwrap_or(v.len());
    if end == 0 {
        return None;
    }
    let (n, rest) = v.split_at(end);
    if n.len() > 1 && n.starts_with('0') {
        return None;
    }
    Some((n, rest))
}

fn is_ident_list(s: &str, numeric_leading_zero_ok: bool) -> bool {
    !s.is_empty()
        && s.split('.').all(|id| {
            !id.is_empty()
                && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                && (numeric_leading_zero_ok
                    || !id.bytes().all(|c| c.is_ascii_digit())
                    || id == "0"
                    || !id.starts_with('0'))
        })
}

/// `semver.parse`.
fn semver_parse(v: &str) -> Option<Semver> {
    let v = v.strip_prefix('v')?;
    let (major, mut rest) = parse_int(v)?;
    let mut p = Semver {
        major: major.into(),
        minor: "0".into(),
        patch: "0".into(),
        prerelease: String::new(),
    };
    if rest.is_empty() {
        return Some(p);
    }
    rest = rest.strip_prefix('.')?;
    let (minor, r) = parse_int(rest)?;
    p.minor = minor.into();
    if r.is_empty() {
        return Some(p);
    }
    let r = r.strip_prefix('.')?;
    let (patch, mut r) = parse_int(r)?;
    p.patch = patch.into();
    if let Some(pre) = r.strip_prefix('-') {
        let end = pre.find('+').unwrap_or(pre.len());
        if !is_ident_list(&pre[..end], false) {
            return None;
        }
        p.prerelease = format!("-{}", &pre[..end]);
        r = &pre[end..];
    }
    if let Some(build) = r.strip_prefix('+') {
        if !is_ident_list(build, true) {
            return None;
        }
        r = "";
    }
    r.is_empty().then_some(p)
}

/// `semver.IsValid`.
pub fn semver_is_valid(v: &str) -> bool {
    semver_parse(v).is_some()
}

fn cmp_int(a: &str, b: &str) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn cmp_prerelease(x: &str, y: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    if x == y {
        return Equal;
    }
    if x.is_empty() {
        return Greater;
    }
    if y.is_empty() {
        return Less;
    }
    let (xs, ys): (Vec<&str>, Vec<&str>) =
        (x[1..].split('.').collect(), y[1..].split('.').collect());
    for (a, b) in xs.iter().zip(ys.iter()) {
        if a == b {
            continue;
        }
        let an = a.bytes().all(|c| c.is_ascii_digit());
        let bn = b.bytes().all(|c| c.is_ascii_digit());
        return match (an, bn) {
            (true, true) => cmp_int(a, b),
            (true, false) => Less,
            (false, true) => Greater,
            (false, false) => a.cmp(b),
        };
    }
    xs.len().cmp(&ys.len())
}

/// `semver.Compare` (an invalid version is less than any valid one; two invalid ones are
/// equal).
pub fn semver_compare(v: &str, w: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    match (semver_parse(v), semver_parse(w)) {
        (None, None) => Equal,
        (None, Some(_)) => Less,
        (Some(_), None) => Greater,
        (Some(a), Some(b)) => cmp_int(&a.major, &b.major)
            .then_with(|| cmp_int(&a.minor, &b.minor))
            .then_with(|| cmp_int(&a.patch, &b.patch))
            .then_with(|| cmp_prerelease(&a.prerelease, &b.prerelease)),
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in(m: i64, y: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn num(s: &str, n: usize) -> Option<(i64, &str)> {
    let d = s.get(..n)?;
    if !d.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((d.parse().ok()?, &s[n..]))
}

/// `time.Parse` of `2006-01-02<sep>15:04:05[.frac]` followed by `Z07:00` when `zoned`:
/// nanoseconds since the epoch (UTC when there is no zone).
fn parse_time(s: &str, sep: char, zoned: bool) -> Option<i128> {
    let (y, r) = num(s, 4)?;
    let r = r.strip_prefix('-')?;
    let (mo, r) = num(r, 2)?;
    let r = r.strip_prefix('-')?;
    let (d, r) = num(r, 2)?;
    let r = r.strip_prefix(sep)?;
    let (h, r) = num(r, 2)?;
    let r = r.strip_prefix(':')?;
    let (mi, r) = num(r, 2)?;
    let r = r.strip_prefix(':')?;
    let (se, mut r) = num(r, 2)?;
    let mut nanos: i128 = 0;
    if (r.starts_with('.') || r.starts_with(','))
        && r[1..].starts_with(|c: char| c.is_ascii_digit())
    {
        let digits: String = r[1..].chars().take_while(char::is_ascii_digit).collect();
        r = &r[1 + digits.len()..];
        let mut f: String = digits.chars().take(9).collect();
        while f.len() < 9 {
            f.push('0');
        }
        nanos = f.parse().ok()?;
    }
    if !(1..=12).contains(&mo) || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    if d < 1 || d > days_in(mo, y) {
        return None;
    }
    let mut offset: i64 = 0;
    if zoned {
        if let Some(rest) = r.strip_prefix('Z') {
            r = rest;
        } else {
            let sign = match r.chars().next()? {
                '+' => 1,
                '-' => -1,
                _ => return None,
            };
            let (oh, rr) = num(&r[1..], 2)?;
            let rr = rr.strip_prefix(':')?;
            let (om, rr) = num(rr, 2)?;
            offset = sign * (oh * 3600 + om * 60);
            r = rr;
        }
    }
    if !r.is_empty() {
        return None;
    }
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - offset;
    Some(i128::from(secs) * 1_000_000_000 + nanos)
}

/// `parseExpiry`: RFC 3339 (with or without fractional seconds), or
/// `2006-01-02 15:04:05[.fraction]` (UTC).
pub fn parse_expiry(s: &str) -> Result<i128, String> {
    parse_time(s, 'T', true)
        .or_else(|| parse_time(s, ' ', false))
        .ok_or_else(|| format!("cannot parse expiry {}", go_quote(s)))
}

fn go_quote(s: &str) -> String {
    gojsonc::quote::quote(s).unwrap_or_else(|| format!("{s:?}"))
}

/// Go's `encoding/json` error for bytes that are not one JSON value (`None` when valid).
fn json_syntax_error(b: &[u8]) -> Result<Option<String>, String> {
    match gojsonc::check_valid(b) {
        Ok(()) => Ok(None),
        Err(t) if t == gojsonc::UNSUPPORTED_SYNTAX => {
            Ok(Some("invalid character in JSON input".into()))
        }
        Err(t) => Ok(Some(t)),
    }
}

/// A Go `string` struct field of a JSON object (case-insensitive name, last match wins);
/// `Err` for a value of another type (Go's type error text is not reproduced: decline).
fn str_field(obj: &JValue, name: &str) -> Result<String, String> {
    let JValue::Obj(members) = obj else {
        return match obj {
            JValue::Null => Ok(String::new()),
            v => Err(crate::gojson::value_type_error(v, "struct")),
        };
    };
    let mut out = String::new();
    for (k, v) in members {
        if gojson::equal_fold(k, name) {
            match v {
                JValue::Str(s) => out = s.clone(),
                JValue::Null => {}
                v => {
                    return Err(crate::gojson::field_type_error(
                        Some(v),
                        "token",
                        name,
                        "string",
                    ));
                }
            }
        }
    }
    Ok(out)
}

/// A token from a CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliToken {
    pub access: String,
    pub ttype: String,
    pub expiry: i128,
}

/// A Go error text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    Go(String),
}

/// `CliTokenSource.execCliCommand`.
pub fn databricks_cli_token(env: &dyn Env, cmd: &[String]) -> Result<CliToken, CliError> {
    let (name, args) = cmd
        .split_first()
        .ok_or_else(|| CliError::Go("cannot get access token: exec: no command".into()))?;
    let out = match env.command_output(name, args).map_err(CliError::Go)? {
        CmdResult::Ok(o) => o,
        CmdResult::Exit { stderr, text } => {
            let e = crate::arrow::go_string(&stderr);
            return Err(CliError::Go(format!(
                "cannot get access token: {}: {text}",
                e.trim()
            )));
        }
        CmdResult::Start(t) => return Err(CliError::Go(format!("cannot get access token: {t}"))),
    };
    if let Some(t) = json_syntax_error(&out).map_err(CliError::Go)? {
        return Err(CliError::Go(format!("cannot parse CLI response: {t}")));
    }
    let j = gojson::parse(&out).ok_or_else(|| CliError::Go("cannot parse CLI response".into()))?;
    let access = str_field(&j, "access_token")
        .map_err(|e| CliError::Go(format!("cannot parse CLI response: {e}")))?;
    let ttype = str_field(&j, "token_type")
        .map_err(|e| CliError::Go(format!("cannot parse CLI response: {e}")))?;
    let expiry_s = str_field(&j, "expiry")
        .map_err(|e| CliError::Go(format!("cannot parse CLI response: {e}")))?;
    let expiry = parse_expiry(&expiry_s)
        .map_err(|e| CliError::Go(format!("cannot parse token expiry: {e}")))?;
    Ok(CliToken {
        access,
        ttype,
        expiry,
    })
}

/// `getCliVersion` + `parseCliVersion`: the semver, or the error text logged.
pub fn get_cli_version(env: &dyn Env, cli: &str) -> Result<Result<String, String>, CliError> {
    let out = match env
        .command_output(cli, &["version".to_string()])
        .map_err(CliError::Go)?
    {
        CmdResult::Ok(o) => o,
        CmdResult::Exit { text, .. } | CmdResult::Start(text) => {
            return Ok(Err(format!("cannot get CLI version: {text}")));
        }
    };
    let s = crate::arrow::go_string(&out);
    let s = s.trim();
    let v = s.strip_prefix("Databricks CLI ").unwrap_or(s);
    if !semver_is_valid(v) {
        return Ok(Err(format!("cannot parse CLI version {}", go_quote(s))));
    }
    Ok(Ok(v.to_string()))
}

/// `displayVersion`.
fn display_version(v: &str) -> &str {
    if v.is_empty() { "unknown" } else { v }
}

/// `resolveCliCommand` (`buildCliCommand`, `buildCoreCliCommand`, `buildHostCommand`) with
/// its log lines: the command, or the error text.
pub fn resolve_cli_command(
    env: &dyn Env,
    cli: &str,
    profile: &str,
    host: &str,
    account_host: bool,
    account_id: &str,
) -> Result<Result<Vec<String>, String>, CliError> {
    let ver = match get_cli_version(env, cli)? {
        Ok(v) => {
            if v.starts_with("v0.0.0-dev") {
                env.log(&format!(
                    "[INFO] Databricks CLI {v} is a development build; feature detection will use conservative fallbacks. Rebuild the CLI with an explicit version to enable capability-based flag selection, e.g. `go build -ldflags '-X github.com/databricks/cli/internal/build.buildVersion=0.296.0'`."
                ));
            }
            v
        }
        Err(e) => {
            env.log(&format!(
                "[WARN] Failed to detect Databricks CLI version: {e}. Falling back to conservative flag set."
            ));
            String::new()
        }
    };
    let host_cmd = || -> Result<Vec<String>, &'static str> {
        if host.is_empty() {
            return Err("host is not set");
        }
        let mut c: Vec<String> = [cli, "auth", "token", "--host", host]
            .iter()
            .map(|s| s.to_string())
            .collect();
        if account_host {
            c.push("--account-id".into());
            c.push(account_id.into());
        }
        Ok(c)
    };
    let core = if profile.is_empty() {
        match host_cmd() {
            Ok(c) => c,
            Err(e) => {
                return Ok(Err(format!(
                    "cannot configure CLI token source: neither profile nor host is configured: {e}"
                )));
            }
        }
    } else if semver_compare(&ver, "v0.207.1") == std::cmp::Ordering::Less {
        env.log(&format!(
            "[WARN] Databricks CLI {} does not support --profile (requires >= v0.207.1). Falling back to --host.",
            display_version(&ver)
        ));
        match host_cmd() {
            Ok(c) => c,
            Err(e) => {
                return Ok(Err(format!(
                    "cannot configure CLI token source: databricks CLI {} does not support --profile (requires >= v0.207.1) and no host fallback is configured: {e}",
                    display_version(&ver)
                )));
            }
        }
    } else {
        [cli, "auth", "token", "--profile", profile]
            .iter()
            .map(|s| s.to_string())
            .collect()
    };
    let mut cmd = core;
    if semver_compare(&ver, "v0.296.0") != std::cmp::Ordering::Less {
        cmd.push("--force-refresh".into());
    } else {
        env.log(&format!(
            "[WARN] Databricks CLI {} does not support --force-refresh (requires >= v0.296.0). The CLI's token cache may provide stale tokens.",
            display_version(&ver)
        ));
    }
    Ok(Ok(cmd))
}

/// The layout of `azureCliTokenSource.Token`'s `time.ParseInLocation`.
const AZ_EXPIRY_LAYOUT: &str = "2006-01-02 15:04:05.999999";

/// `time`'s `quote` (not strconv's): bytes below `' '` and every byte of a non-ASCII
/// character as `\xNN`, `"` and `\` escaped.
fn time_quote(s: &[u8]) -> String {
    let mut out = String::from("\"");
    for &b in s {
        if !(b' '..0x80).contains(&b) {
            out.push_str(&format!("\\x{b:02x}"));
        } else {
            if b == b'"' || b == b'\\' {
                out.push('\\');
            }
            out.push(char::from(b));
        }
    }
    out.push('"');
    out
}

/// Go `getnum(s, fixed)` on bytes.
fn getnum(s: &[u8], fixed: bool) -> Option<(i64, &[u8])> {
    let d = |i: usize| {
        s.get(i)
            .filter(|c| c.is_ascii_digit())
            .map(|c| i64::from(c - b'0'))
    };
    let d0 = d(0)?;
    match d(1) {
        Some(d1) => Some((d0 * 10 + d1, s.get(2..).unwrap_or_default())),
        None if fixed => None,
        None => Some((d0, s.get(1..).unwrap_or_default())),
    }
}

/// `time.ParseInLocation(AZ_EXPIRY_LAYOUT, value, time.Local)` (Go 1.27 `time.parse` for
/// this layout): the wall clock as UTC nanoseconds, or the `*time.ParseError` text.
fn parse_az_wall(value: &str) -> Result<i128, String> {
    let av = value.as_bytes();
    let cannot = |layout_elem: &str, value_elem: &[u8]| {
        format!(
            "parsing time {} as {}: cannot parse {} as {}",
            time_quote(av),
            time_quote(AZ_EXPIRY_LAYOUT.as_bytes()),
            time_quote(value_elem),
            time_quote(layout_elem.as_bytes())
        )
    };
    let message = |m: &str| format!("parsing time {}{m}", time_quote(av));
    let cutspace = |v: &[u8]| -> usize { v.iter().take_while(|&&c| c == b' ').count() };
    // skip(value, prefix) for the one-byte prefixes of this layout.
    let skip = |v: &'_ [u8], prefix: u8| -> Option<usize> {
        if prefix == b' ' {
            if v.first().is_some_and(|&c| c != b' ') {
                return None;
            }
            return Some(cutspace(v));
        }
        (v.first() == Some(&prefix)).then_some(1)
    };
    let mut v = av;
    // 2006
    if v.len() < 4 || !v.first().is_some_and(u8::is_ascii_digit) {
        return Err(cannot("2006", v));
    }
    let (p, rest) = v.split_at(4);
    let year = match std::str::from_utf8(p)
        .ok()
        .and_then(|p| p.parse::<i64>().ok())
    {
        Some(y) if p.iter().all(u8::is_ascii_digit) => y,
        _ => return Err(cannot("2006", v)),
    };
    v = rest;
    let mut fields = [0i64; 5];
    for (i, (prefix, std, fixed, range)) in [
        (b'-', "01", true, Some(("month", 1, 12))),
        (b'-', "02", true, None),
        (b' ', "15", false, Some(("hour", 0, 23))),
        (b':', "04", true, Some(("minute", 0, 59))),
        (b':', "05", true, Some(("second", 0, 59))),
    ]
    .into_iter()
    .enumerate()
    {
        match skip(v, prefix) {
            Some(n) => v = v.get(n..).unwrap_or_default(),
            None => return Err(cannot(&char::from(prefix).to_string(), v)),
        }
        let hold = v;
        let Some((n, rest)) = getnum(v, fixed) else {
            // A failed getnum leaves 0, which passes every range check but the month's.
            return Err(cannot(std, hold));
        };
        v = rest;
        if let Some((what, lo, hi)) = range
            && !(lo..=hi).contains(&n)
        {
            return Err(message(&format!(": {what} out of range")));
        }
        if let Some(f) = fields.get_mut(i) {
            *f = n;
        }
    }
    let [month, day, hour, min, sec] = fields;
    // .999999: optional; any number of digits.
    let mut nanos: i128 = 0;
    if v.len() >= 2
        && matches!(v.first(), Some(b'.' | b','))
        && v.get(1).is_some_and(u8::is_ascii_digit)
    {
        let n = 1 + v.iter().skip(1).take_while(|c| c.is_ascii_digit()).count();
        let digits = v.get(1..n.min(10)).unwrap_or_default();
        let mut ns: i128 = 0;
        for &c in digits {
            ns = ns * 10 + i128::from(c - b'0');
        }
        for _ in 0..(10 - n.min(10)) {
            ns *= 10;
        }
        nanos = ns;
        v = v.get(n..).unwrap_or_default();
    }
    if !v.is_empty() {
        return Err(message(&format!(": extra text: {}", time_quote(v))));
    }
    if day < 1 || day > days_in(month, year) {
        return Err(message(": day out of range"));
    }
    let secs = days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec;
    Ok(i128::from(secs) * 1_000_000_000 + nanos)
}

/// `time.ParseInLocation("2006-01-02 15:04:05.999999", s, time.Local)`: nanoseconds since
/// the epoch, or Go's error text (`Err(None)`: the local zone could not be read).
fn parse_local_expiry(s: &str) -> Result<i128, Option<String>> {
    let utc_wall = parse_az_wall(s).map_err(Some)?;
    let wall = i64::try_from(utc_wall.div_euclid(1_000_000_000)).unwrap_or(i64::MAX);
    // time.Local is UTC when Go cannot load the local zone.
    let local = |t: i64| i64::from(gohttp::gotime::local_offset_at(t).unwrap_or(0));
    let off1 = local(wall);
    let mut off = off1;
    if off1 != 0 {
        let off2 = local(wall - off1);
        if off2 != off1 {
            off = off2;
        }
    }
    Ok(utc_wall - i128::from(off) * 1_000_000_000)
}

/// `azureCliTokenSource`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzCliSource {
    pub resource: String,
    pub workspace_resource_id: String,
    pub tenant_id: String,
}

fn run_az(env: &dyn Env, args: &[&str]) -> Result<CmdResult, CliError> {
    let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    env.command_output("az", &a).map_err(CliError::Go)
}

impl AzCliSource {
    /// `getSubscription` (logs a warning for a resource ID with fewer than three parts).
    fn subscription(&self, env: &dyn Env) -> String {
        if self.workspace_resource_id.is_empty() {
            return String::new();
        }
        let c: Vec<&str> = self.workspace_resource_id.split('/').collect();
        match c.get(2) {
            Some(s) => s.to_string(),
            None => {
                env.log("[WARN] Invalid azure workspace resource ID");
                String::new()
            }
        }
    }

    /// `getTokenBytesWithTenantId`.
    fn token_bytes_with_tenant(&self, env: &dyn Env, tenant: &str) -> Result<Vec<u8>, CliError> {
        let mut args = vec![
            "account",
            "get-access-token",
            "--resource",
            &self.resource,
            "--output",
            "json",
        ];
        if !tenant.is_empty() {
            args.push("--tenant");
            args.push(tenant);
        }
        let sub = self.subscription(env);
        if !sub.is_empty() && self.tenant_id.is_empty() {
            let mut with = args.clone();
            with.push("--subscription");
            with.push(&sub);
            if let CmdResult::Ok(o) = run_az(env, &with)? {
                return Ok(o);
            }
            env.log("[INFO] Failed to get token for subscription. Using resource only token.");
        }
        match run_az(env, &args)? {
            CmdResult::Ok(o) => Ok(o),
            CmdResult::Exit { stderr, .. } => {
                let e = crate::arrow::go_string(&stderr);
                Err(CliError::Go(format!("cannot get access token: {e}")))
            }
            CmdResult::Start(t) => Err(CliError::Go(format!("cannot get access token: {t}"))),
        }
    }

    /// `getTokenBytes`.
    fn token_bytes(&self, env: &dyn Env) -> Result<Vec<u8>, CliError> {
        let raw = match run_az(env, &["account", "show", "--output", "json"])? {
            CmdResult::Ok(o) => o,
            CmdResult::Exit { text, .. } | CmdResult::Start(text) => {
                return Err(CliError::Go(format!("cannot get account info: {text}")));
            }
        };
        if let Some(t) = json_syntax_error(&raw).map_err(CliError::Go)? {
            return Err(CliError::Go(format!("cannot unmarshal account info: {t}")));
        }
        let j = gojson::parse(&raw)
            .ok_or_else(|| CliError::Go("cannot unmarshal account info".into()))?;
        let user = match &j {
            JValue::Obj(m) => m
                .iter()
                .rev()
                .find(|(k, _)| gojson::equal_fold(k, "user"))
                .map(|(_, v)| v.clone())
                .unwrap_or(JValue::Null),
            JValue::Null => JValue::Null,
            v => {
                return Err(CliError::Go(format!(
                    "cannot unmarshal account info: {}",
                    crate::gojson::value_type_error(v, "map[string]interface {}")
                )));
            }
        };
        let name = str_field(&user, "name")
            .map_err(|e| CliError::Go(format!("cannot unmarshal account info: {e}")))?;
        let typ = str_field(&user, "type")
            .map_err(|e| CliError::Go(format!("cannot unmarshal account info: {e}")))?;
        let msi = typ == "servicePrincipal"
            && (name == "systemAssignedIdentity" || name == "userAssignedIdentity");
        if msi {
            return self.token_bytes_with_tenant(env, "");
        }
        match self.token_bytes_with_tenant(env, &self.tenant_id) {
            Err(CliError::Go(e)) if typ == "servicePrincipal" => {
                env.log(&format!(
                    "[INFO] Failed to get token with tenant ID for service principal, trying without tenant ID: {e}"
                ));
                self.token_bytes_with_tenant(env, "")
            }
            r => r,
        }
    }

    /// `azureCliTokenSource.Token`.
    pub fn token(&self, env: &dyn Env) -> Result<CliToken, CliError> {
        let b = self.token_bytes(env)?;
        if let Some(t) = json_syntax_error(&b).map_err(CliError::Go)? {
            return Err(CliError::Go(format!("cannot unmarshal CLI result: {t}")));
        }
        let j =
            gojson::parse(&b).ok_or_else(|| CliError::Go("cannot unmarshal CLI result".into()))?;
        let access = str_field(&j, "accessToken")
            .map_err(|e| CliError::Go(format!("cannot unmarshal CLI result: {e}")))?;
        let ttype = str_field(&j, "tokenType")
            .map_err(|e| CliError::Go(format!("cannot unmarshal CLI result: {e}")))?;
        let _refresh = str_field(&j, "refreshToken")
            .map_err(|e| CliError::Go(format!("cannot unmarshal CLI result: {e}")))?;
        let expires_on = str_field(&j, "expiresOn")
            .map_err(|e| CliError::Go(format!("cannot unmarshal CLI result: {e}")))?;
        let expiry = match parse_local_expiry(&expires_on) {
            Ok(e) => e,
            Err(Some(e)) => return Err(CliError::Go(format!("cannot parse expiry: {e}"))),
            Err(None) => return Err(CliError::Go("cannot parse expiry".into())),
        };
        let tenant = if self.tenant_id.is_empty() {
            String::new()
        } else {
            format!(" for tenant {}", self.tenant_id)
        };
        env.log(&format!(
            "[INFO] Refreshed OAuth token for {}{tenant} from Azure CLI, which expires on {expires_on}",
            self.resource
        ));
        Ok(CliToken {
            access,
            ttype,
            expiry,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::cmp::Ordering::*;

    /// `time.ParseInLocation(AZ_EXPIRY_LAYOUT, s, time.UTC)` answers recorded from Go 1.27.3
    /// (`tests/fixtures/az_expiry_parse.json`; `AZ_EXPIRY_CORPUS=<file>` checks a larger
    /// corpus of the same `[input, "E"|"T", error text | UnixNano]` shape).
    #[test]
    #[allow(clippy::cast_possible_truncation)]
    fn az_expiry_parse_matches_go() {
        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/az_expiry_parse.json"
        );
        let mut files = vec![fixture.to_string()];
        if let Ok(extra) = std::env::var("AZ_EXPIRY_CORPUS") {
            files.push(extra);
        }
        let mut n = 0;
        for f in files {
            let cases: Vec<(String, String, String)> =
                serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
            for (input, kind, want) in cases {
                let got = match parse_az_wall(&input) {
                    // Go's UnixNano wraps outside int64 (year 0, 9999).
                    Ok(ns) => ("T".to_string(), (ns as i64).to_string()),
                    Err(e) => ("E".to_string(), e),
                };
                assert_eq!(got, (kind, want), "input {input:?}");
                n += 1;
            }
        }
        assert!(n > 500);
    }

    #[test]
    fn semver() {
        assert!(semver_is_valid("v0.207.1"));
        assert!(semver_is_valid("v1"));
        assert!(semver_is_valid("v1.2"));
        assert!(semver_is_valid("v0.0.0-dev+abc"));
        assert!(!semver_is_valid("0.207.1"));
        assert!(!semver_is_valid("v1.2-pre"));
        assert!(!semver_is_valid("v01.2.3"));
        assert!(!semver_is_valid(""));
        assert_eq!(semver_compare("v0.296.0", "v0.296.0"), Equal);
        assert_eq!(semver_compare("v0.300.0", "v0.296.0"), Greater);
        assert_eq!(semver_compare("v0.296.0-rc1", "v0.296.0"), Less);
        assert_eq!(semver_compare("", "v0.207.1"), Less);
        assert_eq!(semver_compare("v1", "v1.0.0"), Equal);
        assert_eq!(semver_compare("v1.0.0-alpha.2", "v1.0.0-alpha.10"), Less);
    }

    #[test]
    fn expiry() {
        assert_eq!(parse_expiry("1970-01-01T00:00:01Z").unwrap(), 1_000_000_000);
        assert_eq!(
            parse_expiry("1970-01-01T01:00:00.5+01:00").unwrap(),
            500_000_000
        );
        assert_eq!(
            parse_expiry("1970-01-01 00:00:02.25").unwrap(),
            2_250_000_000
        );
        assert_eq!(
            parse_expiry("soon").unwrap_err(),
            "cannot parse expiry \"soon\""
        );
        assert!(parse_expiry("2024-02-30T00:00:00Z").is_err());
        assert!(parse_expiry("2024-01-01T00:00:00").is_err());
    }
}

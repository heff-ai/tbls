//! The part of go-sql-driver/mysql v1.10.1 `ParseDSN` (`dsn.go`) that tbls reaches: the
//! driver DSN dburl generates (`[user[:password]@][net[(addr)]]/dbname[?params]`).
//!
//! Only what this crate reproduces is accepted; everything else is `Unsupported` (the
//! caller falls back to the Go original):
//! - networks other than `tcp` (`unix` sockets, custom dialers);
//! - every DSN parameter except `parseTime` (no effect on the catalog strings read here) and
//!   `tls` (`crate::tls`): `charset`/`collation`, `interpolateParams`, timeouts,
//!   system variables, ... change the connection or the error texts;
//! - a database name with `%` (go-sql-driver `PathUnescape`s it once more).

use schema_rs::{Error, Result};

use crate::tls::TlsParam;

/// A parsed go-sql-driver DSN (the fields of `mysql.Config` this crate uses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// `cfg.User`.
    pub user: String,
    /// `cfg.Passwd`.
    pub passwd: String,
    /// `cfg.Net` (always `tcp` here).
    pub net: String,
    /// `cfg.Addr` after `normalize` (`host:port`, port added by `ensureHavePort`).
    pub addr: String,
    /// `cfg.DBName`.
    pub db_name: String,
    /// `cfg.ParseTime`.
    pub parse_time: bool,
    /// `cfg.TLSConfig`.
    pub tls: TlsParam,
}

/// go-sql-driver `ParseDSN`, restricted as described in the module documentation.
pub fn parse_dsn(dsn: &str) -> Result<Config> {
    let mut cfg = Config {
        user: String::new(),
        passwd: String::new(),
        net: String::new(),
        addr: String::new(),
        db_name: String::new(),
        parse_time: false,
        tls: TlsParam::Off,
    };
    let b = dsn.as_bytes();
    let Some(i) = dsn.rfind('/') else {
        if dsn.is_empty() {
            return normalize(cfg);
        }
        return Err(Error::Unsupported(format!(
            "go-sql-driver DSN without a slash: {dsn:?}"
        )));
    };
    if i > 0 {
        // [username[:password]@][protocol[(address)]]: the last '@' in dsn[:i].
        let mut j: isize = i as isize;
        while j >= 0 {
            if b.get(j as usize) == Some(&b'@') {
                let j = j as usize;
                let at = &dsn[..j];
                match at.find(':') {
                    Some(k) => {
                        cfg.passwd = at[k + 1..].to_string();
                        cfg.user = at[..k].to_string();
                    }
                    None => cfg.user = at.to_string(),
                }
                break;
            }
            j -= 1;
        }
        // [protocol[(address)]]: the first '(' in dsn[j+1:i].
        let start = (j + 1) as usize;
        let mut k = start;
        while k < i {
            if b.get(k) == Some(&b'(') {
                if b.get(i - 1) != Some(&b')') {
                    return Err(Error::Unsupported(format!(
                        "invalid go-sql-driver DSN address: {dsn:?}"
                    )));
                }
                cfg.addr = dsn.get(k + 1..i - 1).unwrap_or_default().to_string();
                break;
            }
            k += 1;
        }
        cfg.net = dsn.get(start..k).unwrap_or_default().to_string();
    }
    // dbname[?param1=value1&...&paramN=valueN]
    let rest = &dsn[i + 1..];
    let (dbname, params) = match rest.find('?') {
        Some(q) => (&rest[..q], Some(&rest[q + 1..])),
        None => (rest, None),
    };
    if let Some(params) = params {
        parse_params(&mut cfg, params)?;
    }
    if dbname.contains('%') {
        return Err(Error::Unsupported(format!(
            "database name with '%' (unescaped again by go-sql-driver): {dbname:?}"
        )));
    }
    cfg.db_name = dbname.to_string();
    normalize(cfg)
}

/// go-sql-driver `parseDSNParams`, restricted to the parameters this crate reproduces.
fn parse_params(cfg: &mut Config, params: &str) -> Result<()> {
    for v in params.split('&') {
        let Some((key, value)) = v.split_once('=') else {
            continue;
        };
        match key {
            "parseTime" => {
                cfg.parse_time = match value {
                    "1" | "true" | "TRUE" | "True" => true,
                    "0" | "false" | "FALSE" | "False" => false,
                    _ => {
                        return Err(Error::Unsupported(format!(
                            "invalid parseTime value {value:?}"
                        )));
                    }
                }
            }
            "tls" => {
                cfg.tls = match value {
                    "1" | "true" | "TRUE" | "True" => TlsParam::True,
                    "0" | "false" | "FALSE" | "False" => TlsParam::Off,
                    v if v.eq_ignore_ascii_case("skip-verify") => TlsParam::SkipVerify,
                    v if v.eq_ignore_ascii_case("preferred") => TlsParam::Preferred,
                    v if v.contains('%') => {
                        return Err(Error::Unsupported(format!(
                            "tls config name with escapes: {v:?}"
                        )));
                    }
                    // url.QueryUnescape
                    v => TlsParam::Named(v.replace('+', " ")),
                }
            }
            _ => {
                return Err(Error::Unsupported(format!(
                    "go-sql-driver DSN parameter {key:?} is not ported"
                )));
            }
        }
    }
    Ok(())
}

/// go-sql-driver `Config.normalize`, for `tcp` only.
fn normalize(mut cfg: Config) -> Result<Config> {
    if cfg.net.is_empty() {
        cfg.net = "tcp".to_string();
    }
    if cfg.net != "tcp" {
        return Err(Error::Unsupported(format!(
            "go-sql-driver network {:?} is not ported",
            cfg.net
        )));
    }
    if cfg.addr.is_empty() {
        cfg.addr = "127.0.0.1:3306".to_string();
    } else {
        cfg.addr = ensure_have_port(&cfg.addr);
    }
    Ok(cfg)
}

/// go-sql-driver `ensureHavePort`: `net.JoinHostPort(addr, "3306")` when
/// `net.SplitHostPort(addr)` fails.
fn ensure_have_port(addr: &str) -> String {
    if split_host_port(addr).is_some() {
        return addr.to_string();
    }
    if addr.contains(':') {
        format!("[{addr}]:3306")
    } else {
        format!("{addr}:3306")
    }
}

/// Go `net.SplitHostPort`: `None` where Go returns an error.
pub(crate) fn split_host_port(hostport: &str) -> Option<(String, String)> {
    let i = hostport.rfind(':')?;
    let (mut j, mut k) = (0, 0);
    let host = if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        if end + 1 != i {
            return None; // missing port or too many colons
        }
        j = 1;
        k = end + 1;
        &hostport[1..end]
    } else {
        let host = &hostport[..i];
        if host.contains(':') {
            return None; // too many colons
        }
        host
    };
    if hostport[j..].contains('[') || hostport[k..].contains(']') {
        return None;
    }
    Some((host.to_string(), hostport[i + 1..].to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dburl_dsns() {
        let c = parse_dsn("root:mypass@tcp(localhost:33308)/testdb").unwrap_or_else(|e| {
            panic!("{e}");
        });
        assert_eq!(c.user, "root");
        assert_eq!(c.passwd, "mypass");
        assert_eq!(c.addr, "localhost:33308");
        assert_eq!(c.db_name, "testdb");
        // A password with '@', ':' and '/' (dburl writes it unescaped).
        let c = parse_dsn("u:p@:/x@tcp(h:1)/db").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((c.user.as_str(), c.passwd.as_str()), ("u", "p@:/x"));
        assert_eq!(c.addr, "h:1");
        let c = parse_dsn("u@tcp(h)/db").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((c.user.as_str(), c.passwd.as_str()), ("u", ""));
        assert_eq!(c.addr, "h:3306");
        let c = parse_dsn("tcp(::1)/db").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.addr, "[::1]:3306");
        let c = parse_dsn("tcp([::1]:7)/db").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.addr, "[::1]:7");
        let c = parse_dsn("/db?parseTime=true&x").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.addr, "127.0.0.1:3306");
        assert!(c.parse_time);
    }

    #[test]
    fn unsupported() {
        for d in [
            "u@unix(/tmp/s)/db",
            "u@tcp(h)/db?charset=utf8",
            "u@tcp(h)/db?sql_mode=ansi",
            "u@tcp(h)/d%41",
            "nodsn",
        ] {
            assert!(matches!(parse_dsn(d), Err(Error::Unsupported(_))), "{d}");
        }
    }
}

//! clickhouse-go v2 `ParseDSN` / `Options.fromDSN` + `setDefaults`, for the DSNs dburl
//! generates for `clickhouse://` / `ch://` URLs.

use schema_rs::{Error, Result};

/// `clickhouse.Protocol`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Native,
    Http,
}

/// The connection options the port uses (`clickhouse.Options`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub protocol: Protocol,
    /// `host:port` (`Options.Addr`, one address).
    pub addr: String,
    pub username: String,
    pub password: String,
    pub database: String,
}

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

/// Parse a clickhouse-go DSN (what `stdDriver.Open` does on the first connection).
///
/// Ported: `clickhouse://` (and any non-HTTP scheme: native protocol) and `http://` URLs
/// with user, password, one `host:port` and a database path. `Unsupported`: query
/// parameters (settings, `secure`, `compress`, timeouts, ...), several hosts, fragments.
/// `https://` without `secure` is Go's own error.
pub fn parse(dsn: &str) -> Result<Options> {
    let u = datasource_rs::neturl::parse(dsn)
        .map_err(|e| unsupported(format!("clickhouse DSN {dsn:?}: {e}")))?;
    if u.host.is_empty() {
        return Err(Error::Go("parse dsn address failed".into()));
    }
    if !u.raw_query.is_empty() {
        return Err(unsupported(
            "clickhouse-go DSN parameters are not ported (settings, secure, compress, ...)",
        ));
    }
    if !u.fragment.is_empty() || !u.raw_fragment.is_empty() {
        return Err(unsupported("a fragment in a clickhouse DSN"));
    }
    if u.host.contains(',') {
        return Err(unsupported("several clickhouse hosts"));
    }
    let (mut username, password) = match &u.user {
        Some(ui) => (
            ui.username.clone(),
            if ui.password_set {
                ui.password.clone()
            } else {
                String::new()
            },
        ),
        None => (String::new(), String::new()),
    };
    let database = u.path.strip_prefix('/').unwrap_or(&u.path).to_string();
    let protocol = match u.scheme.as_str() {
        "http" => Protocol::Http,
        // `secure` is not set (no parameters).
        "https" => {
            return Err(Error::Go(
                "clickhouse [dsn parse]: https without TLS".into(),
            ));
        }
        _ => Protocol::Native,
    };
    if protocol == Protocol::Native && u.port().is_empty() {
        // net.Dial fails with "missing port in address" (wrapped in Go's dial text).
        return Err(unsupported("a clickhouse address without a port"));
    }
    // setDefaults
    if username.is_empty() {
        username = "default".to_string();
    }
    Ok(Options {
        protocol,
        addr: u.host.clone(),
        username,
        password,
        database,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dburl_dsns() {
        let o = parse("clickhouse://default@localhost:9000/testdb").ok();
        assert_eq!(
            o,
            Some(Options {
                protocol: Protocol::Native,
                addr: "localhost:9000".into(),
                username: "default".into(),
                password: String::new(),
                database: "testdb".into(),
            })
        );
        let o = parse("clickhouse://u%40x:p%3Aw@h:9000/db%20x").ok();
        assert_eq!(
            o.map(|o| (o.username, o.password, o.database)),
            Some(("u@x".into(), "p:w".into(), "db x".into()))
        );
        let o = parse("clickhouse://localhost:9000/").ok();
        assert_eq!(
            o.map(|o| (o.username, o.database)),
            Some(("default".into(), String::new()))
        );
        assert_eq!(
            parse("http://u:p@h:8123/db").ok().map(|o| o.protocol),
            Some(Protocol::Http)
        );
        assert_eq!(
            parse("https://u:p@h/db").err(),
            Some(Error::Go(
                "clickhouse [dsn parse]: https without TLS".into()
            ))
        );
        for bad in [
            "clickhouse://h:9000/db?compress=true",
            "clickhouse://h1:9000,h2:9000/db",
            "clickhouse://h/db",
            "clickhouse://h:9000/db#x",
        ] {
            assert!(matches!(parse(bad), Err(Error::Unsupported(_))), "{bad}");
        }
    }
}

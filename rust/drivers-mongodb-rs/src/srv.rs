//! `x/mongo/driver/dns` (the `mongodb+srv://` seed list and TXT options) over Go's pure
//! resolver as ported in `gonet` (`net.LookupSRV`, `net.LookupTXT`; Go 1.27 always uses its
//! own resolver for these).

use gonet::conf::System;
use gonet::dns::{LookupError, Transport, lookup_srv, lookup_txt_bytes};
use schema_rs::{Error, Result};

/// Where DNS queries go.
#[derive(Debug, Clone)]
pub enum Resolver {
    /// The running system (`/etc/resolv.conf`, read at lookup time).
    System,
    /// Given resolver files and a transport (tests: a local scripted server).
    Custom(Box<(System, Transport)>),
    /// No DNS at all (this crate's unit tests).
    #[cfg(test)]
    None,
}

fn perr(msg: impl std::fmt::Display) -> Error {
    Error::Go(format!("error parsing uri: {msg}"))
}

impl Resolver {
    /// The running system's resolver.
    pub fn system() -> Resolver {
        Resolver::System
    }

    /// No DNS (unit tests).
    #[cfg(test)]
    pub fn none() -> Resolver {
        Resolver::None
    }

    /// The `net.Dialer` connections use: the same resolver inputs (`None` and `System`: the
    /// running system's).
    pub fn dialer(&self) -> gonet::Dialer {
        match self {
            Resolver::Custom(c) => gonet::Dialer {
                system: Some(c.0.clone()),
                transport: c.1.clone(),
                ..gonet::Dialer::default()
            },
            _ => gonet::Dialer::default(),
        }
    }

    fn sys(&self) -> Result<(System, Transport)> {
        match self {
            Resolver::System => Ok((System::load(), Transport::default())),
            Resolver::Custom(c) => Ok((c.0.clone(), c.1.clone())),
            #[cfg(test)]
            Resolver::None => Err(Error::Go("lookup: DNS disabled in this test".into())),
        }
    }

    /// `GetConnectionArgsFromTXT(host)` (lookup errors are ignored, as in Go).
    pub fn connection_args_from_txt(&self, host: &str) -> Result<Vec<String>> {
        let (sys, t) = self.sys()?;
        // Go's strings keep the records' bytes (ADR-018: escaped here).
        let records: Vec<String> = match lookup_txt_bytes(&sys, &t, host) {
            Ok(r) => r
                .iter()
                .map(|b| schema_rs::gostr::from_go_bytes(b).into_owned())
                .collect(),
            Err(LookupError::Dns(_)) => Vec::new(),
            Err(LookupError::Unsupported(s)) => return Err(Error::Unsupported(s)),
        };
        if records.len() > 1 {
            return Err(perr("multiple records from TXT not supported"));
        }
        let Some(rec) = records.first() else {
            return Ok(Vec::new());
        };
        let args: Vec<String> = rec
            .split([';', '&'])
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        for param in &args {
            let Some((k, _)) = param.split_once('=') else {
                return Err(perr("Invalid TXT record"));
            };
            if !matches!(
                datasource_rs::gocase::to_lower(k).as_str(),
                "authsource" | "replicaset" | "loadbalanced"
            ) {
                return Err(perr(format!("Cannot specify option '{k}' in TXT record")));
            }
        }
        Ok(args)
    }

    /// `ParseHosts(host, srvName, true)`: the `host:port` seed list.
    pub fn parse_hosts(&self, host: &str, srv_name: &str) -> Result<Vec<String>> {
        let parsed: Vec<&str> = host.split(',').collect();
        let [host] = parsed.as_slice() else {
            return Err(perr("URI with SRV must include one and only one hostname"));
        };
        if gonet::dial::split_host_port(host).is_ok() {
            return Err(perr("URI with srv must not include a port number"));
        }
        let srv_name = if srv_name.is_empty() {
            "mongodb"
        } else {
            srv_name
        };
        let (sys, t) = self.sys()?;
        let addrs = match lookup_srv(&sys, &t, srv_name, "tcp", host) {
            Ok((_, a)) => a,
            Err(LookupError::Dns(d)) => {
                let text = d.text();
                if text.contains("cannot unmarshal DNS message") {
                    return Err(perr(format!(
                        "see https://pkg.go.dev/go.mongodb.org/mongo-driver/mongo#hdr-Potential_DNS_Issues: {text}"
                    )));
                }
                return Err(perr(text));
            }
            Err(LookupError::Unsupported(s)) => return Err(Error::Unsupported(s)),
        };
        let trimmed_host = host.strip_suffix('.').unwrap_or(host);
        let mut out = Vec::with_capacity(addrs.len());
        for a in addrs {
            // Go's string keeps the name's bytes (ADR-018: escaped here).
            let target = schema_rs::gostr::from_go_bytes(&a.target).into_owned();
            let target = target.strip_suffix('.').unwrap_or(&target).to_string();
            validate_srv_result(&target, trimmed_host).map_err(perr)?;
            out.push(format!("{target}:{}", a.port));
        }
        Ok(out)
    }
}

/// `validateSRVResult`.
fn validate_srv_result(record: &str, input: &str) -> std::result::Result<(), &'static str> {
    let input = datasource_rs::gocase::to_lower(input);
    let record = datasource_rs::gocase::to_lower(record);
    let sep_input: Vec<&str> = input.split('.').collect();
    let sep_record: Vec<&str> = record.split('.').collect();
    if sep_record.len() < 2 {
        return Err("DNS name must contain at least 2 labels");
    }
    if sep_record.len() < sep_input.len() {
        return Err("Domain suffix from SRV record not matched input domain");
    }
    let input_suffix = sep_input.get(1..).unwrap_or_default();
    let offset = sep_record.len() - (sep_input.len() - 1);
    let record_suffix = sep_record.get(offset..).unwrap_or_default();
    for (ix, label) in input_suffix.iter().enumerate() {
        if record_suffix.get(ix) != Some(label) {
            return Err("Domain suffix from SRV record not matched input domain");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srv_suffix_rules() {
        assert_eq!(validate_srv_result("a.b.c", "x.b.c"), Ok(()));
        assert_eq!(
            validate_srv_result("a.evil.c", "x.b.c"),
            Err("Domain suffix from SRV record not matched input domain")
        );
        assert_eq!(
            validate_srv_result("a", "x.b.c"),
            Err("DNS name must contain at least 2 labels")
        );
        assert_eq!(
            validate_srv_result("b.c", "x.b.c"),
            Err("Domain suffix from SRV record not matched input domain")
        );
        assert_eq!(validate_srv_result("A.B.C", "x.b.c"), Ok(()));
    }
}

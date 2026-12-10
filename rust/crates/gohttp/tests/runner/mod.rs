//! The case runner shared by `http_diff.rs` and `h2_client.rs`: runs one case of
//! `probes/cases.py` / `probes/h2cases.py` with gohttp and prints the same normalized text
//! as the Go probe `probes/httpclient.go.txt`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    dead_code
)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::time::Duration;

use gohttp::http::{Client, Proxy, Request, Transport};
use gohttp::proxy::Config as ProxyConfig;
use gohttp::tls::{self, go_error_of};
use gohttp::x509::CertPool;
use gohttp::{Error, Result};
use serde_json::Value;

/// Renames each distinct `conn=N` of one case's output `conn=c1`, `conn=c2`, ... by first
/// appearance (the probe's `connNames`).
pub fn conn_names(s: &str) -> String {
    let mut seen: Vec<String> = Vec::new();
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("conn=") {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 5..];
        let n = tail.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            out.push_str("conn=");
            rest = tail;
            continue;
        }
        let tok = &tail[..n];
        let idx = match seen.iter().position(|x| x == tok) {
            Some(p) => p + 1,
            None => {
                seen.push(tok.to_string());
                seen.len()
            }
        };
        out.push_str(&format!("conn=c{idx}"));
        rest = &tail[n..];
    }
    out.push_str(rest);
    out
}

pub struct Ctx {
    pub ports: BTreeMap<String, u16>,
    pub certs: String,
}

impl Ctx {
    pub fn subst(&self, s: &str) -> String {
        let mut s = s.to_string();
        for (k, v) in &self.ports {
            s = s.replace(&format!("{{{k}}}"), &v.to_string());
        }
        s
    }

    pub fn norm(&self, s: &str) -> String {
        // `H Date: ...` header lines (servers stamp the time).
        let dated: String;
        let s = if s.contains("H Date: ") {
            dated = s
                .split('\n')
                .map(|l| {
                    if l.starts_with("H Date: ") {
                        "H Date: {date}"
                    } else {
                        l
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            dated.as_str()
        } else {
            s
        };
        // (127.0.0.1|[::1]|localhost|::1):(\d+) -> name, and "current time X is".
        let mut out = String::new();
        let b = s.as_bytes();
        let mut i = 0;
        'outer: while i < b.len() {
            for pfx in [
                "127.0.0.1:",
                "[::1]:",
                "localhost:",
                "::1:",
                "proxied.test:",
                "10.1.2.3:",
                "[2001:db8::7]:",
            ] {
                if s[i..].starts_with(pfx) {
                    let start = i + pfx.len();
                    let mut j = start;
                    while j < b.len() && b[j].is_ascii_digit() {
                        j += 1;
                    }
                    if j > start {
                        let p: u32 = s[start..j].parse().unwrap_or(0);
                        let name = self
                            .ports
                            .iter()
                            .find(|(_, v)| u32::from(**v) == p)
                            .map_or("eph".to_string(), |(k, _)| k.clone());
                        out.push_str(pfx);
                        out.push('{');
                        out.push_str(&name);
                        out.push('}');
                        i = j;
                        continue 'outer;
                    }
                }
            }
            if s[i..].starts_with("current time ") {
                let rest = &s[i + 13..];
                if let Some(sp) = rest.find(' ')
                    && rest[sp..].starts_with(" is")
                    && !rest[..sp].is_empty()
                {
                    out.push_str("current time {now} is");
                    i += 13 + sp + 3;
                    continue;
                }
            }
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn tls_config(&self, c: &Value) -> Result<tls::Config> {
        let mut cfg = tls::Config {
            insecure_skip_verify: c["insecure"].as_bool().unwrap(),
            server_name: c["server_name"].as_str().unwrap().to_string(),
            ..tls::Config::default()
        };
        if let Some(roots) = c["roots"].as_array() {
            let mut p = CertPool::new();
            for f in roots {
                let b = std::fs::read(format!("{}/{}", self.certs, f.as_str().unwrap())).unwrap();
                p.append_certs_from_pem(&b);
            }
            cfg.root_cas = Some(p);
        }
        if let Some(cc) = c["client_cert"].as_str() {
            cfg.certificates = vec![tls::load_x509_key_pair(
                &format!("{}/{cc}.pem", self.certs),
                &format!("{}/{cc}.key", self.certs),
            )?];
        }
        Ok(cfg)
    }
}

pub fn enc(b: &[u8]) -> String {
    let mut s = String::new();
    for &c in b {
        if (0x20..0x7f).contains(&c) && c != b'\\' {
            s.push(char::from(c));
        } else {
            s.push_str(&format!("\\x{c:02x}"));
        }
    }
    s
}

/// One case: Go's output text, or `Err` for a decline.
pub fn run_http(ctx: &Ctx, c: &Value) -> std::result::Result<String, String> {
    let unsup = |e: Error| match e {
        Error::Unsupported(u) => u,
        Error::Go(g) => format!("unexpected Go error in setup: {g}"),
    };
    let mut tr = Transport {
        tls_client_config: Some(ctx.tls_config(c).map_err(unsup)?),
        disable_compression: c["disable_compression"].as_bool().unwrap(),
        disable_keep_alives: c["disable_keep_alives"].as_bool().unwrap(),
        proxy: Proxy::None,
        force_attempt_http2: !c["no_force_h2"].as_bool().unwrap_or(false),
        response_header_timeout: c["rht_ms"]
            .as_u64()
            .filter(|&n| n > 0)
            .map(Duration::from_millis),
        ..Transport::default()
    };
    if let Some(p) = c["proxy"].as_object() {
        tr.proxy = Proxy::Config(ProxyConfig {
            http_proxy: ctx.subst(p["http"].as_str().unwrap()),
            https_proxy: ctx.subst(p["https"].as_str().unwrap()),
            no_proxy: p["no"].as_str().unwrap().to_string(),
            cgi: p["cgi"].as_bool().unwrap(),
        });
    }
    let timeout = c["timeout_ms"].as_u64().unwrap();
    let client = Client {
        transport: tr,
        timeout: (timeout > 0).then(|| Duration::from_millis(timeout)),
    };
    let mut outs = Vec::new();
    for _ in 0..c["repeat"].as_u64().unwrap().max(1) {
        let body = c["body"].as_str().map(|s| s.as_bytes().to_vec());
        let mut req = match Request::new(
            c["method"].as_str().unwrap(),
            &ctx.subst(c["url"].as_str().unwrap()),
            body,
        ) {
            Ok(r) => r,
            Err(Error::Go(e)) => {
                outs.push(format!("NEWREQ {e}"));
                continue;
            }
            Err(Error::Unsupported(u)) => return Err(u),
        };
        for h in c["headers"].as_array().unwrap() {
            req.header
                .add(h[0].as_str().unwrap(), h[1].as_str().unwrap());
        }
        let host = c["host"].as_str().unwrap();
        if !host.is_empty() {
            req.host = host.to_string();
        }
        let mut resp = match client.do_request(req) {
            Ok(r) => r,
            Err(Error::Go(e)) => {
                outs.push(format!("ERR {e}"));
                continue;
            }
            Err(Error::Unsupported(u)) => return Err(u),
        };
        let mut s = format!(
            "STATUS {}\nPROTO {}\nCL {}\nUNC {}\n",
            resp.status, resp.proto, resp.content_length, resp.uncompressed
        );
        let mut keys: Vec<(String, Vec<String>)> = resp
            .header
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_vec()))
            .collect();
        keys.sort();
        for (k, vs) in keys {
            for v in vs {
                s.push_str(&format!("H {}: {}\n", enc(k.as_bytes()), enc(v.as_bytes())));
            }
        }
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        let err = loop {
            match std::io::Read::read(&mut resp.body, &mut buf) {
                Ok(0) => break None,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) => break Some(go_error_of(&e)),
            }
        };
        match err {
            None => s.push_str(&format!("BODY {}\n", enc(&got))),
            Some(Error::Go(e)) => s.push_str(&format!("BODYERR {e} after {}\n", got.len())),
            Some(Error::Unsupported(u)) => return Err(u),
        }
        outs.push(s);
    }
    Ok(conn_names(&outs.join("--\n")))
}

pub fn run_tls(ctx: &Ctx, c: &Value) -> std::result::Result<String, String> {
    let unsup = |e: Error| match e {
        Error::Unsupported(u) => u,
        Error::Go(g) => format!("unexpected Go error in setup: {g}"),
    };
    let mut cfg = ctx.tls_config(c).map_err(unsup)?;
    cfg.next_protos = c["alpn"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    cfg.min_version = c["min"].as_u64().unwrap() as u16;
    cfg.max_version = c["max"].as_u64().unwrap() as u16;
    let addr = ctx.subst(c["addr"].as_str().unwrap());
    let mut conn = match tls::dial("tcp", &addr, &cfg, Some(Duration::from_secs(5))) {
        Ok(c) => c,
        Err(Error::Go(e)) => return Ok(format!("ERR {e}")),
        Err(Error::Unsupported(u)) => return Err(u),
    };
    let mut out = format!(
        "ALPN {}\nVERSION {:x}\n",
        conn.negotiated_protocol().unwrap_or_default(),
        conn.version()
    );
    if c["state"].as_bool().unwrap_or(false) {
        out.push_str(&format!("OCSP {}\n", enc(&conn.ocsp_response())));
        for ch in conn.verified_chains() {
            out.push_str("CHAIN");
            for cert in ch {
                let h = <sha2::Sha256 as sha2::Digest>::digest(&cert);
                out.push_str(&format!(
                    " {}",
                    h[..6]
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                ));
            }
            out.push('\n');
        }
    }
    if let Err(e) = conn.write_all(b"ping\n").and_then(|()| conn.flush()) {
        return match go_error_of(&e) {
            Error::Go(g) => Ok(out + "WRITEERR " + &g),
            Error::Unsupported(u) => Err(u),
        };
    }
    let mut line = Vec::new();
    let mut r = BufReader::new(&mut conn);
    match r.read_until(b'\n', &mut line) {
        Ok(_) if line.ends_with(b"\n") => {
            out.push_str("READ ");
            out.push_str(&enc(&line));
            Ok(out)
        }
        Ok(_) => Ok(out + "READERR EOF"),
        Err(e) => match go_error_of(&e) {
            Error::Go(g) => Ok(out + "READERR " + &g),
            Error::Unsupported(u) => Err(u),
        },
    }
}

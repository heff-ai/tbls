//! `cargo run --example dsnprobe < dsns.jsonl`: `dsn::parse_dsn` on every stdin line (a
//! JSON string), printed like `tests/probes/dsnprobe.go.txt` prints go-sql-driver's
//! `ParseDSN`, for a line-by-line comparison.

use std::io::BufRead;

use drivers_mysql_rs::Error;
use drivers_mysql_rs::dsn::parse_dsn;
use drivers_mysql_rs::tls::TlsParam;

fn main() {
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let Ok(dsn) = serde_json::from_str::<String>(&line) else {
            println!("BADLINE");
            continue;
        };
        match parse_dsn(&dsn) {
            Err(Error::Go(t)) => println!("ERR {t}"),
            Err(Error::Unsupported(r)) if r.contains("strict mode has been removed") => {
                println!("PANIC")
            }
            Err(e) => println!("UNSUPPORTED {e}"),
            Ok(c) => {
                let mut ps: Vec<String> =
                    c.params.iter().map(|(k, v)| format!("{k}={v}")).collect();
                ps.sort();
                let tls = match &c.tls_setup {
                    None => "none".to_string(),
                    Some(s) => format!(
                        "skip={} sn={}",
                        s.cfg.insecure_skip_verify, s.cfg.server_name
                    ),
                };
                let loc = if c.loc.is_empty() {
                    "UTC"
                } else {
                    c.loc.as_str()
                };
                let ns = |d: Option<std::time::Duration>| d.map_or(0, |d| d.as_nanos() as i64);
                let v = serde_json::json!([
                    c.user,
                    c.passwd,
                    c.net,
                    c.addr,
                    c.db_name,
                    ps.join("&"),
                    c.connection_attributes,
                    c.collation,
                    loc,
                    c.max_allowed_packet,
                    tls,
                    c.allow_fallback_to_plaintext || c.tls == TlsParam::Preferred,
                    ns(c.timeout),
                    ns(c.read_timeout),
                    ns(c.write_timeout),
                    c.allow_all_files,
                    c.allow_cleartext_passwords,
                    c.allow_native_passwords,
                    c.allow_old_passwords,
                    c.check_conn_liveness,
                    c.client_found_rows,
                    c.columns_with_alias,
                    c.interpolate_params,
                    c.multi_statements,
                    c.parse_time,
                    c.reject_read_only
                ]);
                println!("OK {v}");
            }
        }
    }
}

//! A scripted PostgreSQL-protocol server answering the catalog queries of tbls' Redshift
//! mode the way Amazon Redshift does (PostgreSQL 8.0.2 version string, `$user, public`
//! search path, no indexes, no `prokind`, NULL constraint columns). The Go probe and the
//! Rust test both analyze it, so Redshift mode is compared with the real Go driver offline.
//!
//! The database name selects a variant, to exercise lib/pq and database/sql error paths:
//! `dev` (normal), `quoteduser` (`"$user", public` search path), `pos` (errors carry a
//! position), `midtables` (the table query fails after its first row), `midversion`
//! (`version()` fails after its row), `nullname` (a NULL table name), `badarray` /
//! `multidim` (malformed constraint column arrays), `noversion` (a version without digits).
//!
//! Shared by `examples/fake_redshift.rs` (to run the Go probe against it) and
//! `tests/redshift_offline.rs`.

use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};

const OID: u32 = 26;
const NAME: u32 = 19;
const TEXT: u32 = 25;
const BOOL: u32 = 16;
const UNKNOWN: u32 = 705;

pub const VERSION: &str = "PostgreSQL 8.0.2 on i686-pc-linux-gnu, compiled by GCC gcc (GCC) 3.4.2 20041017 (Red Hat 3.4.2-6.fc3), Redshift 1.0.77467";

type Rows = (Vec<(&'static str, u32)>, Vec<Vec<Option<String>>>);

fn s(v: &str) -> Option<String> {
    Some(v.to_string())
}

/// The answer to `sql` with argument `arg` (None: unknown query).
fn answer(db: &str, sql: &str, arg: Option<&str>) -> Option<Rows> {
    let one =
        |name: &'static str, ty: u32, v: Option<String>| Some((vec![(name, ty)], vec![vec![v]]));
    if sql == "SELECT version();" {
        if db == "noversion" {
            return one("version", TEXT, s("Amazon Redshift"));
        }
        return one("version", TEXT, s(VERSION));
    }
    if sql == "SELECT current_schema()" {
        return one("current_schema", NAME, s("public"));
    }
    if sql == "SHOW search_path" {
        if db == "quoteduser" {
            return one("search_path", TEXT, s("\"$user\", public"));
        }
        return one("search_path", TEXT, s("$user, public"));
    }
    if sql == "SELECT current_user" {
        return one("current_user", NAME, s("awsuser"));
    }
    if sql.contains("table_name='pg_proc' and column_name='prokind'") {
        return Some((vec![("column_name", NAME)], vec![]));
    }
    if sql.contains("FROM pg_class AS cls\nINNER JOIN pg_namespace AS ns") {
        let cols = vec![
            ("oid", OID),
            ("table_name", NAME),
            ("table_type", TEXT),
            ("table_schema", NAME),
            ("table_comment", TEXT),
        ];
        let rows = vec![
            vec![
                s("100001"),
                s("users"),
                s("BASE TABLE"),
                s("public"),
                s("Users of the shop"),
            ],
            vec![s("100002"), s("orders"), s("BASE TABLE"), s("public"), None],
            vec![s("100003"), s("user_orders"), s("VIEW"), s("public"), None],
            vec![
                s("100004"),
                s("events"),
                s("BASE TABLE"),
                s("analytics"),
                s("Event log\nraw"),
            ],
        ];
        let mut rows = rows;
        if db == "nullname" {
            rows[1][1] = None;
        }
        return Some((cols, rows));
    }
    if sql == "SELECT pg_get_viewdef($1::oid);" {
        let def = match arg {
            Some("100003") => s(
                " SELECT u.id, o.id AS order_id\n   FROM users u\n   JOIN orders o ON o.user_id = u.id;",
            ),
            _ => None,
        };
        return one("pg_get_viewdef", TEXT, def);
    }
    if sql.contains("conname, pg_get_constraintdef(oid), contype, NULL, NULL, NULL, NULL") {
        let cols = vec![
            ("conname", NAME),
            ("pg_get_constraintdef", TEXT),
            ("contype", 18),
            ("?column?", UNKNOWN),
            ("?column?", 1003),
            ("?column?", UNKNOWN),
            ("?column?", UNKNOWN),
        ];
        let c = |n: &str, d: &str, t: &str| {
            let arr = match db {
                "badarray" => s("{a,,b}"),
                "multidim" => s("{{a},{b}}"),
                _ => None,
            };
            vec![s(n), s(d), s(t), None, arr, None, None]
        };
        let rows = match arg {
            Some("100001") => vec![c("users_pkey", "PRIMARY KEY (id)", "p")],
            Some("100002") => vec![
                c("orders_pkey", "PRIMARY KEY (id)", "p"),
                c(
                    "orders_user_id_fkey",
                    "FOREIGN KEY (user_id) REFERENCES users(id)",
                    "f",
                ),
            ],
            Some("100004") => vec![c(
                "events_user_fkey",
                "FOREIGN KEY (user_id) REFERENCES public.users(id)",
                "f",
            )],
            _ => vec![],
        };
        return Some((cols, rows));
    }
    if sql.contains("'' as dummy") {
        let cols = vec![
            ("column_name", NAME),
            ("column_default", TEXT),
            ("dummy", UNKNOWN),
            ("is_nullable", BOOL),
            ("data_type", TEXT),
            ("comment", TEXT),
        ];
        let c = |n: &str, d: Option<String>, null: &str, t: &str, cm: Option<String>| {
            vec![s(n), d, s(""), s(null), s(t), cm]
        };
        let rows = match arg {
            Some("100001") => vec![
                c(
                    "id",
                    s("\"identity\"(100001, 0, '1,1'::text)"),
                    "f",
                    "integer",
                    None,
                ),
                c("name", None, "t", "character varying(256)", s("full name")),
                c(
                    "created_at",
                    s("getdate()"),
                    "t",
                    "timestamp without time zone",
                    None,
                ),
            ],
            Some("100002") => vec![
                c("id", None, "f", "integer", None),
                c("user_id", None, "t", "integer", None),
                c("amount", s("0"), "t", "numeric(10,2)", None),
            ],
            Some("100003") => vec![
                c("id", None, "t", "integer", None),
                c("order_id", None, "t", "integer", None),
            ],
            Some("100004") => vec![
                c("user_id", None, "t", "integer", None),
                c("payload", None, "t", "character varying(65535)", None),
                c("ts", None, "t", "timestamp without time zone", None),
            ],
            _ => vec![],
        };
        return Some((cols, rows));
    }
    if sql.contains("pg_get_indexdef(idx.indexrelid) AS indexdef,\n  NULL,\n  NULL") {
        return Some((
            vec![
                ("indexname", NAME),
                ("indexdef", TEXT),
                ("?column?", UNKNOWN),
                ("?column?", UNKNOWN),
            ],
            vec![],
        ));
    }
    None
}

fn msg(t: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![t];
    m.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
    m.extend_from_slice(body);
    m
}

fn cstr(b: &mut Vec<u8>, s: &str) {
    b.extend_from_slice(s.as_bytes());
    b.push(0);
}

fn row_description(cols: &[(&str, u32)]) -> Vec<u8> {
    let mut b = (cols.len() as i16).to_be_bytes().to_vec();
    for (name, ty) in cols {
        cstr(&mut b, name);
        b.extend_from_slice(&0i32.to_be_bytes());
        b.extend_from_slice(&0i16.to_be_bytes());
        b.extend_from_slice(&ty.to_be_bytes());
        b.extend_from_slice(&(-1i16).to_be_bytes());
        b.extend_from_slice(&(-1i32).to_be_bytes());
        b.extend_from_slice(&0i16.to_be_bytes());
    }
    msg(b'T', &b)
}

fn data_rows(rows: &[Vec<Option<String>>]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in rows {
        let mut b = (r.len() as i16).to_be_bytes().to_vec();
        for v in r {
            match v {
                None => b.extend_from_slice(&(-1i32).to_be_bytes()),
                Some(v) => {
                    b.extend_from_slice(&(v.len() as i32).to_be_bytes());
                    b.extend_from_slice(v.as_bytes());
                }
            }
        }
        out.extend(msg(b'D', &b));
    }
    let mut c = Vec::new();
    cstr(&mut c, &format!("SELECT {}", rows.len()));
    out.extend(msg(b'C', &c));
    out
}

fn error(text: &str, position: Option<&str>) -> Vec<u8> {
    let mut b = Vec::new();
    let mut fields = vec![("S", "ERROR"), ("C", "0A000"), ("M", text)];
    if let Some(p) = position {
        fields.push(("P", p));
    }
    for (t, v) in fields {
        b.push(t.as_bytes()[0]);
        cstr(&mut b, v);
    }
    b.push(0);
    msg(b'E', &b)
}

fn ready() -> Vec<u8> {
    msg(b'Z', b"I")
}

fn read_cstr(b: &[u8], at: &mut usize) -> String {
    let end = b[*at..]
        .iter()
        .position(|&c| c == 0)
        .map_or(b.len(), |p| *at + p);
    let s = String::from_utf8_lossy(&b[*at..end]).into_owned();
    *at = end + 1;
    s
}

fn serve(stream: TcpStream) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let mut w = stream.try_clone()?;
    let mut r = BufReader::new(stream);
    let mut db = String::new();
    // startup (answering an SSLRequest with 'N')
    loop {
        let mut len = [0u8; 4];
        r.read_exact(&mut len)?;
        let mut body = vec![0u8; i32::from_be_bytes(len) as usize - 4];
        r.read_exact(&mut body)?;
        if body[..4] == 80_877_103i32.to_be_bytes() {
            w.write_all(b"N")?;
            continue;
        }
        let mut at = 4;
        while at < body.len() && body[at] != 0 {
            let k = read_cstr(&body, &mut at);
            let v = read_cstr(&body, &mut at);
            if k == "database" {
                db = v;
            }
        }
        break;
    }
    let pos = (db == "pos").then_some("150");
    let mut out = msg(b'R', &0i32.to_be_bytes());
    for (k, v) in [("server_version", "8.0.2"), ("client_encoding", "UTF8")] {
        let mut b = Vec::new();
        cstr(&mut b, k);
        cstr(&mut b, v);
        out.extend(msg(b'S', &b));
    }
    out.extend(msg(b'K', &[0, 0, 0, 1, 0, 0, 0, 2]));
    out.extend(ready());
    w.write_all(&out)?;
    let mut stmt = String::new();
    let mut arg: Option<String> = None;
    let mut failed = false;
    loop {
        let mut hdr = [0u8; 5];
        if r.read_exact(&mut hdr).is_err() {
            return Ok(());
        }
        let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut body = vec![0u8; len];
        r.read_exact(&mut body)?;
        let mut at = 0;
        let mut out = Vec::new();
        match hdr[0] {
            b'X' => return Ok(()),
            b'Q' => {
                let sql = read_cstr(&body, &mut at);
                if sql == ";" {
                    out.extend(msg(b'I', &[]));
                } else {
                    match answer(&db, &sql, None) {
                        Some((cols, rows)) => {
                            out.extend(row_description(&cols));
                            let mid = (db == "midtables" && sql.contains("FROM pg_class AS cls"))
                                || (db == "midversion" && sql == "SELECT version();");
                            if mid {
                                out.extend(data_rows(&rows[..1]));
                                out.truncate(out.len() - msg(b'C', b"SELECT 1\0").len());
                                out.extend(error("fake redshift failed mid-stream", None));
                            } else {
                                out.extend(data_rows(&rows));
                            }
                        }
                        None => out.extend(error("fake redshift does not answer this query", pos)),
                    }
                }
                out.extend(ready());
            }
            b'P' => {
                let _name = read_cstr(&body, &mut at);
                stmt = read_cstr(&body, &mut at);
                failed = false;
                match answer(&db, &stmt, None) {
                    Some(_) => out.extend(msg(b'1', &[])),
                    None => {
                        failed = true;
                        out.extend(error("fake redshift does not answer this query", pos));
                    }
                }
            }
            b'D' => {
                if !failed && let Some((cols, _)) = answer(&db, &stmt, None) {
                    let mut p = 1i16.to_be_bytes().to_vec();
                    p.extend_from_slice(&OID.to_be_bytes());
                    out.extend(msg(b't', &p));
                    out.extend(row_description(&cols));
                }
            }
            b'B' => {
                let _portal = read_cstr(&body, &mut at);
                let _stmt = read_cstr(&body, &mut at);
                let nfmt = i16::from_be_bytes([body[at], body[at + 1]]) as usize;
                at += 2 + 2 * nfmt;
                let nparams = i16::from_be_bytes([body[at], body[at + 1]]) as usize;
                at += 2;
                arg = None;
                for _ in 0..nparams {
                    let l =
                        i32::from_be_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
                    at += 4;
                    let l = l as usize;
                    arg = Some(String::from_utf8_lossy(&body[at..at + l]).into_owned());
                    at += l;
                }
                out.extend(msg(b'2', &[]));
            }
            b'E' => {
                if let Some((_, rows)) = answer(&db, &stmt, arg.as_deref()) {
                    out.extend(data_rows(&rows));
                }
            }
            b'S' => {
                failed = false;
                out.extend(ready());
            }
            _ => {}
        }
        w.write_all(&out)?;
    }
}

/// Listen on `127.0.0.1:port` (0: any free port) and serve every connection in a thread.
/// Returns the bound port.
pub fn start(port: u16) -> std::io::Result<u16> {
    let l = TcpListener::bind(("127.0.0.1", port))?;
    let port = l.local_addr()?.port();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            std::thread::spawn(move || {
                let _ = serve(c);
            });
        }
    });
    Ok(port)
}
